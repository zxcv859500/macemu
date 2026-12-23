package imagesnapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/runconfig"
	"github.com/zxcv859500/macemu/internal/stripenbd"
)

const maxSnapshotMapOutput = 64 << 20

type snapshotMapExtent struct {
	Start      *uint64 `json:"start"`
	Length     uint64  `json:"length"`
	Depth      *uint64 `json:"depth"`
	Compressed bool    `json:"compressed"`
}

type snapshotRangeBacking struct {
	device     *rangebacked.Device
	server     *stripenbd.Server
	directory  string
	createdDir bool
	once       sync.Once
	err        error
}

type rangeBackedSnapshotView struct {
	baseMap       rangebacked.Manifest
	ownedRanges   []rangebacked.LogicalRange
	composition   rangebacked.OverlayComposeStats
	overlayReader *snapshotQCOW2Reader
	backing       *snapshotRangeBacking
}

func (view *rangeBackedSnapshotView) close() error {
	if view == nil {
		return nil
	}
	var err error
	if view.overlayReader != nil {
		err = errors.Join(err, view.overlayReader.close())
	}
	if view.backing != nil {
		err = errors.Join(err, view.backing.close())
	}
	return err
}

func openRangeBackedSnapshotView(ctx context.Context, backend runconfig.Backend, cwd, sourceImageDir, baseRoot, overlay string,
	manifest imagemanifest.Manifest, virtualBytes int64) (*rangeBackedSnapshotView, error) {
	if ctx == nil || manifest.Root.RangeBackedManifestPath == nil || manifest.Root.SHA256 == nil {
		return nil, errors.New("image snapshot: source tuple has no range-backed root identity")
	}
	mapPath := filepath.Join(sourceImageDir, filepath.FromSlash(*manifest.Root.RangeBackedManifestPath))
	baseMap, err := rangebacked.InspectManifest(mapPath, rangebacked.Options{LocalDir: sourceImageDir, CacheBytes: 64 << 20})
	if err != nil || baseMap.SizeBytes != uint64(virtualBytes) || baseMap.SourceRootSHA256 != *manifest.Root.SHA256 {
		return nil, errors.New("image snapshot: source map does not match the verified root identity and virtual size")
	}
	infoData, err := runQEMUImg(ctx, backend, cwd, "info", "--output=json", overlay)
	if err != nil {
		return nil, fmt.Errorf("image snapshot: inspect retained range-backed overlay: %w", err)
	}
	info, err := parseImageInfo(infoData)
	if err != nil {
		return nil, err
	}
	backing := info.FullBackingFilename
	if backing == "" {
		backing = info.BackingFilename
	}
	if filepath.Clean(info.Filename) != filepath.Clean(overlay) || info.Format != "qcow2" || info.VirtualSize != virtualBytes ||
		info.BackingFilenameFormat != "raw" || info.IsCorrupt() {
		return nil, errors.New("image snapshot: retained range-backed overlay has invalid QCOW2 identity or backing format")
	}
	view := &rangeBackedSnapshotView{baseMap: baseMap}
	cleanup := func(cause error) (*rangeBackedSnapshotView, error) { return nil, errors.Join(cause, view.close()) }
	if filepath.IsAbs(backing) && filepath.Clean(backing) == filepath.Clean(baseRoot) {
		// Older local-root runs point directly at the raw identity anchor. Their
		// retained overlay remains readable without reopening an NBD base.
	} else {
		view.backing, err = startRangeBackedSnapshotBacking(manifest, sourceImageDir, backing, virtualBytes)
		if err != nil {
			return cleanup(err)
		}
	}
	view.overlayReader, err = startSnapshotQCOW2Reader(ctx, backend, cwd, overlay, uint64(virtualBytes))
	if err != nil {
		return cleanup(err)
	}
	view.ownedRanges, err = snapshotOverlayOwnedRanges(ctx, backend, cwd, overlay, virtualBytes)
	if err != nil {
		return cleanup(err)
	}
	view.composition, err = rangebacked.EstimateOverlayComposition(baseMap, view.ownedRanges)
	if err != nil {
		return cleanup(fmt.Errorf("image snapshot: estimate range-backed overlay composition: %w", err))
	}
	return view, nil
}

func (endpoint *snapshotRangeBacking) close() error {
	if endpoint == nil {
		return nil
	}
	endpoint.once.Do(func() {
		if endpoint.server != nil {
			endpoint.err = errors.Join(endpoint.err, endpoint.server.Close())
		}
		if endpoint.device != nil {
			endpoint.err = errors.Join(endpoint.err, endpoint.device.Close())
		}
		if endpoint.createdDir {
			endpoint.err = errors.Join(endpoint.err, os.Remove(endpoint.directory))
		}
	})
	return endpoint.err
}

type snapshotQCOW2Reader struct {
	proxy       *stripenbd.NBDProxy
	process     *exec.Cmd
	processDone chan struct{}
	processErr  error
	directory   string
	logPath     string
	once        sync.Once
	err         error
}

func (reader *snapshotQCOW2Reader) close() error {
	if reader == nil {
		return nil
	}
	reader.once.Do(func() {
		if reader.proxy != nil {
			reader.err = errors.Join(reader.err, reader.proxy.Close())
		}
		if reader.process != nil && reader.process.Process != nil {
			if err := reader.process.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
				reader.err = errors.Join(reader.err, err)
			}
			select {
			case <-reader.processDone:
			case <-time.After(3 * time.Second):
				_ = reader.process.Process.Kill()
				<-reader.processDone
			}
			if reader.processErr != nil {
				var exitErr *exec.ExitError
				stoppedByRequest := false
				if errors.As(reader.processErr, &exitErr) {
					if status, ok := exitErr.Sys().(syscall.WaitStatus); ok {
						stoppedByRequest = status.Signaled() && status.Signal() == syscall.SIGTERM
					}
				}
				if !stoppedByRequest {
					reader.err = errors.Join(reader.err, reader.processErr)
				}
			}
		}
		if reader.directory != "" {
			reader.err = errors.Join(reader.err, os.RemoveAll(reader.directory))
		}
	})
	return reader.err
}

func startRangeBackedSnapshotBacking(manifest imagemanifest.Manifest, imageDir, backingURI string, virtualBytes int64) (*snapshotRangeBacking, error) {
	if manifest.Root.RangeBackedManifestPath == nil || manifest.Root.SHA256 == nil || virtualBytes <= 0 {
		return nil, errors.New("image snapshot: range-backed parent tuple has no pinned source map")
	}
	parsed, err := url.Parse(backingURI)
	if err != nil || parsed.Scheme != "nbd+unix" || parsed.User != nil || parsed.Fragment != "" {
		return nil, errors.New("image snapshot: retained overlay has an unsupported non-local range-backed NBD URI")
	}
	query := parsed.Query()
	socketPath := query.Get("socket")
	if len(query) != 1 || socketPath == "" {
		return nil, errors.New("image snapshot: retained range-backed NBD URI has unexpected parameters")
	}
	if !filepath.IsAbs(socketPath) || filepath.Clean(socketPath) != socketPath || filepath.Dir(filepath.Dir(socketPath)) != "/dev/shm" ||
		!strings.HasPrefix(filepath.Base(filepath.Dir(socketPath)), ".mnbd-") ||
		(filepath.Base(socketPath) != "b.sock" && filepath.Base(socketPath) != "g.sock") {
		return nil, errors.New("image snapshot: retained range-backed NBD socket path is outside the private Cloud NBD namespace")
	}
	mapPath := filepath.Join(imageDir, filepath.FromSlash(*manifest.Root.RangeBackedManifestPath))
	baseMap, err := rangebacked.InspectManifest(mapPath, rangebacked.Options{LocalDir: imageDir, CacheBytes: 64 << 20})
	if err != nil || baseMap.SourceRootSHA256 != *manifest.Root.SHA256 || baseMap.SizeBytes != uint64(virtualBytes) {
		return nil, errors.New("image snapshot: parent range-backed map identity differs from the immutable root")
	}
	device, err := rangebacked.New(baseMap, rangebacked.Options{LocalDir: imageDir, CacheBytes: 64 << 20})
	if err != nil {
		return nil, fmt.Errorf("image snapshot: open parent range-backed map: %w", err)
	}
	endpoint := &snapshotRangeBacking{device: device, directory: filepath.Dir(socketPath)}
	if info, statErr := os.Lstat(endpoint.directory); errors.Is(statErr, os.ErrNotExist) {
		if err := os.Mkdir(endpoint.directory, 0o700); err != nil {
			return nil, errors.Join(fmt.Errorf("image snapshot: create retained NBD socket directory: %w", err), endpoint.close())
		}
		endpoint.createdDir = true
	} else if statErr != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.Join(errors.New("image snapshot: retained NBD socket directory is not private"), endpoint.close())
	}
	if _, err := os.Lstat(socketPath); err == nil {
		return nil, errors.Join(errors.New("image snapshot: retained NBD socket path is already occupied"), endpoint.close())
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errors.Join(fmt.Errorf("image snapshot: inspect retained NBD socket path: %w", err), endpoint.close())
	}
	endpoint.server, err = stripenbd.StartReadOnly(socketPath, device)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("image snapshot: attach parent range-backed NBD at retained URI: %w", err), endpoint.close())
	}
	return endpoint, nil
}

func snapshotOverlayOwnedRanges(ctx context.Context, backend runconfig.Backend, cwd, overlay string, virtualBytes int64) ([]rangebacked.LogicalRange, error) {
	if virtualBytes <= 0 {
		return nil, errors.New("image snapshot: invalid overlay virtual size")
	}
	data, err := runQEMUImgWithLimit(ctx, backend, cwd, maxSnapshotMapOutput, "map", "--output=json", overlay)
	if err != nil {
		return nil, fmt.Errorf("image snapshot: inspect retained overlay allocation map: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	var extents []snapshotMapExtent
	if err := decoder.Decode(&extents); err != nil {
		return nil, fmt.Errorf("image snapshot: decode retained overlay allocation map: %w", err)
	}
	var trailing any
	if !errors.Is(decoder.Decode(&trailing), io.EOF) || len(extents) == 0 || len(extents) > 300_000 {
		return nil, errors.New("image snapshot: retained overlay allocation map is empty, oversized, or has trailing data")
	}
	var cursor uint64
	var owned []rangebacked.LogicalRange
	for _, extent := range extents {
		if extent.Start == nil || extent.Depth == nil || extent.Length == 0 || *extent.Start != cursor || cursor > uint64(virtualBytes) ||
			extent.Length > uint64(virtualBytes)-cursor {
			return nil, errors.New("image snapshot: retained overlay map has missing, overlapping, or out-of-bounds ranges")
		}
		if *extent.Depth == 0 {
			owned = append(owned, rangebacked.LogicalRange{Offset: cursor, Length: extent.Length})
		}
		cursor += extent.Length
	}
	if cursor != uint64(virtualBytes) {
		return nil, errors.New("image snapshot: retained overlay map does not cover the complete virtual disk")
	}
	if len(owned) == 0 {
		return nil, errors.New("image snapshot: retained overlay has no local root extents to snapshot")
	}
	return owned, nil
}

func startSnapshotQCOW2Reader(ctx context.Context, backend runconfig.Backend, cwd, image string, expectedSize uint64) (*snapshotQCOW2Reader, error) {
	qemuNBD := filepath.Join(filepath.Dir(backend.QEMUImg), "qemu-nbd")
	if err := requireSnapshotExecutable(qemuNBD); err != nil {
		return nil, fmt.Errorf("image snapshot: QEMU qemu-nbd utility is unavailable: %w", err)
	}
	directory, err := stripenbd.CreatePrivateSocketDir()
	if err != nil {
		return nil, fmt.Errorf("image snapshot: create temporary QCOW2 reader socket: %w", err)
	}
	reader := &snapshotQCOW2Reader{directory: directory}
	cleanup := func(cause error) (*snapshotQCOW2Reader, error) { return nil, errors.Join(cause, reader.close()) }
	socket := filepath.Join(directory, "overlay.sock")
	reader.logPath = filepath.Join(directory, "qemu-nbd.log")
	logFile, err := os.OpenFile(reader.logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return cleanup(fmt.Errorf("image snapshot: create QCOW2 reader log: %w", err))
	}
	command := exec.Command(qemuNBD, "--persistent", "--read-only", "--socket", socket, "--shared=16", "--format=qcow2", image)
	command.Dir = cwd
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + cwd, "TMPDIR=" + cwd, "LC_ALL=C"}
	if backend.QEMURuntimeLibDir != "" {
		libraryVariable := "LD_LIBRARY_PATH"
		if runtime.GOOS == "darwin" {
			libraryVariable = "DYLD_LIBRARY_PATH"
		}
		command.Env = append(command.Env, libraryVariable+"="+backend.QEMURuntimeLibDir)
	}
	command.Stdout, command.Stderr = io.Discard, logFile
	if err := command.Start(); err != nil {
		_ = logFile.Close()
		return cleanup(fmt.Errorf("image snapshot: start QCOW2 NBD reader: %w", err))
	}
	reader.process = command
	reader.processDone = make(chan struct{})
	go func() {
		reader.processErr = command.Wait()
		if closeErr := logFile.Close(); closeErr != nil {
			reader.processErr = errors.Join(reader.processErr, closeErr)
		}
		close(reader.processDone)
	}()
	if err := waitSnapshotNBD(ctx, socket, reader); err != nil {
		return cleanup(err)
	}
	reader.proxy, err = stripenbd.ConnectNBDProxy(socket)
	if err != nil {
		return cleanup(fmt.Errorf("image snapshot: connect to retained QCOW2 NBD reader: %w", err))
	}
	if reader.proxy.Size() != expectedSize {
		return cleanup(fmt.Errorf("image snapshot: retained QCOW2 NBD reader size is %d bytes, want %d", reader.proxy.Size(), expectedSize))
	}
	return reader, nil
}

func requireSnapshotExecutable(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("executable path must be absolute and clean")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return errors.New("executable must be a regular non-symlink file with an execute bit")
	}
	return nil
}

func waitSnapshotNBD(ctx context.Context, socket string, reader *snapshotQCOW2Reader) error {
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		if info, err := os.Lstat(socket); err == nil {
			if info.Mode()&os.ModeSocket != 0 && info.Mode()&os.ModeSymlink == 0 {
				return nil
			}
			return errors.New("image snapshot: QEMU NBD reader created a non-socket path")
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("image snapshot: inspect QEMU NBD reader socket: %w", err)
		}
		select {
		case <-reader.processDone:
			return fmt.Errorf("image snapshot: QEMU NBD reader exited before creating a socket: %w", reader.processErr)
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return fmt.Errorf("image snapshot: timed out waiting for QEMU NBD reader; log %s", reader.logPath)
		case <-ticker.C:
		}
	}
}
