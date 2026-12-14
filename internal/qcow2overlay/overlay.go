// Package qcow2overlay creates a private, disposable QCOW2 copy-on-write disk
// backed by a verified immutable image tuple.
package qcow2overlay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/storage"
	"github.com/zxcv859500/macemu/internal/stripenbd"
)

const (
	DefaultTimeout   = 2 * time.Minute
	MaxTimeout       = 10 * time.Minute
	outputLimit      = 1 << 20
	clusterBytes     = 4096
	auxBytes         = 32 << 20
	auxProgressBytes = 1 << 20
)

// Request identifies a verified base tuple, its pinned qemu-img utility, and
// the private directory in which this run owns its writable overlay.
type Request struct {
	ImageStoreDir string
	ImageID       string
	BackendID     string
	Qualification bool
	RunDir        string
	QEMUImg       string
	Timeout       time.Duration
	LibraryPath   string
	// Progress reports the private AUX copy's conservative allocated-byte high-water.
	Progress func(allocatedBytes uint64) error
}

// Overlay describes the run-private writable disk and immutable base disk.
// The pflash reader must use BasePath read-only; the guest virtio root disk
// must use Path through QEMU's compress filter.
type Overlay struct {
	ImageID      string
	ECIDDecimal  string
	Path         string
	AuxPath      string
	BasePath     string
	BaseNBDURI   string
	BaseFormat   string
	BaseSHA256   string
	VirtualBytes int64
	runDir       string
	stripedBase  *stripedBaseEndpoint
}

type stripedBaseEndpoint struct {
	store     *stripenbd.Store
	server    *stripenbd.Server
	socketDir string
	uri       string
	once      sync.Once
	err       error
}

func (endpoint *stripedBaseEndpoint) close() error {
	if endpoint == nil {
		return nil
	}
	endpoint.once.Do(func() {
		serverErr := endpoint.server.Close()
		storeErr := endpoint.store.Close()
		directoryErr := os.Remove(endpoint.socketDir)
		if errors.Is(directoryErr, os.ErrNotExist) {
			directoryErr = nil
		}
		endpoint.err = errors.Join(serverErr, storeErr, directoryErr)
	})
	return endpoint.err
}

// Prepare verifies qualification and both tuple files before asking qemu-img
// to create a disposable QCOW2 overlay. It refuses to overwrite an existing
// run file and keeps the base root read-only.
func Prepare(ctx context.Context, request Request) (_ Overlay, retErr error) {
	if ctx == nil {
		return Overlay{}, errors.New("qcow2 overlay: nil context")
	}
	if err := ctx.Err(); err != nil {
		return Overlay{}, err
	}
	if !filepath.IsAbs(request.ImageStoreDir) || !filepath.IsAbs(request.RunDir) || !filepath.IsAbs(request.QEMUImg) {
		return Overlay{}, errors.New("qcow2 overlay: image store, run directory, and qemu-img paths must be absolute")
	}
	if err := validateLibraryPath(request.LibraryPath); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: %w", err)
	}
	if !validIdentifier(request.ImageID) || strings.TrimSpace(request.BackendID) == "" {
		return Overlay{}, errors.New("qcow2 overlay: invalid image ID or empty backend ID")
	}
	timeout := request.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < 0 || timeout > MaxTimeout {
		return Overlay{}, fmt.Errorf("qcow2 overlay: timeout must be in (0,%s]", MaxTimeout)
	}
	storeDir, err := filepath.Abs(request.ImageStoreDir)
	if err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: resolve image store: %w", err)
	}
	runDir, err := filepath.Abs(request.RunDir)
	if err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: resolve run directory: %w", err)
	}
	if pathsOverlap(storeDir, runDir) {
		return Overlay{}, errors.New("qcow2 overlay: image store and run directory must not overlap")
	}
	if err := requirePrivateDirectory(runDir); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: %w", err)
	}
	if err := requireExecutable(request.QEMUImg); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: %w", err)
	}

	manifest, err := imagemanifest.LoadPrivate(storeDir, request.ImageID)
	if err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: load private image manifest: %w", err)
	}
	if request.Qualification {
		if manifest.Status != "unverified" || manifest.Qualification != nil || manifest.Guest.OS != "macos" ||
			manifest.Guest.Arch != "arm64" || manifest.Machine.ECIDDecimal == nil {
			return Overlay{}, errors.New("qcow2 overlay: qualification requires an unverified macOS arm64 tuple with an ECID")
		}
	} else if err := imagemanifest.CheckUsable(manifest, request.BackendID); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: %w", err)
	}
	imageDir := filepath.Join(storeDir, request.ImageID)
	verification, err := imagemanifest.VerifyFiles(ctx, imageDir, manifest)
	if err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: verify immutable image tuple: %w", err)
	}
	basePath := filepath.Join(imageDir, filepath.FromSlash(manifest.Root.Path))
	baseInfo, err := os.Lstat(basePath)
	if err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: inspect immutable root: %w", err)
	}
	if baseInfo.Mode()&os.ModeSymlink != 0 || !baseInfo.Mode().IsRegular() || baseInfo.Mode().Perm()&0o222 != 0 {
		return Overlay{}, errors.New("qcow2 overlay: immutable root must be a non-writable regular file")
	}
	if verification.AuxBytes != auxBytes {
		return Overlay{}, fmt.Errorf("qcow2 overlay: normalized AUX size is %d bytes, want %d", verification.AuxBytes, auxBytes)
	}
	commandCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	baseBacking := basePath
	var stripedBase *stripedBaseEndpoint
	cleanupStripedBase := true
	defer func() {
		if cleanupStripedBase {
			retErr = errors.Join(retErr, stripedBase.close())
		}
	}()
	if manifest.Root.StorageDescriptorPath != nil {
		descriptorPath := filepath.Join(imageDir, filepath.FromSlash(*manifest.Root.StorageDescriptorPath))
		store, err := stripenbd.OpenDescriptor(descriptorPath)
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: reopen striped root descriptor: %w", err)
		}
		socketDir, err := stripenbd.CreatePrivateSocketDir()
		if err != nil {
			_ = store.Close()
			return Overlay{}, fmt.Errorf("qcow2 overlay: create private NBD socket directory: %w", err)
		}
		socketPath := filepath.Join(socketDir, "b.sock")
		server, err := stripenbd.Start(socketPath, store)
		if err != nil {
			_ = store.Close()
			_ = os.Remove(socketDir)
			return Overlay{}, fmt.Errorf("qcow2 overlay: serve striped root: %w", err)
		}
		uri, err := stripenbd.UnixSocketURI(socketPath)
		stripedBase = &stripedBaseEndpoint{store: store, server: server, socketDir: socketDir, uri: uri}
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: build striped root URI: %w", err)
		}
		baseBacking = uri
	}
	if manifest.Root.Format == "qcow2" {
		infoArgs := []string{"info", "--output=json"}
		if stripedBase != nil {
			infoArgs = append(infoArgs, "-f", "qcow2")
		}
		infoArgs = append(infoArgs, baseBacking)
		baseInfoOutput, err := runQEMUImg(commandCtx, request.QEMUImg, runDir, request.LibraryPath, infoArgs...)
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: inspect QCOW2 base: %w", err)
		}
		if err := validateRootBaseInfo(baseInfoOutput, baseBacking, verification.RootVirtualBytes); err != nil {
			return Overlay{}, err
		}
	}

	path := filepath.Join(runDir, "root-overlay.qcow2")
	auxPath := filepath.Join(runDir, "aux.img.trimmed")
	for _, output := range []string{path, auxPath} {
		if _, err := os.Lstat(output); err == nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: run disk path already exists: %s", filepath.Base(output))
		} else if !errors.Is(err, os.ErrNotExist) {
			return Overlay{}, fmt.Errorf("qcow2 overlay: inspect run disk path: %w", err)
		}
	}
	if err := copyMutableAux(commandCtx, imageDir, manifest.Aux.Path, auxPath, *manifest.Aux.SHA256, verification.AuxBytes, request.Progress); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: stage writable AUX disk: %w", err)
	}
	cleanupOnError := true
	defer func() {
		if cleanupOnError {
			if err := removePartial(path); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("qcow2 overlay: remove partial root overlay: %w", err))
			}
			if err := removePartial(auxPath); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("qcow2 overlay: remove staged AUX disk: %w", err))
			}
		}
	}()

	createArgs := []string{
		"create", "-f", "qcow2", "-F", manifest.Root.Format, "-b", baseBacking,
		"-o", "cluster_size=4096,compression_type=zstd", path,
		strconv.FormatInt(verification.RootVirtualBytes, 10),
	}
	if _, err := runQEMUImg(commandCtx, request.QEMUImg, runDir, request.LibraryPath, createArgs...); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: create run overlay: %w", err)
	}
	if err := makePrivateRegularFile(path); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: secure created overlay: %w", err)
	}
	infoOutput, err := runQEMUImg(commandCtx, request.QEMUImg, runDir, request.LibraryPath, "info", "--output=json", path)
	if err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: inspect created overlay: %w", err)
	}
	if err := validateOverlayInfo(infoOutput, path, baseBacking, manifest.Root.Format, verification.RootVirtualBytes); err != nil {
		return Overlay{}, err
	}
	if err := syncDirectory(runDir); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: sync private run directory: %w", err)
	}
	cleanupOnError = false
	cleanupStripedBase = false
	return Overlay{
		ImageID: request.ImageID, ECIDDecimal: *manifest.Machine.ECIDDecimal, Path: path, AuxPath: auxPath, BasePath: basePath,
		BaseNBDURI: func() string {
			if stripedBase != nil {
				return stripedBase.uri
			}
			return ""
		}(), BaseFormat: manifest.Root.Format,
		BaseSHA256: verification.RootSHA256, VirtualBytes: verification.RootVirtualBytes, runDir: runDir, stripedBase: stripedBase,
	}, nil
}

// RemoveAfterQEMUExit removes the run-owned overlay. The caller must invoke it
// only after QEMU has exited, so the QCOW2 metadata is no longer in use.
func (o Overlay) RemoveAfterQEMUExit() error {
	if o.runDir == "" || o.Path != filepath.Join(o.runDir, "root-overlay.qcow2") || o.AuxPath != filepath.Join(o.runDir, "aux.img.trimmed") {
		return errors.New("qcow2 overlay: invalid removal handle")
	}
	if err := requirePrivateDirectory(o.runDir); err != nil {
		return err
	}
	var retErr error
	for _, path := range []string{o.Path, o.AuxPath} {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("qcow2 overlay: inspect run disk before removal: %w", err))
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			retErr = errors.Join(retErr, errors.New("qcow2 overlay: refusing to remove non-regular run path"))
			continue
		}
		if err := os.Remove(path); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("qcow2 overlay: remove run disk: %w", err))
		}
	}
	retErr = errors.Join(retErr, syncDirectory(o.runDir), o.stripedBase.close())
	return retErr
}

func copyMutableAux(ctx context.Context, imageDir, sourceName, destination, expectedSHA256 string, expectedBytes int64, progress func(uint64) error) (retErr error) {
	root, err := os.OpenRoot(imageDir)
	if err != nil {
		return err
	}
	defer root.Close()
	name := filepath.FromSlash(sourceName)
	before, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Size() != expectedBytes {
		return errors.New("normalized AUX source is not the verified regular file")
	}
	source, err := root.Open(name)
	if err != nil {
		return err
	}
	defer source.Close()
	opened, err := source.Stat()
	if err != nil {
		return err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(before, opened) || opened.Size() != expectedBytes {
		return errors.New("normalized AUX source changed while opening")
	}
	destinationFile, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			retErr = errors.Join(retErr, destinationFile.Close())
		}
		if retErr != nil {
			retErr = errors.Join(retErr, removePartial(destination))
		}
	}()
	hasher := sha256.New()
	reader := &contextReader{ctx: ctx, reader: io.LimitReader(source, expectedBytes+1)}
	var destinationWriter io.Writer = io.MultiWriter(destinationFile, hasher)
	if progress != nil {
		destinationWriter = &auxAllocationProgressWriter{
			writer: destinationWriter, path: destination, progress: progress,
		}
	}
	written, err := io.CopyBuffer(destinationWriter, reader, make([]byte, auxProgressBytes))
	if err != nil {
		return err
	}
	if written != expectedBytes {
		return fmt.Errorf("copied %d normalized AUX bytes, want %d", written, expectedBytes)
	}
	if !strings.EqualFold(hex.EncodeToString(hasher.Sum(nil)), expectedSHA256) {
		return errors.New("normalized AUX changed while staging")
	}
	if err := destinationFile.Sync(); err != nil {
		return err
	}
	if err := destinationFile.Close(); err != nil {
		closed = true
		return err
	}
	closed = true
	return nil
}

type auxAllocationProgressWriter struct {
	writer           io.Writer
	path             string
	progress         func(uint64) error
	bytesWritten     uint64
	bytesSinceReport uint64
}

func (writer *auxAllocationProgressWriter) Write(data []byte) (int, error) {
	written, writeErr := writer.writer.Write(data)
	writer.bytesWritten += uint64(written)
	writer.bytesSinceReport += uint64(written)
	if writeErr != nil || written == 0 || writer.bytesSinceReport < auxProgressBytes {
		return written, writeErr
	}
	allocated, err := storage.AllocatedBytes(writer.path)
	if err != nil {
		return written, fmt.Errorf("measure staged AUX allocation: %w", err)
	}
	if allocated < writer.bytesWritten {
		allocated = writer.bytesWritten
	}
	if err := writer.progress(allocated); err != nil {
		return written, fmt.Errorf("report staged AUX allocation: %w", err)
	}
	writer.bytesSinceReport = 0
	return written, nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *contextReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(data)
}

type qemuImgInfo struct {
	Filename              string `json:"filename"`
	Format                string `json:"format"`
	VirtualSize           int64  `json:"virtual-size"`
	ClusterSize           int64  `json:"cluster-size"`
	BackingFilename       string `json:"backing-filename"`
	FullBackingFilename   string `json:"full-backing-filename"`
	BackingFilenameFormat string `json:"backing-filename-format"`
	FormatSpecific        struct {
		Type string `json:"type"`
		Data struct {
			CompressionType string `json:"compression-type"`
			Corrupt         bool   `json:"corrupt"`
		} `json:"data"`
	} `json:"format-specific"`
}

func validateOverlayInfo(data []byte, path, basePath, baseFormat string, virtualBytes int64) error {
	var info qemuImgInfo
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&info); err != nil {
		return fmt.Errorf("qcow2 overlay: decode qemu-img info: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("qcow2 overlay: qemu-img info returned trailing JSON")
		}
		return fmt.Errorf("qcow2 overlay: qemu-img info trailing data: %w", err)
	}
	backing := info.FullBackingFilename
	if backing == "" {
		backing = info.BackingFilename
	}
	if !sameQEMUFilename(info.Filename, path) || info.Format != "qcow2" || info.VirtualSize != virtualBytes || info.ClusterSize != clusterBytes ||
		info.BackingFilenameFormat != baseFormat || !sameQEMUFilename(backing, basePath) ||
		info.FormatSpecific.Type != "qcow2" || info.FormatSpecific.Data.CompressionType != "zstd" || info.FormatSpecific.Data.Corrupt {
		return fmt.Errorf("qcow2 overlay: qemu-img reported unexpected overlay metadata for %s", path)
	}
	return nil
}

func validateRootBaseInfo(data []byte, path string, virtualBytes int64) error {
	var info qemuImgInfo
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&info); err != nil {
		return fmt.Errorf("qcow2 overlay: decode QCOW2 base info: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("qcow2 overlay: qemu-img base info returned trailing JSON")
		}
		return fmt.Errorf("qcow2 overlay: qemu-img base info trailing data: %w", err)
	}
	if !sameQEMUFilename(info.Filename, path) || info.Format != "qcow2" || info.VirtualSize != virtualBytes ||
		info.BackingFilename != "" || info.FullBackingFilename != "" || info.FormatSpecific.Type != "qcow2" || info.FormatSpecific.Data.Corrupt {
		return errors.New("qcow2 overlay: QCOW2 root base metadata is invalid or references an external backing image")
	}
	return nil
}

func sameQEMUFilename(actual, expected string) bool {
	if strings.HasPrefix(expected, "nbd+unix://") {
		actualURI, actualErr := url.Parse(actual)
		expectedURI, expectedErr := url.Parse(expected)
		if actualErr != nil || expectedErr != nil || actualURI.Scheme != "nbd+unix" || expectedURI.Scheme != "nbd+unix" {
			return false
		}
		actualPath, expectedPath := actualURI.Path, expectedURI.Path
		if actualPath == "/" {
			actualPath = ""
		}
		if expectedPath == "/" {
			expectedPath = ""
		}
		return actualPath == expectedPath && actualURI.Query().Get("socket") == expectedURI.Query().Get("socket") &&
			actualURI.Query().Get("export") == expectedURI.Query().Get("export")
	}
	return filepath.Clean(actual) == filepath.Clean(expected)
}

func runQEMUImg(ctx context.Context, program, directory, libraryPath string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, program, args...)
	command.Dir = directory
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + directory, "TMPDIR=" + directory, "LC_ALL=C"}
	if libraryPath != "" {
		libraryEnvironment := "LD_LIBRARY_PATH="
		if runtime.GOOS == "darwin" {
			libraryEnvironment = "DYLD_LIBRARY_PATH="
		}
		command.Env = append(command.Env, libraryEnvironment+libraryPath)
	}
	stdout, stderr := &boundedOutput{}, &boundedOutput{}
	command.Stdout = stdout
	command.Stderr = stderr
	if err := command.Run(); err != nil {
		output := append(stdout.Bytes(), stderr.Bytes()...)
		if len(output) > outputLimit {
			output = output[:outputLimit]
		}
		return nil, fmt.Errorf("qemu-img %v: %w: %s", args, err, strings.TrimSpace(string(output)))
	}
	return stdout.Bytes(), nil
}

func validateLibraryPath(value string) error {
	if value == "" {
		return nil
	}
	for _, path := range strings.Split(value, string(os.PathListSeparator)) {
		if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, '\x00') {
			return errors.New("runtime library path must contain only non-empty absolute clean directories")
		}
	}
	return nil
}

type boundedOutput struct{ bytes.Buffer }

func (b *boundedOutput) Write(data []byte) (int, error) {
	if remaining := outputLimit - b.Len(); remaining > 0 {
		if len(data) > remaining {
			_, _ = b.Buffer.Write(data[:remaining])
		} else {
			_, _ = b.Buffer.Write(data)
		}
	}
	return len(data), nil
}

func (b *boundedOutput) Bytes() []byte { return append([]byte(nil), b.Buffer.Bytes()...) }

func requirePrivateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect private directory %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return fmt.Errorf("directory must be a non-symlink mode-0700 directory: %s", path)
	}
	return nil
}

func requireExecutable(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect qemu-img: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return errors.New("qemu-img must be an executable, non-symlink regular file")
	}
	return nil
}

func makePrivateRegularFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("created overlay is not a regular non-symlink file")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return errors.New("created overlay changed while opening")
	}
	return file.Sync()
}

func removePartial(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("refusing to remove non-regular partial overlay")
	}
	return os.Remove(path)
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func pathsOverlap(first, second string) bool {
	first = filepath.Clean(first)
	second = filepath.Clean(second)
	within := func(parent, child string) bool {
		relative, err := filepath.Rel(parent, child)
		return err == nil && (relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative)))
	}
	return within(first, second) || within(second, first)
}

func validIdentifier(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-' || char == '_' || char == '.') {
			return false
		}
	}
	return value != "." && value != ".."
}
