package qcow2overlay

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/stripenbd"
)

type rangeMapEndpoint struct {
	device        *rangebacked.Device
	fallback      *guestAccessEndpoint
	rawServer     *stripenbd.Server
	proxy         *stripenbd.NBDProxy
	profileServer *stripenbd.Server
	rawDir        string
	profileDir    string
	statsPath     string
	once          sync.Once
	err           error
}

const rangeMapSourceReadTimeout = 2 * time.Minute

// ReclaimRangeBackedSourcePageCache releases reproducible compressed source
// pages from the image store's shared private cache. Callers must hold the
// serialized run-admission lock and invoke this only before a VM starts.
func ReclaimRangeBackedSourcePageCache(imageStoreDir, imageID string, bytesNeeded uint64) (rangebacked.SourcePageCacheReclamation, error) {
	if !filepath.IsAbs(imageStoreDir) || filepath.Clean(imageStoreDir) != imageStoreDir || !validIdentifier(imageID) {
		return rangebacked.SourcePageCacheReclamation{}, errors.New("QCOW2 overlay: invalid image-store identity for source cache reclamation")
	}
	if _, err := imagemanifest.LoadPrivate(imageStoreDir, imageID); err != nil {
		return rangebacked.SourcePageCacheReclamation{}, fmt.Errorf("QCOW2 overlay: verify image tuple before source cache reclamation: %w", err)
	}
	cacheDir := filepath.Join(imageStoreDir, ".macemu-source-pages")
	return rangebacked.ReclaimPersistentSourcePageCache(cacheDir, bytesNeeded)
}

func openRangeBackedBaseEndpoint(manifestPath string, expectedBytes int64, expectedRootSHA256, profilePath, diagnosticDir, sourceCacheDir string, sourceCacheBytes, deflateCacheBudgetBytes uint64, qemuImg, libraryPath, sourceSocket string, strict bool) (*stripedBaseEndpoint, error) {
	if !filepath.IsAbs(manifestPath) || expectedBytes <= 0 || len(expectedRootSHA256) != 64 ||
		!filepath.IsAbs(diagnosticDir) || filepath.Clean(diagnosticDir) != diagnosticDir ||
		!filepath.IsAbs(sourceCacheDir) || filepath.Clean(sourceCacheDir) != sourceCacheDir ||
		!filepath.IsAbs(qemuImg) || (!strict && (!filepath.IsAbs(sourceSocket) || filepath.Clean(sourceSocket) != sourceSocket)) ||
		(sourceSocket != "" && (!filepath.IsAbs(sourceSocket) || filepath.Clean(sourceSocket) != sourceSocket)) {
		return nil, errors.New("QCOW2 overlay: invalid range-backed base identity")
	}
	if sourceCacheBytes == 0 {
		sourceCacheBytes = rangebacked.DefaultPersistentSourcePageCacheBytes
	}
	device, err := rangebacked.LoadManifest(manifestPath, rangebacked.Options{
		CacheBytes: 64 << 20, RequestTimeout: rangeMapSourceReadTimeout,
		SourcePageCacheDir: sourceCacheDir, SourcePageCacheBytes: sourceCacheBytes,
		DeflateCacheBudgetBytes: deflateCacheBudgetBytes,
		UnmappedLogPath:         filepath.Join(diagnosticDir, "range-map-unmapped.jsonl"),
	})
	if err != nil {
		return nil, fmt.Errorf("QCOW2 overlay: load range-backed base map: %w", err)
	}
	if device.Size() != uint64(expectedBytes) {
		return nil, errors.Join(fmt.Errorf("QCOW2 overlay: range-backed base has %d bytes, want %d", device.Size(), expectedBytes), device.Close())
	}
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("QCOW2 overlay: read range-backed base lineage: %w", err), device.Close())
	}
	var sourceMap rangebacked.Manifest
	if err := json.Unmarshal(manifestBytes, &sourceMap); err != nil {
		return nil, errors.Join(fmt.Errorf("QCOW2 overlay: decode range-backed base lineage: %w", err), device.Close())
	}
	if !strings.EqualFold(sourceMap.SourceRootSHA256, expectedRootSHA256) {
		return nil, errors.Join(errors.New("QCOW2 overlay: range-backed base map belongs to a different source root"), device.Close())
	}
	rawDir, err := stripenbd.CreatePrivateSocketDir()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("QCOW2 overlay: create range-map socket directory: %w", err), device.Close())
	}
	endpoint := &rangeMapEndpoint{
		device: device, rawDir: rawDir,
		statsPath: filepath.Join(diagnosticDir, "range-backed-stats.json"),
	}
	cleanup := func(cause error) (*stripedBaseEndpoint, error) {
		return nil, errors.Join(cause, endpoint.close())
	}
	var fallbackReader io.ReaderAt
	if !strict {
		fallback, err := startDecodedRawEndpoint(qemuImg, diagnosticDir, libraryPath, sourceSocket, expectedBytes)
		if err != nil {
			return cleanup(fmt.Errorf("QCOW2 overlay: start source read-through endpoint: %w", err))
		}
		endpoint.fallback = fallback
		fallbackReader = fallback.proxy
	}
	backing, err := selectRangeMapBackingDevice(device, fallbackReader, strict)
	if err != nil {
		return cleanup(err)
	}
	rawSocket := filepath.Join(rawDir, "b.sock")
	rawServer, err := stripenbd.Start(rawSocket, backing)
	if err != nil {
		return cleanup(fmt.Errorf("QCOW2 overlay: serve range-backed base map: %w", err))
	}
	endpoint.rawServer = rawServer
	uri, err := stripenbd.UnixSocketURI(rawSocket)
	if err != nil {
		return cleanup(fmt.Errorf("QCOW2 overlay: build range-backed base URI: %w", err))
	}
	if profilePath != "" {
		proxy, err := stripenbd.ConnectNBDProxy(rawSocket)
		if err != nil {
			return cleanup(fmt.Errorf("QCOW2 overlay: connect range-map access profiler: %w", err))
		}
		endpoint.proxy = proxy
		if err := proxy.EnableAccessProfile(profilePath); err != nil {
			return cleanup(fmt.Errorf("QCOW2 overlay: enable range-map access profile: %w", err))
		}
		profileDir, err := stripenbd.CreatePrivateSocketDir()
		if err != nil {
			return cleanup(fmt.Errorf("QCOW2 overlay: create profiled range-map socket directory: %w", err))
		}
		endpoint.profileDir = profileDir
		profileSocket := filepath.Join(profileDir, "g.sock")
		profileServer, err := stripenbd.Start(profileSocket, proxy)
		if err != nil {
			return cleanup(fmt.Errorf("QCOW2 overlay: serve profiled range map: %w", err))
		}
		endpoint.profileServer = profileServer
		uri, err = stripenbd.UnixSocketURI(profileSocket)
		if err != nil {
			return cleanup(fmt.Errorf("QCOW2 overlay: build profiled range-map URI: %w", err))
		}
	}
	return &stripedBaseEndpoint{socketDir: rawDir, uri: uri, rangeMap: endpoint}, nil
}

func selectRangeMapBackingDevice(mapped *rangebacked.Device, fallback io.ReaderAt, strict bool) (stripenbd.Device, error) {
	if mapped == nil {
		return nil, errors.New("QCOW2 overlay: missing range-backed base map")
	}
	if strict {
		return mapped, nil
	}
	if fallback == nil {
		return nil, errors.New("QCOW2 overlay: read-through mode requires its verified source")
	}
	return &rangeMapReadThroughDevice{mapped: mapped, fallback: fallback}, nil
}

func (endpoint *rangeMapEndpoint) close() error {
	if endpoint == nil {
		return nil
	}
	endpoint.once.Do(func() {
		var errs []error
		if endpoint.profileServer != nil {
			errs = append(errs, endpoint.profileServer.Close())
		}
		if endpoint.proxy != nil {
			errs = append(errs, endpoint.proxy.Close())
		}
		if endpoint.rawServer != nil {
			errs = append(errs, endpoint.rawServer.Close())
		}
		if endpoint.device != nil {
			if endpoint.statsPath != "" {
				data, err := json.MarshalIndent(endpoint.device.SnapshotStats(), "", "  ")
				if err == nil {
					data = append(data, '\n')
					err = writePrivateFileExclusive(endpoint.statsPath, data)
				}
				errs = append(errs, err)
			}
			errs = append(errs, endpoint.device.Close())
		}
		if endpoint.fallback != nil {
			errs = append(errs, endpoint.fallback.close())
		}
		for _, directory := range []string{endpoint.profileDir, endpoint.rawDir} {
			if directory == "" {
				continue
			}
			if err := os.Remove(directory); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
		endpoint.err = errors.Join(errs...)
	})
	return endpoint.err
}

// rangeMapReadThroughDevice serves already-materialized ranges from the compact
// map. Reads into unknown ranges fall back to the verified original raw guest
// disk, allowing boot to continue while the access profile discovers more
// ranges. The caller can then extend the sparse map from that profile.
type rangeMapReadThroughDevice struct {
	mapped   *rangebacked.Device
	fallback io.ReaderAt
}

func (device *rangeMapReadThroughDevice) Size() uint64 { return device.mapped.Size() }
func (*rangeMapReadThroughDevice) ReadOnly() bool      { return true }

func (device *rangeMapReadThroughDevice) ReadAt(buffer []byte, offset int64) (int, error) {
	read, err := device.mapped.ReadAt(buffer, offset)
	if !errors.Is(err, rangebacked.ErrUnmapped) {
		return read, err
	}
	if read == len(buffer) {
		return read, nil
	}
	more, fallbackErr := device.fallback.ReadAt(buffer[read:], offset+int64(read))
	total := read + more
	if total == len(buffer) {
		return total, nil
	}
	if fallbackErr == nil {
		fallbackErr = io.ErrUnexpectedEOF
	}
	return total, fallbackErr
}

func (*rangeMapReadThroughDevice) WriteAt([]byte, int64) (int, error) {
	return 0, rangebacked.ErrReadOnly
}

func (*rangeMapReadThroughDevice) TrimAt(uint64, uint64) error { return rangebacked.ErrReadOnly }
func (*rangeMapReadThroughDevice) Sync() error                 { return nil }
