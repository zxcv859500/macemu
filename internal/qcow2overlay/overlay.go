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
	"hash"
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

	"github.com/zxcv859500/macemu/internal/auxnormalize"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/rangebacked"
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
	// EACSSnapshotReserveBytes bounds the QCOW2 metadata added by the
	// pre-first-boot recovery snapshot. A 32 GiB local QEMU probe used 135168
	// bytes; keep a 1 MiB margin for different root sizes and allocation units.
	EACSSnapshotReserveBytes = 1 << 20
	eacsSnapshotName         = "macemu-pre-eacs"
)

// Request identifies a verified base tuple, its pinned qemu-img utility, and
// the private directory in which this run owns its writable overlay.
type Request struct {
	ImageStoreDir string
	ImageID       string
	BackendID     string
	Qualification bool
	// ProfileGuestDiskAccess adds a decoded, read-only NBD layer for qualification
	// runs so block maps use guest LBAs rather than QCOW2 container offsets.
	ProfileGuestDiskAccess bool
	RunDir                 string
	QEMUImg                string
	Timeout                time.Duration
	LibraryPath            string
	// RootGrowthLimitBytes is the maximum physical size allowed for the run's
	// writable root. A zero value means the full logical root capacity.
	RootGrowthLimitBytes uint64
	// RetainedFreeBytes is the aggregate filesystem floor the overlay store must
	// preserve across its shard filesystems.
	RetainedFreeBytes uint64
	// Progress reports the private AUX copy's conservative allocated-byte high-water.
	Progress func(allocatedBytes uint64) error
	// RetainedAUXPath seeds a fresh root overlay with AUX state from a finalized
	// retained EACS run. It is used only after the supervisor verifies that the
	// source belongs to the same imported image tuple.
	RetainedAUXPath string
	// ForkRetainedRunDir keeps a finalized EACS root/AUX pair as the read-only
	// parent of a disposable child overlay for one qualification run.
	ForkRetainedRunDir string
	// ForkAUXPath optionally supplies the AUX seed for a forked child when a
	// different retained run has the NVRAM state required by the selected boot.
	// The supervisor validates that source run against the same image tuple.
	ForkAUXPath string
	// RangeBackedBaseManifestPath substitutes a source-root-bound sparse map for
	// the immutable root during an EACS reopen. The map also backs pflash reads.
	RangeBackedBaseManifestPath string
	// RangeBackedBaseStrict fails reads outside the local map. It also permits
	// the strict reopen to avoid opening or hashing the original root container.
	RangeBackedBaseStrict bool
	// RangeBackedSourcePageCacheBytes bounds reconstructable HTTP source pages.
	// Zero selects the conservative default cache size.
	RangeBackedSourcePageCacheBytes uint64
	// RangeBackedDeflateCacheBudgetBytes caps decoded Deflate regions across all
	// remote members. Zero selects the range-backed runtime default.
	RangeBackedDeflateCacheBudgetBytes uint64
	// GuestAccessRunDir places guest-LBA profiler output beside the disposable
	// run rather than modifying the retained source run's evidence directory.
	GuestAccessRunDir string
}

// Overlay describes the run-private writable disk and immutable base disk.
// The pflash reader uses BasePath or BaseNBDURI read-only; the guest virtio
// root disk uses the ordinary QCOW2 driver so repeated partial writes remain
// supported.
type Overlay struct {
	ImageID           string
	ECIDDecimal       string
	Path              string
	NBDURI            string
	AuxPath           string
	RestoreConfigPath string
	BasePath          string
	BaseNBDURI        string
	BaseFormat        string
	BaseSHA256        string
	VirtualBytes      int64
	// TransferredEACS marks a retained disk pair whose only live ownership was
	// moved into this run. Preserve it if this run fails before QEMU launches.
	TransferredEACS    bool
	runDir             string
	stripedBase        *stripedBaseEndpoint
	stripedBackingBase *stripedBaseEndpoint
	stripedOverlay     *stripedOverlayEndpoint
	stripedParent      *stripedOverlayEndpoint
	forkedChild        bool
}

type stripedBaseEndpoint struct {
	store     *stripenbd.Store
	server    *stripenbd.Server
	socketDir string
	uri       string
	guest     *guestAccessEndpoint
	rangeMap  *rangeMapEndpoint
	once      sync.Once
	err       error
}

// StorageDirectories returns one private directory per distinct filesystem
// used by the tuple's striped root plus the run directory. A caller can use
// the set for aggregate preflight before the writable overlay is created.
func StorageDirectories(imageStoreDir, imageID, runDir string) ([]string, error) {
	return StorageDirectoriesWithRangeMap(imageStoreDir, imageID, runDir, "")
}

// StorageDirectoriesWithRangeMap includes the source-map filesystem in the
// aggregate preflight so compact base data and writable run growth are both
// budgeted even when they live on different mounts.
func StorageDirectoriesWithRangeMap(imageStoreDir, imageID, runDir, rangeMapManifestPath string) ([]string, error) {
	if !filepath.IsAbs(imageStoreDir) || !filepath.IsAbs(runDir) || !validIdentifier(imageID) {
		return nil, errors.New("qcow2 overlay: image store, run directory, and image ID are required")
	}
	if rangeMapManifestPath != "" && (!filepath.IsAbs(rangeMapManifestPath) || filepath.Clean(rangeMapManifestPath) != rangeMapManifestPath) {
		return nil, errors.New("qcow2 overlay: range-map manifest path must be absolute and clean")
	}
	manifest, err := imagemanifest.LoadPrivate(imageStoreDir, imageID)
	if err != nil {
		return nil, fmt.Errorf("qcow2 overlay: load private image manifest: %w", err)
	}
	directories := []string{runDir}
	if rangeMapManifestPath != "" {
		mapDirectories, err := rangeMapStorageRoots(rangeMapManifestPath)
		if err != nil {
			return nil, fmt.Errorf("qcow2 overlay: inspect range-map storage roots: %w", err)
		}
		directories = append(directories, mapDirectories...)
	}
	if manifest.Root.StorageDescriptorPath != nil {
		imageDir := filepath.Join(imageStoreDir, imageID)
		descriptorPath := filepath.Join(imageDir, filepath.FromSlash(*manifest.Root.StorageDescriptorPath))
		descriptor, err := stripenbd.ReadDescriptor(descriptorPath)
		if err != nil {
			return nil, fmt.Errorf("qcow2 overlay: read root storage descriptor: %w", err)
		}
		for _, shard := range descriptor.Shards {
			directories = append(directories, filepath.Dir(shard.Path))
		}
	}
	return stripenbd.UniqueFilesystemPaths(directories)
}

func rangeMapStorageRoots(manifestPath string) ([]string, error) {
	manifest, err := rangebacked.InspectManifest(manifestPath, rangebacked.Options{CacheBytes: 64 << 20})
	if err != nil {
		return nil, err
	}
	directories := []string{filepath.Dir(manifestPath)}
	for _, root := range manifest.LocalRoots {
		directories = append(directories, root.Path)
	}
	return directories, nil
}

// RetainedRootAllocatedBytes measures the physical allocation of a retained
// EACS root, whether it is stored as striped shards or a single QCOW2 file. A
// caller can subtract this already-paid allocation from the next run's
// preflight growth reserve while monitoring only additional guest writes.
func RetainedRootAllocatedBytes(runDir string) (uint64, error) {
	if !filepath.IsAbs(runDir) || filepath.Clean(runDir) != runDir {
		return 0, errors.New("qcow2 overlay: retained run directory must be absolute and clean")
	}
	descriptorPath := filepath.Join(runDir, "root-overlay.shards.json")
	if _, err := os.Lstat(descriptorPath); errors.Is(err, os.ErrNotExist) {
		return retainedSingleFileRootAllocatedBytes(runDir)
	} else if err != nil {
		return 0, fmt.Errorf("qcow2 overlay: inspect retained root descriptor: %w", err)
	}
	descriptor, err := stripenbd.ReadDescriptor(descriptorPath)
	if err != nil {
		return retainedRootAllocationAfterDescriptorReadFailure(runDir, err)
	}
	shards := make([]stripenbd.Shard, len(descriptor.Shards))
	for index, shard := range descriptor.Shards {
		shards[index] = stripenbd.Shard{Path: shard.Path, SizeBytes: shard.SizeBytes, MinFreeBytes: shard.MinFreeBytes, StripeWeight: shard.StripeWeight}
	}
	store, err := stripenbd.OpenShards(shards, descriptor.StripeSizeBytes)
	if err != nil {
		return 0, fmt.Errorf("qcow2 overlay: validate retained root shards: %w", err)
	}
	if err := store.Close(); err != nil {
		return 0, fmt.Errorf("qcow2 overlay: close retained root shards: %w", err)
	}
	var total uint64
	for _, shard := range descriptor.Shards {
		allocated, err := storage.AllocatedBytes(shard.Path)
		if err != nil {
			return 0, fmt.Errorf("qcow2 overlay: measure retained root shard allocation: %w", err)
		}
		if allocated > ^uint64(0)-total {
			return 0, errors.New("qcow2 overlay: retained root allocation overflows uint64")
		}
		total += allocated
	}
	return total, nil
}

func retainedRootAllocationAfterDescriptorReadFailure(runDir string, readErr error) (uint64, error) {
	if errors.Is(readErr, os.ErrNotExist) {
		descriptorPath := filepath.Join(runDir, "root-overlay.shards.json")
		if _, statErr := os.Lstat(descriptorPath); errors.Is(statErr, os.ErrNotExist) {
			return retainedSingleFileRootAllocatedBytes(runDir)
		}
	}
	return 0, fmt.Errorf("qcow2 overlay: read retained root descriptor: %w", readErr)
}

func retainedSingleFileRootAllocatedBytes(runDir string) (uint64, error) {
	rootPath := filepath.Join(runDir, "root-overlay.qcow2")
	info, err := os.Lstat(rootPath)
	if err != nil {
		return 0, fmt.Errorf("qcow2 overlay: inspect retained root: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return 0, errors.New("qcow2 overlay: retained root must be a private regular file")
	}
	allocated, err := storage.AllocatedBytes(rootPath)
	if err != nil {
		return 0, fmt.Errorf("qcow2 overlay: measure retained root allocation: %w", err)
	}
	return allocated, nil
}

type stripedOverlayEndpoint struct {
	store      *stripenbd.Store
	server     *stripenbd.Server
	socketDir  string
	uri        string
	descriptor string
	shardPaths []string
	shardDirs  []string
	once       sync.Once
	err        error
}

func (endpoint *stripedOverlayEndpoint) close() error {
	if endpoint == nil {
		return nil
	}
	endpoint.once.Do(func() {
		var errorsToJoin []error
		if endpoint.server != nil {
			errorsToJoin = append(errorsToJoin, endpoint.server.Close())
		}
		if endpoint.store != nil {
			errorsToJoin = append(errorsToJoin, endpoint.store.Close())
		}
		if endpoint.socketDir != "" {
			errorsToJoin = append(errorsToJoin, removePrivateDirectory(endpoint.socketDir))
		}
		endpoint.err = errors.Join(errorsToJoin...)
	})
	return endpoint.err
}

func (endpoint *stripedOverlayEndpoint) removeFiles() error {
	if endpoint == nil {
		return nil
	}
	var result error
	for _, path := range endpoint.shardPaths {
		result = errors.Join(result, removePartial(path))
	}
	for _, path := range endpoint.shardDirs {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, fmt.Errorf("qcow2 overlay: remove private shard directory: %w", err))
		}
	}
	if endpoint.descriptor != "" {
		result = errors.Join(result, removePartial(endpoint.descriptor))
	}
	return result
}

func createStripedOverlay(ctx context.Context, runDir, descriptorPath string, base stripenbd.Descriptor, logicalCapacity, retained uint64) (*stripedOverlayEndpoint, error) {
	if len(base.Shards) == 0 {
		return nil, errors.New("invalid striped writable-root capacity")
	}
	roots := make([]string, 0, len(base.Shards))
	for _, shard := range base.Shards {
		roots = append(roots, filepath.Dir(shard.Path))
	}
	roots, err := stripenbd.UniqueFilesystemPaths(roots)
	if err != nil {
		return nil, err
	}
	// Preserve each selected filesystem's reserve in its corresponding overlay
	// shard. This lets a run filesystem and one or more base-shard filesystems
	// share bounded guest writes without spending their retained free space.
	reserves := make([]stripenbd.ShardReserve, 0, len(roots))
	for _, root := range roots {
		var floor uint64
		for _, shard := range base.Shards {
			filesystems, err := stripenbd.UniqueFilesystemPaths([]string{root, filepath.Dir(shard.Path)})
			if err != nil {
				return nil, err
			}
			if len(filesystems) == 1 && shard.MinFreeBytes > floor {
				floor = shard.MinFreeBytes
			}
		}
		if floor == 0 {
			reserves = nil
			break
		}
		reserves = append(reserves, stripenbd.ShardReserve{Path: root, Bytes: floor})
	}
	return createStripedOverlayOnRoots(ctx, runDir, descriptorPath, roots, logicalCapacity, retained, reserves)
}

func createStripedOverlayOnRoots(ctx context.Context, runDir, descriptorPath string, roots []string, logicalCapacity, retained uint64, shardReserves []stripenbd.ShardReserve) (*stripedOverlayEndpoint, error) {
	if logicalCapacity == 0 || logicalCapacity%512 != 0 || len(roots) == 0 {
		return nil, errors.New("invalid striped writable-root capacity")
	}
	roots, err := stripenbd.UniqueFilesystemPaths(roots)
	if err != nil {
		return nil, err
	}
	endpoint := &stripedOverlayEndpoint{descriptor: descriptorPath}
	cleanup := func(cause error) (*stripedOverlayEndpoint, error) {
		return nil, errors.Join(cause, endpoint.close(), endpoint.removeFiles())
	}
	for _, root := range roots {
		directory, err := os.MkdirTemp(root, ".macemu-overlay-")
		if err != nil {
			return cleanup(fmt.Errorf("create private overlay shard directory on %s: %w", root, err))
		}
		if err := os.Chmod(directory, 0o700); err != nil {
			_ = os.Remove(directory)
			return cleanup(fmt.Errorf("secure private overlay shard directory: %w", err))
		}
		endpoint.shardDirs = append(endpoint.shardDirs, directory)
	}
	var plan stripenbd.CapacityPlan
	if len(shardReserves) != 0 {
		plannedReserves := make([]stripenbd.ShardReserve, 0, len(roots))
		for index, root := range roots {
			for _, reserve := range shardReserves {
				if reserve.Path == root {
					plannedReserves = append(plannedReserves, stripenbd.ShardReserve{Path: endpoint.shardDirs[index], Bytes: reserve.Bytes})
					break
				}
			}
		}
		plan, err = stripenbd.PlanSparseCapacityWithShardReserves(endpoint.shardDirs, 64<<10, logicalCapacity, retained, plannedReserves)
	} else {
		plan, err = stripenbd.PlanSparseCapacity(endpoint.shardDirs, 64<<10, logicalCapacity, retained)
	}
	if err != nil {
		return cleanup(err)
	}
	endpoint.store, err = stripenbd.CreateShards(plan.Shards, 64<<10)
	if err != nil {
		return cleanup(err)
	}
	for _, shard := range plan.Shards {
		endpoint.shardPaths = append(endpoint.shardPaths, shard.Path)
	}
	if err := stripenbd.WriteDescriptor(descriptorPath, endpoint.store.Descriptor()); err != nil {
		return cleanup(err)
	}
	endpoint.socketDir, err = stripenbd.CreatePrivateSocketDir()
	if err != nil {
		return cleanup(err)
	}
	socketPath := filepath.Join(endpoint.socketDir, "o.sock")
	endpoint.server, err = stripenbd.Start(socketPath, endpoint.store)
	if err != nil {
		return cleanup(err)
	}
	endpoint.uri, err = stripenbd.UnixSocketURI(socketPath)
	if err != nil {
		return cleanup(err)
	}
	select {
	case <-ctx.Done():
		return cleanup(ctx.Err())
	default:
	}
	return endpoint, nil
}

func removePrivateDirectory(path string) error {
	if path == "" {
		return nil
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return errors.New("qcow2 overlay: refusing to remove a non-private directory")
	}
	return os.Remove(path)
}

func (endpoint *stripedBaseEndpoint) close() error {
	if endpoint == nil {
		return nil
	}
	endpoint.once.Do(func() {
		var errorsToJoin []error
		if endpoint.rangeMap != nil {
			errorsToJoin = append(errorsToJoin, endpoint.rangeMap.close())
		} else if endpoint.guest != nil {
			errorsToJoin = append(errorsToJoin, endpoint.guest.close())
			if endpoint.server != nil {
				errorsToJoin = append(errorsToJoin, endpoint.server.Close())
			}
			if endpoint.store != nil {
				errorsToJoin = append(errorsToJoin, endpoint.store.Close())
			}
			directoryErr := error(nil)
			if endpoint.socketDir != "" {
				directoryErr = os.Remove(endpoint.socketDir)
			}
			if errors.Is(directoryErr, os.ErrNotExist) {
				directoryErr = nil
			}
			errorsToJoin = append(errorsToJoin, directoryErr)
		}
		endpoint.err = errors.Join(errorsToJoin...)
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
	if request.RetainedAUXPath != "" && (!filepath.IsAbs(request.RetainedAUXPath) || filepath.Clean(request.RetainedAUXPath) != request.RetainedAUXPath) {
		return Overlay{}, errors.New("qcow2 overlay: retained AUX path must be absolute and clean")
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
	imageRootPath := filepath.Join(imageDir, filepath.FromSlash(manifest.Root.Path))
	basePath := imageRootPath
	baseInfo, err := os.Lstat(imageRootPath)
	if err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: inspect immutable root: %w", err)
	}
	if baseInfo.Mode()&os.ModeSymlink != 0 || !baseInfo.Mode().IsRegular() || baseInfo.Mode().Perm()&0o222 != 0 {
		return Overlay{}, errors.New("qcow2 overlay: immutable root must be a non-writable regular file")
	}
	var verification imagemanifest.FileVerification
	rangeMapPath := request.RangeBackedBaseManifestPath
	rangeMapStrict := request.RangeBackedBaseStrict
	if manifest.Root.RangeBackedManifestPath != nil {
		pinnedMapPath := filepath.Join(imageDir, filepath.FromSlash(*manifest.Root.RangeBackedManifestPath))
		if rangeMapPath != "" && filepath.Clean(rangeMapPath) != pinnedMapPath {
			return Overlay{}, errors.New("qcow2 overlay: range-backed base map differs from the map pinned by the image tuple")
		}
		rangeMapPath, rangeMapStrict = pinnedMapPath, true
	}
	if rangeMapStrict && rangeMapPath != "" && manifest.Root.SHA256 != nil &&
		(manifest.Root.RangeBackedManifestPath != nil || manifest.Root.StorageDescriptorPath != nil) {
		verification, err = imagemanifest.VerifyAuxAndRestoreConfig(ctx, imageDir, manifest)
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: verify immutable tuple inputs: %w", err)
		}
		rootVirtualBytes, inspectErr := InspectRangeBackedBaseIdentity(rangeMapPath, *manifest.Root.SHA256)
		if inspectErr != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: verify strict range-backed root: %w", inspectErr)
		}
		if manifest.Root.RangeBackedManifestPath != nil && (manifest.Root.Format != "raw" || manifest.Root.StorageDescriptorPath != nil) {
			return Overlay{}, errors.New("qcow2 overlay: tuple-pinned range-backed source requires a flat raw root")
		}
		verification.RootFormat = manifest.Root.Format
		verification.RootSHA256 = *manifest.Root.SHA256
		verification.RootVirtualBytes = rootVirtualBytes
		basePath = ""
	} else {
		verification, err = imagemanifest.VerifyFiles(ctx, imageDir, manifest)
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: verify immutable image tuple: %w", err)
		}
	}
	if verification.AuxBytes != auxBytes {
		return Overlay{}, fmt.Errorf("qcow2 overlay: normalized AUX size is %d bytes, want %d", verification.AuxBytes, auxBytes)
	}
	stripedRoot := manifest.Root.StorageDescriptorPath != nil
	commandCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	baseBacking := basePath
	var stripedBase *stripedBaseEndpoint
	var stripedOverlay *stripedOverlayEndpoint
	cleanupStripedBase := true
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, stripedOverlay.close(), stripedOverlay.removeFiles())
		}
		if cleanupStripedBase {
			retErr = errors.Join(retErr, stripedBase.close())
		}
	}()
	if rangeMapPath != "" && rangeMapStrict {
		profilePath := ""
		if request.ProfileGuestDiskAccess {
			profilePath = filepath.Join(runDir, "root-base.access.json")
		}
		stripedBase, err = openRangeBackedBaseEndpoint(
			rangeMapPath, verification.RootVirtualBytes, verification.RootSHA256, profilePath,
			runDir, filepath.Join(storeDir, ".macemu-source-pages"), request.RangeBackedSourcePageCacheBytes,
			request.RangeBackedDeflateCacheBudgetBytes,
			request.QEMUImg, request.LibraryPath, "", true,
		)
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: serve strict range-backed root: %w", err)
		}
		baseBacking = stripedBase.uri
	} else if manifest.Root.StorageDescriptorPath != nil {
		descriptorPath := filepath.Join(imageDir, filepath.FromSlash(*manifest.Root.StorageDescriptorPath))
		store, err := stripenbd.OpenDescriptor(descriptorPath)
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: reopen striped root descriptor: %w", err)
		}
		if request.Qualification {
			if err := store.EnableAccessProfile(filepath.Join(request.RunDir, "root-base.access.json")); err != nil {
				_ = store.Close()
				return Overlay{}, fmt.Errorf("qcow2 overlay: enable immutable-root access profile: %w", err)
			}
		}
		socketDir, err := stripenbd.CreatePrivateSocketDir()
		if err != nil {
			_ = store.Close()
			return Overlay{}, fmt.Errorf("qcow2 overlay: create private NBD socket directory: %w", err)
		}
		socketPath := filepath.Join(socketDir, "b.sock")
		server, err := stripenbd.StartReadOnly(socketPath, store)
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
	overlayBacking := baseBacking
	overlayBackingFormat := manifest.Root.Format
	if rangeMapPath != "" && rangeMapStrict {
		overlayBackingFormat = "raw"
	}
	if request.ProfileGuestDiskAccess {
		if stripedBase == nil {
			return Overlay{}, errors.New("qcow2 overlay: guest-LBA profiling requires a striped QCOW2 base export")
		}
		if stripedBase.rangeMap != nil {
			// The strict source-map endpoint already records decoded guest LBAs.
		} else {
			profileDir := request.GuestAccessRunDir
			if profileDir == "" {
				profileDir = runDir
			}
			profilePath, err := guestAccessProfilePath(profileDir)
			if err != nil {
				return Overlay{}, err
			}
			guest, err := startGuestAccessEndpoint(
				request.QEMUImg, request.RunDir, request.LibraryPath,
				filepath.Join(stripedBase.socketDir, "b.sock"), verification.RootVirtualBytes,
				profilePath,
			)
			if err != nil {
				return Overlay{}, fmt.Errorf("qcow2 overlay: start guest-LBA profiler: %w", err)
			}
			stripedBase.guest = guest
			overlayBacking = guest.uri
			overlayBackingFormat = "raw"
		}
	}

	path := filepath.Join(runDir, "root-overlay.qcow2")
	auxPath := filepath.Join(runDir, "aux.img.trimmed")
	descriptorPath := filepath.Join(runDir, "root-overlay.shards.json")
	for _, output := range []string{auxPath, descriptorPath} {
		if _, err := os.Lstat(output); err == nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: run disk path already exists: %s", filepath.Base(output))
		} else if !errors.Is(err, os.ErrNotExist) {
			return Overlay{}, fmt.Errorf("qcow2 overlay: inspect run disk path: %w", err)
		}
	}
	if !stripedRoot {
		if _, err := os.Lstat(path); err == nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: run disk path already exists: %s", filepath.Base(path))
		} else if !errors.Is(err, os.ErrNotExist) {
			return Overlay{}, fmt.Errorf("qcow2 overlay: inspect run disk path: %w", err)
		}
	}
	if request.RetainedAUXPath != "" {
		err = copyRetainedAux(commandCtx, request.RetainedAUXPath, auxPath, request.Progress)
	} else {
		err = copyMutableAux(commandCtx, imageDir, manifest.Aux.Path, auxPath, *manifest.Aux.SHA256, verification.AuxBytes, request.Progress)
	}
	if err == nil && request.RetainedAUXPath != "" && manifest.Aux.NormalizerVersion != nil &&
		*manifest.Aux.NormalizerVersion == auxnormalize.Version {
		err = preserveRetainedBootPolicy(commandCtx, auxPath, filepath.Join(imageDir, filepath.FromSlash(manifest.Aux.Path)))
	}
	if err != nil {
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
			retErr = errors.Join(retErr, stripedOverlay.close(), stripedOverlay.removeFiles())
		}
	}()
	outputTarget := path
	if stripedRoot {
		var baseDescriptor stripenbd.Descriptor
		baseDescriptorPath := filepath.Join(imageDir, filepath.FromSlash(*manifest.Root.StorageDescriptorPath))
		baseDescriptor, err = stripenbd.ReadDescriptor(baseDescriptorPath)
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: read striped root storage layout: %w", err)
		}
		baseDescriptorOriginal := baseDescriptor
		baseDescriptorOriginal.Shards = append([]stripenbd.DescriptorShard(nil), baseDescriptor.Shards...)
		var overlayRetainedFloor uint64
		baseDescriptor, overlayRetainedFloor, err = writableOverlayLayout(
			baseDescriptorOriginal, runDir, request.RootGrowthLimitBytes, request.RetainedFreeBytes,
		)
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: select bounded writable overlay storage: %w", err)
		}
		// The NBD export must match the full logical guest disk. RootGrowthLimitBytes
		// bounds physical allocation in the supervisor; using it as the export size
		// makes ordinary guest writes beyond that small budget fail with EIO before
		// the allocation monitor can enforce the budget.
		stripedOverlay, err = createStripedOverlay(commandCtx, runDir, descriptorPath, baseDescriptor, uint64(verification.RootVirtualBytes), overlayRetainedFloor)
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: plan writable striped overlay: %w", err)
		}
		if request.Qualification {
			if err := stripedOverlay.store.EnableAccessProfile(filepath.Join(runDir, "root-overlay.access.json")); err != nil {
				return Overlay{}, fmt.Errorf("qcow2 overlay: enable writable-root access profile: %w", err)
			}
		}
		outputTarget = stripedOverlay.uri
	} else if rangeMapPath != "" && rangeMapStrict {
		// A source-backed flat root can keep its compact immutable extents on
		// the image filesystem while the qualification overlay uses both that
		// filesystem and the run filesystem. This avoids forcing all guest
		// writes onto a nearly full run volume.
		overlayRoots, rootsErr := stripenbd.UniqueFilesystemPaths([]string{runDir, storeDir})
		if rootsErr != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: select range-backed writable overlay filesystems: %w", rootsErr)
		}
		if len(overlayRoots) > 1 {
			stripedOverlay, err = createStripedOverlayOnRoots(
				commandCtx, runDir, descriptorPath, overlayRoots,
				uint64(verification.RootVirtualBytes), request.RetainedFreeBytes, nil,
			)
			if err != nil {
				return Overlay{}, fmt.Errorf("qcow2 overlay: plan multi-filesystem range-backed overlay: %w", err)
			}
			if request.Qualification {
				if err := stripedOverlay.store.EnableAccessProfile(filepath.Join(runDir, "root-overlay.access.json")); err != nil {
					return Overlay{}, fmt.Errorf("qcow2 overlay: enable range-backed writable-root access profile: %w", err)
				}
			}
			outputTarget = stripedOverlay.uri
		}
	}

	createArgs := []string{
		"create", "-f", "qcow2", "-F", overlayBackingFormat, "-b", overlayBacking,
		"-o", "cluster_size=4096,compression_type=zstd", outputTarget,
		strconv.FormatInt(verification.RootVirtualBytes, 10),
	}
	if _, err := runQEMUImg(commandCtx, request.QEMUImg, runDir, request.LibraryPath, createArgs...); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: create run overlay: %w", err)
	}
	if stripedOverlay == nil {
		if err := makePrivateRegularFile(path); err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: secure created overlay: %w", err)
		}
	}
	infoArgs := []string{"info", "--output=json"}
	if stripedOverlay != nil {
		infoArgs = append(infoArgs, "-f", "qcow2")
	}
	infoArgs = append(infoArgs, outputTarget)
	infoOutput, err := runQEMUImg(commandCtx, request.QEMUImg, runDir, request.LibraryPath, infoArgs...)
	if err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: inspect created overlay: %w", err)
	}
	if err := validateOverlayInfo(infoOutput, outputTarget, overlayBacking, overlayBackingFormat, verification.RootVirtualBytes); err != nil {
		return Overlay{}, err
	}
	if request.Qualification {
		if _, err := runQEMUImg(commandCtx, request.QEMUImg, runDir, request.LibraryPath,
			"snapshot", "-c", eacsSnapshotName, "-f", "qcow2", outputTarget); err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: create pre-EACS recovery snapshot: %w", err)
		}
	}
	if err := syncDirectory(runDir); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: sync private run directory: %w", err)
	}
	cleanupOnError = false
	cleanupStripedBase = false
	return Overlay{
		ImageID: request.ImageID, ECIDDecimal: *manifest.Machine.ECIDDecimal, Path: func() string {
			if stripedOverlay == nil {
				return path
			}
			return ""
		}(),
		NBDURI: func() string {
			if stripedOverlay != nil {
				return stripedOverlay.uri
			}
			return ""
		}(), AuxPath: auxPath, RestoreConfigPath: restoreConfigPath(imageDir, manifest), BasePath: basePath,
		BaseNBDURI: func() string {
			if stripedBase != nil {
				return stripedBase.uri
			}
			return ""
		}(), BaseFormat: manifest.Root.Format,
		BaseSHA256: verification.RootSHA256, VirtualBytes: verification.RootVirtualBytes, runDir: runDir, stripedBase: stripedBase, stripedOverlay: stripedOverlay,
	}, nil
}

// ReopenRetained reattaches a previously retained EACS root/AUX pair to its
// verified base image. It keeps the retained overlay in place, starts fresh
// striped NBD exports, and updates only the QCOW2 backing URI to the live base
// export. No base-disk copy or overlay flattening is performed.
func ReopenRetained(ctx context.Context, request Request) (_ Overlay, retErr error) {
	if ctx == nil {
		return Overlay{}, errors.New("qcow2 overlay: nil context")
	}
	if err := ctx.Err(); err != nil {
		return Overlay{}, err
	}
	if !filepath.IsAbs(request.ImageStoreDir) || !filepath.IsAbs(request.RunDir) || !filepath.IsAbs(request.QEMUImg) {
		return Overlay{}, errors.New("qcow2 overlay: image store, retained run directory, and qemu-img paths must be absolute")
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
		return Overlay{}, fmt.Errorf("qcow2 overlay: resolve retained run directory: %w", err)
	}
	if pathsOverlap(storeDir, runDir) {
		return Overlay{}, errors.New("qcow2 overlay: image store and retained run directory must not overlap")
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
			return Overlay{}, errors.New("qcow2 overlay: EACS resume requires an unverified macOS arm64 tuple with an ECID")
		}
	} else if err := imagemanifest.CheckUsable(manifest, request.BackendID); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: %w", err)
	}
	imageDir := filepath.Join(storeDir, request.ImageID)
	rangeMapPath := request.RangeBackedBaseManifestPath
	rangeMapStrict := request.RangeBackedBaseStrict
	if manifest.Root.RangeBackedManifestPath != nil {
		pinnedMapPath := filepath.Join(imageDir, filepath.FromSlash(*manifest.Root.RangeBackedManifestPath))
		if rangeMapPath != "" && filepath.Clean(rangeMapPath) != pinnedMapPath {
			return Overlay{}, errors.New("qcow2 overlay: range-backed base map differs from the map pinned by the image tuple")
		}
		rangeMapPath, rangeMapStrict = pinnedMapPath, true
	}
	sourceIndependentRange := rangeMapPath != "" && rangeMapStrict &&
		(manifest.Root.RangeBackedManifestPath != nil || manifest.Root.StorageDescriptorPath != nil)
	var verification imagemanifest.FileVerification
	basePath := filepath.Join(imageDir, filepath.FromSlash(manifest.Root.Path))
	if sourceIndependentRange {
		if manifest.Root.SHA256 == nil || (manifest.Root.StorageDescriptorPath == nil && manifest.Root.RangeBackedManifestPath == nil) {
			return Overlay{}, errors.New("qcow2 overlay: source-independent range-backed resume requires a pinned root identity")
		}
		if manifest.Root.RangeBackedManifestPath != nil && (manifest.Root.Format != "raw" || manifest.Root.StorageDescriptorPath != nil) {
			return Overlay{}, errors.New("qcow2 overlay: tuple-pinned range-backed source requires a flat raw root")
		}
		nonRoot, err := imagemanifest.VerifyAuxAndRestoreConfig(ctx, imageDir, manifest)
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: verify immutable AUX and restore inputs: %w", err)
		}
		rootVirtualBytes, err := InspectRangeBackedBaseIdentity(rangeMapPath, *manifest.Root.SHA256)
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: verify source-independent range map: %w", err)
		}
		verification = nonRoot
		verification.RootFormat = manifest.Root.Format
		verification.RootSHA256 = *manifest.Root.SHA256
		verification.RootVirtualBytes = rootVirtualBytes
		basePath = ""
	} else {
		verification, err = imagemanifest.VerifyFiles(ctx, imageDir, manifest)
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: verify immutable image tuple: %w", err)
		}
	}
	if verification.AuxBytes != auxBytes {
		return Overlay{}, fmt.Errorf("qcow2 overlay: normalized AUX size is %d bytes, want %d", verification.AuxBytes, auxBytes)
	}
	if !sourceIndependentRange {
		baseInfo, err := os.Lstat(basePath)
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: inspect immutable root: %w", err)
		}
		if baseInfo.Mode()&os.ModeSymlink != 0 || !baseInfo.Mode().IsRegular() || baseInfo.Mode().Perm()&0o222 != 0 {
			return Overlay{}, errors.New("qcow2 overlay: immutable root must be a non-writable regular file")
		}
	}
	if err := VerifyRetainedRun(runDir); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: verify retained EACS root/AUX pair: %w", err)
	}
	commandCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var baseEndpoint *stripedBaseEndpoint
	var mappedBaseEndpoint *stripedBaseEndpoint
	var overlayEndpoint *stripedOverlayEndpoint
	cleanup := func() {
		_ = overlayEndpoint.close()
		_ = mappedBaseEndpoint.close()
		_ = baseEndpoint.close()
	}
	baseBacking := basePath
	if !sourceIndependentRange && manifest.Root.StorageDescriptorPath != nil {
		descriptorPath := filepath.Join(imageDir, filepath.FromSlash(*manifest.Root.StorageDescriptorPath))
		baseEndpoint, err = openStripedBaseEndpoint(descriptorPath)
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: reopen striped root base: %w", err)
		}
		baseBacking = baseEndpoint.uri
	}
	if manifest.Root.Format == "qcow2" && !sourceIndependentRange {
		infoArgs := []string{"info", "--output=json"}
		if baseEndpoint != nil {
			infoArgs = append(infoArgs, "-f", "qcow2")
		}
		infoArgs = append(infoArgs, baseBacking)
		infoOutput, err := runQEMUImg(commandCtx, request.QEMUImg, runDir, request.LibraryPath, infoArgs...)
		if err != nil {
			cleanup()
			return Overlay{}, fmt.Errorf("qcow2 overlay: inspect QCOW2 base: %w", err)
		}
		if err := validateRootBaseInfo(infoOutput, baseBacking, verification.RootVirtualBytes); err != nil {
			cleanup()
			return Overlay{}, err
		}
	}
	overlayBacking := baseBacking
	overlayBackingFormat := manifest.Root.Format
	baseNBDURI := ""
	baseFormat := manifest.Root.Format
	if rangeMapPath != "" {
		if baseEndpoint == nil && !rangeMapStrict {
			cleanup()
			return Overlay{}, errors.New("qcow2 overlay: range-backed root requires an original striped QCOW2 source")
		}
		diagnosticDir := request.GuestAccessRunDir
		if diagnosticDir == "" {
			diagnosticDir = runDir
		}
		profilePath := ""
		if request.ProfileGuestDiskAccess {
			profilePath, err = guestAccessProfilePath(diagnosticDir)
			if err != nil {
				cleanup()
				return Overlay{}, err
			}
		}
		sourceSocket := ""
		if baseEndpoint != nil {
			sourceSocket = filepath.Join(baseEndpoint.socketDir, "b.sock")
		}
		mappedBaseEndpoint, err = openRangeBackedBaseEndpoint(
			rangeMapPath, verification.RootVirtualBytes, verification.RootSHA256, profilePath, diagnosticDir,
			filepath.Join(storeDir, ".macemu-source-pages"), request.RangeBackedSourcePageCacheBytes,
			request.RangeBackedDeflateCacheBudgetBytes,
			request.QEMUImg, request.LibraryPath, sourceSocket, rangeMapStrict,
		)
		if err != nil {
			cleanup()
			return Overlay{}, err
		}
		overlayBacking = mappedBaseEndpoint.uri
		overlayBackingFormat = "raw"
		baseNBDURI = mappedBaseEndpoint.uri
		baseFormat = "raw"
		if sourceIndependentRange {
			baseEndpoint = mappedBaseEndpoint
			mappedBaseEndpoint = nil
		}
	} else if request.ProfileGuestDiskAccess {
		if baseEndpoint == nil {
			cleanup()
			return Overlay{}, errors.New("qcow2 overlay: guest-LBA profiling requires a striped QCOW2 base export")
		}
		profileDir := request.GuestAccessRunDir
		if profileDir == "" {
			profileDir = runDir
		}
		profilePath, err := guestAccessProfilePath(profileDir)
		if err != nil {
			cleanup()
			return Overlay{}, err
		}
		guest, err := startGuestAccessEndpoint(
			request.QEMUImg, profileDir, request.LibraryPath,
			filepath.Join(baseEndpoint.socketDir, "b.sock"), verification.RootVirtualBytes,
			profilePath,
		)
		if err != nil {
			cleanup()
			return Overlay{}, fmt.Errorf("qcow2 overlay: start guest-LBA profiler: %w", err)
		}
		baseEndpoint.guest = guest
		overlayBacking = guest.uri
		overlayBackingFormat = "raw"
	}
	if baseNBDURI == "" && baseEndpoint != nil {
		baseNBDURI = baseEndpoint.uri
	}

	rootPath := filepath.Join(runDir, "root-overlay.qcow2")
	descriptorPath := filepath.Join(runDir, "root-overlay.shards.json")
	if _, err := os.Lstat(descriptorPath); err == nil {
		overlayEndpoint, err = openStripedOverlayEndpoint(descriptorPath)
		if err != nil {
			cleanup()
			return Overlay{}, fmt.Errorf("qcow2 overlay: reopen retained striped overlay: %w", err)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		info, statErr := os.Lstat(rootPath)
		if statErr != nil {
			cleanup()
			return Overlay{}, fmt.Errorf("qcow2 overlay: inspect retained QCOW2 overlay: %w", statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			cleanup()
			return Overlay{}, errors.New("qcow2 overlay: retained root must be a private regular file")
		}
	} else {
		cleanup()
		return Overlay{}, fmt.Errorf("qcow2 overlay: inspect retained overlay descriptor: %w", err)
	}

	outputTarget := rootPath
	if overlayEndpoint != nil {
		outputTarget = overlayEndpoint.uri
	}
	if manifest.Root.Format != "qcow2" && !(sourceIndependentRange && manifest.Root.Format == "raw") {
		cleanup()
		return Overlay{}, errors.New("qcow2 overlay: retained EACS overlay requires a QCOW2 root or a pinned raw range-backed root")
	}
	if _, err := runQEMUImg(commandCtx, request.QEMUImg, runDir, request.LibraryPath,
		"rebase", "-u", "-f", "qcow2", "-F", overlayBackingFormat, "-b", overlayBacking, outputTarget); err != nil {
		cleanup()
		return Overlay{}, fmt.Errorf("qcow2 overlay: reconnect retained overlay to verified base: %w", err)
	}
	infoArgs := []string{"info", "--output=json"}
	if overlayEndpoint != nil {
		infoArgs = append(infoArgs, "-f", "qcow2")
	}
	infoArgs = append(infoArgs, outputTarget)
	infoOutput, err := runQEMUImg(commandCtx, request.QEMUImg, runDir, request.LibraryPath, infoArgs...)
	if err != nil {
		cleanup()
		return Overlay{}, fmt.Errorf("qcow2 overlay: inspect reconnected overlay: %w", err)
	}
	if err := validateOverlayInfo(infoOutput, outputTarget, overlayBacking, overlayBackingFormat, verification.RootVirtualBytes); err != nil {
		cleanup()
		return Overlay{}, err
	}
	// QEMU can leave unreachable QCOW2 clusters behind when a guest write is
	// rejected at the striped NBD capacity boundary. Reclaim only those leaked
	// clusters before reopening; qemu-img does not repair corruptions here.
	if _, err := runQEMUImg(commandCtx, request.QEMUImg, runDir, request.LibraryPath,
		"check", "-r", "leaks", "-f", "qcow2", outputTarget); err != nil {
		cleanup()
		return Overlay{}, fmt.Errorf("qcow2 overlay: retained QCOW2 leak check/repair failed: %w", err)
	}
	return Overlay{
		ImageID: request.ImageID, ECIDDecimal: *manifest.Machine.ECIDDecimal,
		Path: func() string {
			if overlayEndpoint == nil {
				return rootPath
			}
			return ""
		}(),
		NBDURI: func() string {
			if overlayEndpoint != nil {
				return overlayEndpoint.uri
			}
			return ""
		}(),
		AuxPath: runDir + string(filepath.Separator) + "aux.img.trimmed", RestoreConfigPath: restoreConfigPath(imageDir, manifest), BasePath: basePath,
		BaseNBDURI: baseNBDURI,
		BaseFormat: baseFormat, BaseSHA256: verification.RootSHA256,
		VirtualBytes: verification.RootVirtualBytes, runDir: runDir,
		stripedBase: baseEndpoint, stripedBackingBase: mappedBaseEndpoint, stripedOverlay: overlayEndpoint,
	}, nil
}

func restoreConfigPath(imageDir string, manifest imagemanifest.Manifest) string {
	if manifest.RestoreConfig == nil {
		return ""
	}
	return filepath.Join(imageDir, filepath.FromSlash(manifest.RestoreConfig.Path))
}

// ExpandRetained resumes a retained QCOW2 container. It extends the final
// shard's append-only tail in place when needed, then transfers the root and
// AUX state into the new run without copying the container. The immutable base
// is never copied.
func ExpandRetained(ctx context.Context, request Request, targetRunDir string) (_ Overlay, retErr error) {
	if ctx == nil || !filepath.IsAbs(request.RunDir) || !filepath.IsAbs(targetRunDir) || filepath.Clean(targetRunDir) != targetRunDir ||
		request.RunDir == targetRunDir || filepath.Dir(request.RunDir) != filepath.Dir(targetRunDir) || request.RootGrowthLimitBytes == 0 {
		return Overlay{}, errors.New("qcow2 overlay: expanding EACS requires distinct sibling run directories and a positive root capacity")
	}
	if err := requirePrivateDirectory(targetRunDir); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: %w", err)
	}

	resumeRequest := request
	// Reopen the source with its original QCOW2 backing first. The new guest
	// profile for a single-file root belongs to the target run. A striped root
	// attaches its profiler after its descriptor moves to the target run.
	resumeRequest.ProfileGuestDiskAccess = false
	resumeRequest.GuestAccessRunDir = targetRunDir
	if _, err := os.Lstat(filepath.Join(request.RunDir, "root-overlay.shards.json")); errors.Is(err, os.ErrNotExist) {
		resumeRequest.ProfileGuestDiskAccess = request.ProfileGuestDiskAccess
	} else if err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: inspect retained EACS descriptor: %w", err)
	}
	source, err := ReopenRetained(ctx, resumeRequest)
	if err != nil {
		return Overlay{}, err
	}
	cleanupSource := true
	defer func() {
		if cleanupSource {
			retErr = errors.Join(retErr, source.stripedOverlay.close(), source.stripedBackingBase.close(), source.stripedBase.close())
		}
	}()
	if source.stripedOverlay == nil {
		if source.Path == "" || source.NBDURI != "" {
			return Overlay{}, errors.New("qcow2 overlay: retained single-file EACS root is incomplete")
		}
		resumed, err := transferRetainedEACSFile(source, targetRunDir, request, ctx)
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: transfer retained root file into resume run: %w", err)
		}
		cleanupSource = false
		return resumed, nil
	}
	if source.stripedBase == nil || source.NBDURI == "" {
		return Overlay{}, errors.New("qcow2 overlay: EACS root expansion requires a striped source and verified striped base")
	}

	targetDescriptor := filepath.Join(targetRunDir, "root-overlay.shards.json")
	if _, err := os.Lstat(targetDescriptor); err == nil {
		return Overlay{}, errors.New("qcow2 overlay: expanded root descriptor already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return Overlay{}, fmt.Errorf("qcow2 overlay: inspect expanded root descriptor: %w", err)
	}
	logicalRootBytes := uint64(source.VirtualBytes)
	if logicalRootBytes == 0 {
		return Overlay{}, errors.New("qcow2 overlay: retained image has no logical root capacity")
	}
	if source.stripedOverlay.store.Size() < logicalRootBytes {
		descriptorPath := filepath.Join(request.RunDir, "root-overlay.shards.json")
		if err := source.stripedOverlay.close(); err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: close retained root before extension: %w", err)
		}
		if err := stripenbd.ExtendLastShard(descriptorPath, logicalRootBytes); err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: extend retained root capacity in place: %w", err)
		}
		source.stripedOverlay, err = openStripedOverlayEndpoint(descriptorPath)
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: reopen extended retained root: %w", err)
		}
	}
	resumed, err := transferRetainedEACS(source, targetRunDir, request, ctx)
	if err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: transfer retained root into resume run: %w", err)
	}
	cleanupSource = false
	return resumed, nil
}

func transferRetainedEACSFile(source Overlay, targetRunDir string, request Request, ctx context.Context) (_ Overlay, retErr error) {
	if source.runDir == "" || source.stripedOverlay != nil || source.Path != filepath.Join(source.runDir, "root-overlay.qcow2") ||
		source.NBDURI != "" || source.AuxPath != filepath.Join(source.runDir, "aux.img.trimmed") {
		return Overlay{}, errors.New("retained EACS root file is incomplete")
	}
	targetRoot := filepath.Join(targetRunDir, "root-overlay.qcow2")
	targetAux := filepath.Join(targetRunDir, "aux.img.trimmed")
	for _, path := range []string{targetRoot, targetAux} {
		if _, err := os.Lstat(path); err == nil {
			return Overlay{}, fmt.Errorf("resume disk path already exists: %s", filepath.Base(path))
		} else if !errors.Is(err, os.ErrNotExist) {
			return Overlay{}, fmt.Errorf("inspect resume disk path %s: %w", filepath.Base(path), err)
		}
	}
	receiptPath := filepath.Join(source.runDir, "eacs-resumed-to.json")
	if _, err := os.Lstat(receiptPath); err == nil {
		return Overlay{}, errors.New("retained EACS source was already transferred")
	} else if !errors.Is(err, os.ErrNotExist) {
		return Overlay{}, fmt.Errorf("inspect EACS transfer receipt: %w", err)
	}
	if err := syncPrivateRegular(source.Path, 0); err != nil {
		return Overlay{}, fmt.Errorf("verify retained root before ownership transfer: %w", err)
	}
	if err := syncPrivateRegular(source.AuxPath, auxBytes); err != nil {
		return Overlay{}, fmt.Errorf("verify retained AUX before ownership transfer: %w", err)
	}
	rootMoved, auxMoved := false, false
	rollback := func(cause error) error {
		var rollbackErr error
		if auxMoved {
			rollbackErr = errors.Join(rollbackErr, os.Rename(targetAux, source.AuxPath))
		}
		if rootMoved {
			rollbackErr = errors.Join(rollbackErr, os.Rename(targetRoot, source.Path))
		}
		rollbackErr = errors.Join(rollbackErr, syncDirectory(source.runDir), syncDirectory(targetRunDir))
		return errors.Join(cause, rollbackErr)
	}
	if err := os.Rename(source.Path, targetRoot); err != nil {
		return Overlay{}, fmt.Errorf("move retained root file: %w", err)
	}
	rootMoved = true
	if err := os.Rename(source.AuxPath, targetAux); err != nil {
		return Overlay{}, rollback(fmt.Errorf("move retained AUX disk: %w", err))
	}
	auxMoved = true
	if err := preserveRetainedBootPolicyFromImage(ctx, targetAux, request, source.ImageID); err != nil {
		return Overlay{}, rollback(fmt.Errorf("restore BootPolicy in transferred EACS AUX: %w", err))
	}
	if err := writeEACSResumeReceipt(receiptPath, filepath.Base(source.runDir), filepath.Base(targetRunDir)); err != nil {
		return Overlay{}, rollback(fmt.Errorf("record retained root transfer: %w", err))
	}
	if err := errors.Join(syncDirectory(source.runDir), syncDirectory(targetRunDir)); err != nil {
		_ = os.Remove(receiptPath)
		return Overlay{}, rollback(fmt.Errorf("sync retained root transfer: %w", err))
	}
	return Overlay{
		ImageID: source.ImageID, ECIDDecimal: source.ECIDDecimal, Path: targetRoot, AuxPath: targetAux,
		RestoreConfigPath: source.RestoreConfigPath, BasePath: source.BasePath, BaseNBDURI: source.BaseNBDURI,
		BaseFormat: source.BaseFormat, BaseSHA256: source.BaseSHA256, VirtualBytes: source.VirtualBytes,
		runDir: targetRunDir, TransferredEACS: true,
		stripedBase: source.stripedBase, stripedBackingBase: source.stripedBackingBase,
	}, nil
}

// ForkRetained prepares an independent writable child of a retained EACS root.
// The retained QCOW2 and AUX remain in their source run; only the child root
// and a private AUX copy belong to the target run. Callers must remove the
// child after QEMU exits because its backing URI is served by run-scoped NBD.
func ForkRetained(ctx context.Context, request Request) (_ Overlay, retErr error) {
	if ctx == nil || request.ForkRetainedRunDir == "" || !filepath.IsAbs(request.RunDir) ||
		!filepath.IsAbs(request.ForkRetainedRunDir) || filepath.Clean(request.RunDir) != request.RunDir ||
		filepath.Clean(request.ForkRetainedRunDir) != request.ForkRetainedRunDir ||
		request.RunDir == request.ForkRetainedRunDir || filepath.Dir(request.RunDir) != filepath.Dir(request.ForkRetainedRunDir) ||
		request.RootGrowthLimitBytes == 0 {
		return Overlay{}, errors.New("qcow2 overlay: forking EACS requires distinct sibling run directories and a positive root capacity")
	}
	if err := requirePrivateDirectory(request.RunDir); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: %w", err)
	}
	timeout := request.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < 0 || timeout > MaxTimeout {
		return Overlay{}, fmt.Errorf("qcow2 overlay: timeout must be in (0,%s]", MaxTimeout)
	}
	commandCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	parentRequest := request
	parentRequest.RunDir = request.ForkRetainedRunDir
	parentRequest.ForkRetainedRunDir = ""
	parentRequest.GuestAccessRunDir = request.RunDir
	parentRequest.RetainedAUXPath = filepath.Join(request.ForkRetainedRunDir, "aux.img.trimmed")
	parent, err := ReopenRetained(commandCtx, parentRequest)
	if err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: reopen retained EACS parent: %w", err)
	}
	var child *stripedOverlayEndpoint
	var childFilePath string
	auxPath := filepath.Join(request.RunDir, "aux.img.trimmed")
	cleanup := func() error {
		var cleanupErr error
		cleanupErr = errors.Join(cleanupErr, child.close(), child.removeFiles())
		if childFilePath != "" {
			cleanupErr = errors.Join(cleanupErr, removePartial(childFilePath))
		}
		cleanupErr = errors.Join(cleanupErr, parent.stripedOverlay.close(), parent.stripedBackingBase.close(), parent.stripedBase.close())
		if err := removePartial(auxPath); err != nil {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove partial forked AUX: %w", err))
		}
		cleanupErr = errors.Join(cleanupErr, syncDirectory(request.RunDir))
		return cleanupErr
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, cleanup())
		}
	}()
	validParentFormat := parent.BaseFormat == "qcow2" || (request.RangeBackedBaseManifestPath != "" && parent.BaseFormat == "raw")
	parentBacking := parent.NBDURI
	if parentBacking == "" {
		parentBacking = parent.Path
	}
	if parent.stripedBase == nil || parentBacking == "" || parent.BaseNBDURI == "" ||
		(parent.stripedOverlay == nil && parent.Path == "") || (parent.stripedOverlay != nil && parent.NBDURI == "") ||
		parent.VirtualBytes <= 0 || !validParentFormat {
		return Overlay{}, errors.New("qcow2 overlay: retained EACS parent is not a QCOW2 disk backed by the verified base")
	}
	if request.RetainedAUXPath != "" && filepath.Clean(request.RetainedAUXPath) != filepath.Clean(parent.AuxPath) {
		return Overlay{}, errors.New("qcow2 overlay: forked AUX source must be the selected retained EACS run")
	}
	auxSourcePath := parent.AuxPath
	if request.ForkAUXPath != "" {
		seedRunDir := filepath.Dir(request.ForkAUXPath)
		if !filepath.IsAbs(request.ForkAUXPath) || filepath.Clean(request.ForkAUXPath) != request.ForkAUXPath ||
			filepath.Base(request.ForkAUXPath) != "aux.img.trimmed" || filepath.Dir(seedRunDir) != filepath.Dir(request.RunDir) || seedRunDir == request.RunDir {
			return Overlay{}, errors.New("qcow2 overlay: fork AUX seed must be a private file in a sibling run")
		}
		auxSourcePath = request.ForkAUXPath
	}
	childRootPath := filepath.Join(request.RunDir, "root-overlay.qcow2")
	for _, path := range []string{auxPath, childRootPath, filepath.Join(request.RunDir, "root-overlay.shards.json")} {
		if _, err := os.Lstat(path); err == nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: fork disk path already exists: %s", filepath.Base(path))
		} else if !errors.Is(err, os.ErrNotExist) {
			return Overlay{}, fmt.Errorf("qcow2 overlay: inspect fork disk path %s: %w", filepath.Base(path), err)
		}
	}
	if err := copyRetainedAux(commandCtx, auxSourcePath, auxPath, request.Progress); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: copy retained AUX for fork: %w", err)
	}
	if err := preserveRetainedBootPolicyFromImage(commandCtx, auxPath, request, parent.ImageID); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: restore BootPolicy in forked EACS AUX: %w", err)
	}

	manifest, err := imagemanifest.LoadPrivate(request.ImageStoreDir, request.ImageID)
	if err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: load fork base manifest: %w", err)
	}
	if manifest.Root.StorageDescriptorPath == nil {
		if manifest.Root.RangeBackedManifestPath == nil || !request.RangeBackedBaseStrict || request.RangeBackedBaseManifestPath == "" || parent.BaseFormat != "raw" {
			return Overlay{}, errors.New("qcow2 overlay: EACS fork without striped storage requires the tuple-pinned strict range-backed base")
		}
		childFilePath = childRootPath
		createArgs := []string{
			"create", "-f", "qcow2", "-F", "qcow2", "-b", parentBacking,
			"-o", "cluster_size=4096,compression_type=zstd", childFilePath, strconv.FormatInt(parent.VirtualBytes, 10),
		}
		if _, err := runQEMUImg(commandCtx, request.QEMUImg, request.RunDir, request.LibraryPath, createArgs...); err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: create disposable range-backed EACS child: %w", err)
		}
		if err := makePrivateRegularFile(childFilePath); err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: secure disposable range-backed EACS child: %w", err)
		}
		infoOutput, err := runQEMUImg(commandCtx, request.QEMUImg, request.RunDir, request.LibraryPath,
			"info", "--output=json", "-f", "qcow2", childFilePath)
		if err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: inspect disposable range-backed EACS child: %w", err)
		}
		if err := validateOverlayInfo(infoOutput, childFilePath, parentBacking, "qcow2", parent.VirtualBytes); err != nil {
			return Overlay{}, err
		}
		if err := syncDirectory(request.RunDir); err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: sync range-backed EACS child run directory: %w", err)
		}
		result := Overlay{
			ImageID: parent.ImageID, ECIDDecimal: parent.ECIDDecimal, Path: childFilePath, AuxPath: auxPath,
			RestoreConfigPath: parent.RestoreConfigPath, BasePath: parent.BasePath, BaseNBDURI: parent.BaseNBDURI,
			BaseFormat: parent.BaseFormat, BaseSHA256: parent.BaseSHA256, VirtualBytes: parent.VirtualBytes,
			runDir: request.RunDir, stripedBase: parent.stripedBase, stripedBackingBase: parent.stripedBackingBase,
			stripedParent: parent.stripedOverlay, forkedChild: true,
		}
		childFilePath = ""
		parent.stripedBase = nil
		parent.stripedBackingBase = nil
		parent.stripedOverlay = nil
		return result, nil
	}
	imageDir := filepath.Join(request.ImageStoreDir, request.ImageID)
	baseDescriptorPath := filepath.Join(imageDir, filepath.FromSlash(*manifest.Root.StorageDescriptorPath))
	baseDescriptor, err := stripenbd.ReadDescriptor(baseDescriptorPath)
	if err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: read fork base storage layout: %w", err)
	}
	baseDescriptor.Shards = append([]stripenbd.DescriptorShard(nil), baseDescriptor.Shards...)
	layout, retainedFloor, err := writableOverlayLayout(baseDescriptor, request.RunDir, request.RootGrowthLimitBytes, request.RetainedFreeBytes)
	if err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: select fork child storage: %w", err)
	}
	child, err = createStripedOverlay(commandCtx, request.RunDir, filepath.Join(request.RunDir, "root-overlay.shards.json"), layout,
		uint64(parent.VirtualBytes), retainedFloor)
	if err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: create fork child storage: %w", err)
	}
	if request.Qualification {
		if err := child.store.EnableAccessProfile(filepath.Join(request.RunDir, "root-overlay.access.json")); err != nil {
			return Overlay{}, fmt.Errorf("qcow2 overlay: enable fork child access profile: %w", err)
		}
	}
	createArgs := []string{
		"create", "-f", "qcow2", "-F", "qcow2", "-b", parentBacking,
		"-o", "cluster_size=4096,compression_type=zstd", child.uri, strconv.FormatInt(parent.VirtualBytes, 10),
	}
	if _, err := runQEMUImg(commandCtx, request.QEMUImg, request.RunDir, request.LibraryPath, createArgs...); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: create disposable EACS child: %w", err)
	}
	infoOutput, err := runQEMUImg(commandCtx, request.QEMUImg, request.RunDir, request.LibraryPath,
		"info", "--output=json", "-f", "qcow2", child.uri)
	if err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: inspect disposable EACS child: %w", err)
	}
	if err := validateOverlayInfo(infoOutput, child.uri, parentBacking, "qcow2", parent.VirtualBytes); err != nil {
		return Overlay{}, err
	}
	if err := syncDirectory(request.RunDir); err != nil {
		return Overlay{}, fmt.Errorf("qcow2 overlay: sync EACS child run directory: %w", err)
	}
	result := Overlay{
		ImageID: parent.ImageID, ECIDDecimal: parent.ECIDDecimal, NBDURI: child.uri, AuxPath: auxPath,
		RestoreConfigPath: parent.RestoreConfigPath, BasePath: parent.BasePath, BaseNBDURI: parent.BaseNBDURI,
		BaseFormat: parent.BaseFormat, BaseSHA256: parent.BaseSHA256, VirtualBytes: parent.VirtualBytes,
		runDir: request.RunDir, stripedBase: parent.stripedBase, stripedBackingBase: parent.stripedBackingBase,
		stripedOverlay: child, stripedParent: parent.stripedOverlay, forkedChild: true,
	}
	child = nil
	parent.stripedBase = nil
	parent.stripedBackingBase = nil
	parent.stripedOverlay = nil
	return result, nil
}

func transferRetainedEACS(source Overlay, targetRunDir string, request Request, ctx context.Context) (_ Overlay, retErr error) {
	if source.runDir == "" || source.stripedOverlay == nil || source.stripedOverlay.store == nil || source.AuxPath != filepath.Join(source.runDir, "aux.img.trimmed") {
		return Overlay{}, errors.New("retained EACS root is incomplete")
	}
	sourceDescriptor := source.stripedOverlay.descriptor
	targetDescriptor := filepath.Join(targetRunDir, "root-overlay.shards.json")
	targetAux := filepath.Join(targetRunDir, "aux.img.trimmed")
	for _, path := range []string{targetDescriptor, targetAux} {
		if _, err := os.Lstat(path); err == nil {
			return Overlay{}, fmt.Errorf("resume disk path already exists: %s", filepath.Base(path))
		} else if !errors.Is(err, os.ErrNotExist) {
			return Overlay{}, fmt.Errorf("inspect resume disk path %s: %w", filepath.Base(path), err)
		}
	}
	receiptPath := filepath.Join(source.runDir, "eacs-resumed-to.json")
	if _, err := os.Lstat(receiptPath); err == nil {
		return Overlay{}, errors.New("retained EACS source was already transferred")
	} else if !errors.Is(err, os.ErrNotExist) {
		return Overlay{}, fmt.Errorf("inspect EACS transfer receipt: %w", err)
	}
	if err := source.stripedOverlay.close(); err != nil {
		return Overlay{}, fmt.Errorf("close retained root before ownership transfer: %w", err)
	}
	descriptorMoved, auxMoved := false, false
	var targetEndpoint *stripedOverlayEndpoint
	rollback := func(cause error) error {
		var rollbackErr error
		if targetEndpoint != nil {
			rollbackErr = errors.Join(rollbackErr, targetEndpoint.close())
		}
		if auxMoved {
			rollbackErr = errors.Join(rollbackErr, os.Rename(targetAux, source.AuxPath))
		}
		if descriptorMoved {
			rollbackErr = errors.Join(rollbackErr, os.Rename(targetDescriptor, sourceDescriptor))
		}
		rollbackErr = errors.Join(rollbackErr, syncDirectory(source.runDir), syncDirectory(targetRunDir))
		return errors.Join(cause, rollbackErr)
	}
	if err := os.Rename(sourceDescriptor, targetDescriptor); err != nil {
		return Overlay{}, fmt.Errorf("move retained root descriptor: %w", err)
	}
	descriptorMoved = true
	if err := os.Rename(source.AuxPath, targetAux); err != nil {
		return Overlay{}, rollback(fmt.Errorf("move retained AUX disk: %w", err))
	}
	auxMoved = true
	if err := preserveRetainedBootPolicyFromImage(ctx, targetAux, request, source.ImageID); err != nil {
		return Overlay{}, rollback(fmt.Errorf("restore BootPolicy in transferred EACS AUX: %w", err))
	}
	targetEndpoint, err := openStripedOverlayEndpoint(targetDescriptor)
	if err != nil {
		return Overlay{}, rollback(fmt.Errorf("reopen transferred root descriptor: %w", err))
	}
	if request.ProfileGuestDiskAccess {
		if source.stripedBase == nil || source.stripedBase.socketDir == "" {
			return Overlay{}, rollback(errors.New("guest-LBA profiling requires a live read-only base export"))
		}
		profilePath, err := guestAccessProfilePath(targetRunDir)
		if err != nil {
			return Overlay{}, rollback(err)
		}
		rawSocket := filepath.Join(source.stripedBase.socketDir, "b.sock")
		var guest *guestAccessEndpoint
		switch source.BaseFormat {
		case "qcow2":
			guest, err = startGuestAccessEndpoint(
				request.QEMUImg, targetRunDir, request.LibraryPath,
				rawSocket, source.VirtualBytes, profilePath,
			)
		case "raw":
			guest, err = startRawGuestAccessEndpoint(
				targetRunDir, rawSocket, source.VirtualBytes, profilePath,
			)
		default:
			return Overlay{}, rollback(fmt.Errorf("guest-LBA profiling does not support base format %q", source.BaseFormat))
		}
		if err != nil {
			return Overlay{}, rollback(fmt.Errorf("start resumed guest-LBA profiler: %w", err))
		}
		source.stripedBase.guest = guest
		if _, err := runQEMUImg(ctx, request.QEMUImg, targetRunDir, request.LibraryPath,
			"rebase", "-u", "-f", "qcow2", "-F", "raw", "-b", guest.uri, targetEndpoint.uri); err != nil {
			return Overlay{}, rollback(fmt.Errorf("rebase expanded QCOW2 overlay to profiled guest export: %w", err))
		}
		info, err := runQEMUImg(ctx, request.QEMUImg, targetRunDir, request.LibraryPath,
			"info", "--output=json", "-f", "qcow2", targetEndpoint.uri)
		if err != nil {
			return Overlay{}, rollback(fmt.Errorf("inspect expanded overlay with guest profiler: %w", err))
		}
		if err := validateOverlayInfo(info, targetEndpoint.uri, guest.uri, "raw", source.VirtualBytes); err != nil {
			return Overlay{}, rollback(err)
		}
	}
	if err := writeEACSResumeReceipt(receiptPath, filepath.Base(source.runDir), filepath.Base(targetRunDir)); err != nil {
		return Overlay{}, rollback(fmt.Errorf("record retained root transfer: %w", err))
	}
	if err := errors.Join(syncDirectory(source.runDir), syncDirectory(targetRunDir)); err != nil {
		_ = os.Remove(receiptPath)
		return Overlay{}, rollback(fmt.Errorf("sync retained root transfer: %w", err))
	}
	return Overlay{
		ImageID: source.ImageID, ECIDDecimal: source.ECIDDecimal,
		NBDURI: targetEndpoint.uri, AuxPath: targetAux, RestoreConfigPath: source.RestoreConfigPath,
		BasePath: source.BasePath, BaseNBDURI: source.BaseNBDURI, BaseFormat: source.BaseFormat,
		BaseSHA256: source.BaseSHA256, VirtualBytes: source.VirtualBytes, runDir: targetRunDir,
		TransferredEACS: true,
		stripedBase:     source.stripedBase, stripedBackingBase: source.stripedBackingBase, stripedOverlay: targetEndpoint,
	}, nil
}

func writeEACSResumeReceipt(path, sourceRunID, targetRunID string) error {
	receipt := struct {
		Version     int    `json:"version"`
		SourceRunID string `json:"source_run_id"`
		TargetRunID string `json:"target_run_id"`
	}{Version: 1, SourceRunID: sourceRunID, TargetRunID: targetRunID}
	data, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	writeErr = errors.Join(writeErr, file.Sync(), file.Close())
	if writeErr != nil {
		return errors.Join(writeErr, os.Remove(path))
	}
	return nil
}

func writableOverlayDescriptor(base stripenbd.Descriptor) (stripenbd.Descriptor, error) {
	const minimumHeadroom = uint64(64 << 20)
	filtered := base
	filtered.Shards = nil
	for _, shard := range base.Shards {
		available, err := storage.AvailableBytes(filepath.Dir(shard.Path))
		if err != nil {
			return stripenbd.Descriptor{}, fmt.Errorf("qcow2 overlay: measure shard filesystem before expansion: %w", err)
		}
		if shard.MinFreeBytes > ^uint64(0)-minimumHeadroom || available <= shard.MinFreeBytes+minimumHeadroom {
			continue
		}
		filtered.Shards = append(filtered.Shards, shard)
	}
	if len(filtered.Shards) == 0 {
		return stripenbd.Descriptor{}, errors.New("qcow2 overlay: no root shard filesystem has 64 MiB of writable headroom beyond its retained floor")
	}
	return filtered, nil
}

// writableOverlayLayout prefers the run filesystem when it can hold the full
// bounded guest write budget. If it cannot, it combines the run filesystem
// with writable base-shard filesystems when their aggregate free space can hold
// the budget, per-filesystem reserves, and safety margins. Otherwise it falls
// back to the existing writable base-shard layout.
func writableOverlayLayout(base stripenbd.Descriptor, runDir string, growthBudget, requestedFloor uint64) (stripenbd.Descriptor, uint64, error) {
	const overlayPlacementHeadroom = uint64(64 << 20)
	if growthBudget > 0 && requestedFloor <= ^uint64(0)-overlayPlacementHeadroom &&
		growthBudget <= ^uint64(0)-requestedFloor-overlayPlacementHeadroom {
		floor := requestedFloor
		for _, shard := range base.Shards {
			root := filepath.Dir(shard.Path)
			filesystems, err := stripenbd.UniqueFilesystemPaths([]string{runDir, root})
			if err != nil {
				return stripenbd.Descriptor{}, 0, fmt.Errorf("identify run and base filesystem: %w", err)
			}
			if len(filesystems) == 1 && shard.MinFreeBytes > floor {
				floor = shard.MinFreeBytes
			}
		}
		if floor <= ^uint64(0)-overlayPlacementHeadroom && growthBudget <= ^uint64(0)-floor-overlayPlacementHeadroom {
			available, err := storage.AvailableBytes(runDir)
			if err != nil {
				return stripenbd.Descriptor{}, 0, fmt.Errorf("measure run filesystem for overlay placement: %w", err)
			}
			if available >= growthBudget+floor+overlayPlacementHeadroom {
				return stripenbd.Descriptor{Shards: []stripenbd.DescriptorShard{{
					Path: filepath.Join(runDir, "macemu-overlay-storage"), MinFreeBytes: floor,
				}}}, floor, nil
			}
		}
	}
	writable, err := writableOverlayDescriptor(base)
	if err != nil {
		return stripenbd.Descriptor{}, 0, err
	}
	if growthBudget > 0 {
		candidateRoots := []string{runDir}
		for _, shard := range writable.Shards {
			candidateRoots = append(candidateRoots, filepath.Dir(shard.Path))
		}
		roots, err := stripenbd.UniqueFilesystemPaths(candidateRoots)
		if err != nil {
			return stripenbd.Descriptor{}, 0, fmt.Errorf("identify aggregate overlay filesystems: %w", err)
		}
		if len(roots) > 1 {
			floors := make([]uint64, len(roots))
			var retained uint64
			for index, root := range roots {
				for _, shard := range writable.Shards {
					filesystems, err := stripenbd.UniqueFilesystemPaths([]string{root, filepath.Dir(shard.Path)})
					if err != nil {
						return stripenbd.Descriptor{}, 0, fmt.Errorf("compare overlay filesystem reserves: %w", err)
					}
					if len(filesystems) == 1 && shard.MinFreeBytes > floors[index] {
						floors[index] = shard.MinFreeBytes
					}
				}
				if floors[index] == 0 {
					floors[index] = 1 << 20
				}
				if retained > ^uint64(0)-floors[index] {
					return stripenbd.Descriptor{}, 0, errors.New("aggregate overlay retained space overflows")
				}
				retained += floors[index]
			}
			if retained < requestedFloor {
				additional := requestedFloor - retained
				if floors[0] > ^uint64(0)-additional {
					return stripenbd.Descriptor{}, 0, errors.New("aggregate overlay retained space overflows")
				}
				floors[0] += additional
				retained = requestedFloor
			}

			var availableTotal, headroomTotal uint64
			fitsEachFilesystem := true
			for index, root := range roots {
				available, err := storage.AvailableBytes(root)
				if err != nil {
					return stripenbd.Descriptor{}, 0, fmt.Errorf("measure aggregate overlay filesystem: %w", err)
				}
				if floors[index] > ^uint64(0)-overlayPlacementHeadroom || available < floors[index]+overlayPlacementHeadroom {
					fitsEachFilesystem = false
				}
				if availableTotal > ^uint64(0)-available || headroomTotal > ^uint64(0)-overlayPlacementHeadroom {
					return stripenbd.Descriptor{}, 0, errors.New("aggregate overlay capacity overflows")
				}
				availableTotal += available
				headroomTotal += overlayPlacementHeadroom
			}
			if fitsEachFilesystem && retained <= ^uint64(0)-growthBudget &&
				retained+growthBudget <= ^uint64(0)-headroomTotal &&
				availableTotal >= retained+growthBudget+headroomTotal {
				layout := stripenbd.Descriptor{Shards: make([]stripenbd.DescriptorShard, len(roots))}
				for index, root := range roots {
					layout.Shards[index] = stripenbd.DescriptorShard{
						Path: filepath.Join(root, "macemu-overlay-storage"), MinFreeBytes: floors[index],
					}
				}
				return layout, retained, nil
			}
		}
	}
	floor, err := writableOverlayRetainedFloor(base, writable, runDir, requestedFloor)
	if err != nil {
		return stripenbd.Descriptor{}, 0, err
	}
	return writable, floor, nil
}

// writableOverlayRetainedFloor subtracts free space on filesystems excluded
// from writable overlay placement. Those filesystems are still included in
// the host's aggregate retained-space floor because the guest overlay cannot
// allocate data on them.
func writableOverlayRetainedFloor(base, writable stripenbd.Descriptor, runDir string, requested uint64) (uint64, error) {
	selectedRoots := make([]string, 0, len(writable.Shards))
	for _, shard := range writable.Shards {
		selectedRoots = append(selectedRoots, filepath.Dir(shard.Path))
	}
	selectedRoots, err := stripenbd.UniqueFilesystemPaths(selectedRoots)
	if err != nil {
		return 0, fmt.Errorf("qcow2 overlay: identify writable shard filesystems: %w", err)
	}

	candidates := []string{runDir}
	for _, shard := range base.Shards {
		candidates = append(candidates, filepath.Dir(shard.Path))
	}
	candidates, err = stripenbd.UniqueFilesystemPaths(candidates)
	if err != nil {
		return 0, fmt.Errorf("qcow2 overlay: identify all run storage filesystems: %w", err)
	}

	var fixedFree uint64
	for _, candidate := range candidates {
		combined := append(append([]string(nil), selectedRoots...), candidate)
		combined, err = stripenbd.UniqueFilesystemPaths(combined)
		if err != nil {
			return 0, fmt.Errorf("qcow2 overlay: compare storage filesystem: %w", err)
		}
		if len(combined) == len(selectedRoots) {
			continue
		}
		available, err := storage.AvailableBytes(candidate)
		if err != nil {
			return 0, fmt.Errorf("qcow2 overlay: measure excluded filesystem: %w", err)
		}
		if available > ^uint64(0)-fixedFree {
			return 0, errors.New("qcow2 overlay: excluded filesystem space overflows retained-free accounting")
		}
		fixedFree += available
	}
	if fixedFree >= requested {
		return 0, nil
	}
	return requested - fixedFree, nil
}

func copyRetainedAux(ctx context.Context, sourcePath, destination string, progress func(uint64) error) (retErr error) {
	before, err := os.Lstat(sourcePath)
	if err != nil {
		return err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Size() != auxBytes || before.Mode().Perm()&0o077 != 0 {
		return errors.New("retained AUX source is not a private 32 MiB regular file")
	}
	source, err := os.Open(sourcePath)
	if err != nil {
		return err
	}
	defer source.Close()
	opened, err := source.Stat()
	if err != nil || !os.SameFile(before, opened) || opened.Size() != auxBytes {
		return errors.New("retained AUX source changed while opening")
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
	if err := destinationFile.Truncate(auxBytes); err != nil {
		return err
	}
	sourceHash, targetHash := sha256.New(), sha256.New()
	reader := &contextReader{ctx: ctx, reader: io.TeeReader(io.LimitReader(source, auxBytes+1), sourceHash)}
	sparseWriter := &sparseAUXWriter{file: destinationFile, hasher: targetHash}
	var writer io.Writer = sparseWriter
	if progress != nil {
		writer = &auxAllocationProgressWriter{writer: writer, path: destination, progress: progress}
	}
	written, err := io.CopyBuffer(writer, reader, make([]byte, auxProgressBytes))
	if err != nil {
		return err
	}
	if err := sparseWriter.Flush(); err != nil {
		return err
	}
	if written != auxBytes || !bytes.Equal(sourceHash.Sum(nil), targetHash.Sum(nil)) {
		return errors.New("retained AUX copy did not preserve the full source bytes")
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

func preserveRetainedBootPolicy(ctx context.Context, currentPath, sourcePath string) (retErr error) {
	readAUX := func(path, label string) ([]byte, error) {
		before, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Size() != auxBytes || before.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%s AUX is not a private 32 MiB regular file", label)
		}
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		opened, err := file.Stat()
		if err != nil || !os.SameFile(before, opened) || opened.Size() != auxBytes {
			return nil, fmt.Errorf("%s AUX changed while opening", label)
		}
		data := make([]byte, auxBytes)
		if _, err := io.ReadFull(&contextReader{ctx: ctx, reader: file}, data); err != nil {
			return nil, fmt.Errorf("read %s AUX: %w", label, err)
		}
		return data, nil
	}

	current, err := readAUX(currentPath, "retained")
	if err != nil {
		return err
	}
	source, err := readAUX(sourcePath, "restore")
	if err != nil {
		return err
	}
	updated, changed, err := auxnormalize.PreserveBootPolicy(current, source)
	if err != nil {
		return fmt.Errorf("restore BootPolicy NVRAM from the matching image AUX: %w", err)
	}
	if !changed {
		return nil
	}
	if len(updated) != auxBytes {
		return errors.New("repaired AUX has an unexpected logical size")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	temporary, err := os.CreateTemp(filepath.Dir(currentPath), ".macemu-aux-bootpolicy-")
	if err != nil {
		return fmt.Errorf("create private BootPolicy AUX replacement: %w", err)
	}
	temporaryPath := temporary.Name()
	temporaryClosed := false
	defer func() {
		if !temporaryClosed {
			retErr = errors.Join(retErr, temporary.Close())
		}
		if retErr != nil {
			retErr = errors.Join(retErr, removePartial(temporaryPath))
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return fmt.Errorf("secure BootPolicy AUX replacement: %w", err)
	}
	if err := temporary.Truncate(auxBytes); err != nil {
		return fmt.Errorf("set BootPolicy AUX replacement size: %w", err)
	}
	writer := &sparseAUXWriter{file: temporary, hasher: sha256.New()}
	written, err := io.CopyBuffer(writer, &contextReader{ctx: ctx, reader: bytes.NewReader(updated)}, make([]byte, auxProgressBytes))
	if err != nil {
		return fmt.Errorf("write sparse BootPolicy AUX replacement: %w", err)
	}
	if written != auxBytes {
		return fmt.Errorf("write sparse BootPolicy AUX replacement: wrote %d bytes, want %d", written, auxBytes)
	}
	if err := writer.Flush(); err != nil {
		return fmt.Errorf("flush sparse BootPolicy AUX replacement: %w", err)
	}
	expectedDigest := sha256.Sum256(updated)
	if !bytes.Equal(writer.hasher.Sum(nil), expectedDigest[:]) {
		return errors.New("sparse BootPolicy AUX replacement digest mismatch")
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync BootPolicy AUX replacement: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close BootPolicy AUX replacement: %w", err)
	}
	temporaryClosed = true
	if err := os.Rename(temporaryPath, currentPath); err != nil {
		return fmt.Errorf("replace retained AUX with BootPolicy repair: %w", err)
	}
	if err := syncDirectory(filepath.Dir(currentPath)); err != nil {
		return err
	}
	return nil
}

func preserveRetainedBootPolicyFromImage(ctx context.Context, currentPath string, request Request, imageID string) error {
	if ctx == nil {
		return errors.New("nil context while restoring retained BootPolicy")
	}
	if request.ImageStoreDir == "" || imageID == "" {
		return nil
	}
	manifest, err := imagemanifest.LoadPrivate(request.ImageStoreDir, imageID)
	if err != nil {
		return fmt.Errorf("load matching image manifest: %w", err)
	}
	if manifest.Aux.NormalizerVersion == nil || *manifest.Aux.NormalizerVersion != auxnormalize.Version {
		return nil
	}
	imageDir := filepath.Join(request.ImageStoreDir, imageID)
	if _, err := imagemanifest.VerifyAuxAndRestoreConfig(ctx, imageDir, manifest); err != nil {
		return fmt.Errorf("verify matching immutable image AUX: %w", err)
	}
	return preserveRetainedBootPolicy(ctx, currentPath, filepath.Join(imageDir, filepath.FromSlash(manifest.Aux.Path)))
}

func openStripedBaseEndpoint(descriptorPath string) (*stripedBaseEndpoint, error) {
	store, err := stripenbd.OpenDescriptor(descriptorPath)
	if err != nil {
		return nil, err
	}
	socketDir, err := stripenbd.CreatePrivateSocketDir()
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	socketPath := filepath.Join(socketDir, "b.sock")
	server, err := stripenbd.StartReadOnly(socketPath, store)
	if err != nil {
		_ = store.Close()
		_ = os.Remove(socketDir)
		return nil, err
	}
	uri, err := stripenbd.UnixSocketURI(socketPath)
	endpoint := &stripedBaseEndpoint{store: store, server: server, socketDir: socketDir, uri: uri}
	if err != nil {
		_ = endpoint.close()
		return nil, err
	}
	return endpoint, nil
}

func openStripedOverlayEndpoint(descriptorPath string) (*stripedOverlayEndpoint, error) {
	descriptor, err := stripenbd.ReadDescriptor(descriptorPath)
	if err != nil {
		return nil, err
	}
	store, err := stripenbd.OpenDescriptor(descriptorPath)
	if err != nil {
		return nil, err
	}
	socketDir, err := stripenbd.CreatePrivateSocketDir()
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	socketPath := filepath.Join(socketDir, "o.sock")
	server, err := stripenbd.Start(socketPath, store)
	if err != nil {
		_ = store.Close()
		_ = os.Remove(socketDir)
		return nil, err
	}
	uri, err := stripenbd.UnixSocketURI(socketPath)
	endpoint := &stripedOverlayEndpoint{
		store: store, server: server, socketDir: socketDir, uri: uri, descriptor: descriptorPath,
	}
	seenShardDirs := make(map[string]struct{}, len(descriptor.Shards))
	for _, shard := range descriptor.Shards {
		endpoint.shardPaths = append(endpoint.shardPaths, shard.Path)
		directory := filepath.Dir(shard.Path)
		if _, exists := seenShardDirs[directory]; !exists {
			seenShardDirs[directory] = struct{}{}
			endpoint.shardDirs = append(endpoint.shardDirs, directory)
		}
	}
	if err != nil {
		_ = endpoint.close()
		return nil, err
	}
	return endpoint, nil
}

// RemoveAfterQEMUExit removes the run-owned overlay. The caller must invoke it
// only after QEMU has exited, so the QCOW2 metadata is no longer in use.
func (o Overlay) RemoveAfterQEMUExit() error {
	pathValid := o.Path == filepath.Join(o.runDir, "root-overlay.qcow2") && o.NBDURI == "" && o.stripedOverlay == nil
	nbdValid := o.Path == "" && o.NBDURI != "" && o.stripedOverlay != nil
	if o.runDir == "" || (!pathValid && !nbdValid) || o.AuxPath != filepath.Join(o.runDir, "aux.img.trimmed") {
		return errors.New("qcow2 overlay: invalid removal handle")
	}
	if err := requirePrivateDirectory(o.runDir); err != nil {
		return err
	}
	var retErr error
	paths := []string{o.AuxPath}
	if o.Path != "" {
		paths = append(paths, o.Path)
	}
	for _, path := range paths {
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
	retErr = errors.Join(retErr, o.stripedOverlay.close(), o.stripedOverlay.removeFiles(), o.stripedParent.close(), syncDirectory(o.runDir), o.stripedBackingBase.close(), o.stripedBase.close())
	return retErr
}

// RetainAfterQEMUExit syncs and closes the run-owned NBD endpoints while
// leaving the overlay, its striped shards, and writable AUX file in place for
// an explicit EACS finish-and-promote operation. The caller must first confirm
// that QEMU has exited.
func (o Overlay) RetainAfterQEMUExit() error {
	if o.runDir == "" || o.AuxPath != filepath.Join(o.runDir, "aux.img.trimmed") {
		return errors.New("qcow2 overlay: invalid EACS retention handle")
	}
	if o.forkedChild || o.stripedParent != nil {
		return errors.New("qcow2 overlay: a disposable EACS child cannot be retained without its live parent backing")
	}
	if err := requirePrivateDirectory(o.runDir); err != nil {
		return err
	}
	if (o.Path == "") == (o.stripedOverlay == nil) || (o.Path == "" && o.NBDURI == "") || (o.Path != "" && o.NBDURI != "") {
		return errors.New("qcow2 overlay: EACS retention requires exactly one writable root overlay")
	}
	var result error
	if err := syncPrivateRegular(o.AuxPath, auxBytes); err != nil {
		result = errors.Join(result, fmt.Errorf("sync retained AUX disk: %w", err))
	}
	if o.stripedOverlay != nil {
		if o.stripedOverlay.descriptor == "" && len(o.stripedOverlay.shardPaths) == 0 {
			if err := VerifyRetainedRun(o.runDir); err != nil {
				result = errors.Join(result, fmt.Errorf("verify retained striped root overlay: %w", err))
			}
		} else if o.stripedOverlay.descriptor != filepath.Join(o.runDir, "root-overlay.shards.json") || len(o.stripedOverlay.shardPaths) == 0 {
			result = errors.Join(result, errors.New("qcow2 overlay: striped EACS overlay metadata is incomplete"))
		} else {
			if err := syncPrivateRegular(o.stripedOverlay.descriptor, 0); err != nil {
				result = errors.Join(result, fmt.Errorf("sync retained overlay descriptor: %w", err))
			}
			for _, path := range o.stripedOverlay.shardPaths {
				if err := syncPrivateRegular(path, 0); err != nil {
					result = errors.Join(result, fmt.Errorf("sync retained overlay shard: %w", err))
				}
			}
		}
	} else if err := syncPrivateRegular(o.Path, 0); err != nil {
		result = errors.Join(result, fmt.Errorf("sync retained root overlay: %w", err))
	}
	result = errors.Join(result, o.stripedOverlay.close(), o.stripedBackingBase.close(), o.stripedBase.close(), syncDirectory(o.runDir))
	return result
}

// VerifyRetainedAfterQEMUExit confirms that an exited run still owns a private
// root/AUX pair. It is safe to use after RetainAfterQEMUExit reports an
// endpoint-close error: root and AUX sync are attempted before endpoints close.
func (o Overlay) VerifyRetainedAfterQEMUExit() error {
	if o.runDir == "" || o.AuxPath != filepath.Join(o.runDir, "aux.img.trimmed") {
		return errors.New("qcow2 overlay: invalid retained EACS verification handle")
	}
	if o.Path != "" {
		if o.Path != filepath.Join(o.runDir, "root-overlay.qcow2") || o.NBDURI != "" || o.stripedOverlay != nil {
			return errors.New("qcow2 overlay: retained single-file EACS path is inconsistent")
		}
	} else if o.stripedOverlay == nil || o.NBDURI == "" || o.stripedOverlay.descriptor != filepath.Join(o.runDir, "root-overlay.shards.json") {
		return errors.New("qcow2 overlay: retained striped EACS path is inconsistent")
	}
	return VerifyRetainedRun(o.runDir)
}

// VerifyRetainedRun reopens and syncs a previously retained EACS root/AUX pair.
// Recovery uses it after a supervisor exits between disk retention and journal
// finalization, so it never infers retention from the runtime flag alone.
func VerifyRetainedRun(runDir string) error {
	if !filepath.IsAbs(runDir) || filepath.Clean(runDir) != runDir {
		return errors.New("qcow2 overlay: EACS recovery directory must be an absolute clean path")
	}
	if err := requirePrivateDirectory(runDir); err != nil {
		return err
	}
	if err := syncPrivateRegular(filepath.Join(runDir, "aux.img.trimmed"), auxBytes); err != nil {
		return fmt.Errorf("qcow2 overlay: verify retained EACS AUX: %w", err)
	}
	descriptorPath := filepath.Join(runDir, "root-overlay.shards.json")
	if _, err := os.Lstat(descriptorPath); err == nil {
		descriptor, err := stripenbd.ReadDescriptor(descriptorPath)
		if err != nil {
			return fmt.Errorf("qcow2 overlay: verify retained EACS descriptor: %w", err)
		}
		store, err := stripenbd.OpenDescriptor(descriptorPath)
		if err != nil {
			return fmt.Errorf("qcow2 overlay: reopen retained EACS shards: %w", err)
		}
		closeErr := store.Close()
		if closeErr != nil {
			return fmt.Errorf("qcow2 overlay: close retained EACS shards: %w", closeErr)
		}
		for _, shard := range descriptor.Shards {
			if err := syncPrivateRegular(shard.Path, int64(shard.SizeBytes)); err != nil {
				return fmt.Errorf("qcow2 overlay: sync retained EACS shard: %w", err)
			}
		}
		if err := syncPrivateRegular(descriptorPath, 0); err != nil {
			return fmt.Errorf("qcow2 overlay: sync retained EACS descriptor: %w", err)
		}
		return syncDirectory(runDir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("qcow2 overlay: inspect retained EACS descriptor: %w", err)
	}
	rootPath := filepath.Join(runDir, "root-overlay.qcow2")
	if err := syncPrivateRegular(rootPath, 0); err != nil {
		return fmt.Errorf("qcow2 overlay: verify retained EACS root: %w", err)
	}
	return syncDirectory(runDir)
}

func syncPrivateRegular(path string, wantSize int64) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 ||
		(wantSize > 0 && info.Size() != wantSize) {
		return errors.New("expected a private regular file with the recorded size")
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) || (wantSize > 0 && opened.Size() != wantSize) {
		return errors.New("file changed while opening")
	}
	return file.Sync()
}

// WritableAllocatedBytes reports the aggregate physical allocation of the
// run-private root overlay across all of its backing filesystems.
func (o Overlay) WritableAllocatedBytes() (uint64, error) {
	if o.stripedOverlay == nil {
		if o.Path == "" {
			return 0, errors.New("qcow2 overlay: no writable root disk")
		}
		return storage.AllocatedBytes(o.Path)
	}
	var total uint64
	for _, path := range o.stripedOverlay.shardPaths {
		allocated, err := storage.AllocatedBytes(path)
		if err != nil {
			return 0, err
		}
		if allocated > ^uint64(0)-total {
			return 0, errors.New("qcow2 overlay: aggregate writable allocation overflowed")
		}
		total += allocated
	}
	return total, nil
}

// OwnedPaths returns every run-owned path that RemoveAfterQEMUExit removes.
// It is used by the supervisor to confirm cleanup across multiple filesystems.
func (o Overlay) OwnedPaths() []string {
	var paths []string
	if o.Path != "" {
		paths = append(paths, o.Path)
	}
	if o.AuxPath != "" {
		paths = append(paths, o.AuxPath)
	}
	if endpoint := o.stripedOverlay; endpoint != nil {
		paths = append(paths, endpoint.descriptor)
		paths = append(paths, endpoint.shardPaths...)
		paths = append(paths, endpoint.shardDirs...)
		if endpoint.socketDir != "" {
			paths = append(paths, endpoint.socketDir)
		}
	}
	return paths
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
	if err := destinationFile.Truncate(expectedBytes); err != nil {
		return err
	}
	hasher := sha256.New()
	reader := &contextReader{ctx: ctx, reader: io.LimitReader(source, expectedBytes+1)}
	sparseWriter := &sparseAUXWriter{file: destinationFile, hasher: hasher}
	var destinationWriter io.Writer = sparseWriter
	if progress != nil {
		destinationWriter = &auxAllocationProgressWriter{
			writer: destinationWriter, path: destination, progress: progress,
		}
	}
	written, err := io.CopyBuffer(destinationWriter, reader, make([]byte, auxProgressBytes))
	if err != nil {
		return err
	}
	if err := sparseWriter.Flush(); err != nil {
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

// sparseAUXWriter hashes every logical byte while leaving long zero runs as
// holes in the destination. The caller sets the full logical file length first.
type sparseAUXWriter struct {
	file         *os.File
	hasher       hash.Hash
	offset       int64
	pending      [4096]byte
	pendingBytes int
}

func (writer *sparseAUXWriter) Write(data []byte) (int, error) {
	_, _ = writer.hasher.Write(data)
	consumed := 0
	for consumed < len(data) {
		count := len(writer.pending) - writer.pendingBytes
		if count > len(data)-consumed {
			count = len(data) - consumed
		}
		copy(writer.pending[writer.pendingBytes:writer.pendingBytes+count], data[consumed:consumed+count])
		writer.pendingBytes += count
		consumed += count
		if writer.pendingBytes == len(writer.pending) {
			if err := writer.flushPending(); err != nil {
				return consumed, err
			}
		}
	}
	return len(data), nil
}

func (writer *sparseAUXWriter) Flush() error {
	if writer.pendingBytes == 0 {
		return nil
	}
	return writer.flushPending()
}

func (writer *sparseAUXWriter) flushPending() error {
	page := writer.pending[:writer.pendingBytes]
	nonzero := false
	for _, value := range page {
		if value != 0 {
			nonzero = true
			break
		}
	}
	if nonzero {
		written, err := writer.file.WriteAt(page, writer.offset)
		if err != nil {
			return err
		}
		if written != len(page) {
			return io.ErrShortWrite
		}
	}
	writer.offset += int64(len(page))
	clear(page)
	writer.pendingBytes = 0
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
