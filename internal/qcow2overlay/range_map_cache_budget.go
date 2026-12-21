package qcow2overlay

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/storage"
)

// RangeBackedSourcePageCacheEstimate describes the existing physical cache
// footprint and the additional physical growth reserved through the selected
// cache limit.
type RangeBackedSourcePageCacheEstimate struct {
	CurrentAllocatedBytes uint64
	GrowthBoundBytes      uint64
}

// RangeBackedSourcePageCacheGrowthBound estimates the additional physical
// space a selected range map may consume before its persistent source cache is
// full. Existing cache pages are credited against the bounded final footprint;
// one serialized temp-page write and filesystem metadata are included.
func RangeBackedSourcePageCacheGrowthBound(imageStoreDir, imageID, manifestPath string, maxBytes uint64) (RangeBackedSourcePageCacheEstimate, error) {
	var estimate RangeBackedSourcePageCacheEstimate
	if !filepath.IsAbs(imageStoreDir) || filepath.Clean(imageStoreDir) != imageStoreDir || !validIdentifier(imageID) ||
		!filepath.IsAbs(manifestPath) || filepath.Clean(manifestPath) != manifestPath {
		return estimate, errors.New("qcow2 overlay: invalid source page-cache budget identity")
	}
	if maxBytes == 0 {
		maxBytes = rangebacked.DefaultPersistentSourcePageCacheBytes
	}
	if maxBytes > rangebacked.MaxPersistentSourcePageCacheBytes {
		return estimate, errors.New("qcow2 overlay: source page-cache limit exceeds the supported maximum")
	}
	manifest, err := rangebacked.InspectManifest(manifestPath, rangebacked.Options{CacheBytes: 64 << 20})
	if err != nil {
		return estimate, fmt.Errorf("qcow2 overlay: inspect range map for cache budget: %w", err)
	}
	if len(manifest.Sources) == 0 {
		return estimate, nil
	}
	minPageBytes := uint64(math.MaxUint64)
	var maxPageBytes uint64
	for _, source := range manifest.Sources {
		pageBytes := uint64(1 << 20)
		if source.Deflate != nil && source.Deflate.RangePageBytes != 0 {
			pageBytes = source.Deflate.RangePageBytes
		}
		if source.Stored != nil && source.Stored.RangePageBytes != 0 {
			pageBytes = source.Stored.RangePageBytes
		}
		if pageBytes < minPageBytes {
			minPageBytes = pageBytes
		}
		if pageBytes > maxPageBytes {
			maxPageBytes = pageBytes
		}
	}
	allocationUnit, err := storage.AllocationUnitBytes(imageStoreDir)
	if err != nil {
		return estimate, fmt.Errorf("qcow2 overlay: measure source page-cache allocation unit: %w", err)
	}
	currentAllocated, err := RangeBackedSourcePageCacheAllocatedBytes(imageStoreDir)
	if err != nil {
		return estimate, err
	}
	peak, err := rangebacked.PersistentSourcePageCachePhysicalPeakBound(
		maxBytes, minPageBytes, maxPageBytes, uint64(len(manifest.Sources)), allocationUnit,
	)
	if err != nil {
		return estimate, fmt.Errorf("qcow2 overlay: calculate source page-cache physical bound: %w", err)
	}
	estimate.CurrentAllocatedBytes = currentAllocated
	if currentAllocated >= peak {
		return estimate, nil
	}
	estimate.GrowthBoundBytes = peak - currentAllocated
	return estimate, nil
}

// RangeBackedSourcePageCacheAllocatedBytes measures regular cache-page files
// in the shared private image-store cache directory.
func RangeBackedSourcePageCacheAllocatedBytes(imageStoreDir string) (uint64, error) {
	if !filepath.IsAbs(imageStoreDir) || filepath.Clean(imageStoreDir) != imageStoreDir {
		return 0, errors.New("qcow2 overlay: image-store path for source cache measurement must be absolute and clean")
	}
	cacheDir := filepath.Join(imageStoreDir, ".macemu-source-pages")
	entries, err := os.ReadDir(cacheDir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("qcow2 overlay: inspect source page-cache directory: %w", err)
	}
	directoryInfo, err := os.Lstat(cacheDir)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 || directoryInfo.Mode().Perm()&0o077 != 0 {
		return 0, errors.New("qcow2 overlay: source page-cache directory must be private and not a symlink")
	}
	var currentAllocated uint64
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".mcrange") || !validSourceCacheFilename(name) {
			continue
		}
		allocated, err := allocatedRangeBackedSourcePageCacheFile(filepath.Join(cacheDir, name))
		if err != nil {
			return 0, fmt.Errorf("qcow2 overlay: measure cached source page allocation: %w", err)
		}
		if allocated > math.MaxUint64-currentAllocated {
			return 0, errors.New("qcow2 overlay: cached source page allocation overflow")
		}
		currentAllocated += allocated
	}
	return currentAllocated, nil
}

// A page can disappear after ReadDir when an active range reader evicts an LRU
// entry. Treat that snapshot race as zero allocation; the next monitor tick
// observes any replacement page written into the cache.
func allocatedRangeBackedSourcePageCacheFile(path string) (uint64, error) {
	allocated, err := storage.AllocatedBytes(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	return allocated, err
}

func validSourceCacheFilename(name string) bool {
	const suffix = ".mcrange"
	if len(name) != hex.EncodedLen(32)+len(suffix) || !strings.HasSuffix(name, suffix) {
		return false
	}
	key := strings.TrimSuffix(name, suffix)
	decoded, err := hex.DecodeString(key)
	return err == nil && len(decoded) == 32 && key == strings.ToLower(key)
}
