package imagesnapshot

import (
	"errors"
	"fmt"
	"math"
	"os"

	"github.com/zxcv859500/macemu/internal/storage"
)

const (
	baseImageCopyAllocationSlack           = uint64(1024) // Two regular-file allocation units of 512 bytes.
	baseImageMinimumRetainedFreeSpaceBytes = uint64(1) << 30
)

func newBaseImageStorageMonitor(directory string, rootBytes, auxBytes int64) (*storage.Monitor, storage.Estimate, uint64, uint64, error) {
	if directory == "" || rootBytes <= 0 || auxBytes <= 0 || uint64(rootBytes) > math.MaxUint64-uint64(auxBytes) {
		return nil, storage.Estimate{}, 0, 0, errors.New("invalid base-image copy size")
	}
	root, aux := uint64(rootBytes), uint64(auxBytes)
	copyBytes := root + aux
	if copyBytes > math.MaxUint64-baseImageCopyAllocationSlack {
		return nil, storage.Estimate{}, 0, 0, errors.New("base-image copy size overflows storage budget")
	}
	known := func(bytes uint64) storage.Bound { return storage.Bound{Bytes: bytes, Known: true} }
	monitor, estimate, err := storage.NewMonitor(directory, storage.Inputs{
		BaseImageDataBytes:          known(copyBytes + baseImageCopyAllocationSlack),
		SourcePageCacheGrowthBytes:  known(0),
		DownloadExtractionPeakBytes: known(0),
		BuildToolchainBytes:         known(0),
		RunRootAuxCopyBytes:         known(0),
		RunWritableGrowthBytes:      known(0),
		JobSourceArchiveBytes:       known(0),
		JobSourceExtractedBytes:     known(0),
		JobArtifactBytes:            known(0),
		RetainedFreeSpaceBytes:      known(baseImageMinimumRetainedFreeSpaceBytes),
	})
	if err != nil {
		return nil, storage.Estimate{}, 0, 0, err
	}
	return monitor, estimate, root, aux, nil
}

func newRangeBackedSnapshotStorageMonitor(directory string, overlayBytes uint64, auxBytes int64) (*storage.Monitor, storage.Estimate, uint64, uint64, error) {
	const mapManifestUpperBound = uint64(128 << 20)
	if directory == "" || auxBytes <= 0 || overlayBytes > math.MaxUint64-uint64(auxBytes) ||
		overlayBytes+uint64(auxBytes) > math.MaxUint64-mapManifestUpperBound-baseImageCopyAllocationSlack {
		return nil, storage.Estimate{}, 0, 0, errors.New("invalid range-backed snapshot output size")
	}
	aux := uint64(auxBytes)
	dataBytes := overlayBytes + aux + mapManifestUpperBound + baseImageCopyAllocationSlack
	known := func(bytes uint64) storage.Bound { return storage.Bound{Bytes: bytes, Known: true} }
	monitor, estimate, err := storage.NewMonitor(directory, storage.Inputs{
		BaseImageDataBytes:          known(dataBytes),
		SourcePageCacheGrowthBytes:  known(0),
		DownloadExtractionPeakBytes: known(0),
		BuildToolchainBytes:         known(0),
		RunRootAuxCopyBytes:         known(0),
		RunWritableGrowthBytes:      known(0),
		JobSourceArchiveBytes:       known(0),
		JobSourceExtractedBytes:     known(0),
		JobArtifactBytes:            known(0),
		RetainedFreeSpaceBytes:      known(baseImageMinimumRetainedFreeSpaceBytes),
	})
	if err != nil {
		return nil, estimate, 0, 0, err
	}
	return monitor, estimate, overlayBytes, aux, nil
}

func measureBaseImageAllocation(rootPath, auxPath string) (uint64, error) {
	var total uint64
	for _, path := range []string{rootPath, auxPath} {
		if path == "" {
			continue
		}
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return 0, fmt.Errorf("inspect copied disk allocation: %w", err)
		}
		allocated, err := storage.AllocatedBytes(path)
		if err != nil {
			return 0, fmt.Errorf("measure copied disk allocation: %w", err)
		}
		if math.MaxUint64-total < allocated {
			return 0, errors.New("copied disk allocation overflows")
		}
		total += allocated
	}
	return total, nil
}
