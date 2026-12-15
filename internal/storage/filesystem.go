package storage

import "fmt"

type filesystemCapacity struct {
	availableBytes uint64
	blockSizeBytes uint64
}

// AvailableBytes reports the currently available bytes on the filesystem containing path.
func AvailableBytes(path string) (uint64, error) {
	if path == "" {
		return 0, fmt.Errorf("%w: filesystem path is required", ErrResourceEstimateRequired)
	}
	capacity, err := filesystemSpace(path)
	if err != nil {
		return 0, fmt.Errorf("%w: inspect filesystem at %q: %v", ErrResourceEstimateRequired, path, err)
	}
	return capacity.availableBytes, nil
}

// AllocationUnitBytes reports the filesystem's allocation block size for path.
// Callers that bound per-file allocated-byte accounting can reserve one unit
// for each sparse file whose host allocation may round beyond its logical size.
func AllocationUnitBytes(path string) (uint64, error) {
	if path == "" {
		return 0, fmt.Errorf("%w: filesystem path is required", ErrResourceEstimateRequired)
	}
	capacity, err := filesystemSpace(path)
	if err != nil {
		return 0, fmt.Errorf("%w: inspect filesystem at %q: %v", ErrResourceEstimateRequired, path, err)
	}
	if capacity.blockSizeBytes == 0 {
		return 0, fmt.Errorf("%w: filesystem allocation unit at %q is unavailable", ErrResourceEstimateRequired, path)
	}
	return capacity.blockSizeBytes, nil
}
