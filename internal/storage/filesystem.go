package storage

import "fmt"

type filesystemCapacity struct {
	availableBytes uint64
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
