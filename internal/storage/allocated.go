package storage

import (
	"fmt"
	"os"
)

// AllocatedBytes reports physical blocks allocated to a regular file. It does not return logical
// size because sparse images can be much larger than their current filesystem footprint.
func AllocatedBytes(path string) (uint64, error) {
	if path == "" {
		return 0, fmt.Errorf("%w: file path is required", ErrResourceEstimateRequired)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return 0, fmt.Errorf("%w: inspect allocated file %q: %v", ErrResourceEstimateRequired, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0, fmt.Errorf("%w: allocated path %q must be a regular non-symlink file", ErrResourceEstimateRequired, path)
	}
	allocated, err := allocatedFileBytes(info)
	if err != nil {
		return 0, fmt.Errorf("%w: measure allocated file %q: %v", ErrResourceEstimateRequired, path, err)
	}
	return allocated, nil
}
