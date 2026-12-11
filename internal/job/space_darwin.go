//go:build darwin

package job

import (
	"fmt"
	"syscall"
)

func filesystemSpace(path string) (filesystemCapacity, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return filesystemCapacity{}, err
	}
	blockSize := uint64(stat.Bsize)
	if blockSize == 0 {
		return filesystemCapacity{}, fmt.Errorf("invalid filesystem block size %d", stat.Bsize)
	}
	available, ok := checkedMultiply(stat.Bavail, blockSize)
	if !ok {
		return filesystemCapacity{}, fmt.Errorf("available filesystem byte count overflowed")
	}
	return filesystemCapacity{availableBytes: available, blockSizeBytes: blockSize}, nil
}
