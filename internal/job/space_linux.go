//go:build linux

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
	if stat.Bsize <= 0 {
		return filesystemCapacity{}, fmt.Errorf("invalid filesystem block size %d", stat.Bsize)
	}
	available, ok := checkedMultiply(stat.Bavail, uint64(stat.Bsize))
	if !ok {
		return filesystemCapacity{}, fmt.Errorf("available filesystem byte count overflowed")
	}
	return filesystemCapacity{availableBytes: available, blockSizeBytes: uint64(stat.Bsize)}, nil
}
