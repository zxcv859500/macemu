//go:build darwin

package storage

import (
	"fmt"
	"syscall"
)

func filesystemSpace(path string) (filesystemCapacity, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return filesystemCapacity{}, err
	}
	if stat.Bsize <= 0 || stat.Bavail < 0 {
		return filesystemCapacity{}, fmt.Errorf("invalid filesystem capacity values")
	}
	blockSize := uint64(stat.Bsize)
	blocks := uint64(stat.Bavail)
	if blocks != 0 && blockSize > ^uint64(0)/blocks {
		return filesystemCapacity{}, fmt.Errorf("available filesystem byte count overflowed")
	}
	return filesystemCapacity{availableBytes: blocks * blockSize}, nil
}
