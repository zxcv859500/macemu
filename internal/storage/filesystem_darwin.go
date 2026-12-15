//go:build darwin

package storage

import (
	"fmt"
	"os"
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
	return filesystemCapacity{availableBytes: blocks * blockSize, blockSizeBytes: blockSize}, nil
}

func filesystemIdentity(path string) (uint64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("filesystem device identity is unavailable")
	}
	return uint64(stat.Dev), nil
}
