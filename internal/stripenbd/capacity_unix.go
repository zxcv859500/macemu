//go:build linux || darwin

package stripenbd

import (
	"fmt"
	"os"
	"syscall"
)

func availableBytes(path string) (uint64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, err
	}
	if stat.Bsize <= 0 {
		return 0, fmt.Errorf("invalid filesystem block size %d", stat.Bsize)
	}
	blocks := uint64(stat.Bavail)
	blockSize := uint64(stat.Bsize)
	if blocks != 0 && blockSize > ^uint64(0)/blocks {
		return 0, fmt.Errorf("free-space value overflows uint64")
	}
	return blocks * blockSize, nil
}

func filesystemDevice(path string) (uint64, error) {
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
