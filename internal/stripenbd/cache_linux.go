//go:build linux

package stripenbd

import (
	"os"
	"syscall"
)

func discardShardReadCache(file *os.File, size uint64) error {
	_, _, errno := syscall.Syscall6(syscall.SYS_FADVISE64, file.Fd(), 0, uintptr(size), 4, 0, 0)
	if errno == syscall.EINVAL || errno == syscall.ENOSYS || errno == syscall.EOPNOTSUPP {
		return nil
	}
	if errno != 0 {
		return errno
	}
	return nil
}
