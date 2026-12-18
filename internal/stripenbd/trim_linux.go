//go:build linux

package stripenbd

import (
	"os"
	"syscall"
)

const (
	fallocateKeepSize  = 0x01
	fallocatePunchHole = 0x02
)

func trimShardRange(file *os.File, offset, length int64) (bool, error) {
	if length == 0 {
		return false, nil
	}
	for {
		_, _, errno := syscall.Syscall6(
			syscall.SYS_FALLOCATE,
			file.Fd(),
			uintptr(fallocatePunchHole|fallocateKeepSize),
			uintptr(offset),
			uintptr(length),
			0,
			0,
		)
		if errno == 0 {
			return true, nil
		}
		if errno == syscall.EINTR {
			continue
		}
		if errno == syscall.EINVAL || errno == syscall.ENOSYS || errno == syscall.EOPNOTSUPP {
			return false, zeroShardRange(file, offset, length)
		}
		return false, errno
	}
}
