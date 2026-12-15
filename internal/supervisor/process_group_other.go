//go:build !linux

package supervisor

import (
	"errors"
	"syscall"
)

func processGroupExited(processGroup int) bool {
	if processGroup <= 0 {
		return false
	}
	return errors.Is(syscall.Kill(-processGroup, 0), syscall.ESRCH)
}
