//go:build darwin

package restoreorchestrator

import (
	"errors"
	"syscall"
)

func restoreGroupAlive(group int) bool {
	err := syscall.Kill(-group, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
