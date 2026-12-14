//go:build linux || darwin

package restoreorchestrator

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func lockResumeDescriptor(descriptorPath string) (func(), error) {
	lockPath := descriptorPath + ".restore.lock"
	fd, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", lockPath, err)
	}
	file := os.NewFile(uintptr(fd), lockPath)
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		_ = file.Close()
		if err != nil {
			return nil, fmt.Errorf("inspect %s: %w", lockPath, err)
		}
		return nil, errors.New("resume lock must be a private regular file")
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("another restore is using this descriptor: %w", err)
	}
	return func() {
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		_ = file.Close()
	}, nil
}
