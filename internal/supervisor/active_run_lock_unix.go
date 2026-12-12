//go:build linux || darwin

package supervisor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

var errVMAlreadyActive = errors.New("supervisor: a VM is already active in this run root")

func acquireActiveRunLock(runDir string) (*activeRunLock, error) {
	if !filepath.IsAbs(runDir) {
		return nil, errors.New("supervisor: run directory for active lock must be absolute")
	}
	return acquireActiveRunRootLock(filepath.Dir(runDir))
}

func acquireActiveRunRootLock(root string) (*activeRunLock, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, errors.New("supervisor: run root for active lock must be absolute and clean")
	}
	if err := requirePrivateDirectory(root); err != nil {
		return nil, fmt.Errorf("supervisor: active run root: %w", err)
	}
	path := filepath.Join(root, "active.lock")
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("supervisor: active lock must be a private regular file: %s", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("supervisor: inspect active lock: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("supervisor: open active lock: %w", err)
	}
	opened, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("supervisor: stat active lock: %w", err)
	}
	if !opened.Mode().IsRegular() || opened.Mode().Perm()&0o077 != 0 {
		_ = file.Close()
		return nil, fmt.Errorf("supervisor: active lock must be a private regular file: %s", path)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, errVMAlreadyActive
		}
		return nil, fmt.Errorf("supervisor: lock active run root: %w", err)
	}
	return &activeRunLock{file: file}, nil
}

func (lock *activeRunLock) Close() error {
	if lock == nil || lock.file == nil {
		return nil
	}
	file := lock.file
	lock.file = nil
	unlockErr := syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
	closeErr := file.Close()
	return errors.Join(unlockErr, closeErr)
}
