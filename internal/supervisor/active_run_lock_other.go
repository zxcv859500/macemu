//go:build !linux && !darwin

package supervisor

import (
	"errors"
)

var errVMAlreadyActive = errors.New("supervisor: a VM is already active in this run root")

func acquireActiveRunLock(string) (*activeRunLock, error) {
	return nil, errors.New("supervisor: single-VM lock is unsupported on this operating system")
}

func acquireActiveRunRootLock(string) (*activeRunLock, error) {
	return nil, errors.New("supervisor: run-root lock is unsupported on this operating system")
}

func (*activeRunLock) Close() error { return nil }
