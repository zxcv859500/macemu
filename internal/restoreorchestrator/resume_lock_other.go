//go:build !linux && !darwin

package restoreorchestrator

import "errors"

func lockResumeDescriptor(string) (func(), error) {
	return nil, errors.New("restore resume requires Unix file locking")
}
