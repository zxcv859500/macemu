//go:build !linux && !darwin

package storage

import "errors"

func filesystemSpace(string) (filesystemCapacity, error) {
	return filesystemCapacity{}, errors.New("filesystem capacity is unsupported on this platform")
}

func filesystemIdentity(string) (uint64, error) {
	return 0, errors.New("filesystem identity is unsupported on this platform")
}
