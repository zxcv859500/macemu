//go:build !linux && !darwin

package storage

import "errors"

func filesystemSpace(string) (filesystemCapacity, error) {
	return filesystemCapacity{}, errors.New("filesystem capacity is unsupported on this platform")
}
