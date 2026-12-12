//go:build !linux && !darwin

package storage

import "errors"

func ValidateSameFilesystem(string, string) error {
	return errors.New("storage: filesystem identity is unsupported on this platform")
}
