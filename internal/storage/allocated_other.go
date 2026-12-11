//go:build !linux && !darwin

package storage

import (
	"errors"
	"os"
)

func allocatedFileBytes(os.FileInfo) (uint64, error) {
	return 0, errors.New("allocated file size is unsupported on this platform")
}
