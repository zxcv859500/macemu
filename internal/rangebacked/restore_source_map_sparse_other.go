//go:build !linux

package rangebacked

import "os"

func sparseDataRanges(_ *os.File, _, _ uint64) ([]sparseDataRange, bool, error) {
	return nil, false, nil
}
