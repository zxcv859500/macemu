//go:build !linux

package stripenbd

import "os"

func trimShardRange(file *os.File, offset, length int64) (bool, error) {
	return false, zeroShardRange(file, offset, length)
}
