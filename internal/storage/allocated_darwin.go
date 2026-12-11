//go:build darwin

package storage

import (
	"fmt"
	"math"
	"os"
	"syscall"
)

func allocatedFileBytes(info os.FileInfo) (uint64, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Blocks < 0 || uint64(stat.Blocks) > math.MaxUint64/512 {
		return 0, fmt.Errorf("invalid allocated-block metadata")
	}
	return uint64(stat.Blocks) * 512, nil
}
