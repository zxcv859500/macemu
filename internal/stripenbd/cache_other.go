//go:build !linux

package stripenbd

import "os"

func discardShardReadCache(*os.File, uint64) error { return nil }
