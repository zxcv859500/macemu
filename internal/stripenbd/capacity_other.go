//go:build !linux && !darwin

package stripenbd

import "fmt"

func availableBytes(string) (uint64, error) {
	return 0, fmt.Errorf("filesystem capacity planning is unsupported on this platform")
}
func filesystemDevice(string) (uint64, error) {
	return 0, fmt.Errorf("filesystem identity is unsupported on this platform")
}
