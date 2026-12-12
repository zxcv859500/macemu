//go:build linux || darwin

package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ValidateSameFilesystem allows a storage monitor to watch any directory on
// the destination's filesystem while rejecting symlinks and mount boundaries.
func ValidateSameFilesystem(watched, destination string) error {
	if !filepath.IsAbs(watched) || !filepath.IsAbs(destination) || filepath.Clean(watched) != watched || filepath.Clean(destination) != destination {
		return errors.New("storage: watched path and destination must be clean absolute paths")
	}
	watchedInfo, err := os.Lstat(watched)
	if err != nil {
		return fmt.Errorf("storage: inspect watched path: %w", err)
	}
	destinationInfo, err := os.Lstat(destination)
	if err != nil {
		return fmt.Errorf("storage: inspect destination: %w", err)
	}
	if watchedInfo.Mode()&os.ModeSymlink != 0 || !watchedInfo.IsDir() || destinationInfo.Mode()&os.ModeSymlink != 0 || !destinationInfo.IsDir() {
		return errors.New("storage: watched path and destination must be real directories")
	}
	watchedStat, ok := watchedInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("storage: cannot identify watched filesystem")
	}
	destinationStat, ok := destinationInfo.Sys().(*syscall.Stat_t)
	if !ok || watchedStat.Dev != destinationStat.Dev {
		return errors.New("storage: destination is not on the watched filesystem")
	}
	return nil
}
