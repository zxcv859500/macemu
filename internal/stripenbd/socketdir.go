package stripenbd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// CreatePrivateSocketDir creates a short, private directory for NBD sockets.
// Unix-domain socket paths have a small platform limit and run directories may
// be much longer than that limit.
func CreatePrivateSocketDir() (string, error) {
	var failures []error
	for _, parent := range []string{"/dev/shm", "/tmp"} {
		info, err := os.Lstat(parent)
		if err != nil {
			failures = append(failures, fmt.Errorf("inspect %s: %w", parent, err))
			continue
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			failures = append(failures, fmt.Errorf("%s is not a non-symlink directory", parent))
			continue
		}
		directory, err := os.MkdirTemp(parent, ".mnbd-")
		if err != nil {
			failures = append(failures, fmt.Errorf("create under %s: %w", parent, err))
			continue
		}
		if err := os.Chmod(directory, 0o700); err != nil {
			_ = os.Remove(directory)
			failures = append(failures, fmt.Errorf("secure %s: %w", directory, err))
			continue
		}
		if len(filepath.Join(directory, "b.sock")) >= 100 {
			_ = os.Remove(directory)
			failures = append(failures, fmt.Errorf("socket directory under %s is too long", parent))
			continue
		}
		return directory, nil
	}
	return "", errors.Join(append([]error{errors.New("striped NBD: cannot create a short private socket directory")}, failures...)...)
}
