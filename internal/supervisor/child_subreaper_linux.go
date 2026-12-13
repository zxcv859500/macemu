//go:build linux

package supervisor

import (
	"fmt"
	"syscall"
)

const prSetChildSubreaper = 36

// EnableChildSubreaper marks the calling Linux process as a child subreaper.
// It is process-wide and should only be enabled by the dedicated supervisor.
func EnableChildSubreaper() error {
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("supervisor: enable Linux child subreaper: %w", errno)
	}
	return nil
}
