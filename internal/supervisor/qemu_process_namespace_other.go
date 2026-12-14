//go:build !linux

package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"syscall"
)

// DefaultQEMUProcessContainment leaves Darwin and other hosts on their native
// process-management path.
func DefaultQEMUProcessContainment(ctx context.Context) (string, error) {
	if ctx == nil {
		return "", errors.New("supervisor: nil process-containment probe context")
	}
	return "", nil
}

func qemuCommand(program string, args []string, containment string) (*exec.Cmd, error) {
	if containment != "" {
		return nil, fmt.Errorf("process containment mode %q is unsupported on this platform", containment)
	}
	return exec.Command(program, args...), nil
}

func qemuProcessSysProcAttrForContainment(containment string) *syscall.SysProcAttr {
	return qemuProcessSysProcAttr()
}

func validateQEMUProcessContainment(containment string) error {
	if containment != "" {
		return fmt.Errorf("supervisor config: unsupported process containment mode %q on this platform", containment)
	}
	return nil
}

func checkQEMUProcessContainment(ctx context.Context, containment string) error {
	if ctx == nil {
		return fmt.Errorf("supervisor: nil process-containment context")
	}
	return validateQEMUProcessContainment(containment)
}
