//go:build !linux

package supervisor

import (
	"errors"
	"os/exec"
)

type qemuProcessIdentity struct {
	Version         int    `json:"version"`
	PID             int    `json:"pid"`
	ProcessGroup    int    `json:"process_group"`
	StartTimeTicks  uint64 `json:"start_time_ticks"`
	BootID          string `json:"boot_id"`
	Executable      string `json:"executable"`
	ArgumentsSHA256 string `json:"arguments_sha256"`
	QMPPath         string `json:"qmp_path"`
}

type qemuProcessIdentityStatus string

const (
	qemuProcessActive      qemuProcessIdentityStatus = "active"
	qemuProcessGone        qemuProcessIdentityStatus = "gone"
	qemuProcessMismatch    qemuProcessIdentityStatus = "identity_mismatch"
	qemuProcessUnsupported qemuProcessIdentityStatus = "unsupported"
)

// Process identity recovery currently depends on Linux /proc semantics.
func persistQEMUProcessIdentity(string, *exec.Cmd, string) (bool, error) {
	return false, nil
}

func inspectQEMUProcessIdentity(string, string) (qemuProcessIdentity, qemuProcessIdentityStatus, error) {
	return qemuProcessIdentity{}, qemuProcessUnsupported, errors.New("supervisor: QEMU process identity inspection requires Linux /proc")
}
