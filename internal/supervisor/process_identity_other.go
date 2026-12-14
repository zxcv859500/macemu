//go:build !linux && !darwin

package supervisor

import (
	"errors"
	"os/exec"
	"syscall"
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

func qemuProcessSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

func startQEMUProcess(cmd *exec.Cmd) (func(), error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return func() {}, nil
}

// Process identity recovery currently depends on Linux /proc semantics.
func persistQEMUProcessIdentity(string, *exec.Cmd, string) (bool, error) {
	return false, nil
}

func inspectQEMUProcessIdentity(string, string) (qemuProcessIdentity, qemuProcessIdentityStatus, error) {
	return qemuProcessIdentity{}, qemuProcessUnsupported, errors.New("supervisor: QEMU process identity inspection requires Linux /proc")
}

func recordedQEMUProcessIdentityQMPPath(string) (string, error) {
	return "", errors.New("supervisor: QEMU process identity inspection requires Linux /proc")
}
