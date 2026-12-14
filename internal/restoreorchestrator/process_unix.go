//go:build linux || darwin

package restoreorchestrator

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

func runRestoreProcess(ctx context.Context, program string, args []string, stdout, stderr *os.File) error {
	command := exec.CommandContext(ctx, program, args...)
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Stdout, command.Stderr = stdout, stderr
	command.Cancel = func() error {
		if command.Process == nil {
			return os.ErrProcessDone
		}
		// Let the Rust restore handler stop and reap its QEMU child before the
		// group-level fallback runs. Signalling the whole group here can orphan
		// a child at the same instant as its parent.
		err := syscall.Kill(command.Process.Pid, syscall.SIGINT)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	command.WaitDelay = 10 * time.Second
	if err := command.Run(); err != nil {
		group := 0
		if command.Process != nil {
			group = command.Process.Pid
		}
		return errors.Join(err, terminateRestoreGroup(group))
	}
	if command.Process == nil {
		return nil
	}
	return terminateRestoreGroup(command.Process.Pid)
}

func terminateRestoreGroup(group int) error {
	if group <= 0 {
		return nil
	}
	if !restoreGroupAlive(group) {
		return nil
	}
	_ = syscall.Kill(-group, syscall.SIGTERM)
	if waitRestoreGroup(group, 2*time.Second) {
		return nil
	}
	_ = syscall.Kill(-group, syscall.SIGKILL)
	if waitRestoreGroup(group, 2*time.Second) {
		return nil
	}
	return errors.New("restore orchestrator: child process group remained alive after forced cleanup")
}

func waitRestoreGroup(group int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !restoreGroupAlive(group) {
			return true
		}
		time.Sleep(25 * time.Millisecond)
	}
	return !restoreGroupAlive(group)
}
