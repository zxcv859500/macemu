//go:build darwin

package supervisor

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const darwinIdentityHelperEnv = "MACEMU_DARWIN_IDENTITY_HELPER"

func TestDarwinProcessIdentityHelper(t *testing.T) {
	if os.Getenv(darwinIdentityHelperEnv) != "1" {
		return
	}
	for {
		time.Sleep(time.Hour)
	}
}

func TestDarwinProcessIdentityLifecycle(t *testing.T) {
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	qmpPath := filepath.Join(runDir, "qmp.sock")
	command := exec.Command(os.Args[0], "-test.run=^TestDarwinProcessIdentityHelper$")
	command.Env = append(os.Environ(), darwinIdentityHelperEnv+"=1", "LC_ALL=C")
	command.SysProcAttr = qemuProcessSysProcAttr()
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	}()

	supported, err := persistQEMUProcessIdentity(runDir, command, qmpPath)
	if err != nil {
		t.Fatalf("persist identity: %v", err)
	}
	if !supported {
		t.Fatal("persist identity reported unsupported")
	}
	if _, status, err := inspectQEMUProcessIdentity(runDir, qmpPath); err != nil || status != qemuProcessActive {
		t.Fatalf("inspect active process = %q, %v; want active", status, err)
	}

	if err := command.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := command.Wait(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.Success() {
			t.Fatalf("wait for killed helper: %v", err)
		}
	}
	deadline := time.Now().Add(time.Second)
	for {
		_, status, err := inspectQEMUProcessIdentity(runDir, qmpPath)
		if err == nil && status == qemuProcessGone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("inspect exited process = %q, %v; want gone", status, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
