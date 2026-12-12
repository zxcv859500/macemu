//go:build linux

package supervisor

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestQEMUProcessIdentityHelper(t *testing.T) {
	if os.Getenv("MACEMU_QEMU_IDENTITY_HELPER") != "1" {
		return
	}
	select {}
}

func TestQEMUProcessIdentityPersistsAndRejectsPIDReuse(t *testing.T) {
	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	qmpPath := filepath.Join(runDir, "qmp.sock")
	command := exec.Command(os.Args[0], "-test.run=^TestQEMUProcessIdentityHelper$")
	command.Env = append(os.Environ(), "MACEMU_QEMU_IDENTITY_HELPER=1")
	command.Stdout, command.Stderr = io.Discard, io.Discard
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := command.Start(); err != nil {
		t.Fatalf("start identity fixture: %v", err)
	}
	defer func() {
		if command.Process != nil && command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	}()
	deadline := time.Now().Add(3 * time.Second)
	var supported bool
	var err error
	for time.Now().Before(deadline) {
		supported, err = persistQEMUProcessIdentity(runDir, command, qmpPath)
		if err == nil && supported {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("persist QEMU process identity: %v", err)
	}
	if !supported {
		t.Fatal("Linux QEMU process identity was not recorded")
	}

	identityPath := filepath.Join(runDir, qemuProcessIdentityFilename)
	info, err := os.Stat(identityPath)
	if err != nil {
		t.Fatalf("stat identity record: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("identity mode=%#o, want 0600", info.Mode().Perm())
	}
	identity, status, err := inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil || status != qemuProcessActive {
		t.Fatalf("inspect active process identity=%q, err=%v", status, err)
	}
	if identity.PID != command.Process.Pid || identity.ProcessGroup != command.Process.Pid || identity.QMPPath != qmpPath {
		t.Fatalf("identity=%+v, does not match launched fixture", identity)
	}

	identity.StartTimeTicks++
	encoded, err := json.Marshal(identity)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(identityPath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, status, err := inspectQEMUProcessIdentity(runDir, qmpPath); err != nil || status != qemuProcessMismatch {
		t.Fatalf("reused PID status=%q err=%v, want identity_mismatch", status, err)
	}

	// Restore the exact start-time value captured from /proc before checking exit.
	identity.StartTimeTicks--
	if err := os.WriteFile(identityPath, mustJSON(t, identity), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := command.Process.Kill(); err != nil {
		t.Fatalf("kill identity fixture: %v", err)
	}
	if err := command.Wait(); err == nil {
		t.Fatal("identity fixture unexpectedly exited successfully")
	} else if _, ok := err.(*exec.ExitError); !ok {
		t.Fatalf("wait identity fixture: %v", err)
	}
	if _, status, err := inspectQEMUProcessIdentity(runDir, qmpPath); err != nil || status != qemuProcessGone {
		t.Fatalf("exited process status=%q err=%v, want gone", status, err)
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestQEMUProcessIdentityRejectsWrongQMPPath(t *testing.T) {
	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	identityPath := filepath.Join(runDir, qemuProcessIdentityFilename)
	if err := os.WriteFile(identityPath, []byte(`{"version":1,"pid":1,"process_group":1,"start_time_ticks":1,"boot_id":"boot","executable":"/qemu","arguments_sha256":"0000000000000000000000000000000000000000000000000000000000000000","qmp_path":"/other/qmp.sock"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := inspectQEMUProcessIdentity(runDir, filepath.Join(runDir, "qmp.sock")); err == nil {
		t.Fatal("accepted a process identity for a different QMP socket")
	}
}
