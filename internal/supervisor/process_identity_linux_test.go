//go:build linux

package supervisor

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestReadLinuxProcessCommandLineRetriesIncompleteExecState(t *testing.T) {
	attempts := 0
	args, err := readLinuxProcessCommandLineWith(func() ([]byte, error) {
		attempts++
		if attempts == 1 {
			return nil, nil
		}
		return []byte("qemu\x00-S\x00"), nil
	})
	if err != nil || fmt.Sprint(args) != "[qemu -S]" || attempts < 2 {
		t.Fatalf("command-line args=%v error=%v attempts=%d; want bounded retry through exec transition", args, err, attempts)
	}
}

func TestQEMUProcessIdentityRechecksAfterCommandLineReadFailure(t *testing.T) {
	identity := qemuProcessIdentity{PID: 42, ProcessGroup: 42, StartTimeTicks: 500}
	commandLineErr := errors.New("empty command line during exit")
	for _, test := range []struct {
		name    string
		stat    linuxProcessStat
		err     error
		status  qemuProcessIdentityStatus
		wantErr bool
	}{
		{name: "disappeared", err: os.ErrNotExist, status: qemuProcessGone},
		{name: "zombie", stat: linuxProcessStat{state: "Z", processGroup: 42, startTimeTicks: 500}, status: qemuProcessGone},
		{name: "dead", stat: linuxProcessStat{state: "X", processGroup: 42, startTimeTicks: 500}, status: qemuProcessGone},
		{name: "pid reused", stat: linuxProcessStat{state: "S", processGroup: 42, startTimeTicks: 501}, status: qemuProcessMismatch},
		{name: "process group changed", stat: linuxProcessStat{state: "S", processGroup: 43, startTimeTicks: 500}, status: qemuProcessMismatch},
		{name: "still active", stat: linuxProcessStat{state: "S", processGroup: 42, startTimeTicks: 500}, wantErr: true},
		{name: "stat recheck failed", err: errors.New("stat unreadable"), wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			status, err := classifyProcessAfterCommandLineError(identity, commandLineErr, func(pid int) (linuxProcessStat, error) {
				if pid != identity.PID {
					t.Fatalf("rechecked PID=%d, want %d", pid, identity.PID)
				}
				return test.stat, test.err
			})
			if status != test.status {
				t.Fatalf("status=%q, want %q", status, test.status)
			}
			if test.wantErr {
				if err == nil || !errors.Is(err, commandLineErr) {
					t.Fatalf("error=%v, want command-line error %v", err, commandLineErr)
				}
				if test.name == "stat recheck failed" && !errors.Is(err, test.err) {
					t.Fatalf("error=%v, want stat recheck error %v", err, test.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestParseLinuxProcessStatAllowsUnassignedProcessGroup(t *testing.T) {
	fields := []string{"S", "1", "0"}
	for len(fields) < 19 {
		fields = append(fields, "0")
	}
	fields = append(fields, "42")
	stat, err := parseLinuxProcessStat([]byte("123 (kernel task) " + strings.Join(fields, " ")))
	if err != nil {
		t.Fatalf("parse process with unassigned group: %v", err)
	}
	if stat.parentPID != 1 || stat.processGroup != 0 || stat.startTimeTicks != 42 {
		t.Fatalf("parsed stat=%+v; want parent 1, process group 0, start time 42", stat)
	}
}

func TestParseLinuxProcessStatRejectsNegativeProcessGroup(t *testing.T) {
	fields := []string{"S", "1", "-1"}
	for len(fields) < 19 {
		fields = append(fields, "0")
	}
	fields = append(fields, "42")
	if _, err := parseLinuxProcessStat([]byte("123 (invalid task) " + strings.Join(fields, " "))); err == nil {
		t.Fatal("negative process group was accepted")
	}
}

func TestQEMUProcessIdentityHelper(t *testing.T) {
	if os.Getenv("MACEMU_QEMU_IDENTITY_HELPER") != "1" {
		return
	}
	if qmpPath := os.Getenv("MACEMU_QEMU_IDENTITY_QMP"); qmpPath != "" {
		listener, err := net.Listen("unix", qmpPath)
		if err != nil {
			t.Fatalf("listen helper QMP socket: %v", err)
		}
		defer func() {
			_ = listener.Close()
			_ = os.Remove(qmpPath)
		}()
		conn, err := listener.Accept()
		if err != nil {
			t.Fatalf("accept helper QMP connection: %v", err)
		}
		defer conn.Close()
		if _, err := fmt.Fprintln(conn, `{"QMP":{"version":{"qemu":{"major":11,"minor":1,"micro":50},"package":"test"},"capabilities":[]}}`); err != nil {
			t.Fatalf("write helper QMP greeting: %v", err)
		}
		scanner := bufio.NewScanner(conn)
		for scanner.Scan() {
			var request struct {
				Execute string          `json:"execute"`
				ID      json.RawMessage `json:"id"`
			}
			if err := json.Unmarshal(scanner.Bytes(), &request); err != nil {
				t.Fatalf("decode helper QMP request: %v", err)
			}
			response, err := json.Marshal(map[string]any{"return": map[string]any{}, "id": request.ID})
			if err != nil {
				t.Fatalf("encode helper QMP response: %v", err)
			}
			if _, err := fmt.Fprintln(conn, string(response)); err != nil {
				t.Fatalf("write helper QMP response: %v", err)
			}
			if request.Execute == "quit" {
				return
			}
		}
		if err := scanner.Err(); err != nil {
			t.Fatalf("read helper QMP request: %v", err)
		}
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

func TestRecordedQEMUProcessIdentityQMPPathRejectsUntrustedRecords(t *testing.T) {
	tests := []struct {
		name      string
		mutate    func(string, []byte) error
		wantError string
	}{
		{
			name: "unknown field",
			mutate: func(path string, data []byte) error {
				text := strings.TrimSuffix(string(data), "}") + `,"extra":true}`
				return os.WriteFile(path, []byte(text), 0o600)
			},
			wantError: "unknown field",
		},
		{
			name: "trailing json",
			mutate: func(path string, data []byte) error {
				return os.WriteFile(path, append(data, []byte(` {}`)...), 0o600)
			},
			wantError: "trailing data",
		},
		{
			name: "oversized record",
			mutate: func(path string, data []byte) error {
				oversized := make([]byte, maxLinuxIdentitySize+1)
				copy(oversized, data)
				return os.WriteFile(path, oversized, 0o600)
			},
			wantError: "bounded private regular file",
		},
		{
			name: "permissive mode",
			mutate: func(path string, data []byte) error {
				if err := os.WriteFile(path, data, 0o600); err != nil {
					return err
				}
				return os.Chmod(path, 0o644)
			},
			wantError: "bounded private regular file",
		},
		{
			name: "symlink",
			mutate: func(path string, data []byte) error {
				target := path + ".target"
				if err := os.WriteFile(target, data, 0o600); err != nil {
					return err
				}
				return os.Symlink(target, path)
			},
			wantError: "bounded private regular file",
		},
		{
			name: "QMP path outside run",
			mutate: func(path string, data []byte) error {
				var identity qemuProcessIdentity
				if err := json.Unmarshal(data, &identity); err != nil {
					return err
				}
				identity.QMPPath = filepath.Join(filepath.Dir(filepath.Dir(path)), "outside.sock")
				return os.WriteFile(path, mustJSON(t, identity), 0o600)
			},
			wantError: "not bound to its run directory",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			runDir := filepath.Join(t.TempDir(), "run")
			if err := os.Mkdir(runDir, 0o700); err != nil {
				t.Fatal(err)
			}
			identity := qemuProcessIdentity{
				Version: qemuProcessIdentityVersion, PID: 1, ProcessGroup: 1,
				StartTimeTicks: 1, BootID: "boot", Executable: "/qemu",
				ArgumentsSHA256: strings.Repeat("a", 64), QMPPath: filepath.Join(runDir, "qmp.sock"),
			}
			data, err := json.Marshal(identity)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(runDir, qemuProcessIdentityFilename)
			if err := test.mutate(path, data); err != nil {
				t.Fatal(err)
			}
			if _, err := recordedQEMUProcessIdentityQMPPath(runDir); err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("untrusted identity error=%v; want %q", err, test.wantError)
			}
		})
	}
}
