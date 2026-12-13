//go:build linux

package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

var (
	t19SupervisorHelperMode = flag.Bool("macemu-t19-supervisor-helper", false, "run the T19 supervisor helper")
	t19QEMUHelperMode       = flag.Bool("macemu-t19-qemu-helper", false, "run the T19 QEMU fixture")
	t19DescendantHelperMode = flag.Bool("macemu-t19-descendant-helper", false, "run the T19 detached descendant fixture")
	t19RunDir               = flag.String("macemu-t19-run-dir", "", "T19 fixture run directory")
	t19QMPPath              = flag.String("macemu-t19-qmp-path", "", "T19 fixture QMP path")
	t19QEMUPIDPath          = flag.String("macemu-t19-qemu-pid-path", "", "T19 fixture QEMU PID path")
	t19DescendantPIDPath    = flag.String("macemu-t19-descendant-pid-path", "", "T19 fixture descendant PID path")
	t19ReleasePath          = flag.String("macemu-t19-release-path", "", "T19 fixture descendant release path")
)

func TestRecoveryAfterSupervisorDeathBlocksOnRecordedDescendant(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	config := DaemonConfig{
		RunID: "run-t19-parent-death-descendant-001", ControlSocketPath: filepath.Join(runDir, "control.sock"),
		QEMU: Config{QMPPath: filepath.Join(runDir, "qmp.sock"), QMPQuitTimeout: 500 * time.Millisecond},
	}
	createRecoveryJournal(t, runDir, config.RunID, StateBooting)
	createInactiveRecoverySocket(t, config.ControlSocketPath)

	qemuPIDPath := filepath.Join(runDir, "qemu.pid")
	descendantPIDPath := filepath.Join(runDir, "descendant.pid")
	releasePath := filepath.Join(runDir, "release-descendant")
	testBinary, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	supervisor := exec.Command(testBinary,
		"-test.run=^TestT19ParentDeathSupervisorHelper$",
		"-macemu-t19-supervisor-helper",
		"-macemu-t19-run-dir="+runDir,
		"-macemu-t19-qemu-pid-path="+qemuPIDPath,
		"-macemu-t19-descendant-pid-path="+descendantPIDPath,
		"-macemu-t19-release-path="+releasePath,
	)
	supervisor.Stdout, supervisor.Stderr = io.Discard, io.Discard
	supervisor.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := supervisor.Start(); err != nil {
		t.Fatalf("start T19 supervisor helper: %v", err)
	}
	supervisorExited := false
	var qemuPID, descendantPID int
	var descendant linuxProcessInstance
	defer func() {
		_ = os.WriteFile(releasePath, []byte("release"), 0o600)
		if !supervisorExited {
			_ = supervisor.Process.Kill()
			_ = supervisor.Wait()
		}
		if qemuPID == 0 {
			qemuPID, _ = readT19PID(qemuPIDPath)
		}
		if descendantPID == 0 {
			descendantPID, _ = readT19PID(descendantPIDPath)
		}
		if descendantPID > 0 && descendant.startTimeTicks > 0 {
			if stat, statErr := readLinuxProcessStat(descendantPID); statErr == nil {
				if stat.startTimeTicks == descendant.startTimeTicks && stat.state != "Z" && stat.state != "X" {
					_ = syscall.Kill(descendantPID, syscall.SIGKILL)
				}
			}
		}
		if _, status, inspectErr := inspectQEMUProcessIdentity(runDir, config.QEMU.QMPPath); inspectErr == nil && status == qemuProcessActive {
			_, _ = recoverExistingRun(context.Background(), config)
		}
	}()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if qemuPID == 0 {
			qemuPID, _ = readT19PID(qemuPIDPath)
		}
		if descendantPID == 0 {
			descendantPID, _ = readT19PID(descendantPIDPath)
		}
		if qemuPID > 0 && descendantPID > 0 {
			identity, status, inspectErr := inspectQEMUProcessIdentity(runDir, config.QEMU.QMPPath)
			if inspectErr == nil && status == qemuProcessActive && identity.PID == qemuPID {
				stat, statErr := readLinuxProcessStat(descendantPID)
				if statErr == nil {
					descendant = linuxProcessInstance{pid: descendantPID, startTimeTicks: stat.startTimeTicks}
					recorded, loadErr := loadLinuxRecordedDescendants(runDir, identity)
					if loadErr == nil && containsLinuxProcessInstance(recorded, descendant) {
						break
					}
				}
			}
		}
		if err := syscall.Kill(supervisor.Process.Pid, 0); errors.Is(err, syscall.ESRCH) {
			_ = supervisor.Wait()
			supervisorExited = true
			t.Fatal("T19 supervisor helper exited before recording a live QEMU descendant")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if qemuPID <= 0 || descendantPID <= 0 || descendant.startTimeTicks == 0 {
		t.Fatalf("fixture did not start QEMU and descendant: qemu_pid=%d descendant_pid=%d", qemuPID, descendantPID)
	}
	identity, status, err := inspectQEMUProcessIdentity(runDir, config.QEMU.QMPPath)
	if err != nil || status != qemuProcessActive || identity.PID != qemuPID {
		t.Fatalf("QEMU before supervisor exit identity=%+v status=%q error=%v", identity, status, err)
	}
	if err := syscall.Kill(supervisor.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatalf("kill T19 supervisor helper: %v", err)
	}
	if err := supervisor.Wait(); err == nil {
		t.Fatal("T19 supervisor helper unexpectedly exited successfully")
	}
	supervisorExited = true

	if err := waitForT19ProcessGone(identity.PID, identity.StartTimeTicks, 5*time.Second); err != nil {
		t.Fatalf("QEMU after supervisor death: %v", err)
	}
	if !t19ProcessActive(descendant) {
		t.Fatal("detached QEMU descendant did not survive supervisor death")
	}
	if _, err := recoverExistingRun(context.Background(), config); err == nil || !strings.Contains(strings.ToLower(err.Error()), "descendant") {
		t.Fatalf("recovery error=%v; want it blocked by the recorded detached descendant", err)
	}
	unfinished, err := ReadJournal(filepath.Join(runDir, "journal"), config.RunID)
	if err != nil || unfinished.Finalization != "in_progress" {
		t.Fatalf("journal after blocked recovery=%+v error=%v; want unfinished", unfinished, err)
	}
	if !t19ProcessActive(descendant) {
		t.Fatal("blocked recovery signaled the detached descendant")
	}

	if err := os.WriteFile(releasePath, []byte("release"), 0o600); err != nil {
		t.Fatalf("release detached descendant: %v", err)
	}
	if err := waitForT19ProcessGone(descendant.pid, descendant.startTimeTicks, 5*time.Second); err != nil {
		t.Fatalf("detached descendant after release: %v", err)
	}

	recovered, err := recoverExistingRun(context.Background(), config)
	if err != nil {
		t.Fatalf("recover after detached descendant exits: %v", err)
	}
	if recovered.Finalization != "complete" || recovered.Outcome != OutcomeHostInterrupted || recovered.Result == nil {
		t.Fatalf("recovered run=%+v; want finalized HOST_INTERRUPTED", recovered)
	}
	if recovered.Result.Cleanup.GuestShutdown == nil || *recovered.Result.Cleanup.GuestShutdown {
		t.Fatalf("recovery guest-shutdown evidence=%+v; want explicit false", recovered.Result.Cleanup.GuestShutdown)
	}
	if recovered.Result.Cleanup.ProcessCleanupVerified == nil || !*recovered.Result.Cleanup.ProcessCleanupVerified ||
		recovered.Result.Cleanup.PortCleanupVerified == nil || !*recovered.Result.Cleanup.PortCleanupVerified {
		t.Fatalf("recovery cleanup evidence=%+v; want process and stale-socket cleanup verified", recovered.Result.Cleanup)
	}
	for _, path := range []string{config.QEMU.QMPPath, config.ControlSocketPath} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stale socket %q remains after recovery: %v", filepath.Base(path), err)
		}
	}
}

func TestT19ParentDeathSupervisorHelper(t *testing.T) {
	if !*t19SupervisorHelperMode {
		return
	}
	qmpPath := filepath.Join(*t19RunDir, "qmp.sock")
	testBinary, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	process, err := Start(context.Background(), Config{
		Program: testBinary,
		Args: []string{
			"-test.run=^TestT19ParentDeathQEMUHelper$",
			"-macemu-t19-qemu-helper",
			"-macemu-t19-qmp-path=" + qmpPath,
			"-macemu-t19-descendant-pid-path=" + *t19DescendantPIDPath,
			"-macemu-t19-release-path=" + *t19ReleasePath,
		},
		QMPPath: qmpPath, Stdout: filepath.Join(*t19RunDir, "qemu.stdout"),
		Stderr: filepath.Join(*t19RunDir, "qemu.stderr"), QMPLogPath: filepath.Join(*t19RunDir, "qmp.jsonl"),
		ConnectTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("start QEMU fixture under T19 supervisor helper: %v", err)
	}
	if err := os.WriteFile(*t19QEMUPIDPath, []byte(strconv.Itoa(process.PID())), 0o600); err != nil {
		t.Fatal(err)
	}
	select {}
}

func TestT19ParentDeathQEMUHelper(t *testing.T) {
	if !*t19QEMUHelperMode {
		return
	}
	testBinary, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(testBinary,
		"-test.run=^TestT19ParentDeathDetachedDescendantHelper$",
		"-macemu-t19-descendant-helper",
		"-macemu-t19-release-path="+*t19ReleasePath,
	)
	child.Stdout, child.Stderr = io.Discard, io.Discard
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := child.Start(); err != nil {
		t.Fatalf("start detached QEMU descendant: %v", err)
	}
	if err := os.WriteFile(*t19DescendantPIDPath, []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
		_ = child.Process.Kill()
		_ = child.Wait()
		t.Fatal(err)
	}
	serveT19QMP(t, *t19QMPPath)
}

func TestT19ParentDeathDetachedDescendantHelper(t *testing.T) {
	if !*t19DescendantHelperMode {
		return
	}
	for {
		if _, err := os.Stat(*t19ReleasePath); err == nil {
			return
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("inspect descendant release marker: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func serveT19QMP(t *testing.T, path string) {
	t.Helper()
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen T19 QMP fixture: %v", err)
	}
	listener.(*net.UnixListener).SetUnlinkOnClose(false)
	defer listener.Close()
	connection, err := listener.Accept()
	if err != nil {
		t.Fatalf("accept T19 QMP connection: %v", err)
	}
	defer connection.Close()
	encoder := json.NewEncoder(connection)
	if err := encoder.Encode(map[string]any{"QMP": map[string]any{
		"version":      map[string]any{"qemu": map[string]int{"major": 11, "minor": 1, "micro": 50}, "package": "t19-fixture"},
		"capabilities": []string{},
	}}); err != nil {
		t.Fatalf("write T19 QMP greeting: %v", err)
	}
	terminated := make(chan os.Signal, 1)
	signal.Notify(terminated, syscall.SIGTERM)
	defer signal.Stop(terminated)
	decoder := json.NewDecoder(bufio.NewReader(connection))
	for {
		var request struct {
			Execute string          `json:"execute"`
			ID      json.RawMessage `json:"id"`
		}
		if err := decoder.Decode(&request); err != nil {
			for {
				select {
				case <-terminated:
					return
				case <-time.After(10 * time.Millisecond):
				}
			}
		}
		if err := encoder.Encode(map[string]any{"return": map[string]any{}, "id": request.ID}); err != nil {
			t.Fatalf("write T19 QMP response to %q: %v", request.Execute, err)
		}
	}
}

func createInactiveRecoverySocket(t *testing.T, path string) {
	t.Helper()
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("create inactive control socket: %v", err)
	}
	listener.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := listener.Close(); err != nil {
		t.Fatalf("close inactive control socket: %v", err)
	}
}

func readT19PID(path string) (int, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	return pid, err == nil && pid > 0
}

func t19ProcessActive(instance linuxProcessInstance) bool {
	stat, err := readLinuxProcessStat(instance.pid)
	return err == nil && stat.startTimeTicks == instance.startTimeTicks && stat.state != "Z" && stat.state != "X"
}

func waitForT19ProcessGone(pid int, startTimeTicks uint64, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		stat, err := readLinuxProcessStat(pid)
		if errors.Is(err, os.ErrNotExist) || (err == nil && (stat.startTimeTicks != startTimeTicks || stat.state == "Z" || stat.state == "X")) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspect PID %d: %w", pid, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("process %d with start time %d remained active", pid, startTimeTicks)
}
