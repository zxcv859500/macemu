//go:build darwin

package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const darwinIdentityHelperEnv = "MACEMU_DARWIN_IDENTITY_HELPER"
const darwinIdentityChildPIDFileEnv = "MACEMU_DARWIN_IDENTITY_CHILD_PIDFILE"
const darwinIdentityGrandchildPIDFileEnv = "MACEMU_DARWIN_IDENTITY_GRANDCHILD_PIDFILE"
const darwinIdentityParentPIDEnv = "MACEMU_DARWIN_IDENTITY_PARENT_PID"
const darwinIdentityParentStartEnv = "MACEMU_DARWIN_IDENTITY_PARENT_START"
const darwinIdentityGrandchildHelperEnv = "MACEMU_DARWIN_IDENTITY_GRANDCHILD_HELPER"

func TestDarwinProcessIdentityHelper(t *testing.T) {
	if os.Getenv(darwinIdentityGrandchildHelperEnv) == "1" {
		for {
			time.Sleep(time.Hour)
		}
	}
	if os.Getenv(darwinIdentityHelperEnv) != "1" {
		return
	}
	if pidFile := os.Getenv(darwinIdentityChildPIDFileEnv); pidFile != "" {
		child := exec.Command(os.Args[0], "-test.run=^TestDarwinProcessIdentityHelper$")
		for _, entry := range os.Environ() {
			if strings.HasPrefix(entry, "MACEMU_DARWIN_IDENTITY_QMP=") ||
				strings.HasPrefix(entry, darwinIdentityChildPIDFileEnv+"=") ||
				strings.HasPrefix(entry, darwinIdentityParentPIDEnv+"=") ||
				strings.HasPrefix(entry, darwinIdentityParentStartEnv+"=") {
				continue
			}
			child.Env = append(child.Env, entry)
		}
		child.Env = append(child.Env, darwinIdentityHelperEnv+"=1", "LC_ALL=C")
		if grandchildPIDFile := os.Getenv(darwinIdentityGrandchildPIDFileEnv); grandchildPIDFile != "" {
			parentStart, err := readDarwinProcessStartTime(os.Getpid())
			if err != nil {
				t.Fatalf("read QEMU helper start time before spawning detached child: %v", err)
			}
			child.Env = append(child.Env,
				darwinIdentityGrandchildPIDFileEnv+"="+grandchildPIDFile,
				darwinIdentityParentPIDEnv+"="+strconv.Itoa(os.Getpid()),
				darwinIdentityParentStartEnv+"="+strconv.FormatUint(parentStart, 10),
			)
		}
		child.Stdout, child.Stderr = io.Discard, io.Discard
		child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := child.Start(); err != nil {
			t.Fatalf("start detached Darwin test child: %v", err)
		}
		if err := os.WriteFile(pidFile, []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
			t.Fatalf("write detached Darwin child PID: %v", err)
		}
	}
	if parentPIDText := os.Getenv(darwinIdentityParentPIDEnv); parentPIDText != "" {
		parentPID, err := strconv.Atoi(parentPIDText)
		if err != nil || parentPID <= 0 {
			t.Fatalf("invalid expected QEMU parent PID %q", parentPIDText)
		}
		parentStart, err := strconv.ParseUint(os.Getenv(darwinIdentityParentStartEnv), 10, 64)
		if err != nil || parentStart == 0 {
			t.Fatalf("invalid expected QEMU parent start time %q", os.Getenv(darwinIdentityParentStartEnv))
		}
		for {
			parentInfo, err := readDarwinProcessInfo(parentPID)
			if errors.Is(err, os.ErrNotExist) || err == nil &&
				(parentInfo.startTimeTicks != parentStart || strings.HasPrefix(parentInfo.state, "Z") || strings.HasPrefix(parentInfo.state, "X")) {
				break
			}
			if err != nil {
				t.Fatalf("wait for QEMU parent exit before spawning grandchild: %v", err)
			}
			time.Sleep(10 * time.Millisecond)
		}
		grandchild := exec.Command(os.Args[0], "-test.run=^TestDarwinProcessIdentityHelper$")
		grandchild.Env = append([]string(nil), os.Environ()...)
		grandchild.Env = append(grandchild.Env, darwinIdentityGrandchildHelperEnv+"=1")
		grandchild.Stdout, grandchild.Stderr = io.Discard, io.Discard
		grandchild.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := grandchild.Start(); err != nil {
			t.Fatalf("start post-QEMU detached grandchild: %v", err)
		}
		grandchildPID := grandchild.Process.Pid
		if err := grandchild.Process.Release(); err != nil {
			t.Fatalf("release post-QEMU grandchild process handle: %v", err)
		}
		if err := os.WriteFile(os.Getenv(darwinIdentityGrandchildPIDFileEnv), []byte(strconv.Itoa(grandchildPID)), 0o600); err != nil {
			t.Fatalf("write post-QEMU grandchild PID: %v", err)
		}
	}
	if qmpPath := os.Getenv("MACEMU_DARWIN_IDENTITY_QMP"); qmpPath != "" {
		serveDarwinIdentityQMP(t, qmpPath)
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
	if err := waitForQEMUProcessGroupAndDescendantsExit(runDir, qmpPath, command.Process.Pid, time.Second); err != nil {
		t.Fatalf("wait for exited Darwin process group: %v", err)
	}
}

func TestDarwinProcessGroupWaitLeavesSurvivorUntouched(t *testing.T) {
	leader := startDarwinIdentityHelper(t, "")
	groupID := leader.Process.Pid
	child := exec.Command(os.Args[0], "-test.run=^TestDarwinProcessIdentityHelper$")
	child.Env = append(os.Environ(), darwinIdentityHelperEnv+"=1", "LC_ALL=C")
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: groupID}
	if err := child.Start(); err != nil {
		_ = leader.Process.Kill()
		_ = leader.Wait()
		t.Fatal(err)
	}
	defer reapDarwinIdentityHelper(leader)
	defer reapDarwinIdentityHelper(child)

	if err := leader.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := leader.Wait(); err == nil {
		t.Fatal("Darwin process-group leader unexpectedly exited successfully")
	}
	if err := waitForDarwinProcessGroupExit(context.Background(), groupID, 100*time.Millisecond); err == nil || !strings.Contains(err.Error(), "live members") {
		t.Fatalf("wait error=%v; want live process-group member", err)
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err == nil {
		t.Fatal("Darwin process-group child unexpectedly exited successfully")
	}
	if err := waitForDarwinProcessGroupExit(context.Background(), groupID, time.Second); err != nil {
		t.Fatalf("process group remained live after child exit: %v", err)
	}
}

func TestDarwinProcessGroupParser(t *testing.T) {
	got, err := parseDarwinProcessGroupMembers([]byte(" 41 41 Ss\n 42 41 Z\n 43 99 S\n 44 0 I\n"), 41)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != 41 {
		t.Fatalf("live group members=%v; want [41] (exclude zombie and other group)", got)
	}
	if _, err := parseDarwinProcessGroupMembers([]byte("bad record\n"), 41); err == nil {
		t.Fatal("malformed process group listing was accepted")
	}
}

func TestDarwinRecoveryStopsVerifiedOrphan(t *testing.T) {
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runID := "run-darwin-recovery-001"
	qmpPath := filepath.Join(runDir, "qmp.sock")
	journal, err := NewJournal(filepath.Join(runDir, "journal"), runID)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []LifecycleState{StatePreflight, StatePreparing, StateBooting} {
		if err := journal.Transition(state, "darwin recovery test fixture"); err != nil {
			_ = journal.Close()
			t.Fatal(err)
		}
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	command := startDarwinIdentityHelper(t, qmpPath)
	defer reapDarwinIdentityHelper(command)
	if _, err := persistQEMUProcessIdentity(runDir, command, qmpPath); err != nil {
		t.Fatalf("persist QEMU identity: %v", err)
	}
	waitForDarwinQMPPath(t, qmpPath)

	config := DaemonConfig{
		RunID: runID, ControlSocketPath: filepath.Join(runDir, "control.sock"),
		QEMU: Config{QMPPath: qmpPath, ConnectTimeout: time.Second, CommandTimeout: time.Second, QMPQuitTimeout: 2 * time.Second},
	}
	recovered, err := recoverExistingRun(context.Background(), config)
	if err != nil {
		t.Fatalf("recover Darwin orphan: %v", err)
	}
	if recovered.Finalization != "complete" || recovered.Outcome != OutcomeHostInterrupted || recovered.Result == nil {
		t.Fatalf("recovered run=%+v; want finalized HOST_INTERRUPTED", recovered)
	}
	if stop := recovered.Result.Cleanup.StopResult; stop == nil || stop.Method != "qmp-quit" || !stop.ProcessExited || !stop.Forced {
		t.Fatalf("recovery stop result=%+v; want verified QMP quit", stop)
	}
	if recovered.Result.Cleanup.GuestShutdown == nil || *recovered.Result.Cleanup.GuestShutdown {
		t.Fatalf("recovery inferred guest shutdown: %+v", recovered.Result.Cleanup)
	}
	if err := command.Wait(); err != nil {
		t.Fatalf("wait for QMP-quit helper: %v", err)
	}
	if _, err := os.Lstat(qmpPath); !os.IsNotExist(err) {
		t.Fatalf("QMP path remains after helper exit: %v", err)
	}
}

func TestDarwinRecoveryBlocksOnRecordedDetachedDescendant(t *testing.T) {
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runID := "run-darwin-descendant-001"
	qmpPath := filepath.Join(runDir, "qmp.sock")
	journal, err := NewJournal(filepath.Join(runDir, "journal"), runID)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []LifecycleState{StatePreflight, StatePreparing, StateBooting} {
		if err := journal.Transition(state, "Darwin descendant recovery test fixture"); err != nil {
			_ = journal.Close()
			t.Fatal(err)
		}
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(runDir, "detached-child.pid")
	grandchildPIDFile := filepath.Join(runDir, "post-qemu-grandchild.pid")
	command := exec.Command(os.Args[0], "-test.run=^TestDarwinProcessIdentityHelper$")
	command.Env = append(os.Environ(), darwinIdentityHelperEnv+"=1", "MACEMU_DARWIN_IDENTITY_QMP="+qmpPath,
		darwinIdentityChildPIDFileEnv+"="+pidFile, darwinIdentityGrandchildPIDFileEnv+"="+grandchildPIDFile, "LC_ALL=C")
	command.Stdout, command.Stderr = io.Discard, io.Discard
	command.SysProcAttr = qemuProcessSysProcAttr()
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	var childPID int
	var childStartTime uint64
	var grandchildPID int
	var grandchildStartTime uint64
	defer func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
		if childPID == 0 {
			if data, err := os.ReadFile(pidFile); err == nil {
				childPID, _ = strconv.Atoi(strings.TrimSpace(string(data)))
			}
		}
		if childPID > 0 {
			if startTime, startErr := readDarwinProcessStartTime(childPID); startErr == nil &&
				(childStartTime == 0 || startTime == childStartTime) {
				_ = syscall.Kill(childPID, syscall.SIGKILL)
			}
		}
		if grandchildPID == 0 {
			if data, err := os.ReadFile(grandchildPIDFile); err == nil {
				grandchildPID, _ = strconv.Atoi(strings.TrimSpace(string(data)))
			}
		}
		if grandchildPID > 0 {
			if startTime, startErr := readDarwinProcessStartTime(grandchildPID); startErr == nil &&
				(grandchildStartTime == 0 || startTime == grandchildStartTime) {
				_ = syscall.Kill(grandchildPID, syscall.SIGKILL)
			}
		}
	}()
	if _, err := persistQEMUProcessIdentity(runDir, command, qmpPath); err != nil {
		t.Fatalf("persist QEMU identity: %v", err)
	}
	waitForDarwinQMPPath(t, qmpPath)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, readErr := os.ReadFile(pidFile)
		if readErr == nil {
			childPID, readErr = strconv.Atoi(strings.TrimSpace(string(data)))
			if readErr == nil && childPID > 0 {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if childPID <= 0 {
		t.Fatal("Darwin QEMU helper did not report its detached child PID")
	}
	identity, status, err := inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil || status != qemuProcessActive {
		t.Fatalf("inspect QEMU identity status=%q error=%v; want active", status, err)
	}
	childInfo, err := readDarwinProcessInfo(childPID)
	if err != nil {
		t.Fatalf("inspect detached child: %v", err)
	}
	childStartTime = childInfo.startTimeTicks
	if childInfo.processGroup == identity.ProcessGroup {
		t.Fatalf("detached child group=%d; want separate from QEMU group %d", childInfo.processGroup, identity.ProcessGroup)
	}
	captured, rootActive, err := snapshotDarwinProcessDescendants(identity)
	if err != nil || !rootActive || !containsDarwinProcessInstance(captured, darwinProcessInstance{pid: childPID, startTimeTicks: childStartTime}) {
		t.Fatalf("descendants=%+v root_active=%t error=%v; want detached child", captured, rootActive, err)
	}
	if err := recordDarwinDescendantIdentities(runDir, identity, captured); err != nil {
		t.Fatalf("persist detached descendant: %v", err)
	}

	config := DaemonConfig{
		RunID: runID, ControlSocketPath: filepath.Join(runDir, "control.sock"),
		QEMU: Config{QMPPath: qmpPath, ConnectTimeout: time.Second, CommandTimeout: time.Second, QMPQuitTimeout: 2 * time.Second},
	}
	if _, err := recoverExistingRun(context.Background(), config); err == nil || !strings.Contains(err.Error(), "live detached descendants") {
		t.Fatalf("recovery error=%v; want live detached descendant to block finalization", err)
	}
	if current, readErr := ReadJournal(filepath.Join(runDir, "journal"), runID); readErr != nil || current.Finalization != "in_progress" {
		t.Fatalf("journal after blocked recovery=%+v error=%v; want unfinished", current, readErr)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, readErr := os.ReadFile(grandchildPIDFile)
		if readErr == nil {
			grandchildPID, readErr = strconv.Atoi(strings.TrimSpace(string(data)))
			if readErr == nil && grandchildPID > 0 {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if grandchildPID <= 0 {
		t.Fatal("detached child did not report its post-QEMU grandchild")
	}
	grandchildStartTime, err = readDarwinProcessStartTime(grandchildPID)
	if err != nil {
		t.Fatalf("inspect post-QEMU grandchild: %v", err)
	}
	recorded, err := loadDarwinRecordedDescendants(runDir, identity)
	if err != nil || !containsDarwinProcessInstance(recorded, darwinProcessInstance{pid: grandchildPID, startTimeTicks: grandchildStartTime}) {
		t.Fatalf("recorded descendants=%+v error=%v; want post-QEMU grandchild %+v", recorded, err, darwinProcessInstance{pid: grandchildPID, startTimeTicks: grandchildStartTime})
	}
	if live, err := darwinDescendantStatus([]darwinProcessInstance{
		{pid: childPID, startTimeTicks: childStartTime},
		{pid: grandchildPID, startTimeTicks: grandchildStartTime},
	}); err != nil || !containsDarwinPID(live, childPID) || !containsDarwinPID(live, grandchildPID) {
		t.Fatalf("detached descendant status=%v error=%v; want child and post-QEMU grandchild left alive", live, err)
	}
	if startTime, err := readDarwinProcessStartTime(childPID); err != nil || startTime != childStartTime {
		t.Fatalf("detached child identity after blocked recovery=%d error=%v; want %d", startTime, err, childStartTime)
	}
	if err := syscall.Kill(childPID, syscall.SIGKILL); err != nil {
		t.Fatalf("kill detached child after verification: %v", err)
	}
	if err := syscall.Kill(grandchildPID, syscall.SIGKILL); err != nil {
		t.Fatalf("kill post-QEMU grandchild after verification: %v", err)
	}
	recovered, err := recoverExistingRun(context.Background(), config)
	if err != nil {
		t.Fatalf("recover after detached child exit: %v", err)
	}
	if recovered.Finalization != "complete" || recovered.Outcome != OutcomeHostInterrupted || recovered.Result == nil {
		t.Fatalf("recovered run=%+v; want finalized HOST_INTERRUPTED", recovered)
	}
	if err := command.Wait(); err != nil {
		t.Fatalf("wait for QMP-quit helper: %v", err)
	}
}

func containsDarwinProcessInstance(instances []darwinProcessInstance, target darwinProcessInstance) bool {
	for _, instance := range instances {
		if instance == target {
			return true
		}
	}
	return false
}

func containsDarwinPID(pids []int, target int) bool {
	for _, pid := range pids {
		if pid == target {
			return true
		}
	}
	return false
}

func TestDarwinDescendantCaptureFailureBlocksCleanup(t *testing.T) {
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	identity := qemuProcessIdentity{
		Version: qemuProcessIdentityVersion, PID: 123, ProcessGroup: 123,
		StartTimeTicks: 456, BootID: "test-boot", Executable: "/usr/bin/qemu",
		ArgumentsSHA256: strings.Repeat("a", 64), QMPPath: filepath.Join(runDir, "qmp.sock"),
	}
	if err := recordDarwinDescendantIdentities(runDir, identity, nil); err != nil {
		t.Fatalf("initialize descendant record: %v", err)
	}
	if err := recordDarwinDescendantCaptureFailure(runDir, identity, fmt.Errorf("process table unavailable")); err != nil {
		t.Fatalf("persist descendant capture failure: %v", err)
	}
	if err := recordDarwinDescendantIdentities(runDir, identity, nil); err != nil {
		t.Fatalf("preserve descendant record after successful empty snapshot: %v", err)
	}
	if err := requireDarwinDescendantCaptureHealthy(runDir, identity); err == nil || !strings.Contains(err.Error(), "process table unavailable") {
		t.Fatalf("capture health error=%v; want prior capture failure to block cleanup", err)
	}
}

func startDarwinIdentityHelper(t *testing.T, qmpPath string) *exec.Cmd {
	t.Helper()
	command := exec.Command(os.Args[0], "-test.run=^TestDarwinProcessIdentityHelper$")
	command.Env = append(os.Environ(), darwinIdentityHelperEnv+"=1", "LC_ALL=C")
	if qmpPath != "" {
		command.Env = append(command.Env, "MACEMU_DARWIN_IDENTITY_QMP="+qmpPath)
	}
	command.Stdout, command.Stderr = io.Discard, io.Discard
	command.SysProcAttr = qemuProcessSysProcAttr()
	if err := command.Start(); err != nil {
		t.Fatalf("start Darwin identity helper: %v", err)
	}
	return command
}

func reapDarwinIdentityHelper(command *exec.Cmd) {
	if command == nil || command.Process == nil || command.ProcessState != nil {
		return
	}
	_ = command.Process.Kill()
	_ = command.Wait()
}

func waitForDarwinQMPPath(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSocket != 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("Darwin QMP helper did not create socket %q", path)
}

func serveDarwinIdentityQMP(t *testing.T, qmpPath string) {
	t.Helper()
	listener, err := net.Listen("unix", qmpPath)
	if err != nil {
		t.Fatalf("listen helper QMP socket: %v", err)
	}
	defer func() {
		_ = listener.Close()
		_ = os.Remove(qmpPath)
	}()
	connection, err := listener.Accept()
	if err != nil {
		t.Fatalf("accept helper QMP client: %v", err)
	}
	defer connection.Close()
	if _, err := fmt.Fprintln(connection, `{"QMP":{"version":{"qemu":{"major":11,"minor":1,"micro":50},"package":"test"},"capabilities":[]}}`); err != nil {
		t.Fatalf("write helper QMP greeting: %v", err)
	}
	decoder := json.NewDecoder(bufio.NewReader(connection))
	encoder := json.NewEncoder(connection)
	for {
		var request struct {
			Execute string          `json:"execute"`
			ID      json.RawMessage `json:"id"`
		}
		if err := decoder.Decode(&request); err != nil {
			t.Fatalf("read helper QMP request: %v", err)
		}
		if err := encoder.Encode(map[string]any{"return": map[string]any{}, "id": request.ID}); err != nil {
			t.Fatalf("write helper QMP response: %v", err)
		}
		if request.Execute == "quit" {
			return
		}
	}
}
