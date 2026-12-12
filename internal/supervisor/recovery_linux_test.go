//go:build linux

package supervisor

import (
	"context"
	"encoding/json"
	"errors"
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

	"github.com/zxcv859500/macemu/internal/job"
	"github.com/zxcv859500/macemu/internal/runtimeconfig"
)

func TestRecoverExistingRunStopsVerifiedOrphanAndPreservesInterruption(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	config := DaemonConfig{
		RunID: "run-recover-orphan-001", ControlSocketPath: filepath.Join(runDir, "control.sock"),
		QEMU: Config{QMPPath: filepath.Join(runDir, "qmp.sock")},
	}
	createRecoveryJournal(t, runDir, config.RunID, StateBooting)
	staleControl, err := net.Listen("unix", config.ControlSocketPath)
	if err != nil {
		t.Fatal(err)
	}
	staleControl.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := staleControl.Close(); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(runDir, "qemu.stdout")
	if err := os.WriteFile(logPath, []byte("retained before restart\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	command := startRecoveryIdentityHelper(t, runDir, config.QEMU.QMPPath, true)
	defer reapRecoveryHelper(command)

	recovered, err := recoverExistingRun(context.Background(), config)
	if err != nil {
		t.Fatalf("recover verified QEMU orphan: %v", err)
	}
	if recovered.Finalization != "complete" || recovered.Outcome != OutcomeHostInterrupted || recovered.Result == nil {
		t.Fatalf("recovered run=%+v; want finalized HOST_INTERRUPTED", recovered)
	}
	if recovered.Result.Cleanup.StopResult == nil || recovered.Result.Cleanup.StopResult.Method != "qmp-quit" || !recovered.Result.Cleanup.StopResult.Forced {
		t.Fatalf("recovered stop evidence=%+v; want forced QMP quit", recovered.Result.Cleanup.StopResult)
	}
	if recovered.Result.Cleanup.GuestShutdown == nil || *recovered.Result.Cleanup.GuestShutdown {
		t.Fatalf("recovery inferred guest shutdown: %+v", recovered.Result.Cleanup)
	}
	if recovered.Result.Cleanup.PortCleanupVerified == nil || !*recovered.Result.Cleanup.PortCleanupVerified || len(recovered.Result.Cleanup.Errors) != 0 {
		t.Fatalf("recovery failed to verify stale socket cleanup: %+v", recovered.Result.Cleanup)
	}
	if _, err := os.Lstat(config.ControlSocketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale control socket remains after recovery: %v", err)
	}
	if got, err := os.ReadFile(logPath); err != nil || string(got) != "retained before restart\n" {
		t.Fatalf("preserved log=%q error=%v", got, err)
	}
	if _, status, err := inspectQEMUProcessIdentity(runDir, config.QEMU.QMPPath); err != nil || status != qemuProcessGone {
		t.Fatalf("orphan identity status=%q error=%v; want gone", status, err)
	}
}

func TestRecoverExistingRunRemovesInactiveQMPSocketAndControlSocket(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	config := DaemonConfig{
		RunID: "run-recover-stale-sockets-001", ControlSocketPath: filepath.Join(runDir, "control.sock"),
		QEMU: Config{QMPPath: filepath.Join(runDir, "qmp.sock")},
	}
	createRecoveryJournal(t, runDir, config.RunID, StatePreflight)
	for _, path := range []string{config.QEMU.QMPPath, config.ControlSocketPath} {
		listener, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		listener.(*net.UnixListener).SetUnlinkOnClose(false)
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
	}

	recovered, err := recoverExistingRun(context.Background(), config)
	if err != nil {
		t.Fatalf("recover run with inactive QMP/control sockets: %v", err)
	}
	if recovered.Result == nil || recovered.Result.Cleanup.PortCleanupVerified == nil || !*recovered.Result.Cleanup.PortCleanupVerified {
		t.Fatalf("stale socket cleanup evidence=%+v; want verified", recovered.Result)
	}
	for _, path := range []string{config.QEMU.QMPPath, config.ControlSocketPath} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("inactive socket %q remains after recovery: %v", filepath.Base(path), err)
		}
	}
}

func TestRecoverExistingRunLeavesActiveControlSocketUntouched(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	config := DaemonConfig{
		RunID: "run-recover-active-control-001", ControlSocketPath: filepath.Join(runDir, "control.sock"),
		QEMU: Config{QMPPath: filepath.Join(runDir, "qmp.sock")},
	}
	createRecoveryJournal(t, runDir, config.RunID, StatePreflight)
	listener, err := net.Listen("unix", config.ControlSocketPath)
	if err != nil {
		t.Fatal(err)
	}
	listener.(*net.UnixListener).SetUnlinkOnClose(false)
	defer func() {
		_ = listener.Close()
		_ = os.Remove(config.ControlSocketPath)
	}()

	recovered, err := recoverExistingRun(context.Background(), config)
	if err != nil {
		t.Fatalf("recover run with active control socket: %v", err)
	}
	if recovered.Result == nil || recovered.Result.Cleanup.PortCleanupVerified == nil || *recovered.Result.Cleanup.PortCleanupVerified {
		t.Fatalf("active control socket cleanup evidence=%+v; want unverified", recovered.Result)
	}
	if len(recovered.Result.Cleanup.Errors) != 1 || !strings.Contains(recovered.Result.Cleanup.Errors[0], "accepts connections") {
		t.Fatalf("active control socket cleanup errors=%v; want it left untouched", recovered.Result.Cleanup.Errors)
	}
	if info, err := os.Lstat(config.ControlSocketPath); err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("active control socket path info=%+v error=%v; want socket left in place", info, err)
	}
}

func TestRecoverExistingRunLeavesNonSocketControlPathUntouched(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	config := DaemonConfig{
		RunID: "run-recover-nonsocket-control-001", ControlSocketPath: filepath.Join(runDir, "control.sock"),
		QEMU: Config{QMPPath: filepath.Join(runDir, "qmp.sock")},
	}
	createRecoveryJournal(t, runDir, config.RunID, StatePreflight)
	want := []byte("preserve non-socket path\n")
	if err := os.WriteFile(config.ControlSocketPath, want, 0o600); err != nil {
		t.Fatal(err)
	}

	recovered, err := recoverExistingRun(context.Background(), config)
	if err != nil {
		t.Fatalf("recover run with non-socket control path: %v", err)
	}
	if recovered.Result == nil || recovered.Result.Cleanup.PortCleanupVerified == nil || *recovered.Result.Cleanup.PortCleanupVerified {
		t.Fatalf("non-socket cleanup evidence=%+v; want unverified", recovered.Result)
	}
	if len(recovered.Result.Cleanup.Errors) != 1 || !strings.Contains(recovered.Result.Cleanup.Errors[0], "not a Unix socket") {
		t.Fatalf("non-socket cleanup errors=%v; want path left untouched", recovered.Result.Cleanup.Errors)
	}
	if got, err := os.ReadFile(config.ControlSocketPath); err != nil || string(got) != string(want) {
		t.Fatalf("non-socket path contents=%q error=%v; want unchanged", got, err)
	}
}

func TestRecoverExistingRunUsesResultUnknownDuringGuestJob(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	config := DaemonConfig{RunID: "run-recover-job-001", QEMU: Config{QMPPath: filepath.Join(runDir, "qmp.sock")}}
	writeTestNativeReadinessArtifact(t, runDir)
	createRecoveryJournal(t, runDir, config.RunID, StateJobRunning)
	command := startRecoveryIdentityHelper(t, runDir, config.QEMU.QMPPath, false)
	killRecoveryHelper(t, command)

	recovered, err := recoverExistingRun(context.Background(), config)
	if err != nil {
		t.Fatalf("recover interrupted guest job: %v", err)
	}
	if recovered.Finalization != "complete" || recovered.Outcome != OutcomeResultUnknown || recovered.Result == nil {
		t.Fatalf("recovered run=%+v; want finalized RESULT_UNKNOWN", recovered)
	}
	if recovered.Result.UncertaintyReason == nil || !strings.Contains(*recovered.Result.UncertaintyReason, "host interruption") {
		t.Fatalf("uncertainty reason=%v; want retained HOST_INTERRUPTED context", recovered.Result.UncertaintyReason)
	}
}

func TestRecoverGuestJobStatePersistsUnknownBeforeReturning(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	const runID = "run-recover-job-store-001"
	store, err := job.OpenStore(runDir, runID)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := job.Decode([]byte(recoveryTestJobJSON))
	if err != nil {
		t.Fatal(err)
	}
	submission, err := store.Accept(spec, job.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.BeginDispatch(submission.Record.JobID); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	result, unknown, known, err := recoverGuestJobState(runDir, runID)
	if err != nil || !unknown || !known || result != nil {
		t.Fatalf("recovered job result=%+v unknown=%t known=%t error=%v", result, unknown, known, err)
	}
	store, err = job.OpenStore(runDir, runID)
	if err != nil {
		t.Fatal(err)
	}
	record, exists, getErr := store.Get()
	closeErr := store.Close()
	if getErr != nil || closeErr != nil || !exists || record.State != job.StateResultUnknown || record.UnknownReason != "HOST_INTERRUPTED" {
		t.Fatalf("durable recovered job=%+v exists=%t get error=%v close error=%v", record, exists, getErr, closeErr)
	}
}

func TestRecoverExistingRunFailsClosedWithoutIdentityAfterPreparation(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	config := DaemonConfig{RunID: "run-recover-missing-identity-001", QEMU: Config{QMPPath: filepath.Join(runDir, "qmp.sock")}}
	createRecoveryJournal(t, runDir, config.RunID, StatePreparing)

	if _, err := recoverExistingRun(context.Background(), config); err == nil {
		t.Fatal("recovered a PREPARING run without an identity record; an orphan could exist")
	}
	recovered, err := ReadJournal(filepath.Join(runDir, "journal"), config.RunID)
	if err != nil || recovered.State != StatePreparing || recovered.Finalization != "in_progress" {
		t.Fatalf("journal changed after fail-closed recovery: run=%+v error=%v", recovered, err)
	}
}

func TestRunDaemonRecoversExistingJournalBeforeCreatingAnother(t *testing.T) {
	root := filepath.Join(t.TempDir(), "run-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	config, configPath := launchTestDaemonConfigAtRoot(t, root, "run-recover-current-001", "exit")
	runDir := filepath.Dir(config.QEMU.QMPPath)
	createRecoveryJournal(t, runDir, config.RunID, StatePreflight)
	if err := WriteDaemonConfig(configPath, config); err != nil {
		t.Fatal(err)
	}
	availableCalls := 0
	err := runDaemonWithPreflightProbes(context.Background(), configPath, time.Second,
		func(string) (uint64, error) { availableCalls++; return 1 << 40, nil },
		func() (runtimeconfig.HostLimits, error) {
			return runtimeconfig.HostLimits{EffectiveVCPUs: 4, AvailableMemoryBytes: 8 << 30}, nil
		},
	)
	if err == nil || !strings.Contains(err.Error(), "was recovered as HOST_INTERRUPTED") {
		t.Fatalf("RunDaemon error=%v; want recovered prior run and required new run ID", err)
	}
	if availableCalls != 0 {
		t.Fatalf("storage preflight was called %d times after recovery; want no new run admission", availableCalls)
	}
	recovered, readErr := ReadJournal(filepath.Join(runDir, "journal"), config.RunID)
	if readErr != nil || recovered.Finalization != "complete" || recovered.Outcome != OutcomeHostInterrupted {
		t.Fatalf("prior run=%+v read error=%v", recovered, readErr)
	}
}

func TestRunDaemonRecoversSiblingOrphanBeforeAdmission(t *testing.T) {
	root := filepath.Join(t.TempDir(), "run-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	priorConfig, priorConfigPath := launchTestDaemonConfigAtRoot(t, root, "run-prior-orphan-001", "exit")
	priorRunDir := filepath.Dir(priorConfig.QEMU.QMPPath)
	createRecoveryJournal(t, priorRunDir, priorConfig.RunID, StateBooting)
	if err := WriteDaemonConfig(priorConfigPath, priorConfig); err != nil {
		t.Fatal(err)
	}
	priorProcess := startRecoveryIdentityHelper(t, priorRunDir, priorConfig.QEMU.QMPPath, true)
	defer reapRecoveryHelper(priorProcess)

	newConfig, newConfigPath := launchTestDaemonConfigAtRoot(t, root, "run-next-001", "exit")
	if err := WriteDaemonConfig(newConfigPath, newConfig); err != nil {
		t.Fatal(err)
	}
	availableCalls := 0
	err := runDaemonWithPreflightProbes(context.Background(), newConfigPath, time.Second,
		func(string) (uint64, error) { availableCalls++; return 1 << 40, nil },
		func() (runtimeconfig.HostLimits, error) { return runtimeconfig.HostLimits{}, nil },
	)
	if err == nil {
		t.Fatal("new run unexpectedly passed resource admission")
	}
	if availableCalls != 0 {
		t.Fatalf("storage preflight calls=%d; host resource block should happen first", availableCalls)
	}
	prior, err := ReadJournal(filepath.Join(priorRunDir, "journal"), priorConfig.RunID)
	if err != nil || prior.Finalization != "complete" || prior.Outcome != OutcomeHostInterrupted {
		t.Fatalf("prior orphan journal=%+v error=%v; want recovered HOST_INTERRUPTED", prior, err)
	}
	if _, status, err := inspectQEMUProcessIdentity(priorRunDir, priorConfig.QEMU.QMPPath); err != nil || status != qemuProcessGone {
		t.Fatalf("prior orphan status=%q error=%v; want gone before new-run admission", status, err)
	}
	newRun, err := ReadJournal(filepath.Join(filepath.Dir(newConfig.QEMU.QMPPath), "journal"), newConfig.RunID)
	if err != nil || newRun.Finalization != "complete" || newRun.Outcome != OutcomeBlocked {
		t.Fatalf("new run admission journal=%+v error=%v; want BLOCKED after prior recovery", newRun, err)
	}
}

func TestRecoverExistingRunLeavesMismatchedProcessUntouched(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	config := DaemonConfig{RunID: "run-recover-mismatch-001", QEMU: Config{QMPPath: filepath.Join(runDir, "qmp.sock")}}
	createRecoveryJournal(t, runDir, config.RunID, StateBooting)
	command := startRecoveryIdentityHelper(t, runDir, config.QEMU.QMPPath, false)
	defer reapRecoveryHelper(command)
	identityPath := filepath.Join(runDir, qemuProcessIdentityFilename)
	data, err := os.ReadFile(identityPath)
	if err != nil {
		t.Fatal(err)
	}
	var identity qemuProcessIdentity
	if err := json.Unmarshal(data, &identity); err != nil {
		t.Fatal(err)
	}
	identity.StartTimeTicks++
	data, err = json.Marshal(identity)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(identityPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := recoverExistingRun(context.Background(), config); err == nil {
		t.Fatal("recovered a mismatched process identity")
	}
	if err := command.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("mismatched process was touched: %v", err)
	}
	recovered, err := ReadJournal(filepath.Join(runDir, "journal"), config.RunID)
	if err != nil || recovered.State != StateBooting || recovered.Finalization != "in_progress" {
		t.Fatalf("journal changed after mismatch: run=%+v error=%v", recovered, err)
	}
}

func TestRecoveryBlocksWhenOwnedProcessGroupStillHasLiveMembers(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	pidFile := filepath.Join(runDir, "child.pid")
	command := exec.Command(os.Args[0], "-test.run=^TestRecoveryProcessGroupOwnerHelper$")
	command.Env = append(os.Environ(), "MACEMU_RECOVERY_GROUP_HELPER=1", "MACEMU_RECOVERY_GROUP_PIDFILE="+pidFile)
	command.Stdout, command.Stderr = io.Discard, io.Discard
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := command.Start(); err != nil {
		t.Fatalf("start process-group owner fixture: %v", err)
	}
	groupID := command.Process.Pid
	groupCleaned := false
	defer func() {
		if !groupCleaned {
			_ = syscall.Kill(-groupID, syscall.SIGKILL)
		}
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	}()

	var childPID int
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(pidFile)
		if err == nil {
			childPID, err = strconv.Atoi(strings.TrimSpace(string(data)))
			if err == nil && childPID > 0 {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if childPID <= 0 {
		t.Fatal("process-group fixture did not report its child PID")
	}
	if err := command.Process.Kill(); err != nil {
		t.Fatalf("kill process-group leader: %v", err)
	}
	if err := command.Wait(); err == nil {
		t.Fatal("process-group leader unexpectedly exited successfully")
	}
	if err := waitForLinuxProcessGroupExit(groupID, 100*time.Millisecond); err == nil || !strings.Contains(err.Error(), "live members") {
		t.Fatalf("process-group wait error=%v; want fail-closed live-member result", err)
	}
	if err := syscall.Kill(-groupID, syscall.SIGKILL); err != nil {
		t.Fatalf("clean up fixture process group %d: %v", groupID, err)
	}
	groupCleaned = true
	if err := waitForLinuxProcessGroupExit(groupID, 2*time.Second); err != nil {
		t.Fatalf("fixture process group remained live after cleanup: %v", err)
	}
	if _, err := os.Stat(pidFile); err != nil {
		t.Fatalf("read child process fixture PID %d: %v", childPID, err)
	}
}

func TestRecoveryProcessGroupOwnerHelper(t *testing.T) {
	if os.Getenv("MACEMU_RECOVERY_GROUP_HELPER") != "1" {
		return
	}
	child := exec.Command(os.Args[0], "-test.run=^TestRecoveryProcessGroupChildHelper$")
	child.Env = append(os.Environ(), "MACEMU_RECOVERY_GROUP_CHILD=1")
	child.Stdout, child.Stderr = io.Discard, io.Discard
	if err := child.Start(); err != nil {
		t.Fatalf("start process-group child fixture: %v", err)
	}
	pidFile := os.Getenv("MACEMU_RECOVERY_GROUP_PIDFILE")
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(child.Process.Pid)+"\n"), 0o600); err != nil {
		t.Fatalf("write process-group child PID: %v", err)
	}
	select {}
}

func TestRecoveryProcessGroupChildHelper(t *testing.T) {
	if os.Getenv("MACEMU_RECOVERY_GROUP_CHILD") == "1" {
		select {}
	}
}

func newRecoveryRunDir(t *testing.T) string {
	t.Helper()
	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return runDir
}

func createRecoveryJournal(t *testing.T, runDir, runID string, finalState LifecycleState) {
	t.Helper()
	journal, err := NewJournal(filepath.Join(runDir, "journal"), runID)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []LifecycleState{StatePreflight, StatePreparing, StateBooting} {
		if err := journal.Transition(state, "recovery test setup"); err != nil {
			t.Fatalf("journal transition %s: %v", state, err)
		}
		if finalState == state {
			break
		}
	}
	if finalState == StateJobRunning {
		if err := journal.TransitionWithOSReady("recovery test setup", validTestOSReadyEvidence()); err != nil {
			t.Fatal(err)
		}
		if err := journal.Transition(StateValidatingCapabilities, "recovery test setup"); err != nil {
			t.Fatal(err)
		}
		if err := journal.TransitionWithValidationReady("recovery test setup", validTestNativeReadinessEvidence()); err != nil {
			t.Fatal(err)
		}
		if err := journal.Transition(StateJobRunning, "recovery test setup"); err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
}

func startRecoveryIdentityHelper(t *testing.T, runDir, qmpPath string, withQMP bool) *exec.Cmd {
	t.Helper()
	command := exec.Command(os.Args[0], "-test.run=^TestQEMUProcessIdentityHelper$")
	command.Env = append(os.Environ(), "MACEMU_QEMU_IDENTITY_HELPER=1")
	if withQMP {
		command.Env = append(command.Env, "MACEMU_QEMU_IDENTITY_QMP="+qmpPath)
	}
	command.Stdout, command.Stderr = io.Discard, io.Discard
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := command.Start(); err != nil {
		t.Fatalf("start recovery helper: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := persistQEMUProcessIdentity(runDir, command, qmpPath); err == nil {
			return command
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = command.Process.Kill()
	_ = command.Wait()
	t.Fatal("could not persist recovery helper identity")
	return nil
}

func killRecoveryHelper(t *testing.T, command *exec.Cmd) {
	t.Helper()
	if err := command.Process.Kill(); err != nil {
		t.Fatalf("kill recovery helper: %v", err)
	}
	if err := command.Wait(); err == nil {
		t.Fatal("recovery helper unexpectedly exited successfully")
	} else {
		var exitError *exec.ExitError
		if !errors.As(err, &exitError) {
			t.Fatalf("wait for recovery helper: %v", err)
		}
	}
}

func reapRecoveryHelper(command *exec.Cmd) {
	if command != nil && command.Process != nil && command.ProcessState == nil {
		_ = command.Process.Kill()
		_ = command.Wait()
	}
}

const recoveryTestJobJSON = `{
  "schema_version": 1,
  "request_id": "request-recovery-001",
  "profile": {"name": "native-cli", "version": 1},
  "source": {"archive": "source.tar", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
  "working_directory": "project",
  "commands": [
    {"argv": ["/usr/bin/xcrun", "swiftc", "Smoke.swift", "-o", "smoke"], "timeout_seconds": 180},
    {"argv": ["./smoke"], "timeout_seconds": 30}
  ],
  "environment": {"LANG": "en_US.UTF-8"},
  "secret_refs": [],
  "artifacts": [],
  "artifact_limit_mib": 512,
  "timeout_seconds": 300
}`
