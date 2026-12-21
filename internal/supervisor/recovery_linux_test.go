//go:build linux

package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"github.com/zxcv859500/macemu/internal/stripenbd"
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

func TestRecoveryFinalizesInterruptedEACSRunAndVerifiesRetainedOverlay(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	runID := "run-recover-eacs-001"
	config := DaemonConfig{
		RunID: runID, ControlSocketPath: filepath.Join(runDir, "control.sock"),
		QEMU:         Config{QMPPath: filepath.Join(runDir, "qmp.sock")},
		VMappleDisks: &VMappleDiskConfig{Qualification: true, RetainForEACS: true},
	}
	createRecoveryJournal(t, runDir, runID, StateBooting)
	journal, err := ReadJournal(filepath.Join(runDir, "journal"), runID)
	if err != nil {
		t.Fatal(err)
	}
	open, err := openJournalForRecovery(filepath.Join(runDir, "journal"), runID, journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := open.TransitionWithOSReady("EACS guest identity verified", validTestOSReadyEvidence()); err != nil {
		t.Fatal(err)
	}
	if err := open.Transition(StateValidatingCapabilities, "EACS native readiness checked"); err != nil {
		t.Fatal(err)
	}
	writeTestNativeReadinessArtifact(t, runDir)
	if err := open.TransitionWithValidationReady("native smoke passed", validTestNativeReadinessEvidence()); err != nil {
		t.Fatal(err)
	}
	if err := open.Transition(StateStopping, "EACS guest stop requested"); err != nil {
		t.Fatal(err)
	}
	if err := open.Close(); err != nil {
		t.Fatal(err)
	}
	shardDir := filepath.Join(runDir, "overlay-shard")
	if err := os.Mkdir(shardDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := stripenbd.Create([]string{filepath.Join(shardDir, "root.shard")}, 1<<20, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if err := stripenbd.WriteDescriptor(filepath.Join(runDir, "root-overlay.shards.json"), store.Descriptor()); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "aux.img.trimmed"), make([]byte, vmappleAuxDiskBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot, err := ReadJournal(filepath.Join(runDir, "journal"), runID)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := finalizeInterruptedRun(config, snapshot, nil)
	if err != nil || recovered.Finalization != "complete" || recovered.Outcome != OutcomeHostInterrupted || recovered.Result == nil {
		t.Fatalf("recovered EACS run=%+v error=%v", recovered, err)
	}
	if !recovered.Result.Cleanup.EACSOverlayRetained || recovered.Result.Cleanup.RunDisksRetained ||
		recovered.Result.Cleanup.QEMUProcessExited == nil || !*recovered.Result.Cleanup.QEMUProcessExited {
		t.Fatalf("recovery omitted verified EACS-only retention: %+v", recovered.Result.Cleanup)
	}
	if recovered.Result.NativeReadiness == nil || recovered.Result.NativeReadiness.ValidatePassed() != nil ||
		recovered.Result.Guest.OSVersion == nil || *recovered.Result.Guest.OSVersion != "14.6.1" {
		t.Fatalf("recovery dropped authenticated guest or native readiness evidence: %+v", recovered.Result)
	}
}

func TestRecoverRunRootStopsVerifiedOrphanWithoutDaemonConfig(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "mr-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	const runID = "run-no-config-001"
	runDir := filepath.Join(root, runID)
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	qmpPath := filepath.Join(runDir, "qmp.sock")
	createRecoveryJournal(t, runDir, runID, StateBooting)
	command := startRecoveryIdentityHelper(t, runDir, qmpPath, true)
	defer reapRecoveryHelper(command)
	controlPath := filepath.Join(runDir, "control.sock")
	controlListener, err := net.Listen("unix", controlPath)
	if err != nil {
		t.Fatal(err)
	}
	controlListener.(*net.UnixListener).SetUnlinkOnClose(false)
	defer func() {
		_ = controlListener.Close()
		_ = os.Remove(controlPath)
	}()
	lock, err := acquireActiveRunRootLock(root)
	if err != nil {
		t.Fatal(err)
	}
	recovered, recoveryErr := recoverRunRoot(context.Background(), root, runID)
	closeErr := lock.Close()
	if recoveryErr != nil || closeErr != nil {
		t.Fatalf("recover configless run=%+v recovery error=%v lock close error=%v", recovered, recoveryErr, closeErr)
	}
	if recovered == nil || recovered.wasFinalized || recovered.run.RunID != runID ||
		recovered.run.Finalization != "complete" || recovered.run.Outcome != OutcomeHostInterrupted {
		t.Fatalf("configless recovery=%+v; want finalized HOST_INTERRUPTED current run", recovered)
	}
	if recovered.run.Result == nil || recovered.run.Result.Cleanup.StopResult == nil ||
		recovered.run.Result.Cleanup.StopResult.Method != "qmp-quit" || !recovered.run.Result.Cleanup.StopResult.ProcessExited {
		t.Fatalf("configless recovery stop evidence=%+v; want verified QMP quit", recovered.run.Result.Cleanup.StopResult)
	}
	if recovered.run.Result.Cleanup.GuestShutdown == nil || *recovered.run.Result.Cleanup.GuestShutdown {
		t.Fatalf("configless recovery inferred guest shutdown: %+v", recovered.run.Result.Cleanup)
	}
	if recovered.run.Result.Cleanup.PortCleanupVerified == nil || *recovered.run.Result.Cleanup.PortCleanupVerified ||
		len(recovered.run.Result.Cleanup.Errors) != 1 || !strings.Contains(recovered.run.Result.Cleanup.Errors[0], "control socket path was not recorded") {
		t.Fatalf("configless cleanup evidence=%+v; want unknown control socket reported", recovered.run.Result.Cleanup)
	}
	if info, err := os.Lstat(controlPath); err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("unrecorded active control socket info=%v error=%v; want path left untouched", info, err)
	}
	if _, status, inspectErr := inspectQEMUProcessIdentity(runDir, qmpPath); inspectErr != nil || status != qemuProcessGone {
		t.Fatalf("configless recovered process status=%q error=%v; want gone", status, inspectErr)
	}
}

func TestRecoverRunRootWithoutDaemonConfigFailsClosedWithoutIdentity(t *testing.T) {
	root := filepath.Join(t.TempDir(), "run-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	const runID = "run-recover-configless-no-identity-001"
	runDir := filepath.Join(root, runID)
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	createRecoveryJournal(t, runDir, runID, StateBooting)
	lock, err := acquireActiveRunRootLock(root)
	if err != nil {
		t.Fatal(err)
	}
	_, recoveryErr := recoverRunRoot(context.Background(), root, runID)
	closeErr := lock.Close()
	if recoveryErr == nil || !strings.Contains(recoveryErr.Error(), "without daemon config") {
		t.Fatalf("configless recovery error=%v; want fail-closed identity requirement", recoveryErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	snapshot, err := ReadJournal(filepath.Join(runDir, "journal"), runID)
	if err != nil || snapshot.State != StateBooting || snapshot.Finalization != "in_progress" {
		t.Fatalf("journal after rejected recovery=%+v error=%v; want unfinished evidence preserved", snapshot, err)
	}
}

func TestRecoverRunRootDoesNotFallbackFromInvalidDaemonConfig(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "mr-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	const runID = "run-invalid-config-001"
	runDir := filepath.Join(root, runID)
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	qmpPath := filepath.Join(runDir, "qmp.sock")
	createRecoveryJournal(t, runDir, runID, StateBooting)
	command := startRecoveryIdentityHelper(t, runDir, qmpPath, true)
	defer reapRecoveryHelper(command)
	if err := os.WriteFile(filepath.Join(runDir, "daemon.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	lock, err := acquireActiveRunRootLock(root)
	if err != nil {
		t.Fatal(err)
	}
	_, recoveryErr := recoverRunRoot(context.Background(), root, runID)
	closeErr := lock.Close()
	if recoveryErr == nil || !strings.Contains(recoveryErr.Error(), "read config for unfinished run") ||
		strings.Contains(recoveryErr.Error(), "without daemon config") {
		t.Fatalf("invalid-config recovery error=%v; want direct config failure without identity fallback", recoveryErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	if _, status, inspectErr := inspectQEMUProcessIdentity(runDir, qmpPath); inspectErr != nil || status != qemuProcessActive {
		t.Fatalf("QEMU identity after rejected config status=%q error=%v; want active orphan left untouched", status, inspectErr)
	}
	snapshot, err := ReadJournal(filepath.Join(runDir, "journal"), runID)
	if err != nil || snapshot.State != StateBooting || snapshot.Finalization != "in_progress" {
		t.Fatalf("journal after rejected config=%+v error=%v; want unfinished evidence preserved", snapshot, err)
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
	// The race-instrumented helper can take longer than one second to exit
	// after QMP quit when this test runs late in the full supervisor suite.
	priorConfig.QEMU.QMPQuitTimeout = 5 * time.Second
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
	runErr := err
	if err == nil {
		t.Fatal("new run unexpectedly passed resource admission")
	}
	if availableCalls != 0 {
		t.Fatalf("storage preflight calls=%d; host resource block should happen first", availableCalls)
	}
	prior, err := ReadJournal(filepath.Join(priorRunDir, "journal"), priorConfig.RunID)
	if err != nil || prior.Finalization != "complete" || prior.Outcome != OutcomeHostInterrupted {
		t.Fatalf("RunDaemon error=%v; prior orphan journal=%+v read error=%v; want recovered HOST_INTERRUPTED", runErr, prior, err)
	}
	if _, status, err := inspectQEMUProcessIdentity(priorRunDir, priorConfig.QEMU.QMPPath); err != nil || status != qemuProcessGone {
		t.Fatalf("prior orphan status=%q error=%v; want gone before new-run admission", status, err)
	}
	newRun, err := ReadJournal(filepath.Join(filepath.Dir(newConfig.QEMU.QMPPath), "journal"), newConfig.RunID)
	if err != nil || newRun.Finalization != "complete" || newRun.Outcome != OutcomeBlocked {
		t.Fatalf("new run admission journal=%+v error=%v; want BLOCKED after prior recovery", newRun, err)
	}
}

func TestRunDaemonPreservesUncommittedResultAndRecoversAsInterrupted(t *testing.T) {
	root := filepath.Join(t.TempDir(), "run-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	config, configPath := launchTestDaemonConfigAtRoot(t, root, "run-uncommitted-result-001", "exit")
	if err := WriteDaemonConfig(configPath, config); err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Dir(config.QEMU.QMPPath)
	originalResult := createUncommittedBlockedResult(t, runDir, config.RunID)
	snapshot, err := ReadJournal(filepath.Join(runDir, "journal"), config.RunID)
	if err != nil || snapshot.Finalization != "uncommitted_result" {
		t.Fatalf("before recovery snapshot=%+v error=%v; want uncommitted result", snapshot, err)
	}

	availableCalls := 0
	err = runDaemonWithPreflightProbes(context.Background(), configPath, time.Second,
		func(string) (uint64, error) { availableCalls++; return 1 << 40, nil },
		func() (runtimeconfig.HostLimits, error) {
			return runtimeconfig.HostLimits{EffectiveVCPUs: 4, AvailableMemoryBytes: 8 << 30}, nil
		},
	)
	if err == nil || !strings.Contains(err.Error(), "was recovered as HOST_INTERRUPTED") {
		t.Fatalf("RunDaemon error=%v; want interrupted recovery with a new run ID required", err)
	}
	if availableCalls != 0 {
		t.Fatalf("storage preflight was called %d times after recovering the prior result", availableCalls)
	}
	recovered, err := ReadJournal(filepath.Join(runDir, "journal"), config.RunID)
	if err != nil || recovered.Finalization != "complete" || recovered.Outcome != OutcomeHostInterrupted || recovered.Result == nil {
		t.Fatalf("recovered journal=%+v error=%v; want finalized HOST_INTERRUPTED", recovered, err)
	}
	if len(recovered.Result.Limitations) == 0 || !strings.Contains(strings.Join(recovered.Result.Limitations, " "), "not used to infer success") {
		t.Fatalf("recovery limitations=%v; want uncommitted-result warning", recovered.Result.Limitations)
	}
	journalDir := filepath.Join(runDir, "journal", config.RunID)
	backups, err := filepath.Glob(filepath.Join(journalDir, "result.uncommitted-*.json"))
	if err != nil || len(backups) != 1 {
		t.Fatalf("uncommitted backups=%v error=%v; want exactly one preserved file", backups, err)
	}
	backupResult, err := os.ReadFile(backups[0])
	if err != nil || string(backupResult) != string(originalResult) {
		t.Fatalf("preserved result length=%d error=%v; want exact prior bytes", len(backupResult), err)
	}
	var prior FinalRunResult
	if err := json.Unmarshal(backupResult, &prior); err != nil || prior.Outcome != OutcomeBlocked {
		t.Fatalf("prior uncommitted result=%+v error=%v; want preserved blocked result", prior, err)
	}
}

func TestRecoverExistingRunReusesDurableUncommittedBackup(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	const runID = "run-recover-existing-backup-001"
	original := createUncommittedBlockedResult(t, runDir, runID)
	digest := sha256.Sum256(original)
	backupPath := filepath.Join(runDir, "journal", runID, "result.uncommitted-"+hex.EncodeToString(digest[:])+".json")
	if err := os.WriteFile(backupPath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	config := DaemonConfig{RunID: runID, QEMU: Config{QMPPath: filepath.Join(runDir, "qmp.sock")}}
	recovered, err := recoverExistingRun(context.Background(), config)
	if err != nil || recovered.Finalization != "complete" || recovered.Outcome != OutcomeHostInterrupted {
		t.Fatalf("recovered run=%+v error=%v; want HOST_INTERRUPTED with a preexisting durable backup", recovered, err)
	}
	if got, err := os.ReadFile(backupPath); err != nil || string(got) != string(original) {
		t.Fatalf("existing backup changed: length=%d error=%v", len(got), err)
	}
}

func TestRecoverExistingRunRefusesConflictingUncommittedBackup(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	const runID = "run-recover-conflicting-backup-001"
	original := createUncommittedBlockedResult(t, runDir, runID)
	digest := sha256.Sum256(original)
	backupPath := filepath.Join(runDir, "journal", runID, "result.uncommitted-"+hex.EncodeToString(digest[:])+".json")
	conflicting := []byte("different backup content\n")
	if err := os.WriteFile(backupPath, conflicting, 0o600); err != nil {
		t.Fatal(err)
	}
	config := DaemonConfig{RunID: runID, QEMU: Config{QMPPath: filepath.Join(runDir, "qmp.sock")}}
	if _, err := recoverExistingRun(context.Background(), config); err == nil || !strings.Contains(err.Error(), "backup has different content") {
		t.Fatalf("recovery error=%v; want conflicting backup to fail closed", err)
	}
	resultPath := filepath.Join(runDir, "journal", runID, "result.json")
	if got, err := os.ReadFile(resultPath); err != nil || string(got) != string(original) {
		t.Fatalf("prior uncommitted result changed: length=%d error=%v", len(got), err)
	}
	if got, err := os.ReadFile(backupPath); err != nil || string(got) != string(conflicting) {
		t.Fatalf("conflicting backup changed: %q error=%v", got, err)
	}
}

func TestRecoverExistingRunFailsClosedOnMalformedUncommittedResult(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	const runID = "run-recover-malformed-result-001"
	createUncommittedBlockedResult(t, runDir, runID)
	resultPath := filepath.Join(runDir, "journal", runID, "result.json")
	if err := os.WriteFile(resultPath, []byte("{broken result\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config := DaemonConfig{RunID: runID, QEMU: Config{QMPPath: filepath.Join(runDir, "qmp.sock")}}
	if _, err := recoverExistingRun(context.Background(), config); err == nil || !strings.Contains(err.Error(), "preserve uncommitted result") {
		t.Fatalf("recovery error=%v; want fail-closed invalid uncommitted result", err)
	}
	if got, err := os.ReadFile(resultPath); err != nil || string(got) != "{broken result\n" {
		t.Fatalf("malformed prior result=%q error=%v; want unchanged", got, err)
	}
	journalDir := filepath.Join(runDir, "journal", runID)
	backups, err := filepath.Glob(filepath.Join(journalDir, "result.uncommitted-*.json"))
	if err != nil || len(backups) != 0 {
		t.Fatalf("uncommitted backups=%v error=%v; malformed content must not be retained as a valid result", backups, err)
	}
}

func TestRecoverExistingRunFailsClosedOnMismatchedUncommittedResult(t *testing.T) {
	sourceDir := newRecoveryRunDir(t)
	const sourceRunID = "run-source-uncommitted-001"
	priorBytes := createUncommittedBlockedResult(t, sourceDir, sourceRunID)
	var prior FinalRunResult
	if err := json.Unmarshal(priorBytes, &prior); err != nil {
		t.Fatal(err)
	}
	const targetRunID = "run-target-uncommitted-001"
	mismatchedBytes, err := json.Marshal(prior)
	if err != nil {
		t.Fatal(err)
	}
	targetDir := newRecoveryRunDir(t)
	createRecoveryJournal(t, targetDir, targetRunID, StatePreflight)
	resultPath := filepath.Join(targetDir, "journal", targetRunID, "result.json")
	if err := os.WriteFile(resultPath, mismatchedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	config := DaemonConfig{RunID: targetRunID, QEMU: Config{QMPPath: filepath.Join(targetDir, "qmp.sock")}}
	if _, err := recoverExistingRun(context.Background(), config); err == nil || !strings.Contains(err.Error(), "identity or schema") {
		t.Fatalf("recovery error=%v; want mismatched result identity to fail closed", err)
	}
	if got, err := os.ReadFile(resultPath); err != nil || string(got) != string(mismatchedBytes) {
		t.Fatalf("mismatched prior result changed: length=%d error=%v", len(got), err)
	}
	backups, err := filepath.Glob(filepath.Join(targetDir, "journal", targetRunID, "result.uncommitted-*.json"))
	if err != nil || len(backups) != 0 {
		t.Fatalf("uncommitted backups=%v error=%v; mismatched content must not be retained", backups, err)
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

func TestRecoveryBlocksWhenDetachedQEMUDescendantSurvives(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	pidFile := filepath.Join(runDir, "detached-child.pid")
	command := exec.Command(os.Args[0], "-test.run=^TestRecoveryDetachedProcessOwnerHelper$")
	command.Env = append(os.Environ(), "MACEMU_RECOVERY_DETACHED_OWNER=1", "MACEMU_RECOVERY_DETACHED_PIDFILE="+pidFile)
	command.Stdout, command.Stderr = io.Discard, io.Discard
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := command.Start(); err != nil {
		t.Fatalf("start detached-process owner fixture: %v", err)
	}
	groupID := command.Process.Pid
	var descendants []linuxProcessInstance
	var detachedChild linuxProcessInstance
	defer func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
		if detachedChild.pid > 0 {
			if stat, err := readLinuxProcessStat(detachedChild.pid); err == nil && stat.startTimeTicks == detachedChild.startTimeTicks && stat.state != "Z" && stat.state != "X" {
				_ = syscall.Kill(detachedChild.pid, syscall.SIGKILL)
			}
		}
		_ = waitForLinuxProcessGroupAndDescendantsExit(groupID, descendants, 2*time.Second)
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
		t.Fatal("detached-process fixture did not report its child PID")
	}
	childStat, err := readLinuxProcessStat(childPID)
	if err != nil {
		t.Fatalf("inspect detached child: %v", err)
	}
	detachedChild = linuxProcessInstance{pid: childPID, startTimeTicks: childStat.startTimeTicks}
	rootStat, err := readLinuxProcessStat(command.Process.Pid)
	if err != nil {
		t.Fatalf("inspect fixture root: %v", err)
	}
	if childStat.processGroup == rootStat.processGroup {
		t.Fatalf("fixture child process group=%d, want detached from root group %d", childStat.processGroup, rootStat.processGroup)
	}
	descendants, err = snapshotLinuxProcessDescendants(command.Process.Pid)
	if err != nil {
		t.Fatalf("snapshot QEMU descendants: %v", err)
	}
	if len(descendants) != 1 || descendants[0] != detachedChild {
		t.Fatalf("captured descendants=%+v, want detached child %+v", descendants, detachedChild)
	}
	if err := command.Process.Kill(); err != nil {
		t.Fatalf("kill detached-process owner fixture: %v", err)
	}
	if err := command.Wait(); err == nil {
		t.Fatal("detached-process owner fixture unexpectedly exited successfully")
	}
	if err := waitForLinuxProcessGroupAndDescendantsExit(groupID, descendants, 100*time.Millisecond); err == nil || !strings.Contains(err.Error(), "live detached descendants") {
		t.Fatalf("process cleanup error=%v, want fail-closed detached-descendant result", err)
	}
	if err := syscall.Kill(detachedChild.pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("kill captured detached child %d: %v", detachedChild.pid, err)
	}
	if err := waitForLinuxProcessGroupAndDescendantsExit(groupID, descendants, 2*time.Second); err != nil {
		t.Fatalf("detached child remained live after cleanup: %v", err)
	}
}

func TestRecoveryDetachedProcessOwnerHelper(t *testing.T) {
	if os.Getenv("MACEMU_RECOVERY_DETACHED_OWNER") != "1" {
		return
	}
	child := exec.Command(os.Args[0], "-test.run=^TestRecoveryDetachedProcessChildHelper$")
	child.Env = append(os.Environ(), "MACEMU_RECOVERY_DETACHED_CHILD=1")
	child.Stdout, child.Stderr = io.Discard, io.Discard
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := child.Start(); err != nil {
		t.Fatalf("start detached process fixture: %v", err)
	}
	pidFile := os.Getenv("MACEMU_RECOVERY_DETACHED_PIDFILE")
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(child.Process.Pid)+"\n"), 0o600); err != nil {
		t.Fatalf("write detached child PID: %v", err)
	}
	select {}
}

func TestQEMUDescendantRecorderRetainsReparentedProcess(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	qmpPath := filepath.Join(runDir, "qmp.sock")
	pidPath := filepath.Join(runDir, "descendant.pid")
	config := DaemonConfig{
		RunID: "run-recover-persisted-descendants-001", ControlSocketPath: filepath.Join(runDir, "control.sock"),
		QEMU: Config{QMPPath: qmpPath, QMPQuitTimeout: 100 * time.Millisecond},
	}
	createRecoveryJournal(t, runDir, config.RunID, StateBooting)
	executable, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(executable, "-test.run=^TestQEMUDescendantRecorderRootHelper$")
	command.Env = append(os.Environ(), "MACEMU_DESCENDANT_RECORDER_ROOT=1", "MACEMU_DESCENDANT_RECORDER_PID="+pidPath)
	command.Stdout, command.Stderr = io.Discard, io.Discard
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := command.Start(); err != nil {
		t.Fatalf("start recorder root helper: %v", err)
	}
	rootExited := false
	done := make(chan struct{})
	doneClosed := false
	var childPID int
	var child linuxProcessInstance
	defer func() {
		if !doneClosed {
			close(done)
		}
		if !rootExited {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
		if child.pid == 0 {
			if data, readErr := os.ReadFile(pidPath); readErr == nil {
				child.pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
				if stat, statErr := readLinuxProcessStat(child.pid); statErr == nil {
					child.startTimeTicks = stat.startTimeTicks
				}
			}
		}
		if child.pid > 0 {
			if stat, statErr := readLinuxProcessStat(child.pid); statErr == nil && stat.startTimeTicks == child.startTimeTicks && stat.state != "Z" && stat.state != "X" {
				_ = syscall.Kill(child.pid, syscall.SIGKILL)
			}
		}
	}()
	supported, err := persistQEMUProcessIdentity(runDir, command, qmpPath)
	if err != nil || !supported {
		t.Fatalf("persist helper identity supported=%t error=%v", supported, err)
	}
	identity, status, err := inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil || status != qemuProcessActive {
		t.Fatalf("inspect active helper status=%q error=%v", status, err)
	}
	startQEMUDescendantRecorder(runDir, qmpPath, done)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if data, readErr := os.ReadFile(pidPath); readErr == nil {
			childPID, _ = strconv.Atoi(strings.TrimSpace(string(data)))
		}
		if childPID > 0 {
			if stat, statErr := readLinuxProcessStat(childPID); statErr == nil {
				child = linuxProcessInstance{pid: childPID, startTimeTicks: stat.startTimeTicks}
				if recorded, loadErr := loadLinuxRecordedDescendants(runDir, identity); loadErr == nil {
					if containsLinuxProcessInstance(recorded, child) {
						break
					}
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if childPID <= 0 || child.pid <= 0 {
		t.Fatal("detached descendant helper did not start")
	}
	if recorded, err := loadLinuxRecordedDescendants(runDir, identity); err != nil || !containsLinuxProcessInstance(recorded, child) {
		t.Fatalf("recorded descendants=%+v error=%v; want %v", recorded, err, child)
	}
	if err := command.Process.Kill(); err != nil {
		t.Fatalf("kill recorder root helper: %v", err)
	}
	if err := command.Wait(); err == nil {
		t.Fatal("recorder root helper unexpectedly exited successfully")
	}
	rootExited = true
	close(done)
	doneClosed = true
	stat, err := readLinuxProcessStat(childPID)
	if err != nil || stat.parentPID == command.Process.Pid {
		t.Fatalf("child parent PID=%d error=%v; want child reparented from QEMU root %d", stat.parentPID, err, command.Process.Pid)
	}
	if _, err := recoverExistingRun(context.Background(), config); err == nil || !strings.Contains(err.Error(), "live detached descendants") {
		t.Fatalf("recovery error=%v; want fail-closed live-descendant result", err)
	}
	if stat, statErr := readLinuxProcessStat(child.pid); statErr == nil && stat.startTimeTicks == child.startTimeTicks && stat.state != "Z" && stat.state != "X" {
		if err := syscall.Kill(child.pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			t.Fatalf("kill reparented child: %v", err)
		}
	}
	recovered, err := recoverExistingRun(context.Background(), config)
	if err != nil {
		t.Fatalf("recovery after reparented child cleanup: %v", err)
	}
	if recovered.Finalization != "complete" || recovered.Outcome != OutcomeHostInterrupted {
		t.Fatalf("recovered run=%+v; want finalized HOST_INTERRUPTED after owned descendant exited", recovered)
	}

	if err := os.WriteFile(filepath.Join(runDir, linuxDescendantRecordFilename), []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadLinuxRecordedDescendants(runDir, identity); err == nil {
		t.Fatal("malformed descendant record was accepted")
	}
}

func TestQEMUDescendantRecorderCapturesAdoptedProcessAfterSamplingGap(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	pidPath := filepath.Join(runDir, "adopted-descendant.pid")
	helper := exec.Command(os.Args[0], "-test.run=^TestQEMUDescendantRecorderAdoptedSubreaperHelper$")
	helper.Env = append(os.Environ(), "MACEMU_DESCENDANT_ADOPTED_HELPER=1", "MACEMU_DESCENDANT_ADOPTED_RUN_DIR="+runDir)
	helper.Stdout, helper.Stderr = os.Stderr, os.Stderr
	helper.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := helper.Start(); err != nil {
		t.Fatalf("start child-subreaper helper: %v", err)
	}
	waited := make(chan error, 1)
	go func() { waited <- helper.Wait() }()
	select {
	case err := <-waited:
		if err != nil {
			t.Fatalf("child-subreaper recovery helper: %v", err)
		}
	case <-time.After(15 * time.Second):
		_ = helper.Process.Kill()
		<-waited
		if data, err := os.ReadFile(pidPath); err == nil {
			pid, _ := strconv.Atoi(strings.TrimSpace(string(data)))
			if _, statErr := readLinuxProcessStat(pid); statErr == nil {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
		t.Fatal("child-subreaper recovery helper timed out")
	}
	snapshot, err := ReadJournal(filepath.Join(runDir, "journal"), "run-descendant-adopted-gap-001")
	if err != nil {
		t.Fatalf("read recovered journal: %v", err)
	}
	if snapshot.Finalization != "complete" || snapshot.State != StateFinished || snapshot.Outcome != OutcomeHostInterrupted {
		t.Fatalf("recovered journal=%+v; want completed interrupted run", snapshot)
	}
}

func TestQEMUDescendantRecorderAdoptedSubreaperHelper(t *testing.T) {
	if os.Getenv("MACEMU_DESCENDANT_ADOPTED_HELPER") != "1" {
		return
	}
	runDir := os.Getenv("MACEMU_DESCENDANT_ADOPTED_RUN_DIR")
	if err := EnableChildSubreaper(); err != nil {
		t.Fatalf("enable child subreaper: %v", err)
	}
	qmpPath := filepath.Join(runDir, "qmp.sock")
	triggerPath := filepath.Join(runDir, "spawn-detached-child")
	pidPath := filepath.Join(runDir, "adopted-descendant.pid")
	config := DaemonConfig{
		RunID: "run-descendant-adopted-gap-001", ControlSocketPath: filepath.Join(runDir, "control.sock"),
		QEMU: Config{QMPPath: qmpPath, QMPQuitTimeout: 100 * time.Millisecond},
	}
	createRecoveryJournal(t, runDir, config.RunID, StateBooting)
	executable, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	root := exec.Command(executable, "-test.run=^TestQEMUDescendantRecorderSamplingGapRootHelper$")
	root.Env = append(os.Environ(), "MACEMU_DESCENDANT_GAP_ROOT=1", "MACEMU_DESCENDANT_GAP_TRIGGER="+triggerPath, "MACEMU_DESCENDANT_GAP_PID="+pidPath)
	root.Stdout, root.Stderr = io.Discard, io.Discard
	root.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := root.Start(); err != nil {
		t.Fatalf("start QEMU sampling-gap helper: %v", err)
	}
	rootWaited := false
	done := make(chan struct{})
	doneClosed := false
	var child linuxProcessInstance
	childReaped := false
	defer func() {
		if !doneClosed {
			close(done)
		}
		if !rootWaited {
			_ = root.Process.Kill()
			_ = root.Wait()
		}
		if child.pid == 0 {
			if data, readErr := os.ReadFile(pidPath); readErr == nil {
				child.pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
				if stat, statErr := readLinuxProcessStat(child.pid); statErr == nil {
					child.startTimeTicks = stat.startTimeTicks
				}
			}
		}
		if child.pid > 0 && !childReaped {
			if stat, statErr := readLinuxProcessStat(child.pid); statErr == nil && stat.startTimeTicks == child.startTimeTicks && stat.state != "Z" && stat.state != "X" {
				_ = syscall.Kill(child.pid, syscall.SIGKILL)
				var status syscall.WaitStatus
				_, _ = syscall.Wait4(child.pid, &status, 0, nil)
			}
		}
	}()
	if supported, err := persistQEMUProcessIdentity(runDir, root, qmpPath); err != nil || !supported {
		t.Fatalf("persist QEMU sampling-gap identity supported=%t error=%v", supported, err)
	}
	identity, status, err := inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil || status != qemuProcessActive {
		t.Fatalf("inspect sampling-gap root status=%q error=%v", status, err)
	}
	ready := startQEMUDescendantRecorder(runDir, qmpPath, done)
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("descendant recorder did not complete its initial sample")
	}
	if err := os.WriteFile(triggerPath, []byte("spawn\n"), 0o600); err != nil {
		t.Fatalf("release QEMU helper to spawn detached child: %v", err)
	}
	rootWait := make(chan error, 1)
	go func() { rootWait <- root.Wait() }()
	select {
	case err := <-rootWait:
		if err != nil {
			t.Fatalf("QEMU sampling-gap root helper: %v", err)
		}
		rootWaited = true
	case <-time.After(5 * time.Second):
		t.Fatal("QEMU sampling-gap root did not exit")
	}
	data, err := os.ReadFile(pidPath)
	if err != nil {
		t.Fatalf("read detached child PID: %v", err)
	}
	child.pid, err = strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || child.pid <= 0 {
		t.Fatalf("parse detached child PID %q: %v", data, err)
	}
	stat, err := readLinuxProcessStat(child.pid)
	if err != nil {
		t.Fatalf("inspect adopted child: %v", err)
	}
	child.startTimeTicks = stat.startTimeTicks
	if stat.parentPID != os.Getpid() {
		t.Fatalf("adopted child parent PID=%d; want child subreaper %d", stat.parentPID, os.Getpid())
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		recorded, loadErr := loadLinuxRecordedDescendants(runDir, identity)
		if loadErr == nil && containsLinuxProcessInstance(recorded, child) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if recorded, loadErr := loadLinuxRecordedDescendants(runDir, identity); loadErr != nil || !containsLinuxProcessInstance(recorded, child) {
		adopted, adoptedErr := snapshotLinuxAdoptedQEMUDescendants(identity)
		t.Fatalf("adopted child was not durably recorded: descendants=%+v error=%v adopted=%+v adopted_error=%v want=%+v stat=%+v supervisor_pgrp=%d", recorded, loadErr, adopted, adoptedErr, child, stat, syscall.Getpgrp())
	}
	if _, err := recoverExistingRun(context.Background(), config); err == nil || !strings.Contains(err.Error(), "live detached descendants") {
		t.Fatalf("recovery error=%v; want fail-closed live adopted descendant", err)
	}
	if err := waitForQEMUProcessGroupAndDescendantsExit(runDir, qmpPath, identity.ProcessGroup, 100*time.Millisecond); err == nil || !strings.Contains(err.Error(), "live detached descendants") {
		t.Fatalf("normal shutdown cleanup error=%v; want live adopted descendant to keep the run unfinished", err)
	}
	if err := syscall.Kill(child.pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("kill adopted child: %v", err)
	}
	var statusAfterKill syscall.WaitStatus
	if waitedPID, err := syscall.Wait4(child.pid, &statusAfterKill, 0, nil); err != nil || waitedPID != child.pid {
		t.Fatalf("reap adopted child pid=%d error=%v; want %d", waitedPID, err, child.pid)
	}
	childReaped = true
	close(done)
	doneClosed = true
	if err := waitForQEMUProcessGroupAndDescendantsExit(runDir, qmpPath, identity.ProcessGroup, 2*time.Second); err != nil {
		t.Fatalf("normal shutdown cleanup after adopted descendant exit: %v", err)
	}
	recovered, err := recoverExistingRun(context.Background(), config)
	if err != nil {
		t.Fatalf("recovery after adopted descendant exit: %v", err)
	}
	if recovered.Finalization != "complete" || recovered.Outcome != OutcomeHostInterrupted {
		t.Fatalf("recovered run=%+v; want finalized HOST_INTERRUPTED after adopted child exit", recovered)
	}
}

func TestQEMUDescendantRecorderSamplingGapRootHelper(t *testing.T) {
	if os.Getenv("MACEMU_DESCENDANT_GAP_ROOT") != "1" {
		return
	}
	triggerPath := os.Getenv("MACEMU_DESCENDANT_GAP_TRIGGER")
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(triggerPath); err == nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := os.Stat(triggerPath); err != nil {
		t.Fatalf("wait for sampling-gap trigger: %v", err)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestQEMUDescendantRecorderSamplingGapChildHelper$")
	child.Env = append(os.Environ(), "MACEMU_DESCENDANT_GAP_CHILD=1")
	child.Stdout, child.Stderr = io.Discard, io.Discard
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := child.Start(); err != nil {
		t.Fatalf("start escaped QEMU descendant: %v", err)
	}
	if err := os.WriteFile(os.Getenv("MACEMU_DESCENDANT_GAP_PID"), []byte(strconv.Itoa(child.Process.Pid)+"\n"), 0o600); err != nil {
		_ = child.Process.Kill()
		_, _ = child.Process.Wait()
		t.Fatalf("write escaped descendant PID: %v", err)
	}
	if err := child.Process.Release(); err != nil {
		t.Fatalf("release escaped descendant process handle: %v", err)
	}
}

func TestQEMUDescendantRecorderSamplingGapChildHelper(t *testing.T) {
	if os.Getenv("MACEMU_DESCENDANT_GAP_CHILD") == "1" {
		select {}
	}
}

func TestRecoverExistingRunRejectsCorruptDescendantRecord(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	config := DaemonConfig{
		RunID: "run-recover-corrupt-descendants-001", ControlSocketPath: filepath.Join(runDir, "control.sock"),
		QEMU: Config{QMPPath: filepath.Join(runDir, "qmp.sock")},
	}
	createRecoveryJournal(t, runDir, config.RunID, StateBooting)
	command := startRecoveryIdentityHelper(t, runDir, config.QEMU.QMPPath, true)
	defer reapRecoveryHelper(command)
	if err := os.WriteFile(filepath.Join(runDir, linuxDescendantRecordFilename), []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := recoverExistingRun(context.Background(), config); err == nil || !strings.Contains(err.Error(), "verify recorded QEMU descendants") {
		t.Fatalf("recovery error=%v; want corrupt descendant record to fail closed", err)
	}
	if _, status, err := inspectQEMUProcessIdentity(runDir, config.QEMU.QMPPath); err != nil || status != qemuProcessActive {
		t.Fatalf("QEMU status after rejected recovery=%q error=%v; want active orphan left untouched", status, err)
	}
}

func containsLinuxProcessInstance(instances []linuxProcessInstance, want linuxProcessInstance) bool {
	for _, instance := range instances {
		if instance == want {
			return true
		}
	}
	return false
}

func TestQEMUParentDeathSignalStopsOwnedChild(t *testing.T) {
	runDir := newRecoveryRunDir(t)
	pidPath := filepath.Join(runDir, "qemu-child.pid")
	executable, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	parent := exec.Command(executable, "-test.run=^TestQEMUDeathSignalParentHelper$")
	parent.Env = append(os.Environ(), "MACEMU_QEMU_DEATH_SIGNAL_PARENT=1", "MACEMU_QEMU_DEATH_SIGNAL_PID="+pidPath)
	parent.Stdout, parent.Stderr = io.Discard, io.Discard
	parent.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := parent.Start(); err != nil {
		t.Fatalf("start QEMU parent-death helper: %v", err)
	}
	var child linuxProcessInstance
	parentExited := false
	defer func() {
		if !parentExited {
			_ = parent.Process.Kill()
			_ = parent.Wait()
		}
		if child.pid == 0 {
			if data, readErr := os.ReadFile(pidPath); readErr == nil {
				child.pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
				if stat, statErr := readLinuxProcessStat(child.pid); statErr == nil {
					child.startTimeTicks = stat.startTimeTicks
				}
			}
		}
		if child.pid > 0 {
			if stat, statErr := readLinuxProcessStat(child.pid); statErr == nil && stat.startTimeTicks == child.startTimeTicks && stat.state != "Z" && stat.state != "X" {
				_ = syscall.Kill(child.pid, syscall.SIGKILL)
			}
		}
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		data, readErr := os.ReadFile(pidPath)
		if readErr == nil {
			pid, parseErr := strconv.Atoi(strings.TrimSpace(string(data)))
			if parseErr == nil && pid > 0 {
				stat, statErr := readLinuxProcessStat(pid)
				if statErr == nil {
					child = linuxProcessInstance{pid: pid, startTimeTicks: stat.startTimeTicks}
					break
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if child.pid <= 0 {
		t.Fatal("QEMU child helper did not start")
	}
	if attrs := qemuProcessSysProcAttr(); attrs == nil || !attrs.Setpgid || attrs.Pdeathsig != syscall.SIGTERM {
		t.Fatalf("QEMU SysProcAttr=%+v; want process group and SIGTERM parent-death signal", attrs)
	}
	if err := parent.Process.Kill(); err != nil {
		t.Fatalf("kill QEMU parent helper: %v", err)
	}
	if err := parent.Wait(); err == nil {
		t.Fatal("QEMU parent helper unexpectedly exited successfully")
	}
	parentExited = true

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		stat, statErr := readLinuxProcessStat(child.pid)
		if errors.Is(statErr, os.ErrNotExist) || (statErr == nil && (stat.state == "Z" || stat.state == "X")) {
			return
		}
		if statErr != nil {
			t.Fatalf("inspect QEMU child after parent exit: %v", statErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("QEMU child remained live after its supervisor parent exited")
}

func TestQEMUDeathSignalParentHelper(t *testing.T) {
	if os.Getenv("MACEMU_QEMU_DEATH_SIGNAL_PARENT") != "1" {
		return
	}
	child := exec.Command(os.Args[0], "-test.run=^TestQEMUDeathSignalChildHelper$")
	child.Env = append(os.Environ(), "MACEMU_QEMU_DEATH_SIGNAL_PARENT=0", "MACEMU_QEMU_DEATH_SIGNAL_CHILD=1")
	child.Stdout, child.Stderr = io.Discard, io.Discard
	child.SysProcAttr = qemuProcessSysProcAttr()
	if _, err := startQEMUProcess(child); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("MACEMU_QEMU_DEATH_SIGNAL_PID"), []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
		_ = child.Process.Kill()
		t.Fatal(err)
	}
	select {}
}

func TestQEMUDeathSignalChildHelper(t *testing.T) {
	if os.Getenv("MACEMU_QEMU_DEATH_SIGNAL_CHILD") == "1" {
		select {}
	}
}

func TestQEMUDescendantRecorderRootHelper(t *testing.T) {
	if os.Getenv("MACEMU_DESCENDANT_RECORDER_ROOT") != "1" {
		return
	}
	child := exec.Command(os.Args[0], "-test.run=^TestQEMUDescendantRecorderChildHelper$")
	child.Env = append(os.Environ(), "MACEMU_DESCENDANT_RECORDER_ROOT=0", "MACEMU_DESCENDANT_RECORDER_CHILD=1")
	child.Stdout, child.Stderr = io.Discard, io.Discard
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("MACEMU_DESCENDANT_RECORDER_PID"), []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
		_ = child.Process.Kill()
		t.Fatal(err)
	}
	select {}
}

func TestQEMUDescendantRecorderChildHelper(t *testing.T) {
	if os.Getenv("MACEMU_DESCENDANT_RECORDER_CHILD") == "1" {
		select {}
	}
}

func TestRecoveryDetachedProcessChildHelper(t *testing.T) {
	if os.Getenv("MACEMU_RECOVERY_DETACHED_CHILD") == "1" {
		select {}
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

func createUncommittedBlockedResult(t *testing.T, runDir, runID string) []byte {
	t.Helper()
	journal, err := NewJournal(filepath.Join(runDir, "journal"), runID)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(StatePreflight, "test fixture"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(OutcomeBlocked, "test fixture was blocked"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	journalDir := filepath.Join(runDir, "journal", runID)
	resultPath := filepath.Join(journalDir, "result.json")
	result, err := os.ReadFile(resultPath)
	if err != nil {
		t.Fatal(err)
	}
	eventPath := filepath.Join(journalDir, "events.jsonl")
	events, err := os.ReadFile(eventPath)
	if err != nil {
		t.Fatal(err)
	}
	records := strings.Split(strings.TrimSuffix(string(events), "\n"), "\n")
	if len(records) != 3 {
		t.Fatalf("fixture event records=%d; want CREATED, PREFLIGHT, FINISHED", len(records))
	}
	if err := os.WriteFile(eventPath, []byte(strings.Join(records[:2], "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return result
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
