package supervisor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/job"
	"github.com/zxcv859500/macemu/internal/readiness"
	"github.com/zxcv859500/macemu/internal/runevidence"
	"github.com/zxcv859500/macemu/internal/runtimeconfig"
	"github.com/zxcv859500/macemu/internal/storage"
)

func TestGuestJobCollectionJournalReason(t *testing.T) {
	tests := []struct {
		name     string
		document *job.JobResultDocument
		want     string
	}{
		{
			name: "missing result document",
			want: "guest job completed; result document unavailable",
		},
		{
			name:     "no declarations",
			document: &job.JobResultDocument{},
			want:     "guest command sequence completed; no artifact declarations were submitted",
		},
		{
			name:     "collection result missing",
			document: &job.JobResultDocument{ExpectedArtifacts: []job.Artifact{{Path: "project/app", Required: true}}},
			want:     "guest command sequence completed; declared artifact collection result unavailable",
		},
		{
			name: "declared artifacts collected",
			document: &job.JobResultDocument{
				ExpectedArtifacts: []job.Artifact{{Path: "project/app", Required: true}},
				Collection:        &job.CollectionResult{},
			},
			want: "guest command sequence and declared artifact collection completed",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := guestJobCollectionJournalReason(test.document); got != test.want {
				t.Fatalf("guestJobCollectionJournalReason() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestWaitForNativeValidationStartUnblocksOnReadinessCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	start := make(chan struct{})
	cancel()
	if err := waitForNativeValidationStart(ctx, start); !errors.Is(err, context.Canceled) {
		t.Fatalf("waitForNativeValidationStart error=%v; want readiness cancellation", err)
	}
	close(start)
	if err := waitForNativeValidationStart(context.Background(), start); err != nil {
		t.Fatalf("waitForNativeValidationStart after explicit start signal=%v; want success", err)
	}
}

func TestProvisionedNativeValidationWaitOutlivesOSReadyDeadline(t *testing.T) {
	osReadyContext, cancelOSReady := context.WithCancel(context.Background())
	cancelOSReady()
	config := DaemonConfig{
		Network:             NetworkConfig{Mode: NetworkModeOfflineValidation},
		ValidationReadiness: &ValidationReadinessConfig{Profile: "native-smoke", Version: 1, TimeoutSeconds: 60},
		VMappleDisks:        &VMappleDiskConfig{Qualification: true, QualificationGuestReadiness: true},
	}
	waitContext, cancelWait := nativeValidationStartContext(context.Background(), osReadyContext, config)
	defer cancelWait()
	deadline, ok := waitContext.Deadline()
	if !ok || time.Until(deadline) < 2*time.Hour+59*time.Minute {
		t.Fatalf("provisioning validation-start deadline=%v, present=%t; want independent three-hour deadline", deadline, ok)
	}

	start := make(chan struct{})
	result := make(chan error, 1)
	go func() { result <- waitForNativeValidationStart(waitContext, start) }()
	select {
	case err := <-result:
		t.Fatalf("validation-start wait ended with OS_READY context: %v", err)
	case <-time.After(10 * time.Millisecond):
	}
	close(start)
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("validation-start wait after explicit signal: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("validation-start wait did not observe the explicit signal")
	}
}

func TestNativeValidationCanBeStartedByControlForProvisionedOrResumableCandidate(t *testing.T) {
	base := DaemonConfig{
		ValidationReadiness: &ValidationReadinessConfig{Profile: "native-smoke", Version: 1, TimeoutSeconds: 60},
		VMappleDisks:        &VMappleDiskConfig{Qualification: true, QualificationGuestReadiness: true},
	}
	base.Network.Mode = NetworkModeProvisioning
	if !nativeValidationCanBeStartedByControl(base) {
		t.Fatal("provisioning mode should wait for its explicit native validation start")
	}
	base.Network.Mode = NetworkModeOfflineValidation
	if !nativeValidationCanBeStartedByControl(base) {
		t.Fatal("resumable candidate mode should wait for vm provision")
	}
	base.VMappleDisks.QualificationGuestReadiness = false
	if nativeValidationCanBeStartedByControl(base) {
		t.Fatal("ordinary offline validation should start native readiness without a provisioning handoff")
	}
	base.ValidationReadiness = nil
	if nativeValidationCanBeStartedByControl(base) {
		t.Fatal("runs without native readiness must not expose a validation handoff")
	}
}

type recordingRunOverlayCleanup struct {
	removed  int
	retained int
	err      error
}

func (overlay *recordingRunOverlayCleanup) RemoveAfterQEMUExit() error {
	overlay.removed++
	return overlay.err
}

func (overlay *recordingRunOverlayCleanup) RetainAfterQEMUExit() error {
	overlay.retained++
	return overlay.err
}

func TestCleanupRunOverlayRetainsOnlyAfterQEMUHasRunAndExited(t *testing.T) {
	tests := []struct {
		name                     string
		process                  string
		startupCleanupUnverified bool
		retainForEACS            bool
		transferredEACS          bool
		wantRetained             bool
		wantRemoved              int
		wantRetain               int
		wantError                bool
	}{
		{name: "never launched", process: "none", retainForEACS: true, wantRemoved: 1},
		{name: "transferred state before launch", process: "none", transferredEACS: true, wantRetained: true, wantRetain: 1},
		{name: "startup cleanup unverified", process: "none", startupCleanupUnverified: true, retainForEACS: true, wantError: true},
		{name: "launched and exited", process: "exited", retainForEACS: true, wantRetained: true, wantRetain: 1},
		{name: "launched without EACS retention", process: "exited", wantRemoved: 1},
		{name: "still running", process: "active", retainForEACS: true, wantError: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var process *Process
			switch test.process {
			case "active", "exited":
				process = &Process{done: make(chan struct{})}
				if test.process == "exited" {
					close(process.done)
				}
			}
			overlay := &recordingRunOverlayCleanup{}
			retained, err := cleanupRunOverlay(process, test.startupCleanupUnverified, test.retainForEACS, test.transferredEACS, overlay)
			if (err != nil) != test.wantError {
				t.Fatalf("cleanupRunOverlay error=%v, want error=%t", err, test.wantError)
			}
			if retained != test.wantRetained || overlay.removed != test.wantRemoved || overlay.retained != test.wantRetain {
				t.Fatalf("cleanup result retained=%t remove calls=%d retain calls=%d; want retained=%t remove calls=%d retain calls=%d",
					retained, overlay.removed, overlay.retained, test.wantRetained, test.wantRemoved, test.wantRetain)
			}
		})
	}
}

// The test binary doubles as the detached supervisor for launcher integration
// tests. QEMU remains a local QMP protocol shim, not a guest.
func TestMain(m *testing.M) {
	if hasTestArgument(os.Args, "macemu-qemu-helper=1") || hasTestArgument(os.Args, "macemu-detached-child=1") {
		if err := runQEMUProcessTestHelper(os.Args); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if len(os.Args) == 4 && os.Args[1] == "--launch-and-exit" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		result, err := Launch(ctx, LaunchConfig{
			Program: os.Args[0], ConfigPath: os.Args[2], LogPath: os.Args[3],
			StartupTimeout: 8 * time.Second, CleanupTimeout: 5 * time.Second,
		})
		cancel()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stdout, result.PID)
		os.Exit(0)
	}
	if len(os.Args) == 3 && os.Args[1] == "--config" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := runDaemonForTest(ctx, os.Args[2])
		stop()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestRunDaemonJournalsStorageShortfallAndDoesNotStartQEMU(t *testing.T) {
	config, configPath := launchTestDaemonConfig(t, "graceful")
	config.QEMU.Program = filepath.Join(filepath.Dir(configPath), "missing-qemu")
	config.Storage.Budget.BaseImageDataBytes = storage.Bound{Bytes: ^uint64(0), Known: true}
	if err := WriteDaemonConfig(configPath, config); err != nil {
		t.Fatalf("WriteDaemonConfig: %v", err)
	}
	err := runDaemonForTest(context.Background(), configPath)
	if !errors.Is(err, storage.ErrInsufficientSpace) {
		t.Fatalf("RunDaemon error=%v, want storage shortfall", err)
	}
	recovered, err := ReadJournal(filepath.Join(filepath.Dir(configPath), "journal"), config.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.State != StateFinished || recovered.Outcome != OutcomeBlocked || recovered.Result == nil || recovered.Result.PrimaryReasonCode != "INSUFFICIENT_SPACE" || !strings.Contains(recovered.Result.TerminationReason, "short by") {
		t.Fatalf("storage-blocked run=%+v, want finalized BLOCKED result with shortfall reason", recovered)
	}
	preflightBytes, err := os.ReadFile(filepath.Join(filepath.Dir(configPath), "host-preflight.json"))
	if err != nil {
		t.Fatal(err)
	}
	preflight, err := runevidence.ParseHostPreflight(preflightBytes)
	if err != nil || preflight.Status != "blocked" || preflight.Storage.Status != "blocked" ||
		preflight.Storage.Estimate == nil || preflight.Storage.Estimate.MissingFreeBytes == 0 {
		t.Fatalf("host preflight=%+v err=%v, want measured storage shortfall", preflight, err)
	}
	for _, path := range []string{config.QEMU.QMPPath, config.QEMU.Stdout, config.QEMU.Stderr} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("QEMU resource %q exists or is uninspectable after blocked preflight: %v", path, err)
		}
	}
}

func TestRunDaemonAutomaticallyArchivesFailedEACSBeforeBlockingOnStorage(t *testing.T) {
	privateRoot := shortTempDir(t)
	runRoot := filepath.Join(privateRoot, "runs")
	if err := os.Mkdir(runRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	config, configPath := launchTestDaemonConfigAtRoot(t, runRoot, "run-preflight-active", "graceful")
	config.QEMU.Program = filepath.Join(filepath.Dir(configPath), "missing-qemu")
	config.Storage.Budget.BaseImageDataBytes = storage.Bound{Bytes: ^uint64(0), Known: true}
	if err := WriteDaemonConfig(configPath, config); err != nil {
		t.Fatalf("WriteDaemonConfig: %v", err)
	}
	base := time.Now().UTC().Add(-time.Hour)
	runIDs := []string{"run-preflight-eacs-01", "run-preflight-eacs-02", "run-preflight-eacs-03", "run-preflight-eacs-04"}
	for index, runID := range runIDs {
		qemuExited := true
		processCleanupVerified := true
		runDir := writeGarbageCollectionRunWithEvidence(t, runRoot, runID, true, nil, RunResultEvidence{
			Cleanup: RunCleanupEvidence{
				QEMUProcessExited:      &qemuExited,
				ProcessCleanupVerified: &processCleanupVerified,
				EACSOverlayRetained:    true,
				Errors:                 []string{},
			},
		})
		if err := os.WriteFile(filepath.Join(runDir, "serial.log"), []byte("preflight failed EACS diagnostics\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(runDir, "root-overlay.qcow2"), make([]byte, 1<<20), 0o600); err != nil {
			t.Fatal(err)
		}
		stamp := base.Add(time.Duration(index) * time.Minute)
		if err := os.Chtimes(runDir, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}

	err := runDaemonForTest(context.Background(), configPath)
	if !errors.Is(err, storage.ErrInsufficientSpace) {
		t.Fatalf("RunDaemon error=%v, want storage shortfall after conservative EACS cleanup", err)
	}
	preflightBytes, err := os.ReadFile(filepath.Join(filepath.Dir(configPath), "host-preflight.json"))
	if err != nil {
		t.Fatal(err)
	}
	preflight, err := runevidence.ParseHostPreflight(preflightBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(preflight.Storage.GarbageCollectedRuns) != 2 || len(preflight.Storage.GarbageCollectedFailedEACS) != 2 {
		t.Fatalf("host preflight failed-EACS GC evidence=%+v", preflight.Storage)
	}
	if preflight.Storage.GarbageCollectedRuns[0] != runIDs[0] || preflight.Storage.GarbageCollectedRuns[1] != runIDs[1] {
		t.Fatalf("automatic failed-EACS order=%v, want oldest candidates first", preflight.Storage.GarbageCollectedRuns)
	}
	for index, record := range preflight.Storage.GarbageCollectedFailedEACS {
		if record.RunID != runIDs[index] || record.Bytes == 0 || len(record.SHA256) != sha256.Size*2 ||
			!strings.HasPrefix(record.ArchivePath, "evidence/automatic-failed-eacs/") {
			t.Fatalf("automatic failed-EACS archive record=%+v", record)
		}
		archivePath := filepath.Join(filepath.Dir(runRoot), filepath.FromSlash(record.ArchivePath))
		archiveInfo, statErr := os.Lstat(archivePath)
		if statErr != nil || archiveInfo.Mode().Perm() != 0o600 {
			t.Fatalf("automatic archive %q stat=%v err=%v", archivePath, archiveInfo, statErr)
		}
		archiveBytes, readErr := os.ReadFile(archivePath)
		archiveDigest := sha256.Sum256(archiveBytes)
		if readErr != nil || hex.EncodeToString(archiveDigest[:]) != record.SHA256 {
			t.Fatalf("automatic archive %q digest mismatch: read=%v", archivePath, readErr)
		}
	}
	for _, runID := range runIDs[:2] {
		if _, err := os.Lstat(filepath.Join(runRoot, runID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("automatically archived failed-EACS run %q still exists: %v", runID, err)
		}
	}
	for _, runID := range runIDs[2:] {
		if _, err := os.Stat(filepath.Join(runRoot, runID)); err != nil {
			t.Fatalf("recent failed-EACS run %q was removed: %v", runID, err)
		}
	}
}

func TestRunDaemonBlocksOnHostResourceCapacityBeforeQEMU(t *testing.T) {
	for _, test := range []struct {
		name      string
		resources runtimeconfig.Resources
		limits    runtimeconfig.HostLimits
		probeErr  error
		wantCode  string
	}{
		{
			name:      "CPU quota shortfall",
			resources: runtimeconfig.Resources{VCPUs: 2, GuestMemoryMiB: 512},
			limits:    runtimeconfig.HostLimits{EffectiveVCPUs: 1, AvailableMemoryBytes: 8 << 30, Source: "fixture"},
			wantCode:  "HOST_CAPACITY_INSUFFICIENT",
		},
		{
			name:      "memory headroom shortfall",
			resources: runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 2048},
			limits:    runtimeconfig.HostLimits{EffectiveVCPUs: 4, AvailableMemoryBytes: (6 << 30) - 1, Source: "fixture"},
			wantCode:  "HOST_CAPACITY_INSUFFICIENT",
		},
		{
			name:      "host probe unavailable",
			resources: runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 512},
			probeErr:  errors.New("cgroup unavailable"),
			wantCode:  "HOST_CAPACITY_UNAVAILABLE",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			config, configPath := launchTestDaemonConfig(t, "graceful")
			config.Resources = test.resources
			if err := WriteDaemonConfig(configPath, config); err != nil {
				t.Fatal(err)
			}
			limitsProbe := func() (runtimeconfig.HostLimits, error) { return test.limits, test.probeErr }
			err := runDaemonWithPreflightProbes(context.Background(), configPath, time.Second, storage.AvailableBytes, limitsProbe)
			if err == nil {
				t.Fatal("RunDaemon passed a host capacity failure")
			}
			blocked, journalErr := ReadJournal(filepath.Join(filepath.Dir(config.QEMU.QMPPath), "journal"), config.RunID)
			if journalErr != nil || blocked.State != StateFinished || blocked.Outcome != OutcomeBlocked ||
				blocked.Finalization != "complete" || blocked.Result == nil || blocked.Result.PrimaryReasonCode != test.wantCode {
				t.Fatalf("host-capacity journal=%+v error=%v, want finalized BLOCKED result %s", blocked, journalErr, test.wantCode)
			}
			if test.name == "memory headroom shortfall" {
				for _, want := range []string{
					"need 6442450944 bytes",
					"host has 6442450943 bytes available, short by 1 byte",
				} {
					if !strings.Contains(err.Error(), want) || !strings.Contains(blocked.Result.TerminationReason, want) {
						t.Fatalf("memory shortfall missing from error/journal; want %q, error=%q, result=%q", want, err, blocked.Result.TerminationReason)
					}
				}
				preflightBytes, readErr := os.ReadFile(filepath.Join(filepath.Dir(config.QEMU.QMPPath), "host-preflight.json"))
				preflight, parseErr := runevidence.ParseHostPreflight(preflightBytes)
				if readErr != nil || parseErr != nil || preflight.Resources.AvailableMemoryBytes == nil ||
					*preflight.Resources.AvailableMemoryBytes != (6<<30)-1 || preflight.Resources.RequiredMemoryBytes == nil ||
					*preflight.Resources.RequiredMemoryBytes != 6<<30 || preflight.Resources.MissingMemoryBytes == nil ||
					*preflight.Resources.MissingMemoryBytes != 1 || preflight.Resources.ReasonCode != test.wantCode {
					t.Fatalf("memory host-preflight=%+v read=%v parse=%v", preflight, readErr, parseErr)
				}
			}
			if test.name == "host probe unavailable" {
				preflightBytes, readErr := os.ReadFile(filepath.Join(filepath.Dir(config.QEMU.QMPPath), "host-preflight.json"))
				preflight, parseErr := runevidence.ParseHostPreflight(preflightBytes)
				if readErr != nil || parseErr != nil || preflight.Resources.RequiredMemoryBytes == nil ||
					*preflight.Resources.RequiredMemoryBytes != (uint64(512)<<20)+(4<<30) ||
					preflight.Resources.AvailableMemoryBytes != nil || preflight.Resources.MissingMemoryBytes != nil {
					t.Fatalf("unavailable host-preflight=%+v read=%v parse=%v", preflight, readErr, parseErr)
				}
			}
			if _, err := os.Lstat(config.QEMU.QMPPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("QMP resource %q exists after host capacity block: %v", config.QEMU.QMPPath, err)
			}
		})
	}
}

func TestRunDaemonStopsQEMUWhenStorageReserveIsLost(t *testing.T) {
	for _, test := range []struct {
		name       string
		available  storageAvailableProbe
		wantReason string
		wantCode   string
		wantError  error
	}{
		{
			name: "reserve shortfall",
			available: func(string) (uint64, error) {
				return 0, nil
			},
			wantReason: "short by 1",
			wantCode:   "INSUFFICIENT_SPACE",
			wantError:  storage.ErrInsufficientSpace,
		},
		{
			name: "capacity probe failure",
			available: func(string) (uint64, error) {
				return 0, errors.New("statfs unavailable")
			},
			wantReason: "statfs unavailable",
			wantCode:   "RESOURCE_ESTIMATE_REQUIRED",
			wantError:  storage.ErrResourceEstimateRequired,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			config, configPath := launchTestDaemonConfig(t, "graceful")
			config.Storage.Budget.RetainedFreeSpaceBytes = storage.Bound{Bytes: 1, Known: true}
			if err := WriteDaemonConfig(configPath, config); err != nil {
				t.Fatal(err)
			}
			err := runDaemonWithPreflightProbes(context.Background(), configPath, 10*time.Millisecond, test.available, supervisorTestHostLimitsProbe)
			if !errors.Is(err, test.wantError) {
				t.Fatalf("RunDaemon error=%v, want %v", err, test.wantError)
			}
			recovered, err := ReadJournal(filepath.Join(filepath.Dir(config.QEMU.QMPPath), "journal"), config.RunID)
			if err != nil {
				t.Fatal(err)
			}
			if recovered.State != StateFinished || recovered.Outcome != OutcomeInfrastructureError || recovered.Result == nil || recovered.Result.PrimaryReasonCode != test.wantCode || !strings.Contains(recovered.Result.TerminationReason, test.wantReason) {
				t.Fatalf("storage-monitor run=%+v, want finalized infrastructure result %s", recovered, test.wantCode)
			}
			if recovered.Result.Cleanup.StopResult == nil || !recovered.Result.Cleanup.StopResult.ProcessExited || !recovered.Result.Cleanup.StopResult.GuestShutdown {
				t.Fatalf("storage-monitor cleanup=%+v, want confirmed graceful QEMU shutdown", recovered.Result.Cleanup)
			}
		})
	}
}

func TestLaunchStartsDetachedSupervisorAfterLauncherParentExits(t *testing.T) {
	config, configPath := launchTestDaemonConfig(t, "graceful")
	if err := WriteDaemonConfig(configPath, config); err != nil {
		t.Fatalf("WriteDaemonConfig: %v", err)
	}
	logPath := filepath.Join(filepath.Dir(configPath), "supervisor.log")
	var output bytes.Buffer
	launcher := exec.Command(os.Args[0], "--launch-and-exit", configPath, logPath)
	launcher.Stdout = &output
	launcher.Stderr = &output
	err := launcher.Run()
	if err != nil {
		t.Fatalf("launcher process: %v; output: %s; daemon log: %s", err, output.String(), readFile(logPath))
	}
	pid, err := strconv.Atoi(strings.TrimSpace(output.String()))
	if err != nil || pid <= 0 {
		t.Fatalf("launcher output=%q, parse PID error=%v", output.String(), err)
	}
	daemon, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = daemon.Signal(syscall.SIGTERM)
		waitProcessGone(pid, 5*time.Second)
	}()
	if got, err := syscall.Getpgid(pid); err != nil || got != pid {
		t.Fatalf("daemon process group=%d error=%v, want detached session group %d", got, err, pid)
	}
	if info, err := os.Stat(logPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("launcher log info=%v error=%v, want mode 600", info, err)
	}

	status, err := Control(context.Background(), config.ControlSocketPath, ControlRequest{
		Version: controlProtocolVersion, RunID: config.RunID, Operation: "status",
	})
	if err != nil || status.OperationStatus != "succeeded" || status.QEMUStatus == nil || !status.ProcessRunning {
		t.Fatalf("status after caller cancellation response=%+v error=%v", status, err)
	}
	journalRoot := filepath.Join(filepath.Dir(config.QEMU.QMPPath), "journal")
	active, err := ReadJournal(journalRoot, config.RunID)
	if err != nil || active.State != StateBooting || active.Finalization != "in_progress" {
		t.Fatalf("active lifecycle journal=%+v error=%v, want BOOTING/in_progress", active, err)
	}
	stopped, err := Control(context.Background(), config.ControlSocketPath, ControlRequest{
		Version: controlProtocolVersion, RunID: config.RunID, Operation: "stop",
	})
	if err != nil || stopped.OperationStatus != "succeeded" || stopped.StopResult == nil || !stopped.StopResult.GuestShutdown {
		t.Fatalf("stop response=%+v error=%v", stopped, err)
	}
	stoppedJournal, err := ReadJournal(journalRoot, config.RunID)
	if err != nil || stoppedJournal.State != StateStopping || stoppedJournal.Finalization != "in_progress" || stoppedJournal.Result != nil {
		t.Fatalf("journal after control stop=%+v error=%v, want STOPPING until the control socket is closed", stoppedJournal, err)
	}
	second, err := Control(context.Background(), config.ControlSocketPath, ControlRequest{
		Version: controlProtocolVersion, RunID: config.RunID, Operation: "stop",
	})
	if err != nil || second.StopResult == nil || *second.StopResult != *stopped.StopResult {
		t.Fatalf("idempotent stop response=%+v error=%v", second, err)
	}
	finalized, err := Control(context.Background(), config.ControlSocketPath, ControlRequest{
		Version: controlProtocolVersion, RunID: config.RunID, Operation: "finalize",
	})
	if err != nil || finalized.OperationStatus != "succeeded" {
		t.Fatalf("run finalization response=%+v error=%v", finalized, err)
	}
	if err := waitProcessGone(pid, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(config.ControlSocketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("control socket still exists after daemon exit: %v", err)
	}
	completed, err := ReadJournal(journalRoot, config.RunID)
	if err != nil || completed.State != StateFinished || completed.Outcome != OutcomeCancelled ||
		completed.Finalization != "complete" || completed.Result == nil ||
		!strings.Contains(completed.Result.TerminationReason, "guest_shutdown=true") {
		t.Fatalf("completed lifecycle journal=%+v error=%v, want cancelled with observed guest-shutdown event", completed, err)
	}
	cleanup := completed.Result.Cleanup
	if completed.Result.JobResult != nil || completed.Result.CancellationPhase == nil || *completed.Result.CancellationPhase != "qemu_shutdown" ||
		completed.Result.PhaseDeadlinesUTC["qmp_connect"] == "" || completed.Result.PhaseDeadlinesUTC["qemu_shutdown"] == "" ||
		completed.Result.PhaseDeadlinesUTC["graceful_shutdown"] == "" || completed.Result.PhaseTimeoutsMS["qmp_connect"] != config.QEMU.ConnectTimeout.Milliseconds() ||
		cleanup.StopResult == nil || *cleanup.StopResult != *stopped.StopResult || cleanup.QEMUProcessExited == nil || !*cleanup.QEMUProcessExited ||
		cleanup.QEMUExitCode == nil || *cleanup.QEMUExitCode != 0 || cleanup.GuestShutdown == nil || !*cleanup.GuestShutdown ||
		cleanup.ProcessCleanupVerified == nil || !*cleanup.ProcessCleanupVerified || cleanup.PortCleanupVerified == nil || !*cleanup.PortCleanupVerified || cleanup.BaseIntegrityVerified != nil {
		t.Fatalf("run-level phase/cleanup evidence=%+v, want QEMU and control-port cleanup verified", completed.Result)
	}
}

func TestLaunchReportsEarlyDaemonFailure(t *testing.T) {
	config, configPath := launchTestDaemonConfig(t, "qmp-quit")
	failingQEMU := filepath.Join(filepath.Dir(configPath), "qemu-fail")
	if err := os.WriteFile(failingQEMU, []byte("#!/bin/sh\nexit 41\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	config.QEMU.Program = failingQEMU
	config.QEMU.ConnectTimeout = 3 * time.Second
	if err := WriteDaemonConfig(configPath, config); err != nil {
		t.Fatalf("WriteDaemonConfig: %v", err)
	}
	logPath := filepath.Join(filepath.Dir(configPath), "supervisor.log")
	_, err := Launch(context.Background(), LaunchConfig{
		Program: os.Args[0], ConfigPath: configPath, LogPath: logPath,
		StartupTimeout: 5 * time.Second, CleanupTimeout: 5 * time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "daemon exited before readiness") {
		t.Fatalf("Launch error=%v, want early daemon exit", err)
	}
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("launcher did not retain daemon log: %v", err)
	}
	journalRoot := filepath.Join(filepath.Dir(config.QEMU.QMPPath), "journal")
	completed, journalErr := ReadJournal(journalRoot, config.RunID)
	if journalErr != nil || completed.State != StateFinished || completed.Outcome != OutcomeInfrastructureError ||
		completed.Finalization != "complete" || completed.Result == nil ||
		!strings.Contains(completed.Result.TerminationReason, "start QEMU") {
		t.Fatalf("failed-start lifecycle journal=%+v error=%v, want finalized infrastructure failure", completed, journalErr)
	}
}

func TestRunDaemonPreservesStartupCancellationAndTimeout(t *testing.T) {
	for _, test := range []struct {
		name       string
		want       RunOutcome
		wantReason string
		timeout    bool
	}{
		{name: "cancelled", want: OutcomeCancelled, wantReason: "context canceled"},
		{name: "deadline", want: OutcomeTimedOut, wantReason: "context deadline exceeded", timeout: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			config, configPath := launchTestDaemonConfig(t, "graceful")
			noQEMUControl := filepath.Join(filepath.Dir(configPath), "qemu-no-control")
			if err := os.WriteFile(noQEMUControl, []byte("#!/bin/sh\nexec sleep 30\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			config.QEMU.Program = noQEMUControl
			config.QEMU.ConnectTimeout = 5 * time.Second
			if err := WriteDaemonConfig(configPath, config); err != nil {
				t.Fatal(err)
			}

			var ctx context.Context
			var cancel context.CancelFunc
			if test.timeout {
				ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
			} else {
				ctx, cancel = context.WithCancel(context.Background())
				time.AfterFunc(100*time.Millisecond, cancel)
			}
			defer cancel()
			if err := runDaemonForTest(ctx, configPath); err == nil || !strings.Contains(err.Error(), test.wantReason) {
				t.Fatalf("RunDaemon error=%v, want %q", err, test.wantReason)
			}

			journalRoot := filepath.Join(filepath.Dir(config.QEMU.QMPPath), "journal")
			completed, err := ReadJournal(journalRoot, config.RunID)
			if err != nil || completed.State != StateFinished || completed.Outcome != test.want ||
				completed.Finalization != "complete" || completed.Result == nil ||
				!strings.Contains(completed.Result.TerminationReason, test.wantReason) {
				t.Fatalf("startup lifecycle journal=%+v error=%v, want complete %s outcome", completed, err, test.want)
			}
			if completed.Result.PhaseDeadlinesUTC["qmp_connect"] == "" || completed.Result.PhaseTimeoutsMS["qmp_connect"] != config.QEMU.ConnectTimeout.Milliseconds() {
				t.Fatalf("startup phase evidence=%+v, want configured QMP connect timeout and actual deadline", completed.Result)
			}
			if test.timeout && (completed.Result.TimeoutPhase == nil || *completed.Result.TimeoutPhase != "qmp_connect") {
				t.Fatalf("startup timeout phase=%v, want qmp_connect", completed.Result.TimeoutPhase)
			}
			if !test.timeout && (completed.Result.CancellationPhase == nil || *completed.Result.CancellationPhase != "qmp_connect") {
				t.Fatalf("startup cancellation phase=%v, want qmp_connect", completed.Result.CancellationPhase)
			}
		})
	}
}

func TestRunDaemonLeavesJournalUnfinishedWhenStartupCleanupIsUnverified(t *testing.T) {
	config, configPath := launchTestDaemonConfig(t, "graceful")
	runDir := filepath.Dir(configPath)
	childPIDPath := filepath.Join(runDir, "child.pid")
	config.QEMU.Program = os.Args[0]
	config.QEMU.Args = []string{
		"macemu-qemu-helper=1",
		"macemu-qmp=" + filepath.Join(runDir, "helper.sock"),
		"macemu-child-pidfile=" + childPIDPath,
	}
	config.QEMU.ConnectTimeout = 1200 * time.Millisecond
	config.QEMU.QMPQuitTimeout = 150 * time.Millisecond
	config.QEMU.TERMTimeout = 100 * time.Millisecond
	config.QEMU.KILLTimeout = time.Second
	t.Cleanup(func() {
		pidBytes, err := os.ReadFile(childPIDPath)
		if err != nil {
			return
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
		if err == nil && pid > 0 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			_ = waitProcessGone(pid, 5*time.Second)
		}
	})
	if err := WriteDaemonConfig(configPath, config); err != nil {
		t.Fatalf("WriteDaemonConfig: %v", err)
	}
	err := runDaemonForTest(context.Background(), configPath)
	if !errors.Is(err, ErrQEMUStartupCleanupUnverified) {
		t.Fatalf("RunDaemon error=%v, want unverified startup cleanup", err)
	}
	pidBytes, readErr := os.ReadFile(childPIDPath)
	if readErr != nil {
		t.Fatalf("read detached child PID: %v", readErr)
	}
	pid, parseErr := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
	if parseErr != nil || pid <= 0 {
		t.Fatalf("detached child PID=%q parse error=%v", pidBytes, parseErr)
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("detached child %d is no longer live: %v", pid, err)
	}
	journal, err := ReadJournal(filepath.Join(runDir, "journal"), config.RunID)
	if err != nil || journal.State != StatePreparing || journal.Finalization != "in_progress" || journal.Result != nil {
		t.Fatalf("startup journal=%+v error=%v, want unfinished PREPARING state", journal, err)
	}
}

func TestQEMUStartupConsumesGuestReadinessDeadline(t *testing.T) {
	config, configPath := launchTestDaemonConfig(t, "graceful")
	runDir := filepath.Dir(configPath)
	delayedQEMU := filepath.Join(runDir, "qemu-delayed-start")
	script := "#!/bin/sh\nsleep 2\nexec " + shellQuote(config.QEMU.Program) + "\n"
	if err := os.WriteFile(delayedQEMU, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	config.QEMU.Program = delayedQEMU
	config.QEMU.ConnectTimeout = 5 * time.Second
	phaseRecorder := newDaemonPhaseRecorder(config.QEMU)
	process, bootCtx, cancelBoot, err := startQEMUWithReadinessDeadline(context.Background(), &GuestReadinessConfig{TimeoutSeconds: 1}, config.QEMU, phaseRecorder.record)
	if cancelBoot != nil {
		defer cancelBoot()
	}
	if process != nil {
		process.Stop(context.Background())
	}
	if err == nil {
		t.Fatal("QEMU reached QMP after exceeding the guest readiness deadline")
	}
	if bootCtx == nil {
		t.Fatal("startQEMUWithReadinessDeadline returned a nil boot context")
	}
	if got := bootCtx.Err(); got != context.DeadlineExceeded {
		t.Fatalf("boot context error=%v, want deadline exceeded during QMP startup", got)
	}
	evidence := phaseRecorder.evidence(RunCleanupEvidence{})
	bootDeadline, parseErr := time.Parse(time.RFC3339Nano, evidence.PhaseDeadlinesUTC["guest_os_ready"])
	if parseErr != nil || evidence.PhaseTimeoutsMS["guest_os_ready"] != 1000 {
		t.Fatalf("guest OS readiness phase evidence=%+v parseErr=%v", evidence, parseErr)
	}
	contextDeadline, ok := bootCtx.Deadline()
	if !ok || !bootDeadline.Equal(contextDeadline) {
		t.Fatalf("recorded boot deadline=%s context deadline=%s ok=%t; want one shared deadline", bootDeadline, contextDeadline, ok)
	}
}

func TestPreJobIdleDeadlineUsesOriginalMonotonicReadyTime(t *testing.T) {
	readyAt := time.Now().Add(-400 * time.Millisecond)
	timeout := time.Second
	deadline, remaining, err := preJobIdleDeadline(readyAt, timeout)
	if err != nil {
		t.Fatalf("preJobIdleDeadline: %v", err)
	}
	if !deadline.Equal(readyAt.Add(timeout)) || remaining < 500*time.Millisecond || remaining > 800*time.Millisecond {
		t.Fatalf("deadline=%s remaining=%s; want original ready time plus timeout with elapsed time consumed", deadline, remaining)
	}
	_, remaining, err = preJobIdleDeadline(time.Now().Add(-time.Second), 100*time.Millisecond)
	if err != nil || remaining != 0 {
		t.Fatalf("expired idle deadline remaining=%s error=%v; want immediate expiry", remaining, err)
	}
	if _, _, err := preJobIdleDeadline(time.Time{}, timeout); err == nil {
		t.Fatal("preJobIdleDeadline accepted a zero readiness timestamp")
	}
	if _, _, err := preJobIdleDeadline(time.Now(), 0); err == nil {
		t.Fatal("preJobIdleDeadline accepted a nonpositive timeout")
	}
}

func TestPreJobIdleReadyStateMatchesSelectedReadinessGate(t *testing.T) {
	osProbe := DaemonConfig{}
	if got := preJobIdleReadyState(osProbe); got != StateOSReady {
		t.Fatalf("OS probe idle state=%s, want %s", got, StateOSReady)
	}
	config := DaemonConfig{ValidationReadiness: &ValidationReadinessConfig{}}
	if got := preJobIdleReadyState(config); got != StateValidationReady {
		t.Fatalf("native readiness idle state=%s, want %s", got, StateValidationReady)
	}
	if !preJobIdleExpired(osProbe, StateOSReady) || preJobIdleExpired(osProbe, StateJobRunning) {
		t.Fatal("OS probe idle timeout did not apply only while awaiting the first user job")
	}
	if !preJobIdleExpired(config, StateValidationReady) || preJobIdleExpired(config, StateJobRunning) {
		t.Fatal("native readiness idle timeout did not apply only while awaiting the first user job")
	}
	deadline := time.Now().Add(time.Second)
	if preJobIdleDeadlineExpired(config, StateValidationReady, deadline, time.Now()) ||
		!preJobIdleDeadlineExpired(config, StateValidationReady, deadline, deadline) ||
		preJobIdleDeadlineExpired(config, StateJobRunning, deadline, deadline) {
		t.Fatal("late-job deadline gate did not serialize expiry against job start")
	}
}

func TestExpirePreJobIdleDeadlineDurablyStopsReadyRun(t *testing.T) {
	root := t.TempDir()
	journal, err := NewJournal(root, "run-idle-timeout-001")
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []LifecycleState{StatePreflight, StatePreparing, StateBooting} {
		if err := journal.Transition(state, "test setup"); err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.TransitionWithOSReady("test readiness", validTestOSReadyEvidence()); err != nil {
		t.Fatal(err)
	}
	config := DaemonConfig{}
	deadline := time.Now().Add(-time.Second)
	expired, err := expirePreJobIdleDeadline(journal, config, deadline, time.Now())
	if err != nil || !expired || journal.State() != StateStopping {
		t.Fatalf("expired=%t error=%v state=%s; want durable STOPPING", expired, err, journal.State())
	}
	if expired, err := expirePreJobIdleDeadline(journal, config, deadline, time.Now()); err != nil || expired {
		t.Fatalf("second expiry=%t error=%v; want idempotent non-expiry after STOPPING", expired, err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	recovered, err := ReadJournal(root, "run-idle-timeout-001")
	if err != nil || recovered.State != StateStopping || recovered.Sequence != 6 || recovered.Reason != "VM exceeded the pre-job idle deadline" {
		t.Fatalf("journal after idle expiry=%+v error=%v; want durable STOPPING reason", recovered, err)
	}
}

func TestRunDaemonStopsReadyQEMUAtPreJobIdleDeadline(t *testing.T) {
	config, configPath := launchTestDaemonConfig(t, "graceful")
	runDir := filepath.Dir(config.QEMU.QMPPath)
	storeDir := filepath.Join(t.TempDir(), "images")
	rootBytes := bytes.Repeat([]byte{0x5a}, 4096)
	auxBytes := make([]byte, vmappleAuxDiskBytes)
	rootDigest := sha256.Sum256(rootBytes)
	auxDigest := sha256.Sum256(auxBytes)
	rootHash := hex.EncodeToString(rootDigest[:])
	auxHash := hex.EncodeToString(auxDigest[:])
	manifest := validOSReadyManifest()
	manifest.Root = imagemanifest.Root{Path: "root.raw", Format: "raw", SHA256: &rootHash}
	manifest.Aux.Path = "aux.img"
	manifest.Aux.SHA256 = &auxHash
	manifest.Aux.SourceSHA256 = &auxHash
	fixtureQualification(&manifest, "backend-ready-001")
	_, err := imagemanifest.SavePrivate(storeDir, manifest)
	if err != nil {
		t.Fatalf("SavePrivate image manifest: %v", err)
	}
	imageDir := filepath.Join(storeDir, manifest.ImageID)
	rootPath := filepath.Join(imageDir, manifest.Root.Path)
	if err := os.WriteFile(rootPath, rootBytes, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imageDir, manifest.Aux.Path), auxBytes, 0o400); err != nil {
		t.Fatal(err)
	}
	overlayPath := filepath.Join(runDir, "root-overlay.qcow2")
	infoJSON, err := json.Marshal(map[string]any{
		"filename": overlayPath, "format": "qcow2", "virtual-size": len(rootBytes), "cluster-size": 4096,
		"backing-filename": rootPath, "backing-filename-format": "raw",
		"format-specific": map[string]any{"type": "qcow2", "data": map[string]any{"compression-type": "zstd", "corrupt": false}},
	})
	if err != nil {
		t.Fatal(err)
	}
	qemuImg := filepath.Join(runDir, "qemu-img-shim")
	qemuImgScript := fmt.Sprintf("#!/bin/sh\ncase \"$1\" in\n create) : > %s; exit 0 ;;\n info) printf '%%s\\n' %s; exit 0 ;;\nesac\nexit 90\n", shellQuote(overlayPath), shellQuote(string(infoJSON)))
	if err := os.WriteFile(qemuImg, []byte(qemuImgScript), 0o700); err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(runDir, "id_ed25519")
	if err := os.WriteFile(identity, []byte("synthetic private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := guestprobe.HostKeyAlias("hostkey://macemu/idle-test")
	knownHosts := filepath.Join(runDir, "known_hosts")
	if err := os.WriteFile(knownHosts, []byte(alias+" ssh-ed25519 c3ludGhldGlj\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config.IdleTimeoutSeconds = 1
	config.Network = NetworkConfig{Mode: NetworkModeOfflineValidation, SSHHostPort: 10022}
	config.GuestReadiness = &GuestReadinessConfig{
		SSHProgram: guestprobe.DefaultSSHProgram, Username: "macemu", IdentityFile: identity,
		KnownHostsFile: knownHosts, HostKeyAlias: alias, TimeoutSeconds: 5,
	}
	config.VMappleDisks = &VMappleDiskConfig{
		ImageStoreDir: storeDir, ImageID: manifest.ImageID, BackendID: "backend-ready-001", QEMUImg: qemuImg,
	}
	config.QEMU.Args = []string{"-machine", "vmapple,graphics=off", "-display", "none", "-monitor", "none", "-S"}
	if err := WriteDaemonConfig(configPath, config); err != nil {
		t.Fatalf("WriteDaemonConfig: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	probe := func(context.Context, DaemonConfig, time.Duration) (OSReadyEvidence, error) {
		return validTestOSReadyEvidence(), nil
	}
	if err := runDaemonWithGuestReadinessProbe(ctx, configPath, 10*time.Millisecond, storage.AvailableBytes, supervisorTestHostLimitsProbe, probe); err != nil {
		t.Fatalf("RunDaemon: %v", err)
	}
	completed, err := ReadJournal(filepath.Join(runDir, "journal"), config.RunID)
	if err != nil || completed.State != StateFinished || completed.Outcome != OutcomeTimedOut || completed.Result == nil ||
		completed.Result.PrimaryReasonCode != "VM_IDLE_TIMEOUT" || completed.Result.TimeoutPhase == nil || *completed.Result.TimeoutPhase != "pre_job_idle" ||
		completed.Result.PhaseDeadlinesUTC["pre_job_idle"] == "" || completed.Result.PhaseTimeoutsMS["pre_job_idle"] != int64(time.Second/time.Millisecond) ||
		completed.Result.PhaseDeadlinesUTC["guest_os_ready"] == "" || completed.Result.PhaseTimeoutsMS["guest_os_ready"] != 5_000 {
		t.Fatalf("pre-job idle lifecycle=%+v error=%v; want TIMED_OUT/VM_IDLE_TIMEOUT with the configured phase deadline", completed, err)
	}
	if completed.Result.Cleanup.StopResult == nil || !completed.Result.Cleanup.StopResult.GuestShutdown ||
		completed.Result.Cleanup.QEMUProcessExited == nil || !*completed.Result.Cleanup.QEMUProcessExited {
		t.Fatalf("pre-job idle cleanup=%+v; want confirmed QEMU exit after graceful test shutdown", completed.Result.Cleanup)
	}
}

type daemonJobRunIntegrationFixture struct {
	config DaemonConfig
	runDir string
	ctx    context.Context
	cancel context.CancelFunc
	done   chan error
}

func startDaemonJobRunIntegration(t *testing.T, ops *daemonGuestJobOps) daemonJobRunIntegrationFixture {
	t.Helper()
	nativeEvidence := validTestNativeReadinessEvidence()
	return startDaemonJobRunIntegrationWithNativeResult(t, ops, guestprobe.NativeSmokeResult{
		Observation: nativeEvidence.Observation,
		Evaluation:  nativeEvidence.Evaluation,
		Executable:  []byte("native-smoke-v1 fixture executable"),
	}, StateValidationReady)
}

func startDaemonJobRunIntegrationWithNativeResult(t *testing.T, ops *daemonGuestJobOps, nativeResult guestprobe.NativeSmokeResult, expectedState LifecycleState) daemonJobRunIntegrationFixture {
	t.Helper()
	return startDaemonJobRunIntegrationWithNativeResultAndQEMU(t, ops, nativeResult, expectedState, "graceful")
}

func startDaemonJobRunIntegrationWithNativeResultAndQEMU(t *testing.T, ops *daemonGuestJobOps, nativeResult guestprobe.NativeSmokeResult, expectedState LifecycleState, qemuMode string) daemonJobRunIntegrationFixture {
	return startDaemonJobRunIntegrationWithNativeResultQEMUAndRetention(t, ops, nativeResult, expectedState, qemuMode, false)
}

func startDaemonJobRunIntegrationWithNativeResultQEMUAndRetention(t *testing.T, ops *daemonGuestJobOps, nativeResult guestprobe.NativeSmokeResult, expectedState LifecycleState, qemuMode string, retainForPromotion bool) daemonJobRunIntegrationFixture {
	return startDaemonJobRunIntegrationWithPromotionBudget(t, ops, nativeResult, expectedState, qemuMode, retainForPromotion, retainForPromotion)
}

func startDaemonJobRunIntegrationWithPromotionBudget(t *testing.T, ops *daemonGuestJobOps, nativeResult guestprobe.NativeSmokeResult, expectedState LifecycleState, qemuMode string, retainForPromotion, includePromotionBudget bool) daemonJobRunIntegrationFixture {
	t.Helper()
	config, configPath := launchTestDaemonConfig(t, qemuMode)
	runDir := filepath.Dir(config.QEMU.QMPPath)
	storeDir := filepath.Join(t.TempDir(), "images")
	rootBytes := bytes.Repeat([]byte{0x5a}, 4096)
	auxBytes := make([]byte, vmappleAuxDiskBytes)
	rootDigest := sha256.Sum256(rootBytes)
	auxDigest := sha256.Sum256(auxBytes)
	rootHash := hex.EncodeToString(rootDigest[:])
	auxHash := hex.EncodeToString(auxDigest[:])
	manifest := validOSReadyManifest()
	manifest.Root = imagemanifest.Root{Path: "root.raw", Format: "raw", SHA256: &rootHash}
	manifest.Aux.Path = "aux.img"
	manifest.Aux.SHA256 = &auxHash
	manifest.Aux.SourceSHA256 = &auxHash
	fixtureQualification(&manifest, "backend-ready-001")
	if _, err := imagemanifest.SavePrivate(storeDir, manifest); err != nil {
		t.Fatalf("SavePrivate image manifest: %v", err)
	}
	imageDir := filepath.Join(storeDir, manifest.ImageID)
	rootPath := filepath.Join(imageDir, manifest.Root.Path)
	if err := os.WriteFile(rootPath, rootBytes, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imageDir, manifest.Aux.Path), auxBytes, 0o400); err != nil {
		t.Fatal(err)
	}
	overlayPath := filepath.Join(runDir, "root-overlay.qcow2")
	infoJSON, err := json.Marshal(map[string]any{
		"filename": overlayPath, "format": "qcow2", "virtual-size": len(rootBytes), "cluster-size": 4096,
		"backing-filename": rootPath, "backing-filename-format": "raw",
		"format-specific": map[string]any{"type": "qcow2", "data": map[string]any{"compression-type": "zstd", "corrupt": false}},
	})
	if err != nil {
		t.Fatal(err)
	}
	qemuImg := filepath.Join(runDir, "qemu-img-shim")
	qemuImgScript := fmt.Sprintf("#!/bin/sh\ncase \"$1\" in\n create) printf 'synthetic qcow2 overlay bytes' > %s; exit 0 ;;\n info) printf '%%s\\n' %s; exit 0 ;;\nesac\nexit 90\n", shellQuote(overlayPath), shellQuote(string(infoJSON)))
	if err := os.WriteFile(qemuImg, []byte(qemuImgScript), 0o700); err != nil {
		t.Fatal(err)
	}

	identityFile := filepath.Join(runDir, "id_ed25519")
	knownHostsFile := filepath.Join(runDir, "known_hosts")
	if err := os.WriteFile(identityFile, []byte("synthetic private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := guestprobe.HostKeyAlias(*manifest.Bootstrap.HostKeyEnrollment)
	if err := os.WriteFile(knownHostsFile, []byte(alias+" ssh-ed25519 c3ludGhldGlj\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config.Network = NetworkConfig{Mode: NetworkModeOfflineValidation, SSHHostPort: 10022}
	config.GuestReadiness = &GuestReadinessConfig{
		SSHProgram: guestprobe.DefaultSSHProgram, Username: "macemu", IdentityFile: identityFile,
		KnownHostsFile: knownHostsFile, HostKeyAlias: alias, TimeoutSeconds: 5,
	}
	config.ValidationReadiness = &ValidationReadinessConfig{Profile: "native-smoke", Version: 1, TimeoutSeconds: 10}
	if qemuMode == "graceful-delay" || qemuMode == "graceful" {
		config.QEMU.GracefulStopTimeout = 3 * time.Second
	}
	if qemuMode == "qmp-quit" {
		config.QEMU.CommandTimeout = 2 * time.Second
		config.QEMU.GracefulStopTimeout = 200 * time.Millisecond
		config.QEMU.QMPQuitTimeout = 3 * time.Second
	}
	config.VMappleDisks = &VMappleDiskConfig{
		ImageStoreDir: storeDir, ImageID: manifest.ImageID, BackendID: "backend-ready-001", QEMUImg: qemuImg,
		RetainForPromotion: retainForPromotion,
	}
	if retainForPromotion {
		secretRoot := filepath.Join(t.TempDir(), "secrets")
		if err := os.Mkdir(secretRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		secretIndex := filepath.Join(secretRoot, "index.json")
		if err := os.WriteFile(secretIndex, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		replacementKey := filepath.Join(secretRoot, "replacement_id_ed25519")
		if err := os.WriteFile(replacementKey, []byte("synthetic replacement private key"), 0o600); err != nil {
			t.Fatal(err)
		}
		config.JobSecretStore = &JobSecretStoreConfig{Root: secretRoot, IndexPath: secretIndex}
		config.PromotionBootstrap = &PromotionBootstrapConfig{
			CredentialRef: "secret://fixture/replacement-bootstrap", PreviousCredentialRef: *manifest.Bootstrap.CredentialRef,
			IdentityFile: replacementKey, PreviousBootstrapIdentitySHA256: manifest.Qualification.BootstrapIdentitySHA256,
			HostKeyEnrollment: *manifest.Bootstrap.HostKeyEnrollment,
		}
	}
	config.Storage.Budget.JobSourceArchiveBytes = storage.Bound{Bytes: 1 << 20, Known: true}
	if retainForPromotion && includePromotionBudget {
		config.Storage.Budget.BaseImageDataBytes = storage.Bound{Bytes: uint64(len(rootBytes) + len(auxBytes)), Known: true}
	}
	config.QEMU.Args = []string{"-machine", "vmapple,graphics=off", "-display", "none", "-monitor", "none", "-S"}
	if err := WriteDaemonConfig(configPath, config); err != nil {
		t.Fatalf("WriteDaemonConfig: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	done := make(chan error, 1)
	probe := func(context.Context, DaemonConfig, time.Duration) (OSReadyEvidence, error) {
		return validTestOSReadyEvidence(), nil
	}
	nativeProbe := func(context.Context, DaemonConfig, OSReadyEvidence, time.Duration) (guestprobe.NativeSmokeResult, error) {
		return nativeResult, nil
	}
	go func() {
		done <- runDaemonWithGuestAndNativeReadinessProbes(ctx, configPath, 10*time.Millisecond, storage.AvailableBytes, supervisorTestHostLimitsProbe, probe, nativeProbe, ops)
	}()

	journalRoot := filepath.Join(runDir, "journal")
	readinessDeadline := time.Now().Add(8 * time.Second)
	for {
		current, readErr := ReadJournal(journalRoot, config.RunID)
		if readErr == nil && current.State == expectedState {
			break
		}
		if readErr == nil && current.State == StateFinished && expectedState != StateFinished {
			t.Fatalf("run finished before native readiness: %+v", current)
		}
		if time.Now().After(readinessDeadline) {
			t.Fatalf("run did not reach VALIDATION_READY: journal=%+v error=%v", current, readErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return daemonJobRunIntegrationFixture{config: config, runDir: runDir, ctx: ctx, cancel: cancel, done: done}
}

func TestRunDaemonBlocksOnExitZeroNativeSmokeAssertionMismatchAndRetainsEvidence(t *testing.T) {
	nativeEvidence := validTestNativeReadinessEvidence()
	nativeEvidence.Observation.ExecutionStdout = "wrong success token\n"
	nativeEvidence.Evaluation = readiness.EvaluateNativeSmokeV1(nativeEvidence.Observation)
	nativeResult := guestprobe.NativeSmokeResult{
		Observation: nativeEvidence.Observation,
		Evaluation:  nativeEvidence.Evaluation,
		Executable:  []byte("native-smoke-v1 fixture executable"),
	}
	fixture := startDaemonJobRunIntegrationWithNativeResult(t, nil, nativeResult, StateFinished)
	waitDaemonJobRunIntegration(t, fixture, "native-smoke assertion mismatch")

	completed, err := ReadJournal(filepath.Join(fixture.runDir, "journal"), fixture.config.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if completed.State != StateFinished || completed.Outcome != OutcomeBlocked || completed.ValidationReady != nil || completed.Result == nil ||
		completed.Result.PrimaryReasonCode != "NATIVE_SMOKE_ASSERTION_FAILED" || completed.Result.NativeReadiness == nil {
		t.Fatalf("exit-zero assertion mismatch was not durably blocked: %+v", completed)
	}
	observed := completed.Result.NativeReadiness
	if observed.Observation.Execution.ExitCode == nil || *observed.Observation.Execution.ExitCode != 0 || observed.Observation.ExecutionStdout == readiness.NativeSmokeV1().SuccessText || observed.Evaluation.Passed {
		t.Fatalf("failed readiness evidence=%+v, want exit 0 with mismatched output", observed)
	}
	for _, assertion := range observed.Evaluation.Assertions {
		if assertion.Name == "success_token_exact" {
			if assertion.Passed || assertion.Reason == "" {
				t.Fatalf("persisted success_token_exact assertion=%+v, want explicit failure", assertion)
			}
			return
		}
	}
	t.Fatalf("run result omitted the failed success_token_exact assertion: %+v", observed.Evaluation)
}

func TestRunDaemonDoesNotPassAfterForcedShutdownWithPassingNativeSmoke(t *testing.T) {
	nativeEvidence := validTestNativeReadinessEvidence()
	nativeResult := guestprobe.NativeSmokeResult{
		Observation: nativeEvidence.Observation,
		Evaluation:  nativeEvidence.Evaluation,
		Executable:  []byte("native-smoke-v1 fixture executable"),
	}
	fixture := startDaemonJobRunIntegrationWithNativeResultAndQEMU(t, nil, nativeResult, StateValidationReady, "forced-shutdown")
	stop, err := Control(fixture.ctx, fixture.config.ControlSocketPath, ControlRequest{
		Version: controlProtocolVersion, RunID: fixture.config.RunID, Operation: "stop",
	})
	if err != nil || stop.OperationStatus != "succeeded" || stop.StopResult == nil || !stop.StopResult.Forced {
		t.Fatalf("forced stop response=%+v error=%v", stop, err)
	}
	fixture.cancel()
	select {
	case err := <-fixture.done:
		if err != nil {
			t.Fatalf("RunDaemon forced shutdown finalization: %v", err)
		}
	case <-time.After(5 * time.Second):
		current, journalErr := ReadJournal(filepath.Join(fixture.runDir, "journal"), fixture.config.RunID)
		t.Fatalf("RunDaemon did not finalize forced shutdown: journal=%+v error=%v", current, journalErr)
	}

	completed, err := ReadJournal(filepath.Join(fixture.runDir, "journal"), fixture.config.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if completed.State != StateFinished || completed.Outcome != OutcomeCancelled || completed.Result == nil ||
		completed.Result.NativeReadiness == nil || !completed.Result.NativeReadiness.Evaluation.Passed {
		t.Fatalf("forced shutdown after passing native smoke was accepted: %+v", completed)
	}
	stopResult := completed.Result.Cleanup.StopResult
	if stopResult == nil || !stopResult.ProcessExited || !stopResult.Forced || stopResult.Method == "guest-powerdown" || stopResult.GuestShutdown {
		t.Fatalf("forced-shutdown evidence=%+v, want exited forced termination without guest shutdown", stopResult)
	}
}

func submitDaemonJobRunIntegration(t *testing.T, fixture daemonJobRunIntegrationFixture) ControlJobResponse {
	t.Helper()
	jobRequest := daemonJobRequestForIntegration(t, fixture)
	response, err := Control(fixture.ctx, fixture.config.ControlSocketPath, ControlRequest{
		Version: controlProtocolVersion, RunID: fixture.config.RunID, Operation: "job_run", Job: &jobRequest,
	})
	if err != nil || response.OperationStatus != "succeeded" || response.Job == nil {
		t.Fatalf("job submission response=%+v error=%v", response, err)
	}
	return *response.Job
}

func daemonJobRequestForIntegration(t *testing.T, fixture daemonJobRunIntegrationFixture) ControlJobRequest {
	t.Helper()
	archivePath := filepath.Join(fixture.runDir, "source.tar")
	archive := []byte("source archive fixture")
	if err := os.WriteFile(archivePath, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	runnerPath := filepath.Join(fixture.runDir, "runner")
	runner := []byte("runner fixture")
	if err := os.WriteFile(runnerPath, runner, 0o700); err != nil {
		t.Fatal(err)
	}
	runnerDigest := sha256.Sum256(runner)
	spec := daemonGuestJobTestSpec()
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return ControlJobRequest{SpecJSON: identity.JSON, SourceArchivePath: archivePath, RunnerBinaryPath: runnerPath, RunnerSHA256: hex.EncodeToString(runnerDigest[:])}
}

func waitDaemonJobRunIntegration(t *testing.T, fixture daemonJobRunIntegrationFixture, activity string) {
	t.Helper()
	select {
	case err := <-fixture.done:
		if err != nil {
			t.Fatalf("RunDaemon %s shutdown: %v", activity, err)
		}
	case <-fixture.ctx.Done():
		journalRoot := filepath.Join(fixture.runDir, "journal")
		current, journalErr := ReadJournal(journalRoot, fixture.config.RunID)
		qmpLog, _ := os.ReadFile(fixture.config.QEMU.QMPLogPath)
		t.Fatalf("RunDaemon %s did not finalize before the test deadline: journal=%+v journal_error=%v qmp_log=%s", activity, current, journalErr, qmpLog)
	}
}

func TestRunDaemonLostJobResponseRetryDoesNotRedispatch(t *testing.T) {
	commandStarted := make(chan struct{})
	releaseCommand := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseCommand) }) }
	t.Cleanup(release)
	var executeCalls atomic.Int32
	ops := daemonGuestJobOps{
		deploy: func(_ context.Context, request ControlJobRequest, _ string, _ guestprobe.Credentials, _ int) (guestprobe.RunnerDeployment, error) {
			return guestprobe.RunnerDeployment{
				ProtocolVersion: 1, Nonce: strings.Repeat("1", 64),
				RemoteDirectory: "/private/tmp/macemu-runner-lost-response", RemoteRunnerPath: "/private/tmp/macemu-runner-lost-response/macemu-guest-runner",
				RunnerSHA256: request.RunnerSHA256, IdentityFileSHA256: strings.Repeat("2", 64), KnownHostsSHA256: strings.Repeat("3", 64),
			}, nil
		},
		transfer: func(context.Context, ControlJobRequest, guestprobe.RunnerDeployment, string, guestprobe.Credentials, int, job.DispatchTicket, job.Spec) error {
			return nil
		},
		execute: func(ctx context.Context, _ string, _ guestprobe.GuestCommandSession, store *job.Store, ticket job.DispatchTicket, spec job.Spec, _ map[string][]byte) (job.CommandExecutionSummary, error) {
			executeCalls.Add(1)
			if _, err := store.Acknowledge(ticket.JobID, ticket.Nonce); err != nil {
				return job.CommandExecutionSummary{}, err
			}
			close(commandStarted)
			select {
			case <-releaseCommand:
				return passedDaemonCommandExecution(spec), nil
			case <-ctx.Done():
				return notStartedExecution(spec, job.ExecutionReasonCancelled), nil
			}
		},
	}
	fixture := startDaemonJobRunIntegration(t, &ops)
	jobRequest := daemonJobRequestForIntegration(t, fixture)
	request := ControlRequest{
		Version: controlProtocolVersion, RunID: fixture.config.RunID, Operation: "job_run", Job: &jobRequest,
	}
	data, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: fixture.config.ControlSocketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(append(data, '\n')); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-commandStarted:
	case <-fixture.ctx.Done():
		t.Fatal("job command did not start after the client dropped its response connection")
	case <-time.After(3 * time.Second):
		t.Fatal("job command did not start after dispatch")
	}

	retry, err := Control(fixture.ctx, fixture.config.ControlSocketPath, request)
	if err != nil || retry.OperationStatus != "succeeded" || retry.Job == nil || retry.Job.JobID == "" || retry.Job.State != string(job.StateRunning) {
		t.Fatalf("same-request retry response=%+v err=%v, want original running job", retry, err)
	}
	if calls := executeCalls.Load(); calls != 1 {
		t.Fatalf("job execution count after retry=%d, want exactly one", calls)
	}
	release()
	waitDaemonJobRunIntegration(t, fixture, "lost-response retry")
	if calls := executeCalls.Load(); calls != 1 {
		t.Fatalf("job execution count after completion=%d, want exactly one", calls)
	}
	completed, err := ReadJournal(filepath.Join(fixture.runDir, "journal"), fixture.config.RunID)
	if err != nil || completed.State != StateFinished || completed.Result == nil || completed.Result.JobResult == nil || completed.Result.JobResult.JobID != retry.Job.JobID {
		t.Fatalf("lost-response retry final result=%+v err=%v", completed, err)
	}
	store, err := job.OpenStore(fixture.runDir, fixture.config.RunID)
	if err != nil {
		t.Fatalf("open durable job store after supervisor finalization: %v", err)
	}
	defer store.Close()
	record, exists, err := store.Get()
	if err != nil || !exists || record.State != job.StateCompleted || record.JobID != retry.Job.JobID {
		t.Fatalf("durable state after lost-response retry=%+v exists=%t err=%v", record, exists, err)
	}
}

func TestRunDaemonFinalizesGuestCleanupFailureWithPreservedJobEvidence(t *testing.T) {
	ops := daemonGuestJobOps{
		deploy: func(_ context.Context, request ControlJobRequest, _ string, _ guestprobe.Credentials, _ int) (guestprobe.RunnerDeployment, error) {
			return guestprobe.RunnerDeployment{
				ProtocolVersion: 1, Nonce: strings.Repeat("a", 64),
				RemoteDirectory: "/private/tmp/macemu-runner-test", RemoteRunnerPath: "/private/tmp/macemu-runner-test/macemu-guest-runner",
				RunnerSHA256: request.RunnerSHA256, IdentityFileSHA256: strings.Repeat("b", 64), KnownHostsSHA256: strings.Repeat("c", 64),
			}, nil
		},
		transfer: func(context.Context, ControlJobRequest, guestprobe.RunnerDeployment, string, guestprobe.Credentials, int, job.DispatchTicket, job.Spec) error {
			return nil
		},
		execute: func(_ context.Context, _ string, _ guestprobe.GuestCommandSession, store *job.Store, ticket job.DispatchTicket, spec job.Spec, _ map[string][]byte) (job.CommandExecutionSummary, error) {
			if _, err := store.Acknowledge(ticket.JobID, ticket.Nonce); err != nil {
				return job.CommandExecutionSummary{}, err
			}
			return passedDaemonCommandExecution(spec), nil
		},
		cleanup: func(context.Context, guestprobe.GuestCommandSession, job.DispatchTicket) error {
			return errors.New("synthetic guest job tree cleanup failure")
		},
	}
	fixture := startDaemonJobRunIntegration(t, &ops)
	submitDaemonJobRunIntegration(t, fixture)
	waitDaemonJobRunIntegration(t, fixture, "cleanup-failure")

	completed, err := ReadJournal(filepath.Join(fixture.runDir, "journal"), fixture.config.RunID)
	if err != nil || completed.State != StateFinished || completed.Finalization != "complete" ||
		completed.Outcome != OutcomeInfrastructureError || completed.Result == nil || completed.Result.JobResult == nil {
		t.Fatalf("cleanup-failed run journal=%+v error=%v", completed, err)
	}
	jobResult := completed.Result.JobResult
	if jobResult.Outcome != job.OutcomeInfrastructureError || jobResult.PrimaryReasonCode != "GUEST_JOB_TREE_CLEANUP_FAILED" ||
		jobResult.GuestJobOutcome != job.GuestJobPassed || jobResult.GuestExitCode == nil || *jobResult.GuestExitCode != 0 {
		t.Fatalf("final run result did not preserve job cleanup failure and guest success evidence: %+v", jobResult)
	}
	if completed.Result.Cleanup.ProcessCleanupVerified == nil || !*completed.Result.Cleanup.ProcessCleanupVerified ||
		completed.Result.Cleanup.PortCleanupVerified == nil || !*completed.Result.Cleanup.PortCleanupVerified ||
		completed.Result.Cleanup.BaseIntegrityVerified == nil || !*completed.Result.Cleanup.BaseIntegrityVerified ||
		!containsDaemonJobString(completed.Result.Cleanup.Errors, "synthetic guest job tree cleanup failure") ||
		completed.Result.InfrastructureError == nil || !strings.Contains(*completed.Result.InfrastructureError, "synthetic guest job tree cleanup failure") {
		t.Fatalf("run cleanup evidence omitted guest cleanup failure or shutdown verification: %+v", completed.Result)
	}
}

func fakePromotionAuthOperations() (
	func(context.Context, guestprobe.AuthRotationRequest) (guestprobe.Credentials, func() error, error),
	func(context.Context, guestprobe.BaselineAuthRotationRequest) (guestprobe.BaselineAuthRotationEvidence, error),
) {
	previousDigest, perRunDigest := strings.Repeat("a", 64), strings.Repeat("c", 64)
	newBaselineDigest, hostKeyDigest := strings.Repeat("d", 64), strings.Repeat("b", 64)
	rotateAuth := func(_ context.Context, request guestprobe.AuthRotationRequest) (guestprobe.Credentials, func() error, error) {
		identityDir := filepath.Join(request.RunDir, "test-per-run-identity")
		if err := os.Mkdir(identityDir, 0o700); err != nil {
			return guestprobe.Credentials{}, nil, err
		}
		identityPath := filepath.Join(identityDir, "id_ed25519")
		if err := os.WriteFile(identityPath, []byte("synthetic per-run private key"), 0o600); err != nil {
			return guestprobe.Credentials{}, nil, err
		}
		credentials := request.Bootstrap
		credentials.IdentityFile = identityPath
		cleanup := func() error {
			if err := os.RemoveAll(identityDir); err != nil {
				return err
			}
			evidence := guestprobe.AuthRotationEvidence{
				SchemaVersion: 1, RunID: request.RunID, GuestHostKeySHA256: hostKeyDigest,
				BootstrapPublicKeySHA256: previousDigest, PerRunPublicKeySHA256: perRunDigest,
				PerRunAuthorizationInstalled: true, PerRunAuthorizationVerified: true,
				BootstrapAuthorizationRemoved: true, BootstrapAuthorizationRejected: true,
				KnownHostsUnchanged: true, PrivateIdentityRemoved: true,
			}
			data, err := json.Marshal(evidence)
			if err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(request.RunDir, "auth-rotation.json"), append(data, '\n'), 0o600)
		}
		return credentials, cleanup, nil
	}
	rotateBaseline := func(_ context.Context, request guestprobe.BaselineAuthRotationRequest) (guestprobe.BaselineAuthRotationEvidence, error) {
		if request.RunID == "" || request.PreviousBootstrap.IdentityFile == "" || request.PerRun.IdentityFile == "" || request.NewBaseline.IdentityFile == "" {
			return guestprobe.BaselineAuthRotationEvidence{}, errors.New("incomplete fixture baseline handoff request")
		}
		return guestprobe.BaselineAuthRotationEvidence{
			SchemaVersion: 1, RunID: request.RunID,
			PreviousBootstrapPublicKeySHA256: previousDigest, PerRunPublicKeySHA256: perRunDigest,
			NewBaselinePublicKeySHA256: newBaselineDigest, GuestHostKeySHA256: hostKeyDigest,
			PreviousBootstrapAuthorizationRemoved: true, PerRunAuthorizationRemoved: true,
			NewBaselineAuthorizationInstalled: true, NewBaselineAuthenticationVerified: true,
			PreviousBootstrapAuthenticationDenied: true, PerRunAuthenticationDenied: true,
			KnownHostsUnchanged: true, NewBaselinePrivateKeyOutsideRun: true,
		}, nil
	}
	return rotateAuth, rotateBaseline
}

func TestRunDaemonRetainsRunDisksOnlyAfterPassingNativeSmokeJobAndGuestExit(t *testing.T) {
	rotateAuth, rotateBaseline := fakePromotionAuthOperations()
	shutdownRequests := make(chan guestprobe.Request, 1)
	ops := daemonGuestJobOps{
		rotateAuth:     rotateAuth,
		rotateBaseline: rotateBaseline,
		requestShutdown: func(_ context.Context, request guestprobe.Request) error {
			shutdownRequests <- request
			return nil
		},
		deploy: func(_ context.Context, request ControlJobRequest, _ string, _ guestprobe.Credentials, _ int) (guestprobe.RunnerDeployment, error) {
			return guestprobe.RunnerDeployment{
				ProtocolVersion: 1, Nonce: strings.Repeat("a", 64),
				RemoteDirectory: "/private/tmp/macemu-runner-retention", RemoteRunnerPath: "/private/tmp/macemu-runner-retention/macemu-guest-runner",
				RunnerSHA256: request.RunnerSHA256, IdentityFileSHA256: strings.Repeat("b", 64), KnownHostsSHA256: strings.Repeat("c", 64),
			}, nil
		},
		transfer: func(context.Context, ControlJobRequest, guestprobe.RunnerDeployment, string, guestprobe.Credentials, int, job.DispatchTicket, job.Spec) error {
			return nil
		},
		execute: func(_ context.Context, _ string, _ guestprobe.GuestCommandSession, store *job.Store, ticket job.DispatchTicket, spec job.Spec, _ map[string][]byte) (job.CommandExecutionSummary, error) {
			if _, err := store.Acknowledge(ticket.JobID, ticket.Nonce); err != nil {
				return job.CommandExecutionSummary{}, err
			}
			return passedDaemonCommandExecution(spec), nil
		},
		cleanup: func(context.Context, guestprobe.GuestCommandSession, job.DispatchTicket) error { return nil },
	}
	nativeEvidence := validTestNativeReadinessEvidence()
	nativeResult := guestprobe.NativeSmokeResult{
		Observation: nativeEvidence.Observation,
		Evaluation:  nativeEvidence.Evaluation,
		Executable:  []byte("native-smoke-v1 fixture executable"),
	}
	fixture := startDaemonJobRunIntegrationWithNativeResultQEMUAndRetention(t, &ops, nativeResult, StateValidationReady, "graceful-delay", true)
	submitDaemonJobRunIntegration(t, fixture)
	waitDaemonJobRunIntegration(t, fixture, "run disk retention")
	select {
	case request := <-shutdownRequests:
		if fixture.config.GuestReadiness == nil || request.Credentials.Username != "root" ||
			request.Credentials.IdentityFile != fixture.config.GuestReadiness.IdentityFile ||
			request.Port != fixture.config.Network.SSHHostPort || request.ExpectedOSBuild != validTestOSReadyEvidence().GuestOSBuild {
			t.Fatalf("guest shutdown request=%+v, want pinned bootstrap root identity and validated guest endpoint", request)
		}
	default:
		t.Fatal("job completion did not request authenticated guest shutdown")
	}

	completed, err := ReadJournal(filepath.Join(fixture.runDir, "journal"), fixture.config.RunID)
	if err != nil || completed.Result == nil {
		t.Fatalf("retained run journal=%+v error=%v", completed, err)
	}
	// This direct daemon fixture has no runconfig manifest provenance, so it is
	// deliberately not a PASSED final run even though the job and native smoke
	// pass. The retained files must remain non-promotable and accurately marked.
	if completed.State != StateFinished || completed.Outcome != OutcomeInfrastructureError ||
		completed.Result.PrimaryReasonCode != "RUN_ACCEPTANCE_EVIDENCE_INCOMPLETE" || !completed.Result.Cleanup.RunDisksRetained ||
		completed.Result.Cleanup.BaseIntegrityVerified == nil || !*completed.Result.Cleanup.BaseIntegrityVerified {
		qmpLog, _ := os.ReadFile(fixture.config.QEMU.QMPLogPath)
		t.Fatalf("retained run journal=%+v cleanup=%+v infrastructure=%v qmp_log=%s error=%v", completed, completed.Result.Cleanup, completed.Result.InfrastructureError, qmpLog, err)
	}
	if completed.Result.Cleanup.StopResult == nil || completed.Result.Cleanup.StopResult.Method != "guest-powerdown" ||
		completed.Result.Cleanup.StopResult.ExitCode != 0 || completed.Result.JobResult == nil || completed.Result.JobResult.Outcome != job.OutcomePassed {
		t.Fatalf("retained run lacks passing job and clean guest shutdown evidence: %+v", completed.Result)
	}
	for _, item := range []struct {
		name      string
		wantBytes int64
	}{
		{name: "root-overlay.qcow2"},
		{name: "aux.img.trimmed", wantBytes: vmappleAuxDiskBytes},
	} {
		info, statErr := os.Lstat(filepath.Join(fixture.runDir, item.name))
		if statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 ||
			info.Size() <= 0 || item.wantBytes > 0 && info.Size() != item.wantBytes {
			t.Errorf("retained run disk %q info=%v error=%v", item.name, info, statErr)
		}
	}
	auditPath := filepath.Join(fixture.runDir, "qualification", "bootstrap-identity.json")
	auditBytes, auditErr := os.ReadFile(auditPath)
	if auditErr != nil {
		t.Fatalf("retained candidate bootstrap audit: %v", auditErr)
	}
	var audit promotionBootstrapAudit
	if err := json.Unmarshal(auditBytes, &audit); err != nil || audit.SchemaVersion != 2 ||
		audit.RunID != fixture.config.RunID || audit.ParentImageID != fixture.config.VMappleDisks.ImageID ||
		!audit.PerRunIdentityRemoved || !audit.PublicKeyInstalled || !audit.NewIdentityAuthenticated ||
		!audit.PreviousIdentityRejected || !audit.PrivateKeyOutsideImage {
		t.Fatalf("retained candidate bootstrap audit=%+v error=%v", audit, err)
	}
}

func TestRunDaemonBlocksRetentionWhenPromotionCopyWasNotBudgeted(t *testing.T) {
	fixture := startDaemonJobRunIntegrationWithPromotionBudget(
		t, nil, guestprobe.NativeSmokeResult{}, StateFinished, "graceful", true, false,
	)
	select {
	case err := <-fixture.done:
		if !errors.Is(err, storage.ErrResourceEstimateRequired) {
			t.Fatalf("RunDaemon error=%v, want missing promotion-copy reserve", err)
		}
	case <-fixture.ctx.Done():
		t.Fatal("RunDaemon did not finalize the missing promotion-copy reserve")
	}
	completed, err := ReadJournal(filepath.Join(fixture.runDir, "journal"), fixture.config.RunID)
	if err != nil || completed.State != StateFinished || completed.Outcome != OutcomeBlocked || completed.Result == nil ||
		completed.Result.PrimaryReasonCode != "RESOURCE_ESTIMATE_REQUIRED" {
		t.Fatalf("underbudgeted retention run=%+v error=%v", completed, err)
	}
	for _, name := range []string{"aux.img.trimmed", "root-overlay.qcow2"} {
		if _, err := os.Lstat(filepath.Join(fixture.runDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("run disk %q remains after the missing retention budget blocked QEMU startup: %v", name, err)
		}
	}
}

func TestRunDaemonDoesNotPassOrRetainAfterGuestShutdownWithNonzeroQEMUExit(t *testing.T) {
	rotateAuth, rotateBaseline := fakePromotionAuthOperations()
	ops := daemonGuestJobOps{
		rotateAuth:     rotateAuth,
		rotateBaseline: rotateBaseline,
		deploy: func(_ context.Context, request ControlJobRequest, _ string, _ guestprobe.Credentials, _ int) (guestprobe.RunnerDeployment, error) {
			return guestprobe.RunnerDeployment{
				ProtocolVersion: 1, Nonce: strings.Repeat("f", 64),
				RemoteDirectory: "/private/tmp/macemu-runner-flush-test", RemoteRunnerPath: "/private/tmp/macemu-runner-flush-test/macemu-guest-runner",
				RunnerSHA256: request.RunnerSHA256, IdentityFileSHA256: strings.Repeat("a", 64), KnownHostsSHA256: strings.Repeat("b", 64),
			}, nil
		},
		transfer: func(context.Context, ControlJobRequest, guestprobe.RunnerDeployment, string, guestprobe.Credentials, int, job.DispatchTicket, job.Spec) error {
			return nil
		},
		execute: func(_ context.Context, _ string, _ guestprobe.GuestCommandSession, store *job.Store, ticket job.DispatchTicket, spec job.Spec, _ map[string][]byte) (job.CommandExecutionSummary, error) {
			if _, err := store.Acknowledge(ticket.JobID, ticket.Nonce); err != nil {
				return job.CommandExecutionSummary{}, err
			}
			return passedDaemonCommandExecution(spec), nil
		},
		cleanup: func(context.Context, guestprobe.GuestCommandSession, job.DispatchTicket) error { return nil },
	}
	nativeEvidence := validTestNativeReadinessEvidence()
	nativeResult := guestprobe.NativeSmokeResult{
		Observation: nativeEvidence.Observation,
		Evaluation:  nativeEvidence.Evaluation,
		Executable:  []byte("native-smoke-v1 fixture executable"),
	}
	fixture := startDaemonJobRunIntegrationWithNativeResultQEMUAndRetention(t, &ops, nativeResult, StateValidationReady, "guest-shutdown-exit-failure", true)
	submitDaemonJobRunIntegration(t, fixture)
	waitDaemonJobRunIntegration(t, fixture, "QEMU shutdown flush failure")

	completed, err := ReadJournal(filepath.Join(fixture.runDir, "journal"), fixture.config.RunID)
	if err != nil || completed.State != StateFinished || completed.Finalization != "complete" ||
		completed.Outcome != OutcomeInfrastructureError || completed.Result == nil || completed.Result.JobResult == nil {
		t.Fatalf("nonzero QEMU exit was accepted or not finalized: journal=%+v error=%v", completed, err)
	}
	if completed.Result.JobResult.GuestJobOutcome != job.GuestJobPassed {
		t.Fatalf("synthetic guest-job evidence was not preserved: %+v", completed.Result.JobResult)
	}
	stop := completed.Result.Cleanup.StopResult
	if stop == nil || !stop.GuestShutdown || stop.Forced || !stop.ProcessExited || stop.Method != "guest-powerdown" || stop.ExitCode != 1 {
		t.Fatalf("shutdown result=%+v, want guest shutdown retained with exit status 1", stop)
	}
	if completed.Result.Cleanup.RunDisksRetained {
		t.Fatal("run disks were retained after a nonzero QEMU shutdown exit")
	}
	for _, name := range []string{"aux.img.trimmed", "root-overlay.qcow2"} {
		if _, err := os.Lstat(filepath.Join(fixture.runDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("run disk %q remains after a nonzero QEMU exit: %v", name, err)
		}
	}
	if completed.Result.InfrastructureError == nil || !strings.Contains(*completed.Result.InfrastructureError, "QEMU process exited with status 1") ||
		!containsDaemonJobString(completed.Result.Cleanup.Errors, "QEMU process exited with status 1") {
		t.Fatalf("final run evidence omitted the failed QEMU exit: %+v", completed.Result)
	}
}

func TestRunDaemonFinalizesCancelledJobWithCleanupEvidence(t *testing.T) {
	commandStarted := make(chan struct{})
	ops := daemonGuestJobOps{
		deploy: func(_ context.Context, request ControlJobRequest, _ string, _ guestprobe.Credentials, _ int) (guestprobe.RunnerDeployment, error) {
			return guestprobe.RunnerDeployment{
				ProtocolVersion: 1, Nonce: strings.Repeat("d", 64),
				RemoteDirectory: "/private/tmp/macemu-runner-cancel-test", RemoteRunnerPath: "/private/tmp/macemu-runner-cancel-test/macemu-guest-runner",
				RunnerSHA256: request.RunnerSHA256, IdentityFileSHA256: strings.Repeat("e", 64), KnownHostsSHA256: strings.Repeat("f", 64),
			}, nil
		},
		transfer: func(context.Context, ControlJobRequest, guestprobe.RunnerDeployment, string, guestprobe.Credentials, int, job.DispatchTicket, job.Spec) error {
			return nil
		},
		execute: func(ctx context.Context, _ string, _ guestprobe.GuestCommandSession, store *job.Store, ticket job.DispatchTicket, spec job.Spec, _ map[string][]byte) (job.CommandExecutionSummary, error) {
			if _, err := store.Acknowledge(ticket.JobID, ticket.Nonce); err != nil {
				return job.CommandExecutionSummary{}, err
			}
			close(commandStarted)
			<-ctx.Done()
			return notStartedExecution(spec, job.ExecutionReasonCancelled), nil
		},
		cleanup: func(context.Context, guestprobe.GuestCommandSession, job.DispatchTicket) error { return nil },
	}
	fixture := startDaemonJobRunIntegration(t, &ops)
	response := submitDaemonJobRunIntegration(t, fixture)
	select {
	case <-commandStarted:
	case <-fixture.ctx.Done():
		t.Fatal("guest command did not start before the run deadline")
	}
	cancelled, err := Control(fixture.ctx, fixture.config.ControlSocketPath, ControlRequest{
		Version: controlProtocolVersion, RunID: fixture.config.RunID, Operation: "job_cancel", JobID: response.JobID,
	})
	if err != nil || cancelled.OperationStatus != "succeeded" || cancelled.Job == nil {
		t.Fatalf("job cancellation response=%+v error=%v", cancelled, err)
	}
	waitDaemonJobRunIntegration(t, fixture, "cancelled-job")
	completed, err := ReadJournal(filepath.Join(fixture.runDir, "journal"), fixture.config.RunID)
	if err != nil || completed.State != StateFinished || completed.Finalization != "complete" ||
		completed.Outcome != OutcomeCancelled || completed.Result == nil || completed.Result.JobResult == nil {
		t.Fatalf("cancelled run journal=%+v error=%v", completed, err)
	}
	jobResult := completed.Result.JobResult
	if jobResult.Outcome != job.OutcomeCancelled || jobResult.PrimaryReasonCode != job.ExecutionReasonCancelled ||
		completed.Result.CancellationPhase == nil || *completed.Result.CancellationPhase != "guest_job" {
		t.Fatalf("cancelled job evidence was not preserved in final run result: %+v", completed.Result)
	}
	if completed.Result.Cleanup.ProcessCleanupVerified == nil || !*completed.Result.Cleanup.ProcessCleanupVerified ||
		completed.Result.Cleanup.PortCleanupVerified == nil || !*completed.Result.Cleanup.PortCleanupVerified ||
		completed.Result.Cleanup.BaseIntegrityVerified == nil || !*completed.Result.Cleanup.BaseIntegrityVerified {
		t.Fatalf("cancelled run cleanup evidence is incomplete: %+v", completed.Result.Cleanup)
	}
}

func TestRunDaemonPersistsRunDeadlineAndCleanupOutcome(t *testing.T) {
	config, configPath := launchTestDaemonConfig(t, "graceful")
	if err := WriteDaemonConfig(configPath, config); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runDaemonForTest(ctx, configPath) }()

	deadline := time.Now().Add(time.Second)
	for {
		response, err := Control(context.Background(), config.ControlSocketPath, ControlRequest{
			Version: controlProtocolVersion, RunID: config.RunID, Operation: "status",
		})
		if err == nil && response.OperationStatus == "succeeded" && response.ProcessRunning {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatalf("QEMU did not become available before the run deadline: response=%+v error=%v", response, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunDaemon after bounded lifetime: %v", err)
		}
	case <-time.After(4 * time.Second):
		cancel()
		t.Fatal("RunDaemon did not finish after its context deadline")
	}

	journalRoot := filepath.Join(filepath.Dir(config.QEMU.QMPPath), "journal")
	completed, err := ReadJournal(journalRoot, config.RunID)
	if err != nil || completed.State != StateFinished || completed.Outcome != OutcomeTimedOut || completed.Result == nil ||
		completed.Result.TimeoutPhase == nil || *completed.Result.TimeoutPhase != "supervisor_lifetime" || completed.Result.CancellationPhase != nil ||
		completed.Result.PhaseDeadlinesUTC["supervisor_lifetime"] == "" || completed.Result.PhaseTimeoutsMS["supervisor_lifetime"] <= 0 {
		t.Fatalf("run deadline result=%+v error=%v, want TIMED_OUT with supervisor_lifetime phase", completed, err)
	}
	cleanup := completed.Result.Cleanup
	if cleanup.StopResult == nil || !cleanup.StopResult.GuestShutdown || cleanup.QEMUProcessExited == nil || !*cleanup.QEMUProcessExited ||
		cleanup.ProcessCleanupVerified == nil || !*cleanup.ProcessCleanupVerified || cleanup.PortCleanupVerified == nil || !*cleanup.PortCleanupVerified {
		t.Fatalf("run deadline cleanup=%+v, want guest, process, and socket observations", cleanup)
	}
}

func TestRunDaemonRegistersJobControlHandlers(t *testing.T) {
	config, configPath := launchTestDaemonConfig(t, "graceful")
	if err := WriteDaemonConfig(configPath, config); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runDaemonForTest(ctx, configPath) }()
	completed := false
	defer func() {
		cancel()
		if !completed {
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("RunDaemon did not stop after job-handler test cleanup")
			}
		}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		requestCtx, requestCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		status, err := Control(requestCtx, config.ControlSocketPath, ControlRequest{
			Version: controlProtocolVersion, RunID: config.RunID, Operation: "status",
		})
		requestCancel()
		if err == nil && status.OperationStatus == "succeeded" && status.ProcessRunning {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon did not become ready: response=%+v error=%v", status, err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	jobID := "job-0123456789abcdef0123456789abcdef"
	for _, operation := range []string{"job_status", "job_cancel"} {
		response, err := Control(context.Background(), config.ControlSocketPath, ControlRequest{
			Version: controlProtocolVersion, RunID: config.RunID, Operation: operation, JobID: jobID,
		})
		if err != nil || response.OperationStatus != "failed" || !strings.Contains(response.Error, "job not found") {
			t.Fatalf("%s handler response=%+v error=%v, want wired handler returning job not found", operation, response, err)
		}
	}
	runResponse, err := Control(context.Background(), config.ControlSocketPath, ControlRequest{
		Version: controlProtocolVersion, RunID: config.RunID, Operation: "job_run",
		Job: &ControlJobRequest{
			SpecJSON: []byte(`{"schema_version":1}`), SourceArchivePath: filepath.Join(filepath.Dir(configPath), "source.tar"),
			RunnerBinaryPath: filepath.Join(filepath.Dir(configPath), "runner"), RunnerSHA256: strings.Repeat("a", 64),
		},
	})
	if err != nil || runResponse.OperationStatus != "failed" || !strings.Contains(runResponse.Error, "native-smoke validation profile") {
		t.Fatalf("job_run handler response=%+v error=%v, want run readiness precondition", runResponse, err)
	}

	stopped, err := Control(context.Background(), config.ControlSocketPath, ControlRequest{
		Version: controlProtocolVersion, RunID: config.RunID, Operation: "stop",
	})
	if err != nil || stopped.OperationStatus != "succeeded" || stopped.StopResult == nil || !stopped.StopResult.ProcessExited {
		t.Fatalf("control stop=%+v error=%v", stopped, err)
	}
	cancel()
	select {
	case err := <-done:
		completed = true
		if err != nil {
			t.Fatalf("RunDaemon: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunDaemon did not exit after control stop")
	}

	completedRun, err := ReadJournal(filepath.Join(filepath.Dir(config.QEMU.QMPPath), "journal"), config.RunID)
	if err != nil || completedRun.State != StateFinished || completedRun.Outcome != OutcomeCancelled ||
		completedRun.Finalization != "complete" || completedRun.Result == nil {
		t.Fatalf("stopped run journal=%+v error=%v, want complete CANCELLED result", completedRun, err)
	}
}

func TestRunDaemonSerializesControlStopWithCancellation(t *testing.T) {
	config, configPath := launchTestDaemonConfig(t, "graceful-delay")
	if err := WriteDaemonConfig(configPath, config); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	daemonDone := make(chan error, 1)
	go func() { daemonDone <- runDaemonForTest(ctx, configPath) }()
	daemonCompleted := false
	defer func() {
		cancel()
		if !daemonCompleted {
			select {
			case <-daemonDone:
			case <-time.After(5 * time.Second):
				t.Error("RunDaemon did not stop after test cleanup")
			}
		}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		requestCtx, requestCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		status, err := Control(requestCtx, config.ControlSocketPath, ControlRequest{
			Version: controlProtocolVersion, RunID: config.RunID, Operation: "status",
		})
		requestCancel()
		if err == nil && status.OperationStatus == "succeeded" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon did not become ready: response=%+v error=%v", status, err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	stopDone := make(chan struct {
		response ControlResponse
		err      error
	}, 1)
	go func() {
		response, err := Control(context.Background(), config.ControlSocketPath, ControlRequest{
			Version: controlProtocolVersion, RunID: config.RunID, Operation: "stop",
		})
		stopDone <- struct {
			response ControlResponse
			err      error
		}{response, err}
	}()
	deadline = time.Now().Add(5 * time.Second)
	for !strings.Contains(readFile(config.QEMU.QMPLogPath), `"execute":"system_powerdown"`) {
		if time.Now().After(deadline) {
			t.Fatal("control stop did not reach QEMU before cancellation")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-daemonDone:
		daemonCompleted = true
		if err != nil {
			t.Fatalf("RunDaemon: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunDaemon did not finish after concurrent stop and cancellation")
	}
	select {
	case response := <-stopDone:
		if response.err == nil && (response.response.OperationStatus != "succeeded" ||
			response.response.StopResult == nil || !response.response.StopResult.ProcessExited) {
			t.Fatalf("control stop response=%+v", response.response)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("control stop handler did not finish")
	}

	journalRoot := filepath.Join(filepath.Dir(config.QEMU.QMPPath), "journal")
	completed, err := ReadJournal(journalRoot, config.RunID)
	if err != nil || completed.State != StateFinished || completed.Outcome != OutcomeCancelled ||
		completed.Finalization != "complete" || completed.Result == nil ||
		!strings.Contains(completed.Result.TerminationReason, "guest_shutdown=true") {
		t.Fatalf("concurrent-stop lifecycle journal=%+v error=%v, want complete cancelled result", completed, err)
	}
}

func TestRunDaemonEnforcesOneActiveVMPerRunRoot(t *testing.T) {
	root := filepath.Join(shortTempDir(t), "runs")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	firstConfig, firstConfigPath := launchTestDaemonConfigAtRoot(t, root, "run-active-one", "graceful")
	secondConfig, secondConfigPath := launchTestDaemonConfigAtRoot(t, root, "run-active-two", "graceful")
	if err := WriteDaemonConfig(firstConfigPath, firstConfig); err != nil {
		t.Fatal(err)
	}
	if err := WriteDaemonConfig(secondConfigPath, secondConfig); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	daemonDone := make(chan error, 1)
	go func() { daemonDone <- runDaemonForTest(ctx, firstConfigPath) }()
	daemonCompleted := false
	defer func() {
		cancel()
		if !daemonCompleted {
			select {
			case <-daemonDone:
			case <-time.After(5 * time.Second):
				t.Error("RunDaemon did not stop after active-lock test cleanup")
			}
		}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		requestCtx, requestCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		status, err := Control(requestCtx, firstConfig.ControlSocketPath, ControlRequest{
			Version: controlProtocolVersion, RunID: firstConfig.RunID, Operation: "status",
		})
		requestCancel()
		if err == nil && status.OperationStatus == "succeeded" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("first daemon did not become ready: response=%+v error=%v", status, err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	secondErr := runDaemonForTest(context.Background(), secondConfigPath)
	if !errors.Is(secondErr, ErrVMAlreadyActive) {
		t.Fatalf("second RunDaemon error=%v, want ErrVMAlreadyActive", secondErr)
	}
	blocked, err := ReadJournal(filepath.Join(filepath.Dir(secondConfig.QEMU.QMPPath), "journal"), secondConfig.RunID)
	if err != nil || blocked.State != StateFinished || blocked.Outcome != OutcomeBlocked ||
		blocked.Finalization != "complete" || blocked.Result == nil || blocked.Result.PrimaryReasonCode != "VM_ALREADY_ACTIVE" {
		t.Fatalf("second run journal=%+v error=%v, want finalized VM_ALREADY_ACTIVE block", blocked, err)
	}
	if _, err := os.Lstat(secondConfig.QEMU.QMPPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("second QMP socket exists despite admission block: %v", err)
	}
	if _, err := acquireActiveRunLock(filepath.Dir(firstConfig.QEMU.QMPPath)); !errors.Is(err, ErrVMAlreadyActive) {
		t.Fatalf("active run root lock error=%v, want ErrVMAlreadyActive", err)
	}

	stopped, err := Control(context.Background(), firstConfig.ControlSocketPath, ControlRequest{
		Version: controlProtocolVersion, RunID: firstConfig.RunID, Operation: "stop",
	})
	if err != nil || stopped.OperationStatus != "succeeded" || stopped.StopResult == nil || !stopped.StopResult.ProcessExited {
		t.Fatalf("first control stop=%+v error=%v", stopped, err)
	}
	cancel()
	select {
	case err := <-daemonDone:
		daemonCompleted = true
		if err != nil {
			t.Fatalf("first RunDaemon: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first RunDaemon did not finish after stop and cancellation")
	}
	released, err := acquireActiveRunLock(filepath.Dir(secondConfig.QEMU.QMPPath))
	if err != nil {
		t.Fatalf("active run root lock after first daemon exit: %v", err)
	}
	if err := released.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLaunchRejectsConflictingLogPath(t *testing.T) {
	config, configPath := launchTestDaemonConfig(t, "graceful")
	if err := WriteDaemonConfig(configPath, config); err != nil {
		t.Fatal(err)
	}
	_, err := Launch(context.Background(), LaunchConfig{
		Program: os.Args[0], ConfigPath: configPath, LogPath: config.QEMU.Stdout,
	})
	if err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("Launch error=%v, want conflicting path rejection", err)
	}
}

func launchTestDaemonConfig(t *testing.T, mode string) (DaemonConfig, string) {
	t.Helper()
	return launchTestDaemonConfigAtRoot(t, shortTempDir(t), "run-launch-001", mode)
}

func runDaemonForTest(ctx context.Context, configPath string) error {
	return runDaemonWithPreflightProbes(ctx, configPath, daemonStoragePollInterval, storage.AvailableBytes, supervisorTestHostLimitsProbe)
}

func supervisorTestHostLimitsProbe() (runtimeconfig.HostLimits, error) {
	return runtimeconfig.HostLimits{EffectiveVCPUs: 4, AvailableMemoryBytes: 16 << 30, Source: "supervisor test fixture"}, nil
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "me-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func launchTestDaemonConfigAtRoot(t *testing.T, root, runID, mode string) (DaemonConfig, string) {
	t.Helper()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, runID)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	qmpPath := filepath.Join(dir, "qmp.sock")
	program := writeQEMUHelperProgram(t, dir, qmpPath, mode, "", "")
	config := DaemonConfig{
		Version:            daemonConfigVersion,
		RunID:              runID,
		Resources:          runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 1024},
		IdleTimeoutSeconds: maxDaemonIdleTimeoutSeconds,
		ControlSocketPath:  filepath.Join(dir, "control.sock"),
		Network:            NetworkConfig{Mode: NetworkModeDisabled},
		Storage: StoragePreflightConfig{
			Directory: dir,
			Budget:    emptyStorageBudget(),
		},
		QEMU: Config{
			Program:             program,
			QMPPath:             qmpPath,
			Stdout:              filepath.Join(dir, "qemu.stdout"),
			Stderr:              filepath.Join(dir, "qemu.stderr"),
			QMPLogPath:          filepath.Join(dir, "qemu.qmp.jsonl"),
			ConnectTimeout:      2 * time.Second,
			CommandTimeout:      500 * time.Millisecond,
			GracefulStopTimeout: time.Second,
			QMPQuitTimeout:      time.Second,
			TERMTimeout:         time.Second,
			KILLTimeout:         time.Second,
		},
	}
	return config, filepath.Join(dir, "daemon.json")
}

func waitProcessGone(pid int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return nil
		}
		if runtime.GOOS == "linux" {
			if data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); errors.Is(err, os.ErrNotExist) {
				return nil
			} else if err == nil {
				if closeParen := strings.LastIndexByte(string(data), ')'); closeParen >= 0 {
					fields := strings.Fields(string(data)[closeParen+1:])
					if len(fields) > 0 && (fields[0] == "Z" || fields[0] == "X") {
						return nil
					}
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	return fmt.Errorf("process %d did not exit within %s", pid, timeout)
}
