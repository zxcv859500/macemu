package vmstart

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/guestprotocol"
	"github.com/zxcv859500/macemu/internal/provisioning"
	"github.com/zxcv859500/macemu/internal/readiness"
	"github.com/zxcv859500/macemu/internal/runtimeconfig"
	"github.com/zxcv859500/macemu/internal/storage"
	"github.com/zxcv859500/macemu/internal/supervisor"
)

func TestResolveBuildCacheRoot(t *testing.T) {
	tests := []struct {
		name     string
		explicit string
		runRoot  string
		want     string
	}{
		{name: "explicit root", explicit: "/private/build-root", runRoot: "/private/runs", want: "/private/build-root"},
		{name: "private sibling layout", runRoot: "/private/macemu/runs", want: "/private/macemu"},
		{name: "nonstandard run root", runRoot: "/private/custom-runs", want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := resolveBuildCacheRoot(test.explicit, test.runRoot); got != test.want {
				t.Fatalf("resolveBuildCacheRoot(%q, %q)=%q, want %q", test.explicit, test.runRoot, got, test.want)
			}
		})
	}
}

func TestSelectToolchainBuildVolumeModeUsesMemoryHeadroom(t *testing.T) {
	required := toolchainRAMDiskCapacityBytes + toolchainRAMDiskHostReserve
	for _, test := range []struct {
		name      string
		available uint64
		source    string
		want      string
	}{
		{name: "enough measured memory uses RAM disk", available: required, source: "cgroup v2 memory", want: guestprobe.MacOSBuildVolumeModeRAM},
		{name: "low memory uses sparse fallback", available: required - 1, source: "cgroup v2 memory", want: guestprobe.MacOSBuildVolumeModeSparse},
		{name: "unknown memory uses sparse fallback", available: required, want: guestprobe.MacOSBuildVolumeModeSparse},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := selectToolchainBuildVolumeMode(runtimeconfig.HostLimits{
				AvailableMemoryBytes: test.available,
				Source:               test.source,
			})
			if got != test.want {
				t.Fatalf("selectToolchainBuildVolumeMode()=%q, want %q", got, test.want)
			}
		})
	}
}

func TestPlanToolchainBuildVolumePreparesRAMBeforeReuseOnlyWithHeadroom(t *testing.T) {
	required := toolchainRAMDiskCapacityBytes + toolchainRAMDiskHostReserve
	tests := []struct {
		name       string
		limits     runtimeconfig.HostLimits
		wantMode   string
		wantBefore bool
	}{
		{
			name:       "measured RAM capacity avoids a cold compile on persistent storage",
			limits:     runtimeconfig.HostLimits{AvailableMemoryBytes: required, Source: "cgroup v2 memory"},
			wantMode:   guestprobe.MacOSBuildVolumeModeRAM,
			wantBefore: true,
		},
		{
			name:     "low memory keeps reuse-first sparse behavior",
			limits:   runtimeconfig.HostLimits{AvailableMemoryBytes: required - 1, Source: "cgroup v2 memory"},
			wantMode: guestprobe.MacOSBuildVolumeModeSparse,
		},
		{
			name:     "unknown memory keeps reuse-first sparse behavior",
			limits:   runtimeconfig.HostLimits{AvailableMemoryBytes: required},
			wantMode: guestprobe.MacOSBuildVolumeModeSparse,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mode, prepareBeforeReuse := planToolchainBuildVolume(test.limits)
			if mode != test.wantMode || prepareBeforeReuse != test.wantBefore {
				t.Fatalf("planToolchainBuildVolume()=(%q,%t), want (%q,%t)", mode, prepareBeforeReuse, test.wantMode, test.wantBefore)
			}
		})
	}
}

func TestReserveQualificationVNCPortUsesExclusiveLoopbackPort(t *testing.T) {
	listener, port, err := reserveQualificationVNCPort()
	if err != nil {
		t.Fatal(err)
	}
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !address.IP.IsLoopback() || address.Port != port || port < 5901 || port > 5999 {
		_ = listener.Close()
		t.Fatalf("reserved VNC listener=%v port=%d; want an exclusive loopback port in 5901-5999", listener.Addr(), port)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := net.Listen("tcp4", address.String())
	if err != nil {
		t.Fatalf("released VNC port %d could not be rebound: %v", port, err)
	}
	_ = reopened.Close()
}

func TestQualificationProvisioningUsesMeasuredColdPrewarmDeadline(t *testing.T) {
	if nativeSmokeProvisioningTimeout < 4*time.Hour {
		t.Fatalf("native smoke provisioning timeout=%s; want at least 4 hours because a Cloud TCG compile remained active beyond 2 hours", nativeSmokeProvisioningTimeout)
	}
}

func TestMacOSAccountBootstrapUsesRootWithoutChangingManagedGuestCredentials(t *testing.T) {
	managed := guestprobe.Credentials{
		Username: "macemu", IdentityFile: "/private/identity", KnownHostsFile: "/private/known_hosts", HostKeyAlias: "candidate",
	}
	bootstrap := macOSAccountBootstrapCredentials(managed)
	if bootstrap.Username != "root" || bootstrap.IdentityFile != managed.IdentityFile ||
		bootstrap.KnownHostsFile != managed.KnownHostsFile || bootstrap.HostKeyAlias != managed.HostKeyAlias {
		t.Fatalf("account bootstrap credentials=%+v, want root with the same pinned identity", bootstrap)
	}
	if managed.Username != "macemu" {
		t.Fatalf("managed guest credentials were mutated to %q", managed.Username)
	}
}

func TestQualificationWriteBudgetDefaultsForStreamedNativeSmoke(t *testing.T) {
	tests := []struct {
		name     string
		inputs   Inputs
		streamed bool
		want     uint64
		wantErr  bool
	}{
		{name: "streamed native smoke reserves measured cold-root growth", inputs: Inputs{Qualification: true}, streamed: true, want: 4 << 30},
		{name: "other qualification keeps generic budget", inputs: Inputs{Qualification: true}, want: 1 << 30},
		{name: "explicit budget is preserved", inputs: Inputs{Qualification: true, QualificationWriteBudgetBytes: 3 << 30}, streamed: true, want: 3 << 30},
		{name: "non-qualification has no implicit budget", want: 0},
		{name: "explicit budget requires qualification", inputs: Inputs{QualificationWriteBudgetBytes: 1}, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := qualificationWriteBudget(test.inputs, test.streamed)
			if test.wantErr {
				if err == nil {
					t.Fatal("qualificationWriteBudget error=nil, want error")
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("qualificationWriteBudget=%d error=%v, want %d", got, err, test.want)
			}
		})
	}
}

func TestProvisioningCancelsWhenSupervisorLeavesOSReady(t *testing.T) {
	runRoot, err := os.MkdirTemp("/tmp", "vmst-ready-guard-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runRoot) })
	config := supervisor.DaemonConfig{RunID: "run-vmstart-ready-guard-001"}
	runDir := filepath.Join(runRoot, config.RunID)
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	config.QEMU.QMPPath = filepath.Join(runDir, "qmp.sock")
	journal, err := supervisor.NewJournal(filepath.Join(runDir, "journal"), config.RunID)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []supervisor.LifecycleState{
		supervisor.StatePreflight, supervisor.StatePreparing, supervisor.StateBooting,
	} {
		if err := journal.Transition(state, "test setup"); err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.TransitionWithOSReady("test guest is ready", validOSReadyEvidence()); err != nil {
		t.Fatal(err)
	}
	stageStarted := make(chan struct{})
	stageDone := make(chan error, 1)
	go func() {
		_, stageErr := stageProvisioningWhileRunReady(context.Background(), config, func(ctx context.Context) (*ProvisioningStage, error) {
			close(stageStarted)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		stageDone <- stageErr
	}()
	<-stageStarted
	if err := journal.Transition(supervisor.StateStopping, "storage monitor stopped QEMU"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-stageDone:
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "state STOPPING") {
			t.Fatalf("provisioning cancellation error=%v; want cancelled context and observed STOPPING state", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("provisioning did not stop after the supervisor left OS_READY")
	}
}

func TestStreamedReadinessWorkflowAddsPrewarmAndValidationBudgets(t *testing.T) {
	runtime := runtimeconfig.Runtime{Timeouts: runtimeconfig.Timeouts{Boot: 900, Readiness: 600}}
	streamed := &provisioning.Manifest{StreamedToolchainProfile: provisioning.CloudNativeSmokeStreamProfile}
	want := 1500*time.Second + bootDeadlineGrace + 2*nativeSmokeProvisioningTimeout
	if got := readinessWorkflowTimeout(runtime, streamed); got != want {
		t.Fatalf("streamed readiness workflow timeout=%s, want %s", got, want)
	}
	ordinary := &provisioning.Manifest{SchemaVersion: provisioning.ManifestVersion}
	if got, normal := readinessWorkflowTimeout(runtime, ordinary), 1500*time.Second+bootDeadlineGrace; got != normal {
		t.Fatalf("ordinary readiness workflow timeout=%s, want unchanged %s", got, normal)
	}
}

func TestStreamedToolchainDoesNotRequireGuestRunner(t *testing.T) {
	streamed := provisioning.Manifest{StreamedToolchainProfile: provisioning.CloudNativeSmokeStreamProfile}
	if provisioningNeedsGuestRunner(streamed) {
		t.Fatal("streamed Cloud toolchain incorrectly requires the unrelated guest-runner binary")
	}
	if !provisioningNeedsGuestRunner(provisioning.Manifest{}) {
		t.Fatal("artifact transfer provisioning no longer requires the pinned guest runner")
	}
}

func TestQualificationProvisioningCanRetainFreshOrResumeEACSState(t *testing.T) {
	inputs := Inputs{
		Qualification: true, RetainForEACS: true, ResumeEACSRunID: "run-eacs-source-001",
		QualificationCredentialRef: "secret://macemu/candidate", QualificationHostKeyRef: "hostkey://macemu/candidate",
	}
	manifest := provisioning.Manifest{StreamedToolchainProfile: provisioning.CloudNativeSmokeStreamProfile}
	if err := validateQualificationProvisioningInputs(inputs, manifest); err != nil {
		t.Fatalf("validate qualification provisioning with retained EACS source: %v", err)
	}
	inputs.ResumeEACSRunID = ""
	if err := validateQualificationProvisioningInputs(inputs, manifest); err != nil {
		t.Fatalf("validate qualification provisioning with a fresh root and image AUX: %v", err)
	}
	inputs.ResumeEACSRunID = "run-eacs-source-001"
	inputs.QualificationCredentialRef = ""
	if err := validateQualificationProvisioningInputs(inputs, manifest); err == nil || !strings.Contains(err.Error(), "explicit private SSH credential and host-key references") {
		t.Fatalf("candidate EACS resume without private refs error=%v", err)
	}
	inputs.QualificationCredentialRef = "secret://macemu/candidate"
	inputs.BootstrapHosts = []string{"example.com"}
	if err := validateQualificationProvisioningInputs(inputs, manifest); err == nil || !strings.Contains(err.Error(), "pinned streamed native-smoke toolchain profile") {
		t.Fatalf("candidate EACS resume with an unrelated bootstrap host error=%v", err)
	}
}

func TestCrossBackendEACSResumeRequiresRetainedResume(t *testing.T) {
	_, err := Start(context.Background(), Inputs{
		Qualification: true, RetainForEACS: true, AllowCrossBackendEACSResume: true,
	})
	var startErr *StartError
	if !errors.As(err, &startErr) || startErr.Code != "INPUT_INVALID" || !strings.Contains(err.Error(), "cross-backend EACS resume requires") {
		t.Fatalf("cross-backend EACS resume without a selected source error=%v, want INPUT_INVALID", err)
	}
}

func TestProvisioningStorageReservationIncludesFilesystemSlack(t *testing.T) {
	manifest := provisioning.Manifest{
		SchemaVersion: provisioning.ManifestVersion, PlanID: "plan-storage-001", SourceHosts: []string{"packages.example"},
		Artifacts: []provisioning.Artifact{
			{ID: "first", URL: "https://packages.example/first.pkg", SizeBytes: 100, SHA256: strings.Repeat("a", 64)},
			{ID: "second", URL: "https://packages.example/second.pkg", SizeBytes: 200, SHA256: strings.Repeat("b", 64)},
		},
	}
	got, err := provisioningStorageReservationBytes(manifest)
	if err != nil {
		t.Fatalf("provisioningStorageReservationBytes: %v", err)
	}
	want := uint64(300) + 2*artifactAllocationSlack
	if got != want {
		t.Fatalf("reservation=%d, want %d", got, want)
	}
}

func TestStreamedToolchainPlanReservesNoHostInstallerBytes(t *testing.T) {
	manifest := provisioning.Manifest{
		SchemaVersion: provisioning.ManifestVersion, PlanID: "native-smoke-cloud-range-v1",
		SourceHosts:              []string{"swcdn.apple.com"},
		StreamedToolchainProfile: provisioning.CloudNativeSmokeStreamProfile,
	}
	got, err := provisioningStorageReservationBytes(manifest)
	if err != nil || got != 0 {
		t.Fatalf("streamed toolchain reservation=%d err=%v, want zero host installer bytes", got, err)
	}
}

func TestRetainedEACSStorageDirRejectsStaleAncestor(t *testing.T) {
	runRoot := t.TempDir()
	previousDir := filepath.Join(runRoot, "run-latest")
	resumeDir := filepath.Join(runRoot, "run-consumed-source")
	for _, dir := range []string{previousDir, resumeDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := retainedEACSStorageDir(runRoot, previousDir, resumeDir); err == nil || !strings.Contains(err.Error(), "retained source is no longer available") {
		t.Fatalf("stale EACS ancestor selection error=%v; want unavailable-source error", err)
	}

	root, err := os.OpenFile(filepath.Join(resumeDir, "root-overlay.qcow2"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.Truncate(4096); err != nil {
		_ = root.Close()
		t.Fatal(err)
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	aux, err := os.OpenFile(filepath.Join(resumeDir, "aux.img.trimmed"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := aux.Truncate(32 << 20); err != nil {
		_ = aux.Close()
		t.Fatal(err)
	}
	if err := aux.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := retainedEACSStorageDir(runRoot, previousDir, resumeDir)
	if err != nil || got != resumeDir {
		t.Fatalf("verified EACS ancestor=%q error=%v; want %q", got, err, resumeDir)
	}
}

func TestValidateEACSResumeJournalEvidenceAcceptsVerifiedExitWithoutRetentionMarker(t *testing.T) {
	processExited := true
	recovered := supervisor.RecoveredRun{
		State: supervisor.StateFinished, Finalization: "complete", Outcome: supervisor.OutcomeCancelled,
		Result: &supervisor.FinalRunResult{Cleanup: supervisor.RunCleanupEvidence{QEMUProcessExited: &processExited}},
	}
	if err := validateEACSResumeJournalEvidence(recovered); err != nil {
		t.Fatalf("accept finalized unmarked run with verified QEMU exit; storage verifier checks retained files next: %v", err)
	}

	processExited = false
	if err := validateEACSResumeJournalEvidence(recovered); err == nil || !strings.Contains(err.Error(), "verified QEMU exit") {
		t.Fatalf("accept unmarked run without verified QEMU exit: %v", err)
	}
	processExited = true
	recovered.Finalization = "pending"
	if err := validateEACSResumeJournalEvidence(recovered); err == nil || !strings.Contains(err.Error(), "finalized retained EACS") {
		t.Fatalf("accept unfinalized run: %v", err)
	}
}

func TestValidateEACSResumeJournalEvidenceAcceptsPassedRetainedRun(t *testing.T) {
	processExited := true
	recovered := supervisor.RecoveredRun{
		State: supervisor.StateFinished, Finalization: "complete", Outcome: supervisor.OutcomePassed,
		Result: &supervisor.FinalRunResult{Cleanup: supervisor.RunCleanupEvidence{
			QEMUProcessExited: &processExited, EACSOverlayRetained: true,
		}},
	}
	if err := validateEACSResumeJournalEvidence(recovered); err != nil {
		t.Fatalf("accept finalized passing EACS-retained run for restart: %v", err)
	}
}

func TestProvisioningStorageProgressReporterUsesRunControl(t *testing.T) {
	root := t.TempDir()
	socket := filepath.Join(root, "control.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatalf("listen on control socket: %v", err)
	}
	defer listener.Close()
	requests := make(chan supervisor.ControlRequest, 2)
	serverErr := make(chan error, 1)
	go func() {
		for range 2 {
			connection, err := listener.AcceptUnix()
			if err != nil {
				serverErr <- err
				return
			}
			var request supervisor.ControlRequest
			if err := json.NewDecoder(connection).Decode(&request); err != nil {
				_ = connection.Close()
				serverErr <- err
				return
			}
			requests <- request
			response := supervisor.ControlResponse{
				Version: supervisor.ControlProtocolVersion, OperationStatus: "succeeded", RunID: "run-download-001",
			}
			err = json.NewEncoder(connection).Encode(response)
			_ = connection.Close()
			if err != nil {
				serverErr <- err
				return
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	report := provisioningStorageProgressReporter(ctx, "run-download-001", socket)
	if err := report(4096, false); err != nil {
		t.Fatalf("report partial download allocation: %v", err)
	}
	if err := report(8192, true); err != nil {
		t.Fatalf("complete download allocation phase: %v", err)
	}
	for _, want := range []supervisor.ControlStorageProgress{
		{Component: storage.ComponentDownloadExtractionPeak, AllocatedBytes: 4096},
		{Component: storage.ComponentDownloadExtractionPeak, AllocatedBytes: 8192, Complete: true},
	} {
		select {
		case request := <-requests:
			if request.Operation != "storage_progress" || request.RunID != "run-download-001" || request.StorageProgress == nil || *request.StorageProgress != want {
				t.Fatalf("storage progress request=%+v, want %+v", request, want)
			}
		case err := <-serverErr:
			t.Fatalf("control listener ended before request: %v", err)
		case <-ctx.Done():
			t.Fatal("storage progress control request timed out")
		}
	}
}

func TestWaitForOSReadyReturnsAuthenticatedJournalObservation(t *testing.T) {
	config, journal := bootingJournal(t)
	if err := journal.TransitionWithOSReady("test observation", validOSReadyEvidence()); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	recovered, err := waitForOSReady(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.State != supervisor.StateOSReady || recovered.OSReady == nil || !recovered.OSReady.Authenticated || !recovered.OSReady.FileIOVerified {
		t.Fatalf("recovered run=%+v", recovered)
	}
}

func TestWaitForOSReadyReturnsTerminalRunWithoutClaimingReadiness(t *testing.T) {
	config, journal := bootingJournal(t)
	if err := journal.Transition(supervisor.StateStopping, "test stop"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(supervisor.OutcomeTimedOut, "guest did not reach OS_READY"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	recovered, err := waitForOSReady(context.Background(), config)
	if err == nil || !strings.Contains(err.Error(), string(supervisor.OutcomeTimedOut)) {
		t.Fatalf("wait error=%v, want terminal timeout", err)
	}
	if recovered.State != supervisor.StateFinished || recovered.OSReady != nil || recovered.Outcome != supervisor.OutcomeTimedOut {
		t.Fatalf("recovered run=%+v", recovered)
	}
}

func TestStopAfterProvisioningFailureWaitsForDurableFinalizationAndPreservesCause(t *testing.T) {
	runRoot, err := os.MkdirTemp("/tmp", "vmst-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runRoot) })
	config := supervisor.DaemonConfig{RunID: "run-vmstart-test-001"}
	runDir := filepath.Join(runRoot, config.RunID)
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	config.QEMU.QMPPath = filepath.Join(runDir, "qmp.sock")
	config.ControlSocketPath = filepath.Join(runDir, "control.sock")
	journal, err := supervisor.NewJournal(filepath.Join(runDir, "journal"), config.RunID)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []supervisor.LifecycleState{supervisor.StatePreflight, supervisor.StatePreparing, supervisor.StateBooting} {
		if err := journal.Transition(state, "test setup"); err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.Transition(supervisor.StateStopping, "test stop"); err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: config.ControlSocketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptUnix()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		if _, err := io.ReadAll(conn); err != nil {
			serverErr <- err
			return
		}
		response := supervisor.ControlResponse{
			Version: supervisor.ControlProtocolVersion, OperationStatus: "succeeded", RunID: config.RunID,
			StopResult: &supervisor.StopResult{ProcessExited: true},
		}
		serverErr <- json.NewEncoder(conn).Encode(response)
	}()
	finished := make(chan error, 1)
	go func() {
		time.Sleep(75 * time.Millisecond)
		if err := journal.Finish(supervisor.OutcomeCancelled, "test stop"); err != nil {
			finished <- err
			return
		}
		finished <- journal.Close()
	}()

	cause := errors.New("prewarm failed: NATIVE_SMOKE_FAILED: guest command exited with status 1")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result, err := stopAfterProvisioningFailure(ctx, Result{}, config, cause, config.RunID, runRoot)
	var startErr *StartError
	if !errors.As(err, &startErr) || startErr.Code != "PROVISIONING_FAILED" || !strings.Contains(err.Error(), cause.Error()) {
		t.Fatalf("provisioning stop error=%v; want preserved failure cause", err)
	}
	if result.ProcessRunning || result.Recovered == nil || result.Recovered.State != supervisor.StateFinished || result.Recovered.Finalization != "complete" {
		t.Fatalf("stop result=%+v; want stopped run with durable FINISHED result", result)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("control test server: %v", err)
	}
	if err := <-finished; err != nil {
		t.Fatalf("finish test journal: %v", err)
	}
}

func TestStopAfterCallerCancellationReturnsDurablyStoppedResult(t *testing.T) {
	runRoot, err := os.MkdirTemp("/tmp", "vmst-cancel-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runRoot) })
	config := supervisor.DaemonConfig{RunID: "run-vmstart-cancel-test-001"}
	runDir := filepath.Join(runRoot, config.RunID)
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	config.QEMU.QMPPath = filepath.Join(runDir, "qmp.sock")
	config.ControlSocketPath = filepath.Join(runDir, "control.sock")
	journal, err := supervisor.NewJournal(filepath.Join(runDir, "journal"), config.RunID)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []supervisor.LifecycleState{supervisor.StatePreflight, supervisor.StatePreparing, supervisor.StateBooting, supervisor.StateStopping} {
		if err := journal.Transition(state, "test setup"); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: config.ControlSocketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptUnix()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		if _, err := io.ReadAll(conn); err != nil {
			serverErr <- err
			return
		}
		response := supervisor.ControlResponse{
			Version: supervisor.ControlProtocolVersion, OperationStatus: "succeeded", RunID: config.RunID,
			StopResult: &supervisor.StopResult{ProcessExited: true},
		}
		serverErr <- json.NewEncoder(conn).Encode(response)
	}()
	finished := make(chan error, 1)
	go func() {
		time.Sleep(75 * time.Millisecond)
		if err := journal.Finish(supervisor.OutcomeCancelled, "test cancellation"); err != nil {
			finished <- err
			return
		}
		finished <- journal.Close()
	}()

	cause := errors.New("caller cancelled during native-smoke prewarm")
	result, stopErr := stopAfterCallerCancellation(Result{RunID: config.RunID, ProcessRunning: true}, config, cause, config.RunID, runRoot)
	var startErr *StartError
	if !errors.As(stopErr, &startErr) || startErr.Code != "USER_CANCELLED" {
		t.Fatalf("cancellation stop error=%v; want USER_CANCELLED", stopErr)
	}
	if result.ProcessRunning || result.Recovered == nil || result.Recovered.State != supervisor.StateFinished || result.Recovered.Finalization != "complete" {
		t.Fatalf("cancellation result=%+v; want stopped run with durable FINISHED result", result)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("control test server: %v", err)
	}
	if err := <-finished; err != nil {
		t.Fatalf("finish test journal: %v", err)
	}
}

func TestWaitForOSReadyHonorsDeadline(t *testing.T) {
	config, journal := bootingJournal(t)
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err := waitForOSReady(ctx, config)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wait error=%v, want context deadline", err)
	}
}

func TestReadProvisioningManifestRequiresAbsoluteCleanBoundedRegularFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "manifest.json")
	manifest := `{"schema_version":1,"plan_id":"plan-1","source_hosts":["example.com"],"artifacts":[{"id":"package","url":"https://example.com/package.pkg","size_bytes":1,"sha256":"` + strings.Repeat("0", 64) + `"}]}`
	if err := os.WriteFile(path, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	parsed, err := readProvisioningManifest(path)
	if err != nil || parsed.PlanID != "plan-1" || len(parsed.Artifacts) != 1 {
		t.Fatalf("readProvisioningManifest() = %+v, %v", parsed, err)
	}
	if _, err := readProvisioningManifest(filepath.Join(root, "missing")); err == nil {
		t.Fatal("manifest reader accepted a missing file")
	}
	uncleanPath := root + string(os.PathSeparator) + ".." + string(os.PathSeparator) + filepath.Base(root) + string(os.PathSeparator) + "manifest.json"
	if _, err := readProvisioningManifest(uncleanPath); err == nil {
		t.Fatal("manifest reader accepted a non-clean path")
	}
	link := filepath.Join(root, "manifest-link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readProvisioningManifest(link); err == nil {
		t.Fatal("manifest reader accepted a symlink")
	}
	oversized := filepath.Join(root, "oversized.json")
	if err := os.WriteFile(oversized, make([]byte, (256<<10)+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readProvisioningManifest(oversized); err == nil {
		t.Fatal("manifest reader accepted an oversized file")
	}
}

func TestDigestGuestRunnerRequiresPrivateExecutableFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "guest-runner")
	contents := []byte("pinned guest runner")
	if err := os.WriteFile(path, contents, 0o755); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(contents)
	got, err := digestGuestRunner(path)
	if err != nil || got != hex.EncodeToString(want[:]) {
		t.Fatalf("digestGuestRunner() = %q, %v", got, err)
	}
	if err := os.Chmod(path, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := digestGuestRunner(path); err == nil {
		t.Fatal("runner digest accepted a group/world-writable executable")
	}
	link := filepath.Join(root, "runner-link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := digestGuestRunner(link); err == nil {
		t.Fatal("runner digest accepted a symlink")
	}
}

func TestWriteProvisioningStageRecordUsesPrivateDurableShape(t *testing.T) {
	root := t.TempDir()
	record := provisioningStageRecord{SchemaVersion: 1, RunID: "run-stage-001"}
	if err := writeProvisioningStageRecord(root, record); err != nil {
		t.Fatal(err)
	}
	privateDir := filepath.Join(root, "private")
	info, err := os.Stat(privateDir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("private dir mode = %v, want 0700", info.Mode().Perm())
	}
	path := filepath.Join(privateDir, "provisioning-stage.json")
	info, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("stage record mode = %v, want 0600", info.Mode().Perm())
	}
	var decoded provisioningStageRecord
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &decoded); err != nil || decoded.RunID != record.RunID || decoded.SchemaVersion != record.SchemaVersion {
		t.Fatalf("decoded stage record=%+v, err=%v", decoded, err)
	}
	if err := writeProvisioningStageRecord(root, record); err == nil {
		t.Fatal("stage record writer overwrote an existing record")
	}
}

func TestWriteProvisioningInstallRecordUsesPrivateDurableShape(t *testing.T) {
	root := t.TempDir()
	privateDir := filepath.Join(root, "private")
	if err := os.Mkdir(privateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	result := guestprotocol.ProvisioningInstallResult{
		Version: guestprotocol.ProvisioningInstallVersion, RunID: "run-install-001", PlanID: "plan-install-001",
		TransferID: strings.Repeat("a", 24), Status: "failed", FailureCode: "PROVISIONING_INSTALL_FAILED",
		Packages: []guestprotocol.ProvisioningPackageResult{{
			ArtifactID: "tool.pkg", PackageID: "org.example.tool", ExpectedVersion: "1.2.3",
			TeamID: "A1B2C3D4E5", Status: "failed",
		}},
	}
	if _, err := guestprotocol.EncodeProvisioningInstallResult(result); err != nil {
		t.Fatal(err)
	}
	record := provisioningInstallRecord{
		SchemaVersion: 1, RunID: result.RunID, PlanID: result.PlanID,
		PlanSHA256: strings.Repeat("b", 64), Result: result,
	}
	if err := writeProvisioningInstallRecord(root, record); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(privateDir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("private dir info=%v err=%v", info, err)
	}
	path := filepath.Join(privateDir, "provisioning-install.json")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("install record info=%v err=%v", info, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var decoded provisioningInstallRecord
	if err := json.Unmarshal(data, &decoded); err != nil || decoded.RunID != record.RunID ||
		decoded.Result.FailureCode != result.FailureCode || decoded.Result.Packages[0].Status != "failed" {
		t.Fatalf("decoded install record=%+v err=%v", decoded, err)
	}
	if err := writeProvisioningInstallRecord(root, record); err == nil {
		t.Fatal("install record writer overwrote an existing record")
	}
}

func TestWriteNativeToolchainStreamRecordCreatesPrivateDirectory(t *testing.T) {
	root := t.TempDir()
	stage := ProvisioningStage{
		PlanID: "native-smoke-cloud-range-v1", PlanSHA256: strings.Repeat("b", 64),
		NativeToolchainStream: &guestprobe.AppleToolchainStreamResult{
			ProfileID: "apple-clt-16.4-swift-6.1.2-sdk-15.5", CompilerPackageSHA256: strings.Repeat("c", 64),
			CompilerTreeSHA256: strings.Repeat("d", 64), SDKPackageSHA256: strings.Repeat("e", 64),
			SDKTreeSHA256: strings.Repeat("f", 64), BuildVolume: "/Volumes/MacEmuBuild",
		},
		NativeToolchainRuntime: &guestprobe.AppleCLTRuntimeEvidence{
			SwiftCompilerPath: "/Volumes/MacEmuBuild/Library/Developer/CommandLineTools/usr/bin/swiftc",
			SDKPath:           "/Volumes/MacEmuBuild/SDKs/MacOSX15.5.sdk",
			CompilerVersion:   "Apple Swift version 6.1.2 (swiftlang)",
		},
	}
	if err := writeNativeToolchainStreamRecord(root, "run-toolchain-stream-001", stage); err != nil {
		t.Fatalf("write toolchain stream record without a preexisting private directory: %v", err)
	}
	privateDir := filepath.Join(root, "private")
	if info, err := os.Stat(privateDir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("private directory info=%v err=%v; want mode 0700", info, err)
	}
	path := filepath.Join(privateDir, "native-toolchain-stream.json")
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("stream record info=%v err=%v; want mode 0600", info, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var decoded nativeToolchainStreamRecord
	if err := json.Unmarshal(data, &decoded); err != nil || decoded.RunID != "run-toolchain-stream-001" ||
		decoded.Stream.SDKTreeSHA256 != stage.NativeToolchainStream.SDKTreeSHA256 ||
		decoded.Runtime.SDKPath != stage.NativeToolchainRuntime.SDKPath {
		t.Fatalf("decoded stream record=%+v err=%v", decoded, err)
	}
	if err := writeNativeToolchainStreamRecord(root, "run-toolchain-stream-001", stage); err == nil {
		t.Fatal("stream record writer overwrote existing evidence")
	}
}

func TestWriteNativeSmokePrewarmRecordUsesPrivateDurableShape(t *testing.T) {
	root := t.TempDir()
	privateDir := filepath.Join(root, "private")
	if err := os.Mkdir(privateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	compileExitCode, executionExitCode := 1, -1
	evidence := nativeSmokePrewarmEvidence{
		SourceSHA256:        readiness.NativeSmokeV1().SourceSHA256,
		CompilerToolchainID: readiness.NativeSmokeV1AppleCLTToolchainID,
		CompilerVersion:     "Apple Swift version 6.1.2", SDKIdentity: readiness.NativeSmokeV1SDKVersion,
		SDKPath: readiness.NativeSmokeV1SDKPath, CompileTarget: readiness.NativeSmokeV1Target,
		CompileExitCode: &compileExitCode, CompilerOutput: "swiftc diagnostic: test failure",
		ExecutableSHA256: strings.Repeat("a", 64), ExecutionExitCode: &executionExitCode,
		ExecutionStdout: "", ExecutionStderr: "runtime diagnostic", Passed: false,
		Evaluation: readiness.Evaluation{ProfileID: readiness.NativeSmokeV1ID, ProfileVersion: readiness.NativeSmokeV1Version, Passed: false},
	}
	if err := writeNativeSmokePrewarmRecord(root, "run-prewarm-001", evidence); err != nil {
		t.Fatalf("write native-smoke prewarm record: %v", err)
	}
	path := filepath.Join(privateDir, "native-smoke-prewarm.json")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("prewarm record info=%v err=%v; want private mode 0600", info, err)
	}
	var decoded nativeSmokePrewarmRecord
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &decoded); err != nil || decoded.RunID != "run-prewarm-001" ||
		decoded.Evidence.CompilerToolchainID != readiness.NativeSmokeV1AppleCLTToolchainID || decoded.Evidence.Passed ||
		decoded.Evidence.CompileExitCode == nil || *decoded.Evidence.CompileExitCode != compileExitCode ||
		decoded.Evidence.CompilerOutput != "swiftc diagnostic: test failure" ||
		decoded.Evidence.ExecutionExitCode == nil || *decoded.Evidence.ExecutionExitCode != executionExitCode ||
		decoded.Evidence.ExecutionStderr != "runtime diagnostic" {
		t.Fatalf("decoded prewarm record=%+v err=%v", decoded, err)
	}
	if err := writeNativeSmokePrewarmRecord(root, "run-prewarm-001", evidence); err == nil {
		t.Fatal("prewarm record writer overwrote existing evidence")
	}
}

func TestWriteNativeSmokePrewarmFailureRecordIsPrivateBoundedAndDurable(t *testing.T) {
	root := t.TempDir()
	cause := &guestprobe.ProbeError{
		Code: "NATIVE_SMOKE_FAILED",
		Err:  errors.New(strings.Repeat("compiler diagnostic ", maximumNativeSmokePrewarmFailureErrorBytes)),
	}
	if err := writeNativeSmokePrewarmFailureRecord(root, "run-prewarm-failed-001", cause); err != nil {
		t.Fatalf("write native-smoke prewarm failure record: %v", err)
	}
	path := filepath.Join(root, "private", "native-smoke-prewarm-failure.json")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("failure record info=%v err=%v; want private mode 0600", info, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var record nativeSmokePrewarmFailureRecord
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	if record.SchemaVersion != 1 || record.RunID != "run-prewarm-failed-001" ||
		record.ErrorCode != "NATIVE_SMOKE_FAILED" || record.Error == "" ||
		len(record.Error) > maximumNativeSmokePrewarmFailureErrorBytes+len("…") ||
		!strings.HasSuffix(record.Error, "…") || record.ObservedAtUTC == "" {
		t.Fatalf("failure record=%+v", record)
	}
	if err := writeNativeSmokePrewarmFailureRecord(root, "run-prewarm-failed-001", cause); err == nil {
		t.Fatal("failure record writer overwrote existing evidence")
	}
}

func TestWriteNativeSmokePrewarmRecordCreatesPrivateDirectory(t *testing.T) {
	root := t.TempDir()
	compileExitCode, executionExitCode := 0, 0
	evidence := nativeSmokePrewarmEvidence{
		SourceSHA256:        readiness.NativeSmokeV1().SourceSHA256,
		CompilerToolchainID: readiness.NativeSmokeV1AppleCLTToolchainID,
		CompilerVersion:     "Apple Swift version 6.1.2", SDKIdentity: readiness.NativeSmokeV1SDKVersion,
		SDKPath: readiness.NativeSmokeV1SDKPath, CompileTarget: readiness.NativeSmokeV1Target,
		CompileExitCode: &compileExitCode, ExecutableSHA256: strings.Repeat("a", 64),
		ExecutionExitCode: &executionExitCode, Passed: true,
		Evaluation: readiness.Evaluation{ProfileID: readiness.NativeSmokeV1ID, ProfileVersion: readiness.NativeSmokeV1Version, Passed: true},
	}
	if err := writeNativeSmokePrewarmRecord(root, "run-prewarm-missing-private-001", evidence); err != nil {
		t.Fatalf("write prewarm evidence without an existing private directory: %v", err)
	}
	privateDir := filepath.Join(root, "private")
	if info, err := os.Lstat(privateDir); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("private directory info=%v err=%v; want real mode-0700 directory", info, err)
	}
	if info, err := os.Stat(filepath.Join(privateDir, "native-smoke-prewarm.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("prewarm record info=%v err=%v; want mode 0600", info, err)
	}
}

func TestWaitForNativeReadinessRequiresDurableValidationReady(t *testing.T) {
	t.Run("does not return on OS_READY alone", func(t *testing.T) {
		config, journal := bootingJournal(t)
		if err := journal.TransitionWithOSReady("guest ready", validOSReadyEvidence()); err != nil {
			t.Fatal(err)
		}
		if err := journal.Close(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		if recovered, err := waitForReadiness(ctx, config, "native-smoke"); !errors.Is(err, context.DeadlineExceeded) || recovered.ValidationReady != nil {
			t.Fatalf("wait result=%+v error=%v; OS_READY must not satisfy native-smoke", recovered, err)
		}
	})
	t.Run("returns only after validated evidence", func(t *testing.T) {
		config, journal := bootingJournal(t)
		if err := journal.TransitionWithOSReady("guest ready", validOSReadyEvidence()); err != nil {
			t.Fatal(err)
		}
		if err := journal.Transition(supervisor.StateValidatingCapabilities, "fixed native profile"); err != nil {
			t.Fatal(err)
		}
		if err := journal.TransitionWithValidationReady("assertions passed", validNativeReadinessEvidence()); err != nil {
			t.Fatal(err)
		}
		writeNativeReadinessArtifact(t, filepath.Dir(config.QEMU.QMPPath))
		if err := journal.Close(); err != nil {
			t.Fatal(err)
		}
		recovered, err := waitForReadiness(context.Background(), config, "native-smoke")
		if err != nil || recovered.State != supervisor.StateValidationReady || recovered.ValidationReady == nil {
			t.Fatalf("wait result=%+v error=%v", recovered, err)
		}
	})
	t.Run("does not return a run that finalized after readiness", func(t *testing.T) {
		config, journal := bootingJournal(t)
		if err := journal.TransitionWithOSReady("guest ready", validOSReadyEvidence()); err != nil {
			t.Fatal(err)
		}
		if err := journal.Transition(supervisor.StateValidatingCapabilities, "fixed native profile"); err != nil {
			t.Fatal(err)
		}
		if err := journal.TransitionWithValidationReady("assertions passed", validNativeReadinessEvidence()); err != nil {
			t.Fatal(err)
		}
		writeNativeReadinessArtifact(t, filepath.Dir(config.QEMU.QMPPath))
		if err := journal.Transition(supervisor.StateStopping, "QEMU exited after readiness"); err != nil {
			t.Fatal(err)
		}
		if err := journal.Finish(supervisor.OutcomeInfrastructureError, "QEMU exited unexpectedly"); err != nil {
			t.Fatal(err)
		}
		if err := journal.Close(); err != nil {
			t.Fatal(err)
		}
		if recovered, err := waitForReadiness(context.Background(), config, "native-smoke"); err == nil || recovered.State != supervisor.StateFinished {
			t.Fatalf("wait result=%+v error=%v; a finalized run cannot satisfy start", recovered, err)
		}
	})
}

func TestRecoverTerminalLaunchFailureDoesNotTreatOSReadyAsNativeReadiness(t *testing.T) {
	config, journal := bootingJournal(t)
	if err := journal.TransitionWithOSReady("guest ready", validOSReadyEvidence()); err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(supervisor.StateStopping, "native validation failed"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(supervisor.OutcomeBlocked, "NATIVE_SMOKE_FAILED"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	result, err, ok := recoverTerminalLaunchFailure(config, Result{RunID: config.RunID})
	var startErr *StartError
	if !ok || !errors.As(err, &startErr) || startErr.Code != "RUN_BLOCKED" || result.Recovered == nil || result.Recovered.ValidationReady != nil {
		t.Fatalf("recovered result=%+v error=%v found=%v; OS_READY cannot satisfy native-smoke", result, err, ok)
	}
}

func TestRecoverTerminalLaunchFailurePreservesBlockedJournalResult(t *testing.T) {
	config, journal := bootingJournal(t)
	if err := journal.Transition(supervisor.StateStopping, "host capacity admission failed"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(supervisor.OutcomeBlocked, "HOST_CAPACITY_INSUFFICIENT"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	result, err, ok := recoverTerminalLaunchFailure(config, Result{RunID: config.RunID})
	var startErr *StartError
	if !ok || !errors.As(err, &startErr) || startErr.Code != "RUN_BLOCKED" || startErr.ExitCode != 3 {
		t.Fatalf("recovered result=%+v error=%v found=%v, want preserved blocked prerequisite result", result, err, ok)
	}
	if result.Recovered == nil || result.Recovered.Outcome != supervisor.OutcomeBlocked || result.ProcessRunning {
		t.Fatalf("recovered result=%+v, want terminal blocked journal and stopped process", result)
	}
}

func TestNewRunIDIsSafeAndUnique(t *testing.T) {
	seen := map[string]bool{}
	for range 20 {
		id, err := newRunID()
		if err != nil {
			t.Fatal(err)
		}
		if id == "" || len(id) > 128 || strings.ContainsAny(id, "/\\.") || seen[id] {
			t.Fatalf("unsafe or duplicate run ID %q", id)
		}
		seen[id] = true
	}
}

func TestStartHonorsCancellationBeforeReadingRuntimeConfig(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := Start(ctx, Inputs{RuntimePath: "/does-not-exist/runtime.json"})
	var startErr *StartError
	if !errors.As(err, &startErr) || startErr.Code != "USER_CANCELLED" || startErr.ExitCode != 7 || !errors.Is(err, context.Canceled) {
		t.Fatalf("Start result=%+v error=%v, want early USER_CANCELLED", result, err)
	}
}

func bootingJournal(t *testing.T) (supervisor.DaemonConfig, *supervisor.Journal) {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(root, "run")
	config := supervisor.DaemonConfig{
		RunID: "run-vmstart-test-001",
		QEMU:  supervisor.Config{QMPPath: filepath.Join(runDir, "qmp.sock")},
	}
	journal, err := supervisor.NewJournal(filepath.Join(runDir, "journal"), config.RunID)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []supervisor.LifecycleState{supervisor.StatePreflight, supervisor.StatePreparing, supervisor.StateBooting} {
		if err := journal.Transition(state, "test setup"); err != nil {
			t.Fatal(err)
		}
	}
	return config, journal
}

func validOSReadyEvidence() supervisor.OSReadyEvidence {
	return supervisor.OSReadyEvidence{
		Authenticated: true, Host: "127.0.0.1", Port: 12000,
		GuestOSVersion: "14.6.1", GuestOSBuild: "23G93", GuestArchitecture: "arm64",
		BootIdentity: "{ sec = 123, usec = 0 }", FileIOVerified: true,
		IdentityFileSHA256: strings.Repeat("a", 64), KnownHostsSHA256: strings.Repeat("b", 64),
	}
}

func validNativeReadinessEvidence() supervisor.NativeReadinessEvidence {
	profile := readiness.NativeSmokeV1()
	executable := []byte("native-smoke-v1 fixture executable")
	executableHash := sha256.Sum256(executable)
	digest := hex.EncodeToString(executableHash[:])
	zero := 0
	observation := readiness.Observation{
		SourceSHA256: profile.SourceSHA256, CompilerVersion: "Apple Swift version test", CompilerToolchainID: "default",
		SDKIdentity: readiness.NativeSmokeV1SDKVersion, SDKPath: readiness.NativeSmokeV1SDKPath,
		GuestOSVersion: "14.6.1", GuestOSBuild: "23G93", GuestArchitecture: "arm64",
		CompileTarget: profile.Target, CompilerOutput: "compile output\n",
		Compile: readiness.CommandOutcome{ExitCode: &zero}, ExecutableArchitecture: "arm64",
		ExecutableSHA256: digest, Execution: readiness.CommandOutcome{ExitCode: &zero},
		ExecutionStdout: profile.SuccessText,
	}
	return supervisor.NativeReadinessEvidence{
		Observation: observation, Evaluation: readiness.EvaluateNativeSmokeV1(observation),
		ExecutableArtifact: "native-smoke-v1", ExecutableSizeBytes: int64(len(executable)), ExecutableSHA256: digest,
	}
}

func writeNativeReadinessArtifact(t *testing.T, runDir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(runDir, "native-smoke-v1"), []byte("native-smoke-v1 fixture executable"), 0o600); err != nil {
		t.Fatal(err)
	}
}
