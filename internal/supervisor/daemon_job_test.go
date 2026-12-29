package supervisor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/job"
	"github.com/zxcv859500/macemu/internal/storage"
)

func TestGuestJobDeploymentTimeoutAllowsSoftwareEmulation(t *testing.T) {
	if want := 10 * time.Minute; guestJobDeploymentTimeout != want {
		t.Fatalf("guest job runner deployment timeout = %s, want %s for Cloud software emulation", guestJobDeploymentTimeout, want)
	}
}

func TestDaemonGuestJobServicePersistsAndCompletesTicketBoundJob(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, false)
	response, err := fixture.service.submit(context.Background(), fixture.request)
	if err != nil || response.JobID == "" || response.State == "" {
		t.Fatalf("submit response=%+v err=%v", response, err)
	}
	waitDaemonGuestJob(t, fixture.service)
	select {
	case err := <-fixture.finishErrors:
		if err != nil {
			t.Fatalf("job finalization error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("job finalization error was not reported")
	}
	status, err := fixture.service.status(context.Background(), response.JobID)
	if err != nil || status.State != string(job.StateCompleted) || len(status.Result) == 0 {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	var result job.JobResultDocument
	if err := json.Unmarshal(status.Result, &result); err != nil {
		t.Fatal(err)
	}
	if result.RunID != fixture.config.RunID || result.JobID != response.JobID || result.Outcome != job.OutcomePassed || result.GuestExitCode == nil || *result.GuestExitCode != 0 {
		t.Fatalf("job result=%+v", result)
	}
	if !fixture.started.Load() {
		t.Fatal("run journal JOB_RUNNING transition was not invoked")
	}
	stagedPath, err := job.StagedSourceArchivePath(fixture.service.runDir, "request-daemon-job-001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(stagedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("private staged source archive was not removed after job completion: %v", err)
	}
	if _, err := os.Stat(fixture.request.SourceArchivePath); err != nil {
		t.Fatalf("caller-owned source archive was changed or removed: %v", err)
	}
	if err := fixture.service.finalize(context.Background()); err != nil {
		t.Fatalf("finalize completed job run: %v", err)
	}
	select {
	case finished := <-fixture.finished:
		if finished == nil || finished.Outcome != job.OutcomePassed {
			t.Fatalf("finalizer result=%+v", finished)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("run finalizer was not invoked")
	}
}

func TestDaemonGuestJobUsesPerRunIdentityAndDeletesItAtFinalization(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, false)
	fixture.config.GuestReadiness.HostKeyAlias = guestprobe.HostKeyAlias("hostkey://fixture/run")
	bootstrapPath := fixture.config.GuestReadiness.IdentityFile
	if err := os.WriteFile(bootstrapPath, []byte("bootstrap-private-key-fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	knownHosts := fixture.config.GuestReadiness.KnownHostsFile
	knownHostEntry := fixture.config.GuestReadiness.HostKeyAlias + " ssh-ed25519 AQIDBA==\n"
	if err := os.WriteFile(knownHosts, []byte(knownHostEntry), 0o600); err != nil {
		t.Fatal(err)
	}
	runKeyDir := filepath.Join(filepath.Dir(fixture.config.QEMU.QMPPath), ".guest-auth-test")
	if err := os.Mkdir(runKeyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	perRunIdentity := filepath.Join(runKeyDir, "id_ed25519")
	if err := os.WriteFile(perRunIdentity, []byte("per-run-private-key-fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanupCalled := &atomic.Bool{}
	fixture.service.ops.rotateAuth = func(_ context.Context, request guestprobe.AuthRotationRequest) (guestprobe.Credentials, func() error, error) {
		if request.RunID != fixture.config.RunID || request.Bootstrap.IdentityFile != bootstrapPath || request.RunDir != filepath.Dir(fixture.config.QEMU.QMPPath) {
			return guestprobe.Credentials{}, nil, errors.New("rotation did not receive the baseline bootstrap identity and run directory")
		}
		credentials := request.Bootstrap
		credentials.IdentityFile = perRunIdentity
		cleanup := func() error {
			cleanupCalled.Store(true)
			return os.RemoveAll(runKeyDir)
		}
		return credentials, cleanup, nil
	}

	if _, err := fixture.service.submit(context.Background(), fixture.request); err != nil {
		t.Fatalf("submit: %v", err)
	}
	waitDaemonGuestJob(t, fixture.service)
	select {
	case credentials := <-fixture.deployCredentials:
		if credentials.IdentityFile != perRunIdentity {
			t.Fatalf("runner deployed with identity %q, want per-run identity %q", credentials.IdentityFile, perRunIdentity)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runner deployment did not receive credentials")
	}
	if cleanupCalled.Load() {
		t.Fatal("per-run identity was removed before run finalization")
	}
	if err := fixture.service.finalize(context.Background()); err != nil {
		t.Fatalf("finalize: %v", err)
	}
	if !cleanupCalled.Load() {
		t.Fatal("run finalization did not remove the per-run private identity")
	}
	if _, err := os.Lstat(runKeyDir); !os.IsNotExist(err) {
		t.Fatalf("per-run key directory remains after finalization: %v", err)
	}
}

func TestRetainedEACSJobKeepsBootstrapIdentityForResume(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, false)
	fixture.service.config.VMappleDisks = &VMappleDiskConfig{Qualification: true, RetainForEACS: true}
	var rotationCalls atomic.Int32
	fixture.service.ops.rotateAuth = func(context.Context, guestprobe.AuthRotationRequest) (guestprobe.Credentials, func() error, error) {
		rotationCalls.Add(1)
		return guestprobe.Credentials{}, nil, errors.New("retained EACS run must not rotate its resumable identity")
	}

	credentials, err := fixture.service.credentialsForJob(context.Background(), time.Second)
	if err != nil {
		t.Fatalf("get retained-run credentials: %v", err)
	}
	if credentials.Username != fixture.config.GuestReadiness.Username ||
		credentials.IdentityFile != fixture.config.GuestReadiness.IdentityFile ||
		credentials.KnownHostsFile != fixture.config.GuestReadiness.KnownHostsFile ||
		credentials.HostKeyAlias != fixture.config.GuestReadiness.HostKeyAlias {
		t.Fatalf("retained job credentials=%+v, want unchanged bootstrap identity", credentials)
	}
	if rotationCalls.Load() != 0 {
		t.Fatalf("auth rotation called %d times for retained EACS run", rotationCalls.Load())
	}
}

func TestDaemonGuestJobServiceRejectsNewJobBeforeReadinessWithoutDispatchIntent(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, false)
	readyErr := errors.New("ordinary user jobs require VALIDATION_READY; run is BOOTING")
	var readyCalls atomic.Int32
	fixture.service.ready = func() error {
		readyCalls.Add(1)
		return readyErr
	}
	if _, err := fixture.service.submit(context.Background(), fixture.request); !errors.Is(err, readyErr) {
		t.Fatalf("submit before readiness error=%v, want readiness rejection", err)
	}
	if readyCalls.Load() != 1 || fixture.started.Load() {
		t.Fatalf("readiness calls=%d started=%t; want one pre-acceptance check and no dispatch", readyCalls.Load(), fixture.started.Load())
	}
	if fixture.service.store == nil {
		t.Fatal("job store was not opened for inspection")
	}
	if record, exists, err := fixture.service.store.Get(); err != nil || exists {
		t.Fatalf("pre-readiness job record=%+v exists=%t error=%v; want no durable acceptance", record, exists, err)
	}
}

func TestDaemonGuestJobServiceRecordsAndEnforcesGlobalJobDeadline(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, false)
	spec := daemonGuestJobTestSpec()
	spec.TimeoutSeconds = 1
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	fixture.request.SpecJSON = identity.JSON
	fixture.service.ops.deploy = func(ctx context.Context, _ ControlJobRequest, _ string, _ guestprobe.Credentials, _ int) (guestprobe.RunnerDeployment, error) {
		<-ctx.Done()
		return guestprobe.RunnerDeployment{}, ctx.Err()
	}
	phaseRecorder := newDaemonPhaseRecorder(fixture.config.QEMU)
	type observedDeadline struct {
		name    string
		started time.Time
		timeout time.Duration
	}
	observed := make(chan observedDeadline, 1)
	fixture.service.deadlineObserver = func(name string, started time.Time, timeout time.Duration) {
		phaseRecorder.record(name, started, timeout)
		observed <- observedDeadline{name: name, started: started, timeout: timeout}
	}
	if _, err := fixture.service.submit(context.Background(), fixture.request); err != nil {
		t.Fatalf("submit deadline-bound job: %v", err)
	}
	var phase observedDeadline
	select {
	case phase = <-observed:
	case <-time.After(2 * time.Second):
		t.Fatal("global job deadline was not recorded")
	}
	waitDaemonGuestJob(t, fixture.service)
	select {
	case err := <-fixture.finishErrors:
		if err != nil {
			t.Fatalf("timed-out job finalization error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed-out job was not finalized")
	}
	select {
	case result := <-fixture.finished:
		if result == nil || result.Outcome != job.OutcomeTimedOut || result.PrimaryReasonCode != job.ExecutionReasonJobTimeout {
			t.Fatalf("job result=%+v; want timeout from global job deadline", result)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed-out job result was not observed")
	}
	evidence := phaseRecorder.evidence(RunCleanupEvidence{})
	recordedDeadline, parseErr := time.Parse(time.RFC3339Nano, evidence.PhaseDeadlinesUTC["guest_job"])
	if phase.name != "guest_job" || phase.timeout != time.Second || parseErr != nil ||
		evidence.PhaseTimeoutsMS["guest_job"] != 1_000 || !recordedDeadline.Equal(phase.started.Add(phase.timeout)) {
		t.Fatalf("job deadline evidence=%+v observed=%+v parseErr=%v", evidence, phase, parseErr)
	}
}

func TestDaemonGuestJobServiceKeepsActiveRetryIdempotentBeforeReadiness(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, true)
	response, err := fixture.service.submit(context.Background(), fixture.request)
	if err != nil {
		t.Fatalf("submit active job: %v", err)
	}
	select {
	case <-fixture.commandStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("guest command did not start")
	}
	var readyCalls atomic.Int32
	fixture.service.ready = func() error {
		readyCalls.Add(1)
		return errors.New("run is no longer accepting new jobs")
	}
	retry, err := fixture.service.submit(context.Background(), fixture.request)
	if err != nil || retry.JobID != response.JobID || (retry.State != string(job.StateDispatching) && retry.State != string(job.StateRunning)) || readyCalls.Load() != 0 {
		t.Fatalf("idempotent active retry=%+v error=%v; want existing durable job response %+v", retry, err, response)
	}
	if _, err := fixture.service.cancelJob(context.Background(), response.JobID); err != nil {
		t.Fatalf("cancel active job: %v", err)
	}
	waitDaemonGuestJob(t, fixture.service)
}

func TestDaemonGuestJobServiceAccountsAndReleasesSourceArchiveStorage(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, false)
	knownZero := storage.Bound{Known: true}
	fixture.service.config.Storage.Budget.JobSourceArchiveBytes = knownZero
	monitor, _, err := storage.NewMonitor(fixture.service.runDir, storage.Inputs{
		BaseImageDataBytes: knownZero, DownloadExtractionPeakBytes: knownZero,
		SourcePageCacheGrowthBytes: knownZero,
		BuildToolchainBytes:        knownZero, RunRootAuxCopyBytes: knownZero,
		RunWritableGrowthBytes: knownZero, JobSourceArchiveBytes: knownZero,
		JobSourceExtractedBytes: knownZero, JobArtifactBytes: knownZero, RetainedFreeSpaceBytes: knownZero,
	})
	if err != nil {
		t.Fatalf("create source archive storage monitor: %v", err)
	}
	fixture.service.storageMonitor = monitor
	stagedPath, err := job.StagedSourceArchivePath(fixture.service.runDir, "request-daemon-job-001")
	if err != nil {
		t.Fatal(err)
	}
	fixture.service.ops.transfer = func(_ context.Context, request ControlJobRequest, _ guestprobe.RunnerDeployment, _ string, _ guestprobe.Credentials, _ int, _ job.DispatchTicket, _ job.Spec) error {
		if request.SourceArchivePath != stagedPath {
			return errors.New("guest transfer did not receive the private staged source path")
		}
		if _, err := os.Stat(stagedPath); err != nil {
			return err
		}
		return nil
	}
	if _, err := fixture.service.submit(context.Background(), fixture.request); err != nil {
		t.Fatalf("submit monitored job: %v", err)
	}
	waitDaemonGuestJob(t, fixture.service)
	if _, err := os.Lstat(stagedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged source archive remains after job cleanup: %v", err)
	}
	if _, err := monitor.ReportAllocated(storage.ComponentJobSourceArchive, 0); !errors.Is(err, storage.ErrInvalidProgress) {
		t.Fatalf("source archive phase was not completed after cleanup: %v", err)
	}
}

func TestDaemonGuestJobServiceFinalizeWaitsForTerminalJobState(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, true)
	response, err := fixture.service.submit(context.Background(), fixture.request)
	if err != nil {
		t.Fatalf("submit job: %v", err)
	}
	select {
	case <-fixture.commandStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("guest command did not start")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	err = fixture.service.finalize(ctx)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("premature finalize error=%v, want deadline while job is active", err)
	}
	if _, err := fixture.service.cancelJob(context.Background(), response.JobID); err != nil {
		t.Fatalf("cancel active job: %v", err)
	}
	waitDaemonGuestJob(t, fixture.service)
	if err := fixture.service.finalize(context.Background()); err != nil {
		t.Fatalf("finalize terminal cancelled job: %v", err)
	}
}

func TestDaemonGuestJobServiceBoundsAndCompletesProvisioningDownloadStorage(t *testing.T) {
	knownZero := storage.Bound{Known: true}
	monitor, _, err := storage.NewMonitor(t.TempDir(), storage.Inputs{
		BaseImageDataBytes: knownZero, DownloadExtractionPeakBytes: storage.Bound{Bytes: 1 << 20, Known: true},
		SourcePageCacheGrowthBytes: knownZero,
		BuildToolchainBytes:        knownZero, RunRootAuxCopyBytes: knownZero, RunWritableGrowthBytes: knownZero,
		JobSourceArchiveBytes: knownZero, JobSourceExtractedBytes: knownZero, JobArtifactBytes: knownZero,
		RetainedFreeSpaceBytes: knownZero,
	})
	if err != nil {
		t.Fatalf("create provisioning storage monitor: %v", err)
	}
	service := &daemonGuestJobService{storageMonitor: monitor}
	handler := service.handlers().StorageProgress
	if err := handler(context.Background(), ControlStorageProgress{
		Component: storage.ComponentDownloadExtractionPeak, AllocatedBytes: 1<<20 + 1,
	}); !errors.Is(err, storage.ErrComponentLimitExceeded) {
		t.Fatalf("over-bound download progress error=%v", err)
	}
	if err := handler(context.Background(), ControlStorageProgress{
		Component: storage.ComponentDownloadExtractionPeak, AllocatedBytes: 4096,
	}); err != nil {
		t.Fatalf("report download progress: %v", err)
	}
	if err := handler(context.Background(), ControlStorageProgress{
		Component: storage.ComponentDownloadExtractionPeak, AllocatedBytes: 4096, Complete: true,
	}); err != nil {
		t.Fatalf("complete download storage phase: %v", err)
	}
	if err := handler(context.Background(), ControlStorageProgress{
		Component: storage.ComponentDownloadExtractionPeak, AllocatedBytes: 4096,
	}); !errors.Is(err, storage.ErrInvalidProgress) {
		t.Fatalf("report after download phase completion error=%v", err)
	}
}

func TestDaemonGuestJobServiceBaselineHandoffFailureKeepsCandidateIneligible(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, false)
	secretRoot := t.TempDir()
	fixture.service.config.VMappleDisks = &VMappleDiskConfig{ImageStoreDir: filepath.Join(secretRoot, "images"), RetainForPromotion: true}
	fixture.service.config.JobSecretStore = &JobSecretStoreConfig{Root: secretRoot, IndexPath: filepath.Join(secretRoot, "index.json")}
	fixture.service.config.PromotionBootstrap = &PromotionBootstrapConfig{
		CredentialRef: "secret://fixture/new-baseline", PreviousCredentialRef: "secret://fixture/old-baseline",
		IdentityFile:                    filepath.Join(secretRoot, "new_id_ed25519"),
		PreviousBootstrapIdentitySHA256: strings.Repeat("a", 64), HostKeyEnrollment: "hostkey://fixture/guest",
	}
	fixture.service.jobCredentials = guestprobe.Credentials{
		Username: "builder", IdentityFile: filepath.Join(fixture.service.runDir, "per-run-id"),
		KnownHostsFile: filepath.Join(fixture.service.runDir, "known_hosts"), HostKeyAlias: "guest-test",
	}
	fixture.service.authReady = true
	fixture.service.ops.rotateBaseline = func(_ context.Context, request guestprobe.BaselineAuthRotationRequest) (guestprobe.BaselineAuthRotationEvidence, error) {
		if request.RunID != fixture.service.config.RunID || request.PerRun.IdentityFile != fixture.service.jobCredentials.IdentityFile ||
			request.NewBaseline.IdentityFile != fixture.service.config.PromotionBootstrap.IdentityFile {
			t.Fatalf("baseline handoff request=%+v", request)
		}
		return guestprobe.BaselineAuthRotationEvidence{}, errors.New("fixture key handoff failed")
	}
	if evidence, err := fixture.service.rotateToBaselineBeforeShutdown(context.Background()); err == nil || evidence != nil {
		t.Fatalf("baseline handoff evidence=%+v error=%v; want failure and no evidence", evidence, err)
	}
	fixture.service.markPromotionRetained(true)
	if err := fixture.service.writePromotionBootstrapAudit(); err == nil {
		t.Fatal("failed baseline handoff produced a promotable bootstrap audit")
	}
}

func TestDaemonGuestJobServicePersistsGuestTreeCleanupFailure(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, false)
	cleanupCalled := false
	fixture.service.ops.cleanup = func(context.Context, guestprobe.GuestCommandSession, job.DispatchTicket) error {
		cleanupCalled = true
		return errors.New("remote job tree could not be removed")
	}
	response, err := fixture.service.submit(context.Background(), fixture.request)
	if err != nil {
		t.Fatalf("submit job: %v", err)
	}
	waitDaemonGuestJob(t, fixture.service)
	status, err := fixture.service.status(context.Background(), response.JobID)
	if err != nil || status.State != string(job.StateCompleted) {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	var result job.JobResultDocument
	if err := json.Unmarshal(status.Result, &result); err != nil {
		t.Fatal(err)
	}
	if !cleanupCalled || result.Outcome != job.OutcomeInfrastructureError ||
		result.PrimaryReasonCode != "GUEST_JOB_TREE_CLEANUP_FAILED" ||
		!containsDaemonJobString(result.CleanupReasonCodes, "GUEST_JOB_TREE_CLEANUP_FAILED") {
		t.Fatalf("cleanup failure was not retained in the durable outcome: cleanupCalled=%v result=%+v", cleanupCalled, result)
	}
	if result.GuestJobOutcome != job.GuestJobPassed || result.GuestExitCode == nil || *result.GuestExitCode != 0 {
		t.Fatalf("cleanup failure obscured the successful guest execution: %+v", result)
	}
	select {
	case finalized := <-fixture.finished:
		if finalized == nil || finalized.Outcome != job.OutcomeInfrastructureError ||
			finalized.GuestJobOutcome != job.GuestJobPassed || finalized.GuestExitCode == nil || *finalized.GuestExitCode != 0 {
			t.Fatalf("run finalizer did not receive infrastructure failure and preserved guest result: %+v", finalized)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("run finalizer did not receive the guest cleanup failure result")
	}
	select {
	case finishErr := <-fixture.finishErrors:
		if finishErr == nil || !strings.Contains(finishErr.Error(), "remote job tree could not be removed") {
			t.Fatalf("run finalizer error=%v, want the guest cleanup failure", finishErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("run finalizer cleanup error was not reported")
	}
}

func TestDaemonGuestJobServiceCleansDeployedRunnerAfterSourceTransferFailure(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, false)
	fixture.service.ops.transfer = func(context.Context, ControlJobRequest, guestprobe.RunnerDeployment, string, guestprobe.Credentials, int, job.DispatchTicket, job.Spec) error {
		return errors.New("source transfer failed")
	}
	cleanupCalled := false
	fixture.service.ops.cleanup = func(context.Context, guestprobe.GuestCommandSession, job.DispatchTicket) error {
		cleanupCalled = true
		return nil
	}
	response, err := fixture.service.submit(context.Background(), fixture.request)
	if err != nil {
		t.Fatalf("submit job: %v", err)
	}
	waitDaemonGuestJob(t, fixture.service)
	if !cleanupCalled {
		t.Fatal("deployed runner was not cleaned after source transfer failed")
	}
	status, err := fixture.service.status(context.Background(), response.JobID)
	if err != nil || status.State != string(job.StateCompleted) {
		t.Fatalf("status=%+v err=%v", status, err)
	}
}

func TestDaemonGuestJobServiceExplicitCancelIsDurable(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, true)
	response, err := fixture.service.submit(context.Background(), fixture.request)
	if err != nil || response.JobID == "" {
		t.Fatalf("submit response=%+v err=%v", response, err)
	}
	select {
	case <-fixture.commandStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("guest command did not start")
	}
	if _, err := fixture.service.cancelJob(context.Background(), response.JobID); err != nil {
		t.Fatalf("cancel job: %v", err)
	}
	waitDaemonGuestJob(t, fixture.service)
	status, err := fixture.service.status(context.Background(), response.JobID)
	if err != nil || status.State != string(job.StateCompleted) {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	var result job.JobResultDocument
	if err := json.Unmarshal(status.Result, &result); err != nil {
		t.Fatal(err)
	}
	if result.Outcome != job.OutcomeCancelled || result.PrimaryReasonCode != job.ExecutionReasonCancelled {
		t.Fatalf("cancelled result=%+v", result)
	}
}

func TestDaemonGuestJobServicePreservesStorageInterruptionReason(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, true)
	response, err := fixture.service.submit(context.Background(), fixture.request)
	if err != nil || response.JobID == "" {
		t.Fatalf("submit response=%+v err=%v", response, err)
	}
	select {
	case <-fixture.commandStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("guest command did not start")
	}
	cause := &storage.ComponentLimitExceededError{
		Component: storage.ComponentRunWritableGrowth, LimitBytes: 100, AllocatedBytes: 101,
	}
	fixture.service.cancelAndWait(cause)
	status, err := fixture.service.status(context.Background(), response.JobID)
	if err != nil || status.State != string(job.StateResultUnknown) {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	var result job.JobResultDocument
	if err := json.Unmarshal(status.Result, &result); err != nil {
		t.Fatal(err)
	}
	if result.Outcome != job.OutcomeResultUnknown || result.PrimaryReasonCode != "RUN_WRITABLE_GROWTH_LIMIT_EXCEEDED" || result.TransportError {
		t.Fatalf("storage-interrupted result=%+v", result)
	}
}

func TestDaemonGuestJobServiceRejectsUnresolvedSecretsBeforeAccept(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*job.Spec)
	}{
		{name: "missing private store", mutate: func(spec *job.Spec) { spec.SecretRefs = []string{"secret/test"} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newDaemonGuestJobServiceFixture(t, false)
			spec := daemonGuestJobTestSpec()
			test.mutate(&spec)
			spec.Environment["JOB_TOKEN"] = spec.SecretRefs[0]
			identity, err := spec.CanonicalIdentity()
			if err != nil {
				t.Fatal(err)
			}
			fixture.request.SpecJSON = identity.JSON
			if _, err := fixture.service.submit(context.Background(), fixture.request); err == nil {
				t.Fatal("unsupported job feature was accepted")
			}
			if fixture.service.store != nil {
				t.Fatal("unsupported job feature was durably accepted")
			}
		})
	}
}

func TestDaemonGuestJobServiceResolvesSecretsBeforeDispatchAndKeepsThemOutOfRecords(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, false)
	reference := "vault://team/build-token"
	secret := []byte("synthetic-private-token")
	spec := daemonGuestJobTestSpec()
	spec.SecretRefs = []string{reference}
	spec.Environment["BUILD_TOKEN"] = reference
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	fixture.request.SpecJSON = identity.JSON
	resolved := map[string][]byte{reference: append([]byte(nil), secret...)}
	fixture.service.ops.secrets = func(_ DaemonConfig, references []string) (map[string][]byte, error) {
		if len(references) != 1 || references[0] != reference {
			return nil, errors.New("unexpected secret references")
		}
		return resolved, nil
	}
	dispatched := make(chan error, 1)
	fixture.service.ops.execute = func(_ context.Context, _ string, _ guestprobe.GuestCommandSession, store *job.Store, ticket job.DispatchTicket, spec job.Spec, values map[string][]byte) (job.CommandExecutionSummary, error) {
		if string(values[reference]) != string(secret) {
			dispatched <- errors.New("resolved secret did not reach the command runner")
			return job.CommandExecutionSummary{}, errors.New("secret delivery failed")
		}
		record, _, err := store.Get()
		if err != nil {
			dispatched <- err
			return job.CommandExecutionSummary{}, err
		}
		if bytes.Contains(record.SpecJSON, secret) || bytes.Contains(ticket.SpecJSON, secret) {
			err := errors.New("secret value entered the durable job specification")
			dispatched <- err
			return job.CommandExecutionSummary{}, err
		}
		if _, err := store.Acknowledge(ticket.JobID, ticket.Nonce); err != nil {
			dispatched <- err
			return job.CommandExecutionSummary{}, err
		}
		dispatched <- nil
		return passedDaemonCommandExecution(spec), nil
	}
	if _, err := fixture.service.submit(context.Background(), fixture.request); err != nil {
		t.Fatalf("submit job with resolvable secret: %v", err)
	}
	waitDaemonGuestJob(t, fixture.service)
	if err := <-dispatched; err != nil {
		t.Fatal(err)
	}
	if len(resolved) != 0 {
		t.Fatal("resolved secret values remained in the host-side map after completion")
	}
	select {
	case result := <-fixture.finished:
		encoded, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(encoded, secret) {
			t.Fatal("secret value entered the durable job result")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("job completion result was not persisted")
	}
}

func TestDaemonGuestJobServicePersistsArtifactCollectionResult(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, false)
	spec := daemonGuestJobTestSpec()
	spec.Artifacts = []job.Artifact{{Path: "project/output.bin", Required: true}}
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	fixture.request.SpecJSON = identity.JSON
	reserved := storage.Bound{Bytes: 1 << 20, Known: true}
	fixture.config.Storage.Budget.JobArtifactBytes = reserved
	fixture.service.config.Storage.Budget.JobArtifactBytes = reserved
	knownZero := storage.Bound{Known: true}
	monitor, _, err := storage.NewMonitor(fixture.service.runDir, storage.Inputs{
		BaseImageDataBytes: knownZero, DownloadExtractionPeakBytes: knownZero,
		SourcePageCacheGrowthBytes: knownZero,
		BuildToolchainBytes:        knownZero, RunRootAuxCopyBytes: knownZero,
		RunWritableGrowthBytes: knownZero, JobSourceArchiveBytes: storage.Bound{Bytes: 1 << 20, Known: true},
		JobSourceExtractedBytes: knownZero, JobArtifactBytes: reserved, RetainedFreeSpaceBytes: knownZero,
	})
	if err != nil {
		t.Fatalf("create run artifact storage monitor: %v", err)
	}
	fixture.service.storageMonitor = monitor
	artifactBytes := []byte("collected artifact")
	digest := sha256.Sum256(artifactBytes)
	fixture.service.ops.execute = func(_ context.Context, _ string, _ guestprobe.GuestCommandSession, store *job.Store, ticket job.DispatchTicket, spec job.Spec, _ map[string][]byte) (job.CommandExecutionSummary, error) {
		if _, err := store.Acknowledge(ticket.JobID, ticket.Nonce); err != nil {
			return job.CommandExecutionSummary{}, err
		}
		execution := passedDaemonCommandExecution(spec)
		execution.OutputDirectory = job.JobOutputDirectory(ticket)
		return execution, nil
	}
	collectionCalled := false
	cleanupCalled := false
	fixture.service.ops.collect = func(_ context.Context, _ string, _ guestprobe.GuestCommandSession, _ job.DispatchTicket, collectedSpec job.Spec, outputDirectory string, actualMonitor *storage.Monitor) (job.CollectionResult, error) {
		collectionCalled = true
		if actualMonitor != monitor {
			t.Fatal("run artifact storage monitor was not passed to the collector")
		}
		if !strings.HasPrefix(outputDirectory, "jobs/job-") {
			t.Fatalf("artifact output directory=%q", outputDirectory)
		}
		return job.CollectionResult{
			Status: "complete", RequiredMissing: []string{}, Warnings: []string{}, InfrastructureReasons: []string{},
			Items: []job.ArtifactItemResult{{Path: collectedSpec.Artifacts[0].Path, Required: true, Status: job.ArtifactCollected, Size: int64(len(artifactBytes)), SHA256: "sha256:" + hex.EncodeToString(digest[:])}},
		}, nil
	}
	fixture.service.ops.cleanup = func(_ context.Context, _ guestprobe.GuestCommandSession, _ job.DispatchTicket) error {
		if !collectionCalled {
			t.Fatal("guest tree cleanup ran before artifact collection")
		}
		cleanupCalled = true
		return nil
	}
	response, err := fixture.service.submit(context.Background(), fixture.request)
	if err != nil {
		t.Fatalf("submit artifact job: %v", err)
	}
	waitDaemonGuestJob(t, fixture.service)
	status, err := fixture.service.status(context.Background(), response.JobID)
	if err != nil {
		t.Fatal(err)
	}
	var result job.JobResultDocument
	if err := json.Unmarshal(status.Result, &result); err != nil {
		t.Fatal(err)
	}
	if !collectionCalled || !cleanupCalled || result.Outcome != job.OutcomePassed || len(result.ExpectedArtifacts) != 1 || result.Collection == nil ||
		result.Collection.Status != "complete" || len(result.Collection.Items) != 1 || result.Collection.Items[0].SHA256 != "sha256:"+hex.EncodeToString(digest[:]) {
		t.Fatalf("artifact job result=%+v collectCalled=%v cleanupCalled=%v", result, collectionCalled, cleanupCalled)
	}
}

func TestDaemonGuestJobServiceCollectsAvailableArtifactsAfterCancellation(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, false)
	spec := daemonGuestJobTestSpec()
	spec.Artifacts = []job.Artifact{{Path: "project/output.bin", Required: true}}
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	fixture.request.SpecJSON = identity.JSON
	fixture.config.Storage.Budget.JobArtifactBytes = storage.Bound{Bytes: 1 << 20, Known: true}
	fixture.service.config.Storage.Budget.JobArtifactBytes = fixture.config.Storage.Budget.JobArtifactBytes

	commandStarted := make(chan struct{})
	fixture.service.ops.execute = func(ctx context.Context, _ string, _ guestprobe.GuestCommandSession, store *job.Store, ticket job.DispatchTicket, spec job.Spec, _ map[string][]byte) (job.CommandExecutionSummary, error) {
		if _, err := store.Acknowledge(ticket.JobID, ticket.Nonce); err != nil {
			return job.CommandExecutionSummary{}, err
		}
		close(commandStarted)
		<-ctx.Done()
		execution := notStartedExecution(spec, job.ExecutionReasonCancelled)
		execution.OutputDirectory = job.JobOutputDirectory(ticket)
		return execution, nil
	}
	collectionContextErrors := make(chan error, 1)
	fixture.service.ops.collect = func(ctx context.Context, _ string, _ guestprobe.GuestCommandSession, _ job.DispatchTicket, collectedSpec job.Spec, _ string, _ *storage.Monitor) (job.CollectionResult, error) {
		collectionContextErrors <- ctx.Err()
		if err := ctx.Err(); err != nil {
			return job.CollectionResult{}, err
		}
		artifactData := []byte("collected after cancellation")
		digest := sha256.Sum256(artifactData)
		return job.CollectionResult{
			Status: "complete", RequiredMissing: []string{}, Warnings: []string{}, InfrastructureReasons: []string{},
			Items: []job.ArtifactItemResult{{Path: collectedSpec.Artifacts[0].Path, Required: true, Status: job.ArtifactCollected, Size: int64(len(artifactData)), SHA256: "sha256:" + hex.EncodeToString(digest[:])}},
		}, nil
	}

	response, err := fixture.service.submit(context.Background(), fixture.request)
	if err != nil {
		t.Fatalf("submit job: %v", err)
	}
	select {
	case <-commandStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("guest command did not start")
	}
	if _, err := fixture.service.cancelJob(context.Background(), response.JobID); err != nil {
		t.Fatalf("cancel job: %v", err)
	}
	waitDaemonGuestJob(t, fixture.service)
	if err := <-collectionContextErrors; err != nil {
		t.Fatalf("artifact collection inherited the user cancellation: %v", err)
	}
	status, err := fixture.service.status(context.Background(), response.JobID)
	if err != nil {
		t.Fatal(err)
	}
	var result job.JobResultDocument
	if err := json.Unmarshal(status.Result, &result); err != nil {
		t.Fatal(err)
	}
	if result.Outcome != job.OutcomeCancelled || result.Collection == nil || result.Collection.Status != "complete" || len(result.Collection.Items) != 1 {
		t.Fatalf("cancelled job did not retain collected artifacts and cancellation outcome: %+v", result)
	}
}

func TestDaemonGuestJobServiceRejectsArtifactsBeyondReservedStorage(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, false)
	spec := daemonGuestJobTestSpec()
	spec.Artifacts = []job.Artifact{{Path: "project/output.bin", Required: true}}
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	fixture.request.SpecJSON = identity.JSON
	fixture.config.Storage.Budget.JobArtifactBytes = storage.Bound{Bytes: (1 << 20) - 1, Known: true}
	fixture.service.config.Storage.Budget.JobArtifactBytes = fixture.config.Storage.Budget.JobArtifactBytes
	if _, err := fixture.service.submit(context.Background(), fixture.request); err == nil {
		t.Fatal("job exceeded the reserved artifact storage bound")
	}
	if fixture.service.store != nil {
		t.Fatal("insufficient artifact budget was durably accepted")
	}
}

func TestCollectGuestJobArtifactsRejectsUntrustedOutputDirectory(t *testing.T) {
	spec := daemonGuestJobTestSpec()
	spec.Artifacts = []job.Artifact{{Path: "project/output.bin", Required: true}}
	collection, err := collectGuestJobArtifacts(context.Background(), t.TempDir(), guestprobe.GuestCommandSession{}, job.DispatchTicket{
		JobID: "job-0123456789abcdef",
	}, spec, "../../outside", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(collection.InfrastructureReasons) != 1 || collection.InfrastructureReasons[0] != job.ArtifactReasonStoreFailed ||
		len(collection.Items) != 1 || collection.Items[0].ReasonCode != job.ArtifactReasonStoreFailed {
		t.Fatalf("invalid output directory result=%+v", collection)
	}
}

type daemonGuestJobServiceFixture struct {
	service           *daemonGuestJobService
	config            DaemonConfig
	request           ControlJobRequest
	started           *atomic.Bool
	finished          chan *job.JobResultDocument
	finishErrors      chan error
	commandStarted    chan struct{}
	deployCredentials chan guestprobe.Credentials
}

func newDaemonGuestJobServiceFixture(t *testing.T, waitForCancel bool) daemonGuestJobServiceFixture {
	t.Helper()
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	config := DaemonConfig{
		RunID:   "run-daemon-job-001",
		QEMU:    Config{QMPPath: filepath.Join(runDir, "qmp.sock")},
		Network: NetworkConfig{Mode: NetworkModeOfflineValidation, SSHHostPort: 12022},
		GuestReadiness: &GuestReadinessConfig{
			SSHProgram: guestprobe.DefaultSSHProgram, Username: "builder", IdentityFile: filepath.Join(runDir, "identity"),
			KnownHostsFile: filepath.Join(runDir, "known_hosts"), HostKeyAlias: "guest-test", TimeoutSeconds: 10,
		},
		ValidationReadiness: &ValidationReadinessConfig{Profile: "native-smoke", Version: 1, TimeoutSeconds: 60},
	}
	archive := []byte("source archive fixture")
	spec := daemonGuestJobTestSpec()
	sourcePath := filepath.Join(t.TempDir(), "source.tar")
	if err := os.WriteFile(sourcePath, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	runnerPath := filepath.Join(runDir, "runner")
	if err := os.WriteFile(runnerPath, []byte("runner fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	runnerDigest := sha256.Sum256([]byte("runner fixture"))
	archiveDigest := sha256.Sum256(archive)
	spec.Source.SHA256 = hex.EncodeToString(archiveDigest[:])
	specJSON, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	fixture := daemonGuestJobServiceFixture{
		config: config, started: &atomic.Bool{}, finished: make(chan *job.JobResultDocument, 1), finishErrors: make(chan error, 1), commandStarted: make(chan struct{}),
		deployCredentials: make(chan guestprobe.Credentials, 1),
		request: ControlJobRequest{
			SpecJSON: specJSON, SourceArchivePath: sourcePath,
			RunnerBinaryPath: runnerPath, RunnerSHA256: hex.EncodeToString(runnerDigest[:]),
		},
	}
	ops := daemonGuestJobOps{
		deploy: func(_ context.Context, request ControlJobRequest, _ string, credentials guestprobe.Credentials, _ int) (guestprobe.RunnerDeployment, error) {
			fixture.deployCredentials <- credentials
			return guestprobe.RunnerDeployment{
				ProtocolVersion: 1, Nonce: strings.Repeat("a", 64),
				RemoteDirectory: "/private/tmp/macemu-runner-v1-test", RemoteRunnerPath: "/private/tmp/macemu-runner-v1-test/macemu-guest-runner",
				RunnerSHA256: request.RunnerSHA256, IdentityFileSHA256: strings.Repeat("b", 64), KnownHostsSHA256: strings.Repeat("c", 64),
			}, nil
		},
		transfer: func(context.Context, ControlJobRequest, guestprobe.RunnerDeployment, string, guestprobe.Credentials, int, job.DispatchTicket, job.Spec) error {
			return nil
		},
		execute: func(ctx context.Context, _ string, _ guestprobe.GuestCommandSession, store *job.Store, ticket job.DispatchTicket, spec job.Spec, _ map[string][]byte) (job.CommandExecutionSummary, error) {
			if _, err := store.Acknowledge(ticket.JobID, ticket.Nonce); err != nil {
				return job.CommandExecutionSummary{}, err
			}
			if waitForCancel {
				close(fixture.commandStarted)
				<-ctx.Done()
				return notStartedExecution(spec, job.ExecutionReasonCancelled), nil
			}
			return passedDaemonCommandExecution(spec), nil
		},
		cleanup: func(context.Context, guestprobe.GuestCommandSession, job.DispatchTicket) error { return nil },
	}
	fixture.service = newDaemonGuestJobServiceWithOps(context.Background(), config, func() error {
		fixture.started.Store(true)
		return nil
	}, func(result *job.JobResultDocument, finishErr error) error {
		fixture.finished <- result
		fixture.finishErrors <- finishErr
		return nil
	}, ops)
	t.Cleanup(func() {
		if err := fixture.service.close(); err != nil {
			t.Errorf("close job service: %v", err)
		}
	})
	return fixture
}

func TestDaemonGuestJobServiceRequiresDisabledProvisioningEgress(t *testing.T) {
	fixture := newDaemonGuestJobServiceFixture(t, false)
	fixture.service.config.Network = NetworkConfig{Mode: NetworkModeProvisioning, SSHHostPort: 12022, ProvisioningHosts: []string{"swcdn.apple.com"}}
	fixture.service.networkIsolationReady = func() bool { return false }
	if _, err := fixture.service.submit(context.Background(), fixture.request); err == nil || !strings.Contains(err.Error(), "disabled guest egress") {
		t.Fatalf("job without disabled egress err=%v, want isolation rejection", err)
	}
	fixture.service.networkIsolationReady = func() bool { return true }
	request := fixture.request
	request.SpecJSON = []byte("{}")
	if _, err := fixture.service.submit(context.Background(), request); err == nil || strings.Contains(err.Error(), "disabled guest egress") {
		t.Fatalf("job with egress disabled did not pass the network gate: err=%v", err)
	}
}

func daemonGuestJobTestSpec() job.Spec {
	archive := []byte("source archive fixture")
	digest := sha256.Sum256(archive)
	return job.Spec{
		SchemaVersion: job.SchemaVersion, RequestID: "request-daemon-job-001",
		Profile:          job.Profile{Name: "native-cli", Version: 1},
		Source:           job.Source{Archive: "source.tar", SHA256: hex.EncodeToString(digest[:])},
		WorkingDirectory: "project", Commands: []job.Command{{Argv: []string{"./tool"}, TimeoutSeconds: 30}},
		Environment: map[string]string{}, SecretRefs: []string{}, Artifacts: []job.Artifact{},
		ArtifactLimitMiB: 1, TimeoutSeconds: 60,
	}
}

func passedDaemonCommandExecution(spec job.Spec) job.CommandExecutionSummary {
	now := time.Now().UTC()
	exitCode := 0
	command := job.CommandRecord{
		Index: 0, Status: job.CommandExited, TimeoutSeconds: spec.Commands[0].TimeoutSeconds, ExitCode: &exitCode,
		StartedAtUTC: now.Format(time.RFC3339Nano), EndedAtUTC: now.Format(time.RFC3339Nano), DurationNanos: 0,
	}
	return job.CommandExecutionSummary{
		State: job.ExecutionCompleted, GuestExitCode: &exitCode, Commands: []job.CommandRecord{command},
		InfrastructureReasons: []string{},
	}
}

func waitDaemonGuestJob(t *testing.T, service *daemonGuestJobService) {
	t.Helper()
	service.mu.Lock()
	done := service.done
	service.mu.Unlock()
	if done == nil {
		t.Fatal("job service has no active completion channel")
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("guest job did not complete")
	}
}

func containsDaemonJobString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
