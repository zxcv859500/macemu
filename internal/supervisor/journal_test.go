package supervisor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/job"
	"github.com/zxcv859500/macemu/internal/readiness"
)

func privateJournalRoot(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "runs")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestJournalPersistsLifecycleAndFinalResult(t *testing.T) {
	root := privateJournalRoot(t)
	journal, err := NewJournal(root, "run-test-001")
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []LifecycleState{
		StatePreflight,
		StatePreparing,
		StateBooting,
		StateOSReady,
		StateValidatingCapabilities,
		StateValidationReady,
		StateStopping,
	} {
		var err error
		if state == StateOSReady {
			err = journal.TransitionWithOSReady("controller test only", validTestOSReadyEvidence())
		} else if state == StateValidationReady {
			err = journal.TransitionWithValidationReady("controller test only", validTestNativeReadinessEvidence())
		} else {
			err = journal.Transition(state, "controller test only")
		}
		if err != nil {
			t.Fatalf("Transition(%s): %v", state, err)
		}
	}
	if err := journal.Finish(OutcomeCancelled, "test cancellation"); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	writeTestNativeReadinessArtifact(t, filepath.Dir(filepath.Dir(journal.RunDir())))
	recovered, err := ReadJournal(root, "run-test-001")
	if err != nil {
		t.Fatalf("ReadJournal: %v", err)
	}
	if recovered.State != StateFinished || recovered.Outcome != OutcomeCancelled || recovered.Finalization != "complete" || recovered.Sequence != 9 {
		t.Fatalf("recovered=%+v, want complete cancelled run", recovered)
	}
	if recovered.Result == nil || recovered.Result.TerminationReason != "test cancellation" {
		t.Fatalf("result=%+v, want persisted termination reason", recovered.Result)
	}
	if recovered.OSReady == nil || *recovered.OSReady != validTestOSReadyEvidence() {
		t.Fatalf("recovered OS_READY evidence=%+v", recovered.OSReady)
	}
	if recovered.ValidationReady == nil || !recovered.ValidationReady.Evaluation.Passed || recovered.ValidationReady.ExecutableArtifact != nativeSmokeArtifactName {
		t.Fatalf("recovered VALIDATION_READY evidence=%+v", recovered.ValidationReady)
	}
	if recovered.Result.SchemaVersion != finalRunSchemaVersion || recovered.Result.Host.Arch == "" ||
		recovered.Result.EvidenceLevel != "reproduced" || recovered.Result.Guest.OSVersion != nil || recovered.Result.JobID != nil {
		t.Fatalf("result does not satisfy the run-level schema or explicit unreached nulls: %+v", recovered.Result)
	}
	resultBytes, err := os.ReadFile(filepath.Join(journal.RunDir(), "result.json"))
	if err != nil {
		t.Fatal(err)
	}
	var resultFields map[string]json.RawMessage
	if err := json.Unmarshal(resultBytes, &resultFields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"schema_version", "run_id", "job_id", "request_id", "job_spec_digest", "started_at_utc", "completed_at_utc",
		"elapsed_nanos", "phase_deadlines_utc", "phase_timeouts_ms", "backend_manifest_sha256", "image_manifest_sha256", "runtime_sha256", "profile", "profile_sha256", "source_archive_sha256",
		"host", "guest", "outcome", "reason_code", "primary_reason_code", "guest_job_outcome", "guest_exit_code",
		"termination_signal", "commands", "assertions", "termination_reason", "transport_error", "infrastructure_error", "timeout_phase", "cancellation_phase", "uncertainty_reason",
		"expected_artifacts", "artifacts", "collection", "cleanup", "capabilities", "evidence_level", "limitations", "job_result", "native_readiness",
	} {
		if _, ok := resultFields[key]; !ok {
			t.Errorf("result.json omitted mandatory field %q", key)
		}
	}
	for _, key := range []string{
		"job_id", "request_id", "job_spec_digest", "backend_manifest_sha256", "image_manifest_sha256", "runtime_sha256",
		"profile", "profile_sha256", "source_archive_sha256", "guest_job_outcome", "guest_exit_code", "termination_signal",
		"transport_error", "infrastructure_error", "timeout_phase", "cancellation_phase", "uncertainty_reason", "collection", "job_result", "native_readiness",
	} {
		if string(resultFields[key]) != "null" {
			t.Errorf("unreached result.%s should be explicit null, got %s", key, resultFields[key])
		}
	}
	var guestFields map[string]json.RawMessage
	if err := json.Unmarshal(resultFields["guest"], &guestFields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"os_version", "os_build", "arch", "boot_identity"} {
		if string(guestFields[key]) != "null" {
			t.Errorf("unreached guest.%s should be null, got %s", key, guestFields[key])
		}
	}
	var hostFields map[string]json.RawMessage
	if err := json.Unmarshal(resultFields["host"], &hostFields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"arch", "cpu_quota", "effective_cpu_count", "memory_limit_bytes", "resource_observations"} {
		if _, ok := hostFields[key]; !ok {
			t.Errorf("result.json host omitted mandatory field %q", key)
		}
	}
	var capabilities map[string]string
	if err := json.Unmarshal(resultFields["capabilities"], &capabilities); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"native_toolchain", "gui_session", "guest_boot"} {
		if _, ok := capabilities[key]; !ok {
			t.Errorf("result.json capabilities omitted required status %q", key)
		}
	}
	var cleanupFields map[string]json.RawMessage
	if err := json.Unmarshal(resultFields["cleanup"], &cleanupFields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"shutdown_mode", "stop_result", "qemu_process_exited", "qemu_exit_code", "guest_shutdown", "process_cleanup_verified", "port_cleanup_verified", "base_integrity_verified"} {
		if string(cleanupFields[key]) != "null" {
			t.Errorf("unreached cleanup.%s should be explicit null, got %s", key, cleanupFields[key])
		}
	}
	for _, path := range []string{filepath.Join(journal.RunDir(), "events.jsonl"), filepath.Join(journal.RunDir(), "result.json")} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("private file %s info=%v err=%v, want mode 600", path, info, err)
		}
	}
	entries, err := os.ReadDir(journal.RunDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("run directory entries=%v, want only journal and atomic result", entries)
	}
}

func TestJournalRequiresOSReadyEvidence(t *testing.T) {
	root := privateJournalRoot(t)
	journal, err := NewJournal(root, "run-ready-evidence-001")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	for _, state := range []LifecycleState{StatePreflight, StatePreparing, StateBooting} {
		if err := journal.Transition(state, "test setup"); err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.Transition(StateOSReady, "without evidence"); err == nil {
		t.Fatal("generic transition recorded OS_READY without proof")
	}
	if err := journal.TransitionWithOSReady("authenticated SSH and guest file I/O verified", validTestOSReadyEvidence()); err != nil {
		t.Fatalf("TransitionWithOSReady: %v", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "run-ready-evidence-001", "events.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	corrupt := strings.Replace(string(data), `"guest_os_build":"23G93"`, `"guest_os_build":"23G?"`, 1)
	if corrupt == string(data) {
		t.Fatal("OS_READY journal record did not include guest build evidence")
	}
	if err := os.WriteFile(path, []byte(corrupt), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadJournal(root, "run-ready-evidence-001"); err == nil {
		t.Fatal("malformed OS_READY event was accepted")
	}
}

func TestJournalRequiresPassingEvidenceForValidationReady(t *testing.T) {
	root := privateJournalRoot(t)
	journal, err := NewJournal(root, "run-validation-evidence-001")
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []LifecycleState{StatePreflight, StatePreparing, StateBooting} {
		if err := journal.Transition(state, "test setup"); err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.TransitionWithOSReady("guest ready", validTestOSReadyEvidence()); err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(StateValidatingCapabilities, "fixed native profile"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(StateValidationReady, "without evidence"); err == nil {
		t.Fatal("generic transition recorded VALIDATION_READY without evidence")
	}
	invalid := validTestNativeReadinessEvidence()
	invalid.Observation.ExecutionStdout += "forged"
	if err := journal.TransitionWithValidationReady("mutated evidence", invalid); err == nil {
		t.Fatal("VALIDATION_READY accepted assertions inconsistent with observation")
	}
	validationEvidence := validTestNativeReadinessEvidence()
	validationEvidence.GuestEgressDisabled = true
	if err := journal.TransitionWithValidationReady("all fixed assertions passed", validationEvidence); err != nil {
		t.Fatalf("TransitionWithValidationReady: %v", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	writeTestNativeReadinessArtifact(t, filepath.Dir(filepath.Dir(journal.RunDir())))
	recovered, err := ReadJournal(root, "run-validation-evidence-001")
	if err != nil || recovered.State != StateValidationReady || recovered.ValidationReady == nil ||
		!recovered.ValidationReady.Evaluation.Passed || !recovered.ValidationReady.GuestEgressDisabled {
		t.Fatalf("recovered=%+v error=%v, want durable VALIDATION_READY proof", recovered, err)
	}
	artifactDir := filepath.Dir(filepath.Dir(journal.RunDir()))
	artifactPath := filepath.Join(artifactDir, nativeSmokeArtifactName)
	if err := os.WriteFile(artifactPath, []byte("changed artifact"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadJournal(root, "run-validation-evidence-001"); err == nil {
		t.Fatal("journal recovery accepted a changed native-smoke executable")
	}
	writeTestNativeReadinessArtifact(t, artifactDir)

	path := filepath.Join(root, "run-validation-evidence-001", "events.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	corrupt := strings.Replace(string(data), `"source_sha256":"`+readiness.NativeSmokeV1().SourceSHA256+`"`, `"source_sha256":"`+strings.Repeat("0", 64)+`"`, 1)
	if corrupt == string(data) {
		t.Fatal("VALIDATION_READY journal record omitted native source digest")
	}
	if err := os.WriteFile(path, []byte(corrupt), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadJournal(root, "run-validation-evidence-001"); err == nil {
		t.Fatal("journal recovery accepted a mismatched native-smoke source digest")
	}
}

func TestJournalPersistsNestedJobEvidenceInRunResult(t *testing.T) {
	root := privateJournalRoot(t)
	journal, err := NewJournal(root, "run-job-result-001")
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []LifecycleState{StatePreflight, StatePreparing, StateBooting, StateStopping} {
		if err := journal.Transition(state, "constructed integration evidence"); err != nil {
			t.Fatal(err)
		}
	}
	exitCode := 17
	transportError := true
	jobResult := &job.JobResultDocument{
		SchemaVersion: job.JobResultSchemaVersion, RunID: "run-job-result-001", JobID: "job-0123456789abcdef0123456789abcdef",
		RequestID: "request-001", JobSpecDigest: "sha256:" + strings.Repeat("a", 64),
		Profile: job.Profile{Name: "native-cli", Version: 1}, SourceSHA256: strings.Repeat("b", 64),
		Outcome: job.OutcomeFailed, PrimaryReasonCode: job.OutcomeReasonCommandFailed,
		GuestJobOutcome: job.GuestJobFailed, GuestExitCode: &exitCode, TransportError: transportError,
		Commands:   []job.JobCommandResult{{Index: 0, Status: job.CommandExited, ExitCode: &exitCode}},
		Assertions: []job.JobAssertionResult{}, ExpectedArtifacts: []job.Artifact{{Path: "project/app", Required: true}},
		CleanupReasonCodes: []string{}, InfrastructureReasons: []string{}, Warnings: []string{},
	}
	evidence := RunResultEvidence{
		JobResult: jobResult, Capabilities: map[string]string{"native_toolchain": "available"},
		Limitations: []string{"synthetic test evidence"},
	}
	if err := journal.FinishWithEvidence(OutcomeFailed, "job assertion failed", evidence); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	recovered, err := ReadJournal(root, "run-job-result-001")
	if err != nil || recovered.Finalization != "complete" || recovered.Result == nil {
		t.Fatalf("read nested run result=%+v err=%v", recovered, err)
	}
	result := recovered.Result
	if result.JobResult == nil || result.JobID == nil || *result.JobID != jobResult.JobID || result.RequestID == nil || *result.RequestID != jobResult.RequestID ||
		result.GuestJobOutcome == nil || *result.GuestJobOutcome != job.GuestJobFailed || result.GuestExitCode == nil || *result.GuestExitCode != exitCode ||
		result.TransportError == nil || !*result.TransportError || result.Profile == nil || result.SourceArchiveSHA256 == nil ||
		len(result.Commands) != 1 || len(result.ExpectedArtifacts) != 1 || len(result.Artifacts) != 1 || result.Artifacts[0].Status != "not_attempted" {
		t.Fatalf("nested job evidence was not projected into the run result: %+v", result)
	}
}

func TestJournalRecordsEACSOverlayRetentionWithoutPromotionEvidence(t *testing.T) {
	trueValue := true
	falseValue := false
	stop := StopResult{ExitCode: 0, ProcessExited: true, Forced: true, GuestShutdown: false, Method: "qmp-quit"}
	readiness := validTestNativeReadinessEvidence()
	evidence := RunResultEvidence{Cleanup: RunCleanupEvidence{
		StopResult: &stop, QEMUProcessExited: &trueValue, GuestShutdown: &falseValue,
		ProcessCleanupVerified: &trueValue, PortCleanupVerified: &trueValue,
		EACSOverlayRetained: true, Errors: []string{},
	}, NativeReadiness: &readiness}
	completed := time.Now().UTC()
	result, err := buildFinalRunResult("run-eacs-retained-001", completed.Add(-time.Second), completed, time.Second,
		OutcomeCancelled, "first boot stopped for EACS inspection", StateStopping, evidence)
	if err != nil {
		t.Fatalf("build EACS-retained result: %v", err)
	}
	if !result.Cleanup.EACSOverlayRetained || result.Cleanup.RunDisksRetained || result.JobResult != nil || result.NativeReadiness == nil {
		t.Fatalf("EACS retention was confused with a promotion candidate: %+v", result.Cleanup)
	}
	if err := result.NativeReadiness.ValidatePassed(); err != nil {
		t.Fatalf("native readiness evidence was not retained for diagnostics: %v", err)
	}
	guestExit := 0
	jobResult := &job.JobResultDocument{
		SchemaVersion: job.JobResultSchemaVersion, RunID: "run-eacs-retained-001", JobID: "job-0123456789abcdef0123456789abcdef",
		RequestID: "request-001", JobSpecDigest: "sha256:" + strings.Repeat("a", 64),
		Profile: job.Profile{Name: "native-cli", Version: 1}, SourceSHA256: strings.Repeat("b", 64),
		Outcome: job.OutcomePassed, GuestJobOutcome: job.GuestJobPassed, GuestExitCode: &guestExit,
		Commands:   []job.JobCommandResult{{Index: 0, Status: job.CommandExited, ExitCode: &guestExit}},
		Assertions: []job.JobAssertionResult{}, ExpectedArtifacts: []job.Artifact{},
		CleanupReasonCodes: []string{}, InfrastructureReasons: []string{}, Warnings: []string{},
	}
	passedEvidence := evidence
	passedEvidence.JobResult = jobResult
	passedEvidence.Guest = validTestOSReadyEvidence().runGuestIdentity()
	passedEvidence.BackendManifestSHA256 = stringPointer("sha256:" + strings.Repeat("a", 64))
	passedEvidence.ImageManifestSHA256 = stringPointer("sha256:" + strings.Repeat("b", 64))
	passedEvidence.RuntimeSHA256 = stringPointer("sha256:" + strings.Repeat("c", 64))
	passedEvidence.ProfileSHA256 = stringPointer(jobResult.JobSpecDigest)
	passedEvidence.Capabilities = map[string]string{"native_toolchain": "available", "guest_boot": "available", "gui_session": "unknown"}
	passedEvidence.PhaseDeadlinesUTC = map[string]string{"guest_job": completed.Add(time.Minute).Format(time.RFC3339Nano)}
	passedEvidence.PhaseTimeoutsMS = map[string]int64{"guest_job": 60_000}
	passedEvidence.EvidenceLevel = "reproduced"
	passedStop := StopResult{ExitCode: 0, ProcessExited: true, GuestShutdown: true, Method: "guest-powerdown"}
	passedEvidence.Cleanup.StopResult = &passedStop
	passedEvidence.Cleanup.QEMUExitCode = &guestExit
	passedEvidence.Cleanup.QEMUProcessExited = &trueValue
	passedEvidence.Cleanup.GuestShutdown = &trueValue
	passedEvidence.Cleanup.BaseIntegrityVerified = &trueValue
	passed, err := buildFinalRunResult("run-eacs-retained-001", completed.Add(-time.Second), completed, time.Second,
		OutcomePassed, "native-smoke job passed with retained EACS state", StateStopping, passedEvidence)
	if err != nil || !passed.Cleanup.EACSOverlayRetained || passed.Cleanup.RunDisksRetained {
		t.Fatalf("build passing EACS-retained result=%+v error=%v; want passing but non-promotable result", passed, err)
	}
	recoveredEvidence := evidence
	recoveredEvidence.JobResult = jobResult
	interrupted, err := buildFinalRunResult("run-eacs-retained-001", completed.Add(-time.Second), completed, time.Second,
		OutcomeHostInterrupted, "host finalization recovery preserved a completed job and retained EACS overlay", StateStopping, recoveredEvidence)
	if err != nil || interrupted.JobResult == nil || interrupted.Cleanup.EACSOverlayRetained != true {
		t.Fatalf("recovered retained EACS result with durable job evidence=%+v err=%v", interrupted, err)
	}
	promoted := passed
	promoted.Cleanup.RunDisksRetained = true
	if err := validateFinalRunResult(promoted); err == nil {
		t.Fatal("EACS overlay retention was accepted as a promotion candidate")
	}
}

func TestJournalRejectsPassedRunWithoutAcceptanceEvidence(t *testing.T) {
	jobPassed := job.OutcomePassed
	guestPassed := job.GuestJobPassed
	trueValue := true
	passingEvidence := RunResultEvidence{
		JobResult:             &job.JobResultDocument{Outcome: jobPassed, GuestJobOutcome: guestPassed},
		Guest:                 validTestOSReadyEvidence().runGuestIdentity(),
		BackendManifestSHA256: stringPointer("sha256:" + strings.Repeat("a", 64)),
		ImageManifestSHA256:   stringPointer("sha256:" + strings.Repeat("b", 64)),
		RuntimeSHA256:         stringPointer("sha256:" + strings.Repeat("c", 64)),
		ProfileSHA256:         stringPointer("sha256:" + strings.Repeat("d", 64)),
		Capabilities:          map[string]string{"native_toolchain": "available", "guest_boot": "available"},
		Cleanup: RunCleanupEvidence{
			StopResult:        &StopResult{ExitCode: 0, ProcessExited: true, GuestShutdown: true, Method: "guest-powerdown"},
			QEMUProcessExited: &trueValue, GuestShutdown: &trueValue, ProcessCleanupVerified: &trueValue,
			PortCleanupVerified: &trueValue, BaseIntegrityVerified: &trueValue, Errors: []string{},
		},
	}
	if err := validatePassedRunEvidence(passingEvidence); err == nil || !strings.Contains(err.Error(), "VALIDATION_READY") {
		t.Fatalf("PASSED validation error=%v, want missing native VALIDATION_READY evidence", err)
	}

	nativeReadiness := validTestNativeReadinessEvidence()
	passingEvidence.NativeReadiness = &nativeReadiness
	if err := validatePassedRunEvidence(passingEvidence); err != nil {
		t.Fatalf("complete guest-shutdown evidence rejected: %v", err)
	}
	forcedStopEvidence := passingEvidence
	forcedStop := *passingEvidence.Cleanup.StopResult
	forcedStop.Forced = true
	forcedStop.Method = "qmp-quit"
	forcedStopEvidence.Cleanup.StopResult = &forcedStop
	if err := validatePassedRunEvidence(forcedStopEvidence); err == nil || !strings.Contains(err.Error(), "unforced guest-initiated QEMU exit") {
		t.Fatalf("PASSED validation after forced shutdown error=%v, want forced-stop rejection despite passing native smoke", err)
	}
	flushFailureEvidence := passingEvidence
	flushFailureStop := *passingEvidence.Cleanup.StopResult
	flushFailureStop.ExitCode = 1
	flushFailureEvidence.Cleanup.StopResult = &flushFailureStop
	if err := validatePassedRunEvidence(flushFailureEvidence); err == nil || !strings.Contains(err.Error(), "unforced guest-initiated QEMU exit") {
		t.Fatalf("PASSED validation after failed QEMU shutdown error=%v, want nonzero-exit rejection despite guest shutdown evidence", err)
	}

	root := privateJournalRoot(t)
	journal, err := NewJournal(root, "run-unqualified-pass")
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []LifecycleState{StatePreflight, StatePreparing, StateBooting, StateStopping} {
		if err := journal.Transition(state, "test"); err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.Finish(OutcomePassed, ""); err == nil {
		t.Fatal("accepted PASSED without guest/job, inputs, and cleanup evidence")
	}
	if _, err := os.Stat(filepath.Join(journal.RunDir(), "result.json")); !os.IsNotExist(err) {
		t.Fatalf("invalid PASSED attempt wrote a result: %v", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCPUSetFromProcStatus(t *testing.T) {
	for _, test := range []struct {
		name string
		data string
		want string
	}{
		{name: "allowed ranges", data: "Name:\ttest\nCpus_allowed_list:\t0-4,7\n", want: "0-4,7"},
		{name: "empty mask", data: "Cpus_allowed_list:\t\n", want: "empty"},
		{name: "missing field", data: "Name:\ttest\n", want: "unknown"},
		{name: "invalid mask", data: "Cpus_allowed_list:\t4-1\n", want: "unknown"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := cpuSetFromProcStatus([]byte(test.data)); got != test.want {
				t.Fatalf("cpuSetFromProcStatus()=%q, want %q", got, test.want)
			}
		})
	}
}

func TestReadHostEvidenceFileHonorsSizeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "host-evidence")
	if err := os.WriteFile(path, []byte("small"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readHostEvidenceFile(path, 5)
	if err != nil || string(got) != "small" {
		t.Fatalf("readHostEvidenceFile()=(%q, %v), want %q", got, err, "small")
	}
	if _, err := readHostEvidenceFile(path, 4); err == nil {
		t.Fatal("readHostEvidenceFile accepted a file larger than its limit")
	}
}

func TestFinalRunResultRejectsMissingRequiredGroups(t *testing.T) {
	started := time.Now().UTC()
	base, err := buildFinalRunResult("run-schema-validation", started, started.Add(time.Second), time.Second,
		OutcomeBlocked, "preflight not qualified", StatePreflight, RunResultEvidence{})
	if err != nil {
		t.Fatalf("build result: %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*FinalRunResult)
	}{
		{name: "native_toolchain", mutate: func(result *FinalRunResult) { delete(result.Capabilities, "native_toolchain") }},
		{name: "gui_session", mutate: func(result *FinalRunResult) { delete(result.Capabilities, "gui_session") }},
		{name: "guest_boot", mutate: func(result *FinalRunResult) { delete(result.Capabilities, "guest_boot") }},
		{name: "cpu_quota_observation", mutate: func(result *FinalRunResult) { delete(result.Host.ResourceObservations, "cpu_quota") }},
		{name: "invalid_cpu_quota_observation", mutate: func(result *FinalRunResult) { result.Host.ResourceObservations["cpu_quota"] = "maybe" }},
		{name: "memory_limit_observation", mutate: func(result *FinalRunResult) { delete(result.Host.ResourceObservations, "memory_limit") }},
		{name: "cpuset_observation", mutate: func(result *FinalRunResult) { delete(result.Host.ResourceObservations, "cpuset_cpus") }},
		{name: "invalid_cpuset_observation", mutate: func(result *FinalRunResult) { result.Host.ResourceObservations["cpuset_cpus"] = "3-1" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := base
			result.Capabilities = cloneStringMap(base.Capabilities)
			result.Host.ResourceObservations = cloneStringMap(base.Host.ResourceObservations)
			test.mutate(&result)
			if err := validateFinalRunResult(result); err == nil {
				t.Fatal("accepted malformed final result")
			}
		})
	}
}

func TestFinalRunResultAcceptsHostInterrupted(t *testing.T) {
	started := time.Now().UTC()
	result, err := buildFinalRunResult("run-host-interrupted", started, started.Add(time.Second), time.Second,
		OutcomeHostInterrupted, "host executor disappeared while the run was active", StateBooting, RunResultEvidence{})
	if err != nil {
		t.Fatalf("build HOST_INTERRUPTED result: %v", err)
	}
	if result.Outcome != OutcomeHostInterrupted || result.ReasonCode != "HOST_INTERRUPTED" {
		t.Fatalf("outcome=%q reason_code=%q, want HOST_INTERRUPTED", result.Outcome, result.ReasonCode)
	}
	if result.UncertaintyReason == nil || *result.UncertaintyReason == "" {
		t.Fatal("HOST_INTERRUPTED result must preserve why guest success was not inferred")
	}
	if err := validateFinalRunResult(result); err != nil {
		t.Fatalf("validate HOST_INTERRUPTED result: %v", err)
	}
}

func TestJournalAllowsBlockedPreflightFinalization(t *testing.T) {
	root := privateJournalRoot(t)
	journal, err := NewJournal(root, "blocked-run")
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(StatePreflight, ""); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(OutcomeBlocked, "missing external prerequisite"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	recovered, err := ReadJournal(root, "blocked-run")
	if err != nil {
		t.Fatal(err)
	}
	if recovered.State != StateFinished || recovered.Outcome != OutcomeBlocked || recovered.Finalization != "complete" {
		t.Fatalf("recovered=%+v, want complete BLOCKED result", recovered)
	}
}

func TestJournalRejectsInvalidTransitionsAndRunIDs(t *testing.T) {
	root := privateJournalRoot(t)
	if _, err := NewJournal(root, "../escape"); err == nil {
		t.Fatal("NewJournal accepted a traversal run ID")
	}
	journal, err := NewJournal(root, "valid-run")
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(StateBooting, "skip preflight"); err == nil {
		t.Fatal("Transition accepted CREATED -> BOOTING")
	}
	if err := journal.Transition(StateFinished, ""); err == nil || !strings.Contains(err.Error(), "use Finish") {
		t.Fatalf("Transition(FINISHED) error=%v, want Finish-only error", err)
	}
	if journal.State() != StateCreated {
		t.Fatalf("state=%s after rejected transition, want CREATED", journal.State())
	}
	if err := journal.Finish(OutcomePassed, ""); err == nil {
		t.Fatal("Finish accepted a terminal result before STOPPING")
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestJournalDetectsMissingResultAfterFinishedRecord(t *testing.T) {
	root := privateJournalRoot(t)
	journal, err := NewJournal(root, "missing-result")
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(StatePreflight, ""); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(OutcomeBlocked, "blocked"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(journal.RunDir(), "result.json")); err != nil {
		t.Fatal(err)
	}
	recovered, err := ReadJournal(root, "missing-result")
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Finalization != "incomplete_missing_result" {
		t.Fatalf("finalization=%q, want incomplete_missing_result", recovered.Finalization)
	}
}

func TestJournalDetectsChangedFinalResult(t *testing.T) {
	root := privateJournalRoot(t)
	journal, err := NewJournal(root, "changed-result")
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(StatePreflight, ""); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(OutcomeBlocked, "blocked"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(journal.RunDir(), "result.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, ' ')
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	recovered, err := ReadJournal(root, "changed-result")
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Finalization != "result_hash_mismatch" {
		t.Fatalf("finalization=%q, want result_hash_mismatch", recovered.Finalization)
	}
}

func TestJournalDoesNotFollowResultSymlink(t *testing.T) {
	root := privateJournalRoot(t)
	journal, err := NewJournal(root, "symlink-result")
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(StatePreflight, ""); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(OutcomeBlocked, "blocked"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(journal.RunDir(), "result.json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(root, "external-result.json")
	if err := os.WriteFile(external, []byte("private external data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, path); err != nil {
		t.Fatal(err)
	}
	recovered, err := ReadJournal(root, "symlink-result")
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Finalization != "invalid_result_file" {
		t.Fatalf("finalization=%q, want invalid_result_file", recovered.Finalization)
	}
}

func TestJournalDetectsUncommittedResult(t *testing.T) {
	root := privateJournalRoot(t)
	complete, err := NewJournal(root, "finished-run")
	if err != nil {
		t.Fatal(err)
	}
	if err := complete.Transition(StatePreflight, ""); err != nil {
		t.Fatal(err)
	}
	if err := complete.Finish(OutcomeBlocked, "blocked"); err != nil {
		t.Fatal(err)
	}
	if err := complete.Close(); err != nil {
		t.Fatal(err)
	}
	inProgress, err := NewJournal(root, "interrupted-run")
	if err != nil {
		t.Fatal(err)
	}
	if err := inProgress.Transition(StatePreflight, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(complete.RunDir(), "result.json"), filepath.Join(inProgress.RunDir(), "result.json")); err != nil {
		t.Fatal(err)
	}
	if err := inProgress.Close(); err != nil {
		t.Fatal(err)
	}
	recovered, err := ReadJournal(root, "interrupted-run")
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Finalization != "uncommitted_result" {
		t.Fatalf("finalization=%q, want uncommitted_result", recovered.Finalization)
	}
}

func TestJournalRejectsTruncatedTail(t *testing.T) {
	root := privateJournalRoot(t)
	journal, err := NewJournal(root, "truncated-run")
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(filepath.Join(journal.RunDir(), "events.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(`{"partial"`); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadJournal(root, "truncated-run"); err == nil || !strings.Contains(err.Error(), "incomplete final record") {
		t.Fatalf("ReadJournal error=%v, want incomplete-tail error", err)
	}
}

func TestEACSResultSeparatesCleanShutdownFromUnverifiedBaseHash(t *testing.T) {
	started := time.Now().UTC()
	trueValue := true
	exitCode := 0
	stop := StopResult{Method: "guest-shutdown", ProcessExited: true, GuestShutdown: true, ExitCode: exitCode}
	evidence := RunResultEvidence{
		PrimaryReasonCode: "GUEST_SHUTDOWN_AFTER_VALIDATION_READY",
		Cleanup: RunCleanupEvidence{
			StopResult: &stop, QEMUProcessExited: &trueValue, QEMUExitCode: &exitCode,
			GuestShutdown: &trueValue, ProcessCleanupVerified: &trueValue,
			PortCleanupVerified: &trueValue, EACSOverlayRetained: true, Errors: []string{},
		},
	}
	result, err := buildFinalRunResult("run-eacs-clean-shutdown", started, started.Add(time.Second), time.Second,
		OutcomeBlocked, "guest completed orderly shutdown after VALIDATION_READY", StateFinished, evidence)
	if err != nil {
		t.Fatalf("build EACS result: %v", err)
	}
	if result.PrimaryReasonCode != "GUEST_SHUTDOWN_AFTER_VALIDATION_READY" {
		t.Fatalf("primary reason=%q", result.PrimaryReasonCode)
	}
	limitations := strings.Join(result.Limitations, "\n")
	if strings.Contains(limitations, "Structured QEMU shutdown") {
		t.Fatalf("complete shutdown evidence was described as missing: %s", limitations)
	}
	if !strings.Contains(limitations, "Post-run immutable base-image hash verification was not recorded.") {
		t.Fatalf("missing base-image verification limitation: %s", limitations)
	}
}
