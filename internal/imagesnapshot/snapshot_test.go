package imagesnapshot

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/job"
	"github.com/zxcv859500/macemu/internal/readiness"
	"github.com/zxcv859500/macemu/internal/runconfig"
	"github.com/zxcv859500/macemu/internal/runevidence"
	"github.com/zxcv859500/macemu/internal/runtimeconfig"
	"github.com/zxcv859500/macemu/internal/supervisor"
)

func TestValidateSnapshotRunRequiresFinalCleanNativeSmokeRun(t *testing.T) {
	valid := passingSnapshotJournal()
	if err := validateSnapshotRun(valid); err != nil {
		t.Fatalf("valid snapshot run rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*supervisor.RecoveredRun)
		want   string
	}{
		{name: "outcome not passed", mutate: func(run *supervisor.RecoveredRun) { run.Result.Outcome = supervisor.OutcomeInfrastructureError }, want: "PASSED"},
		{name: "run disks not retained", mutate: func(run *supervisor.RecoveredRun) { run.Result.Cleanup.RunDisksRetained = false }, want: "retained"},
		{name: "forced shutdown", mutate: func(run *supervisor.RecoveredRun) { run.Result.Cleanup.StopResult.Forced = true }, want: "clean guest-initiated"},
		{name: "nonzero exit", mutate: func(run *supervisor.RecoveredRun) { run.Result.Cleanup.QEMUExitCode = intPointer(1) }, want: "clean guest-initiated"},
		{name: "job did not pass", mutate: func(run *supervisor.RecoveredRun) { run.Result.JobResult.Outcome = "FAILED" }, want: "OS_READY"},
		{name: "native smoke identity mismatch", mutate: func(run *supervisor.RecoveredRun) { run.Result.NativeReadiness.Observation.GuestOSBuild = "23G94" }, want: "differs across"},
		{name: "missing OS_READY", mutate: func(run *supervisor.RecoveredRun) { run.OSReady = nil }, want: "OS_READY"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := passingSnapshotJournal()
			test.mutate(&candidate)
			if err := validateSnapshotRun(candidate); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("validateSnapshotRun error=%v, want substring %q", err, test.want)
			}
		})
	}
}

func TestValidateAuthRotationEvidenceBindsParentRunAndGuest(t *testing.T) {
	bootstrapDigest := strings.Repeat("a", 64)
	hostKeyDigest := strings.Repeat("b", 64)
	parent := imagemanifest.Manifest{Qualification: &imagemanifest.Qualification{BootstrapIdentitySHA256: bootstrapDigest}}
	ready := &supervisor.OSReadyEvidence{KnownHostsSHA256: hostKeyDigest}
	evidence := guestprobe.AuthRotationEvidence{
		SchemaVersion: 1, RunID: "run-snapshot-001", GuestHostKeySHA256: hostKeyDigest,
		BootstrapPublicKeySHA256: bootstrapDigest, PerRunPublicKeySHA256: strings.Repeat("c", 64),
		PerRunAuthorizationInstalled: true, PerRunAuthorizationVerified: true,
		BootstrapAuthorizationRemoved: true, BootstrapAuthorizationRejected: true,
		KnownHostsUnchanged: true, PrivateIdentityRemoved: true,
	}
	data, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := validateAuthRotationEvidence(data, "run-snapshot-001", parent, ready)
	if err != nil || digest != digestBytes(data) {
		t.Fatalf("valid evidence digest=%q err=%v", digest, err)
	}

	tests := []struct {
		name   string
		want   string
		mutate func(*guestprobe.AuthRotationEvidence, *imagemanifest.Manifest, *supervisor.OSReadyEvidence)
	}{
		{name: "wrong run", want: "expected run", mutate: func(e *guestprobe.AuthRotationEvidence, _ *imagemanifest.Manifest, _ *supervisor.OSReadyEvidence) {
			e.RunID = "another-run"
		}},
		{name: "wrong parent bootstrap", want: "parent baseline", mutate: func(e *guestprobe.AuthRotationEvidence, _ *imagemanifest.Manifest, _ *supervisor.OSReadyEvidence) {
			e.BootstrapPublicKeySHA256 = strings.Repeat("d", 64)
		}},
		{name: "wrong host enrollment", want: "OS_READY host-key", mutate: func(e *guestprobe.AuthRotationEvidence, _ *imagemanifest.Manifest, _ *supervisor.OSReadyEvidence) {
			e.GuestHostKeySHA256 = strings.Repeat("d", 64)
		}},
		{name: "private identity not removed", want: "cleanup", mutate: func(e *guestprobe.AuthRotationEvidence, _ *imagemanifest.Manifest, _ *supervisor.OSReadyEvidence) {
			e.PrivateIdentityRemoved = false
		}},
		{name: "missing parent qualification", want: "parent baseline", mutate: func(_ *guestprobe.AuthRotationEvidence, m *imagemanifest.Manifest, _ *supervisor.OSReadyEvidence) {
			m.Qualification = nil
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := evidence
			manifest := parent
			osReady := *ready
			test.mutate(&candidate, &manifest, &osReady)
			candidateData, err := json.Marshal(candidate)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := validateAuthRotationEvidence(candidateData, "run-snapshot-001", manifest, &osReady); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("validation error=%v, want %q", err, test.want)
			}
		})
	}
}

func TestValidateRunInputsBindsRunToRetentionRuntimeAndBackend(t *testing.T) {
	backendDigest := strings.Repeat("a", 64)
	result := supervisor.FinalRunResult{
		BackendManifestSHA256: stringPointer("sha256:" + backendDigest),
		RuntimeSHA256:         stringPointer("sha256:" + strings.Repeat("b", 64)),
		ImageManifestSHA256:   stringPointer("sha256:" + strings.Repeat("c", 64)),
		ProfileSHA256:         stringPointer("sha256:" + strings.Repeat("d", 64)),
	}
	build := runevidence.BuildManifest{Status: "resolved", RunID: "run-snapshot-001", BackendID: "backend-test", BackendProfileSHA256: backendDigest}
	runtimeEvidence := runevidence.RuntimeResolved{
		Status: "resolved", RunID: "run-snapshot-001", RuntimeSHA256: strings.Repeat("b", 64),
		BackendID: "backend-test", BackendProfileSHA256: backendDigest, ImageManifestSHA256: strings.Repeat("c", 64),
		ReadinessProfile: readiness.NativeSmokeV1ID, ReadinessVersion: readiness.NativeSmokeV1Version,
		Runtime: &runtimeconfig.Runtime{BackendID: "backend-test", Readiness: runtimeconfig.Readiness{Profile: readiness.NativeSmokeV1ID, Version: readiness.NativeSmokeV1Version}, Storage: runtimeconfig.Storage{RetainForPromotion: true, PromotionBootstrapCredentialRef: "secret://test/new-bootstrap"}},
	}
	backend := runconfig.Backend{ID: "backend-test"}
	if err := validateRunInputs(result, build, runtimeEvidence, backend, backendDigest); err != nil {
		t.Fatalf("valid inputs rejected: %v", err)
	}
	badRuntime := runtimeEvidence
	badRuntime.Runtime = &runtimeconfig.Runtime{Storage: runtimeconfig.Storage{RetainForPromotion: false}}
	if err := validateRunInputs(result, build, badRuntime, backend, backendDigest); err == nil {
		t.Fatal("snapshot accepted a runtime that did not retain promotion disks")
	}
	badResult := result
	badResult.BackendManifestSHA256 = stringPointer("sha256:" + strings.Repeat("e", 64))
	if err := validateRunInputs(badResult, build, runtimeEvidence, backend, backendDigest); err == nil {
		t.Fatal("snapshot accepted a backend profile digest mismatch")
	}
}

func TestParseQEMUImageInfoChecksRequiredFieldsAndTrailingData(t *testing.T) {
	valid := `{"filename":"/tmp/disk.qcow2","format":"qcow2","virtual-size":65536,"backing-filename":"/tmp/base.raw","full-backing-filename":"/tmp/base.raw","backing-filename-format":"raw","format-specific":{"type":"qcow2","data":{"corrupt":false,"compression-type":"zstd"}},"actual-size":4096}`
	info, err := parseImageInfo([]byte(valid))
	if err != nil || info.Format != "qcow2" || info.IsCorrupt() {
		t.Fatalf("parsed image info=%+v err=%v", info, err)
	}
	if _, err := parseImageInfo([]byte(valid + ` {}`)); err == nil {
		t.Fatal("qemu-img info accepted trailing JSON")
	}
	if _, err := parseImageInfo([]byte("{}")); err != nil {
		t.Fatalf("qemu-img info with missing optional values should parse for semantic validation: %v", err)
	}
}

func TestPathsOverlapIsSymmetric(t *testing.T) {
	if !pathsOverlap("/tmp/runs", "/tmp/runs/images") || !pathsOverlap("/tmp/runs/images", "/tmp/runs") {
		t.Fatal("nested run and image roots must be rejected in both argument orders")
	}
	if pathsOverlap("/tmp/runs", "/tmp/images") {
		t.Fatal("independent roots reported as overlapping")
	}
}

func passingSnapshotJournal() supervisor.RecoveredRun {
	zero := 0
	trueValue := true
	version, build, arch := "14.6.1", "23G93", "arm64"
	profile := readiness.NativeSmokeV1()
	executable := []byte("native smoke fixture")
	digest := sha256.Sum256(executable)
	digestText := hex.EncodeToString(digest[:])
	observation := readiness.Observation{
		SourceSHA256: profile.SourceSHA256, CompilerVersion: "Apple Swift fixture", CompilerToolchainID: "default", SDKIdentity: readiness.NativeSmokeV1SDKVersion,
		SDKPath: readiness.NativeSmokeV1SDKPath, GuestOSVersion: version, GuestOSBuild: build,
		GuestArchitecture: arch, CompileTarget: profile.Target, CompilerOutput: "ok\n",
		Compile: readiness.CommandOutcome{ExitCode: &zero}, ExecutableArchitecture: "arm64", ExecutableSHA256: digestText,
		Execution: readiness.CommandOutcome{ExitCode: &zero}, ExecutionStdout: profile.SuccessText,
	}
	return supervisor.RecoveredRun{
		RunID: "run-snapshot-001", State: supervisor.StateFinished, Finalization: "complete", Outcome: supervisor.OutcomePassed,
		OSReady: &supervisor.OSReadyEvidence{GuestOSVersion: version, GuestOSBuild: build, GuestArchitecture: arch},
		Result: &supervisor.FinalRunResult{
			RunID: "run-snapshot-001", Outcome: supervisor.OutcomePassed,
			Guest:        supervisor.RunGuestIdentity{OSVersion: &version, OSBuild: &build, Arch: &arch},
			Capabilities: map[string]string{"native_toolchain": "available", "guest_boot": "available"},
			JobResult:    &job.JobResultDocument{Outcome: "PASSED", GuestExitCode: &zero},
			NativeReadiness: &supervisor.NativeReadinessEvidence{
				Observation: observation, Evaluation: readiness.EvaluateNativeSmokeV1(observation),
				ExecutableArtifact: "native-smoke-v1", ExecutableSizeBytes: int64(len(executable)), ExecutableSHA256: digestText,
			},
			Cleanup: supervisor.RunCleanupEvidence{
				RunDisksRetained: true, StopResult: &supervisor.StopResult{ProcessExited: true, GuestShutdown: true, Method: "guest-powerdown", ExitCode: 0},
				QEMUProcessExited: &trueValue, QEMUExitCode: &zero, GuestShutdown: &trueValue, BaseIntegrityVerified: &trueValue,
				Errors: []string{},
			},
		},
	}
}

func intPointer(value int) *int { return &value }
