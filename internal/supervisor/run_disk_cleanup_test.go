package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/job"
	"github.com/zxcv859500/macemu/internal/qcow2overlay"
	"github.com/zxcv859500/macemu/internal/readiness"
	"github.com/zxcv859500/macemu/internal/runevidence"
	"github.com/zxcv859500/macemu/internal/runtimeconfig"
	"github.com/zxcv859500/macemu/internal/storage"
)

func TestApplyRunInputDigestEvidenceBindsRecordsToRunAndImage(t *testing.T) {
	const runID = "run-input-digests-001"
	runDir := t.TempDir()
	imageStore := filepath.Join(t.TempDir(), "images")
	if err := os.Mkdir(imageStore, 0o700); err != nil {
		t.Fatal(err)
	}
	manifest := validOSReadyManifest()
	manifestPath, err := imagemanifest.SavePrivate(imageStore, manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	manifestDigest := sha256.Sum256(manifestBytes)
	manifestSHA256 := hex.EncodeToString(manifestDigest[:])
	backendSHA256 := strings.Repeat("a", 64)
	rootSHA256, auxSHA256 := *manifest.Root.SHA256, *manifest.Aux.SHA256
	runtime := runtimeconfig.Runtime{
		SchemaVersion: runtimeconfig.SchemaVersion, BackendID: "backend-ready-001", ImageID: manifest.ImageID,
		Resources: runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 1024}, Graphics: "none",
		Network:   runtimeconfig.Network{GuestEgress: "deny", SSHBind: "127.0.0.1"},
		Storage:   runtimeconfig.Storage{ResetPolicy: "fresh-root-and-aux", CopyMode: "qualified-backend-default"},
		Readiness: runtimeconfig.Readiness{Profile: readiness.NativeSmokeV1ID, Version: readiness.NativeSmokeV1Version},
		Timeouts:  runtimeconfig.Timeouts{Boot: 600, Readiness: 600, Idle: 300, Shutdown: 30},
	}
	runtimeBytes, err := json.Marshal(runtime)
	if err != nil {
		t.Fatal(err)
	}
	runtimeDigest := sha256.Sum256(runtimeBytes)
	if err := runevidence.WriteBuildManifest(runDir, runevidence.NewBuildManifest(runID, runevidence.BuildArtifacts{
		BackendID: runtime.BackendID, BackendProfileSHA256: backendSHA256,
		QEMUProgramSHA256: strings.Repeat("b", 64), QEMUImgSHA256: strings.Repeat("c", 64),
		QEMUDataDirSHA256: strings.Repeat("d", 64), FirmwareSHA256: strings.Repeat("e", 64),
	})); err != nil {
		t.Fatal(err)
	}
	resolved := runevidence.NewRuntimeResolved(runID, runtime, hex.EncodeToString(runtimeDigest[:]), backendSHA256,
		manifestSHA256, rootSHA256, auxSHA256, 4096, runtime.Readiness.Profile, runtime.Readiness.Version,
		int64(runtime.Timeouts.Boot), int64(runtime.Timeouts.Readiness), int64(runtime.Timeouts.Idle))
	if err := runevidence.WriteRuntimeResolved(runDir, resolved); err != nil {
		t.Fatal(err)
	}
	jobDigest := "sha256:" + strings.Repeat("f", 64)
	evidence := RunResultEvidence{JobResult: &job.JobResultDocument{JobSpecDigest: jobDigest}}
	config := DaemonConfig{
		RunID: runID, QEMU: Config{QMPPath: filepath.Join(runDir, "qmp.sock")},
		VMappleDisks: &VMappleDiskConfig{ImageStoreDir: imageStore, ImageID: manifest.ImageID, BackendID: runtime.BackendID},
	}
	if err := applyRunInputDigestEvidence(config, &evidence); err != nil {
		t.Fatalf("applyRunInputDigestEvidence: %v", err)
	}
	for name, value := range map[string]*string{
		"backend": evidence.BackendManifestSHA256, "image": evidence.ImageManifestSHA256,
		"runtime": evidence.RuntimeSHA256, "profile": evidence.ProfileSHA256,
	} {
		if value == nil || *value == "" {
			t.Errorf("%s digest=%v; want populated digest", name, value)
		}
	}
	if *evidence.BackendManifestSHA256 != "sha256:"+backendSHA256 ||
		*evidence.ImageManifestSHA256 != "sha256:"+manifestSHA256 ||
		*evidence.RuntimeSHA256 != "sha256:"+hex.EncodeToString(runtimeDigest[:]) || *evidence.ProfileSHA256 != jobDigest {
		t.Fatalf("resolved result digests backend=%v image=%v runtime=%v profile=%v", evidence.BackendManifestSHA256,
			evidence.ImageManifestSHA256, evidence.RuntimeSHA256, evidence.ProfileSHA256)
	}

	wrongRun := config
	wrongRun.RunID = "run-different-inputs-002"
	if err := applyRunInputDigestEvidence(wrongRun, &RunResultEvidence{JobResult: evidence.JobResult}); err == nil {
		t.Fatal("input digest loader accepted records from a different run")
	}
}

func TestCanRetainRunDisksForPromotionRequiresPassingEvidenceAndCleanExit(t *testing.T) {
	baseConfig := DaemonConfig{
		RunID:               "run-retention-test-001",
		VMappleDisks:        &VMappleDiskConfig{RetainForPromotion: true},
		PromotionBootstrap:  &PromotionBootstrapConfig{PreviousBootstrapIdentitySHA256: strings.Repeat("a", 64)},
		ValidationReadiness: &ValidationReadinessConfig{Profile: readiness.NativeSmokeV1ID, Version: readiness.NativeSmokeV1Version},
	}
	baseStop := StopResult{ProcessExited: true, GuestShutdown: true, Method: "guest-powerdown", ExitCode: 0}
	guestExit := 0
	baseJob := &job.JobResultDocument{Outcome: job.OutcomePassed, GuestJobOutcome: job.GuestJobPassed, GuestExitCode: &guestExit}
	baseReady := validTestOSReadyEvidence()
	baseNative := validTestNativeReadinessEvidence()
	baseHandoff := &guestprobe.BaselineAuthRotationEvidence{
		SchemaVersion: 1, RunID: baseConfig.RunID,
		PreviousBootstrapPublicKeySHA256: strings.Repeat("a", 64),
		PerRunPublicKeySHA256:            strings.Repeat("c", 64), NewBaselinePublicKeySHA256: strings.Repeat("d", 64),
		GuestHostKeySHA256:                    strings.Repeat("b", 64),
		PreviousBootstrapAuthorizationRemoved: true, PerRunAuthorizationRemoved: true,
		NewBaselineAuthorizationInstalled: true, NewBaselineAuthenticationVerified: true,
		PreviousBootstrapAuthenticationDenied: true, PerRunAuthenticationDenied: true,
		KnownHostsUnchanged: true, NewBaselinePrivateKeyOutsideRun: true,
	}
	tests := []struct {
		name   string
		mutate func(*DaemonConfig, *StopResult, **job.JobResultDocument, *error, **OSReadyEvidence, **NativeReadinessEvidence)
	}{
		{name: "passing evidence", mutate: func(*DaemonConfig, *StopResult, **job.JobResultDocument, *error, **OSReadyEvidence, **NativeReadinessEvidence) {
		}},
		{name: "retention not requested", mutate: func(c *DaemonConfig, _ *StopResult, _ **job.JobResultDocument, _ *error, _ **OSReadyEvidence, _ **NativeReadinessEvidence) {
			c.VMappleDisks.RetainForPromotion = false
		}},
		{name: "job finalization error", mutate: func(_ *DaemonConfig, _ *StopResult, _ **job.JobResultDocument, err *error, _ **OSReadyEvidence, _ **NativeReadinessEvidence) {
			*err = errors.New("fixture job failure")
		}},
		{name: "non-passing job", mutate: func(_ *DaemonConfig, _ *StopResult, result **job.JobResultDocument, _ *error, _ **OSReadyEvidence, _ **NativeReadinessEvidence) {
			(*result).Outcome = job.OutcomeFailed
		}},
		{name: "nonzero guest exit", mutate: func(_ *DaemonConfig, _ *StopResult, result **job.JobResultDocument, _ *error, _ **OSReadyEvidence, _ **NativeReadinessEvidence) {
			code := 1
			(*result).GuestExitCode = &code
		}},
		{name: "forced QEMU exit", mutate: func(_ *DaemonConfig, stop *StopResult, _ **job.JobResultDocument, _ *error, _ **OSReadyEvidence, _ **NativeReadinessEvidence) {
			stop.Forced = true
		}},
		{name: "host initiated exit", mutate: func(_ *DaemonConfig, stop *StopResult, _ **job.JobResultDocument, _ *error, _ **OSReadyEvidence, _ **NativeReadinessEvidence) {
			stop.Method = "qmp-quit"
		}},
		{name: "missing OS readiness", mutate: func(_ *DaemonConfig, _ *StopResult, _ **job.JobResultDocument, _ *error, ready **OSReadyEvidence, _ **NativeReadinessEvidence) {
			*ready = nil
		}},
		{name: "failed native smoke", mutate: func(_ *DaemonConfig, _ *StopResult, _ **job.JobResultDocument, _ *error, _ **OSReadyEvidence, native **NativeReadinessEvidence) {
			(*native).Evaluation.Passed = false
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config, stop, document, jobErr := baseConfig, baseStop, baseJob, error(nil)
			ready, native := &baseReady, &baseNative
			test.mutate(&config, &stop, &document, &jobErr, &ready, &native)
			got := canRetainRunDisksForPromotion(config, stop, document, jobErr, ready, native, baseHandoff)
			if want := test.name == "passing evidence"; got != want {
				t.Fatalf("canRetainRunDisksForPromotion=%t, want %t", got, want)
			}
		})
	}
	if canRetainRunDisksForPromotion(baseConfig, baseStop, baseJob, nil, &baseReady, &baseNative, nil) {
		t.Fatal("run disks were retained without a verified baseline credential handoff")
	}
}

func TestValidatePromotionCopyBudgetRequiresCompleteKnownRootAndAuxBound(t *testing.T) {
	overlay := qcow2overlay.Overlay{VirtualBytes: 4 << 20}
	config := DaemonConfig{VMappleDisks: &VMappleDiskConfig{RetainForPromotion: true}}
	wantBytes := uint64(overlay.VirtualBytes) + vmappleAuxDiskBytes
	for _, test := range []struct {
		name  string
		bound storage.Bound
		valid bool
	}{
		{name: "exact full copy", bound: storage.Bound{Bytes: wantBytes, Known: true}, valid: true},
		{name: "unknown bound", bound: storage.Bound{Bytes: wantBytes}, valid: false},
		{name: "underreported bound", bound: storage.Bound{Bytes: wantBytes - 1, Known: true}, valid: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			config.Storage.Budget.BaseImageDataBytes = test.bound
			err := validatePromotionCopyBudget(config, overlay)
			if test.valid && err != nil {
				t.Fatalf("validatePromotionCopyBudget: %v", err)
			}
			if !test.valid && !errors.Is(err, storage.ErrResourceEstimateRequired) {
				t.Fatalf("validatePromotionCopyBudget=%v, want RESOURCE_ESTIMATE_REQUIRED", err)
			}
		})
	}
}

func TestVerifyRetainedRunDisksRequiresPrivateRegularExpectedFiles(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(t *testing.T, overlay qcow2overlay.Overlay)
	}{
		{name: "private regular files", mutate: func(*testing.T, qcow2overlay.Overlay) {}},
		{name: "group readable aux", mutate: func(t *testing.T, overlay qcow2overlay.Overlay) {
			if err := os.Chmod(overlay.AuxPath, 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "wrong aux size", mutate: func(t *testing.T, overlay qcow2overlay.Overlay) {
			file, err := os.OpenFile(overlay.AuxPath, os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := file.Truncate(vmappleAuxDiskBytes - 1); err != nil {
				_ = file.Close()
				t.Fatal(err)
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			config, overlay := runDiskCleanupFixture(t)
			config.QEMU.QMPPath = filepath.Join(filepath.Dir(overlay.Path), "qmp.sock")
			test.mutate(t, overlay)
			err := verifyRetainedRunDisks(config, overlay)
			if test.name == "private regular files" && err != nil {
				t.Fatalf("verifyRetainedRunDisks: %v", err)
			}
			if test.name != "private regular files" && err == nil {
				t.Fatal("verifyRetainedRunDisks accepted invalid retained disk files")
			}
		})
	}
}

func TestVerifyRetainedRunDisksRejectsStripedOverlayWithoutSnapshotReopen(t *testing.T) {
	config, overlay := runDiskCleanupFixture(t)
	config.QEMU.QMPPath = filepath.Join(filepath.Dir(overlay.Path), "qmp.sock")
	overlay.NBDURI = "nbd+unix:///?socket=%2Ftmp%2Froot-overlay.sock"

	err := verifyRetainedRunDisks(config, overlay)
	if err == nil || !strings.Contains(err.Error(), "snapshot tooling that reopens the shard descriptor") {
		t.Fatalf("verifyRetainedRunDisks error = %v, want explicit striped-overlay snapshot prerequisite", err)
	}
}

func TestCleanupVMappleRunDisksRemovesRunDisksAndVerifiesBase(t *testing.T) {
	config, overlay := runDiskCleanupFixture(t)

	removed, verified, err := cleanupVMappleRunDisks(context.Background(), config, &overlay, true)
	if err != nil {
		t.Fatalf("cleanupVMappleRunDisks: %v", err)
	}
	if !removed || verified == nil || !*verified {
		t.Fatalf("cleanup result removed=%t verified=%v, want true/true", removed, verified)
	}
	for _, path := range []string{overlay.Path, overlay.AuxPath} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("run disk %q remains or could not be inspected: %v", filepath.Base(path), err)
		}
	}
}

func TestCleanupVMappleRunDisksVerifiesUnverifiedCandidateTuple(t *testing.T) {
	config, overlay := runDiskCleanupFixture(t)
	manifest, err := imagemanifest.LoadPrivate(config.VMappleDisks.ImageStoreDir, config.VMappleDisks.ImageID)
	if err != nil {
		t.Fatal(err)
	}
	manifest.Status = "unverified"
	manifest.Qualification = nil
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(config.VMappleDisks.ImageStoreDir, config.VMappleDisks.ImageID, "manifest.json")
	if err := os.WriteFile(manifestPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	removed, verified, err := cleanupVMappleRunDisks(context.Background(), config, &overlay, true)
	if err != nil {
		t.Fatalf("cleanup unverified candidate tuple: %v", err)
	}
	if !removed || verified == nil || !*verified {
		t.Fatalf("cleanup result removed=%t verified=%v, want true/true", removed, verified)
	}
}

func TestCleanupVMappleRunDisksReportsChangedBase(t *testing.T) {
	config, overlay := runDiskCleanupFixture(t)
	if err := os.Chmod(overlay.BasePath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overlay.BasePath, []byte("changed root contents"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(overlay.BasePath, 0o400); err != nil {
		t.Fatal(err)
	}

	removed, verified, err := cleanupVMappleRunDisks(context.Background(), config, &overlay, true)
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("cleanup error=%v, want manifest hash mismatch", err)
	}
	if !removed || verified == nil || *verified {
		t.Fatalf("cleanup result removed=%t verified=%v, want true/false", removed, verified)
	}
	for _, path := range []string{overlay.Path, overlay.AuxPath} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("run disk %q remains or could not be inspected: %v", filepath.Base(path), err)
		}
	}
}

func TestCleanupVMappleRunDisksRequiresConfirmedQEMUExit(t *testing.T) {
	config, overlay := runDiskCleanupFixture(t)

	removed, verified, err := cleanupVMappleRunDisks(context.Background(), config, &overlay, false)
	if err == nil || !strings.Contains(err.Error(), "QEMU exit must be confirmed") {
		t.Fatalf("cleanup error=%v, want QEMU exit guard", err)
	}
	if removed || verified != nil {
		t.Fatalf("cleanup result removed=%t verified=%v, want false/nil", removed, verified)
	}
	for _, path := range []string{overlay.Path, overlay.AuxPath} {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("run disk %q was removed before QEMU exit: %v", filepath.Base(path), err)
		}
	}
}

func runDiskCleanupFixture(t *testing.T) (DaemonConfig, qcow2overlay.Overlay) {
	t.Helper()
	rootData := make([]byte, 64<<10)
	copy(rootData, []byte("synthetic immutable raw root disk for cleanup verification"))
	rootSum := sha256.Sum256(rootData)
	rootDigest := hex.EncodeToString(rootSum[:])
	auxData := make([]byte, vmappleAuxDiskBytes)
	auxSum := sha256.Sum256(auxData)
	auxDigest := hex.EncodeToString(auxSum[:])

	manifest := validOSReadyManifest()
	manifest.ImageID = "run-disk-cleanup-fixture"
	manifest.Root = imagemanifest.Root{Path: "root.raw", Format: "raw", SHA256: &rootDigest}
	manifest.Aux = imagemanifest.Aux{
		Path: "aux.img.trimmed", Format: "normalized-chrp-nvram", SHA256: &auxDigest,
		SourceSHA256: manifest.Aux.SourceSHA256, HeaderRemovedBytes: manifest.Aux.HeaderRemovedBytes,
		NormalizerVersion: manifest.Aux.NormalizerVersion,
	}
	fixtureQualification(&manifest, "backend-ready-001")
	storeDir := filepath.Join(t.TempDir(), "images")
	if _, err := imagemanifest.SavePrivate(storeDir, manifest); err != nil {
		t.Fatal(err)
	}
	imageDir := filepath.Join(storeDir, manifest.ImageID)
	rootPath := filepath.Join(imageDir, manifest.Root.Path)
	if err := os.WriteFile(rootPath, rootData, 0o400); err != nil {
		t.Fatal(err)
	}
	auxPath := filepath.Join(imageDir, manifest.Aux.Path)
	if err := os.WriteFile(auxPath, auxData, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(rootPath, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(auxPath, 0o400); err != nil {
		t.Fatal(err)
	}

	qemuImg := filepath.Join(t.TempDir(), "qemu-img")
	program := "#!/bin/sh\nset -eu\n" +
		"if [ \"$1\" = create ]; then\n" +
		"  previous=\"\"; last=\"\"; for argument do previous=\"$last\"; last=\"$argument\"; done\n" +
		"  printf '%s' 'synthetic qcow2 overlay' > \"$previous\"\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$1\" = info ]; then\n" +
		"  printf '{\"filename\":\"%s\",\"format\":\"qcow2\",\"virtual-size\":65536,\"cluster-size\":4096,\"backing-filename\":\"%s\",\"backing-filename-format\":\"raw\",\"format-specific\":{\"type\":\"qcow2\",\"data\":{\"compression-type\":\"zstd\",\"corrupt\":false}}}\\n' \"$3\" " + shellQuote(rootPath) + "\n" +
		"  exit 0\n" +
		"fi\nexit 2\n"
	if err := os.WriteFile(qemuImg, []byte(program), 0o700); err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const backendID = "backend-ready-001"
	overlay, err := qcow2overlay.Prepare(context.Background(), qcow2overlay.Request{
		ImageStoreDir: storeDir,
		ImageID:       manifest.ImageID,
		BackendID:     backendID,
		RunDir:        runDir,
		QEMUImg:       qemuImg,
	})
	if err != nil {
		t.Fatalf("qcow2overlay.Prepare fixture: %v\nshim:\n%s", err, program)
	}
	config := DaemonConfig{VMappleDisks: &VMappleDiskConfig{
		ImageStoreDir: storeDir,
		ImageID:       manifest.ImageID,
		BackendID:     backendID,
	}}
	return config, overlay
}
