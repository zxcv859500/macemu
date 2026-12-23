package imagesnapshot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/job"
	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/readiness"
	"github.com/zxcv859500/macemu/internal/runconfig"
	"github.com/zxcv859500/macemu/internal/runevidence"
	"github.com/zxcv859500/macemu/internal/runtimeconfig"
	"github.com/zxcv859500/macemu/internal/stripenbd"
	"github.com/zxcv859500/macemu/internal/supervisor"
)

// Set MACEMU_TEST_BACKEND_PROFILE to a verified local backend profile to run
// this integration against its pinned QEMU image and NBD tools.
func TestCreateRangeBackedSnapshotKeepsUnchangedRemoteExtents(t *testing.T) {
	profilePath := os.Getenv("MACEMU_TEST_BACKEND_PROFILE")
	if profilePath == "" {
		t.Skip("set MACEMU_TEST_BACKEND_PROFILE to run the pinned qemu-img integration")
	}
	if !filepath.IsAbs(profilePath) {
		t.Fatal("MACEMU_TEST_BACKEND_PROFILE must be absolute")
	}
	backend, err := runconfig.VerifyBackendProfile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	imageStore := filepath.Join(root, "images")
	runRoot := filepath.Join(root, "runs")
	secretRoot := filepath.Join(root, "secrets")
	for _, directory := range []string{imageStore, runRoot, secretRoot} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const runID = "run-snapshot-001"
	const sourceImageID = "source-qualified-image"
	const snapshotID = "snapshot-image-001"
	runDir := filepath.Join(runRoot, runID)
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}

	rootBytes := make([]byte, 64<<10)
	for i := range rootBytes {
		rootBytes[i] = byte(i % 251)
	}
	auxBytes := make([]byte, auxDiskBytes)
	rootDigest, auxDigest := hashFixture(rootBytes), hashFixture(auxBytes)
	rangeMap := rangebacked.Manifest{
		SchemaVersion: 1, SizeBytes: uint64(len(rootBytes)), BlockBytes: 4096,
		AllowedHosts: []string{"example.com"}, SourceRootSHA256: rootDigest,
		Sources: []rangebacked.Source{{ID: "remote-root", URL: "https://example.com/root", SizeBytes: uint64(len(rootBytes) - 8192), ETag: `"fixture-v1"`}},
		Extents: []rangebacked.Extent{
			{LogicalOffset: 0, Length: 4096, LocalPath: "disk.raw", LocalOffset: 0, SHA256: hashFixture(rootBytes[:4096])},
			{LogicalOffset: 4096, Length: 4096, LocalPath: "disk.raw", LocalOffset: 4096, SHA256: hashFixture(rootBytes[4096:8192])},
			{LogicalOffset: 8192, Length: uint64(len(rootBytes) - 8192), SourceID: "remote-root", SourceOffset: 0, SHA256: hashFixture(rootBytes[8192:])},
		},
	}
	rangeMapBytes, err := json.Marshal(rangeMap)
	if err != nil {
		t.Fatal(err)
	}
	rangeMapBytes = append(rangeMapBytes, '\n')
	rangeMapDigest := hashFixture(rangeMapBytes)
	build := "23G93"
	sourceDigest := "sha256:" + strings.Repeat("a", 64)
	sshEnabled := true
	credentialRef, hostKeyRef := "secret://bootstrap/credential", "hostkey://bootstrap/enrollment"
	zero := uint64(0)
	normalizer := "test-normalizer-v1"
	manifest := imagemanifest.Manifest{
		SchemaVersion: imagemanifest.SchemaVersion, ImageID: sourceImageID, Status: "qualified",
		Source: imagemanifest.Source{Digest: &sourceDigest},
		Guest:  imagemanifest.Guest{OS: "macos", Version: "14.6.1", Build: &build, Arch: "arm64"},
		Root: imagemanifest.Root{Path: "disk.raw", Format: "raw", SHA256: &rootDigest,
			RangeBackedManifestPath: stringPointer("range-map.json"), RangeBackedManifestSHA256: &rangeMapDigest},
		Aux: imagemanifest.Aux{Path: "aux.img.trimmed", Format: "normalized-chrp-nvram", SHA256: &auxDigest,
			SourceSHA256: &auxDigest, HeaderRemovedBytes: &zero, NormalizerVersion: &normalizer},
		Machine:      imagemanifest.Machine{ECIDDecimal: stringPointer("1311768467463790320"), CompatibleBackendIDs: []string{backend.ID}},
		Bootstrap:    imagemanifest.Bootstrap{SSHEnabled: &sshEnabled, CredentialRef: &credentialRef, HostKeyEnrollment: &hostKeyRef},
		Capabilities: imagemanifest.Capabilities{NativeToolchain: "available", GUISession: "unknown"},
	}
	fixtureQualification(&manifest, backend.ID)
	supplierAudit, err := encodeSealEvidence(SupplierAuthenticationAudit{
		SchemaVersion: sealEvidenceSchemaVersion, ImageID: sourceImageID, RunID: manifest.Qualification.RunID,
		GuestOSVersion: manifest.Guest.Version, GuestOSBuild: *manifest.Guest.Build, GuestArchitecture: manifest.Guest.Arch,
		SupplierAuthenticationSHA256: strings.Repeat("c", 64), SupplierAuthenticationRemoved: true, SupplierAuthenticationRejected: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	manifest.Qualification.SupplierAuthenticationAuditSHA256 = digestBytes(supplierAudit)
	manifestPath, err := imagemanifest.SavePrivate(imageStore, manifest)
	if err != nil {
		t.Fatal(err)
	}
	sourceDir := filepath.Dir(manifestPath)
	parentQualificationDir := filepath.Join(sourceDir, sealEvidenceDirectory)
	if err := os.Mkdir(parentQualificationDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, filepath.Join(parentQualificationDir, "supplier-authentication-audit.json"), supplierAudit, 0o400)
	writeFixtureFile(t, filepath.Join(sourceDir, "disk.raw"), rootBytes, 0o400)
	writeFixtureFile(t, filepath.Join(sourceDir, "range-map.json"), rangeMapBytes, 0o400)
	writeFixtureFile(t, filepath.Join(sourceDir, "aux.img.trimmed"), auxBytes, 0o400)
	knownHostsData := []byte(guestprobe.HostKeyAlias(hostKeyRef) + " ssh-ed25519 c3ludGhldGlj\n")
	knownHostsPath := filepath.Join(secretRoot, "known_hosts")
	writeFixtureFile(t, knownHostsPath, knownHostsData, 0o600)
	bootstrapIdentityPath := filepath.Join(secretRoot, "bootstrap-ed25519")
	keygen := exec.Command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", bootstrapIdentityPath)
	keygen.Dir = secretRoot
	keygen.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + secretRoot, "TMPDIR=" + secretRoot, "LC_ALL=C"}
	if output, err := keygen.CombinedOutput(); err != nil {
		t.Fatalf("generate replacement bootstrap identity: %v: %s", err, output)
	}
	newBootstrapIdentityDigest, err := publicIdentityDigest(context.Background(), bootstrapIdentityPath)
	if err != nil {
		t.Fatal(err)
	}
	runIdentityDir := filepath.Join(runDir, "credentials")
	if err := os.Mkdir(runIdentityDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runIdentityPath := filepath.Join(runIdentityDir, "per-run-ed25519")
	runKeygen := exec.Command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", runIdentityPath)
	runKeygen.Dir = runIdentityDir
	runKeygen.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + runIdentityDir, "TMPDIR=" + runIdentityDir, "LC_ALL=C"}
	if output, err := runKeygen.CombinedOutput(); err != nil {
		t.Fatalf("generate temporary per-run identity: %v: %s", err, output)
	}
	perRunIdentityDigest, err := publicIdentityDigest(context.Background(), runIdentityPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(runIdentityPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(runIdentityPath + ".pub"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(runIdentityDir); err != nil {
		t.Fatal(err)
	}
	const newCredentialRef = "secret://bootstrap/resealed"
	secretIndexPath := filepath.Join(secretRoot, "index.json")
	secretIndex := map[string]any{
		"schema_version": 1,
		"credentials":    map[string]any{newCredentialRef: map[string]string{"username": "macemu", "identity_file": "bootstrap-ed25519"}},
		"host_keys":      map[string]string{hostKeyRef: "known_hosts"},
		"job_values":     map[string]string{},
	}
	secretIndexBytes, err := json.Marshal(secretIndex)
	if err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, secretIndexPath, append(secretIndexBytes, '\n'), 0o600)
	identifier, err := hex.DecodeString("62706c6973743030d10102544543494413123456789abcdef0080b100000000000000101000000000000000300000000000000000000000000000019")
	if err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, filepath.Join(sourceDir, "machine-identifier.bin"), identifier, 0o400)
	verified, err := imagemanifest.VerifyFiles(context.Background(), sourceDir, manifest)
	if err != nil || verified.RootVirtualBytes != int64(len(rootBytes)) {
		t.Fatalf("source tuple verification=%+v err=%v", verified, err)
	}

	runRootDisk := filepath.Join(runDir, "root-overlay.qcow2")
	baseDevice, err := rangebacked.New(rangeMap, rangebacked.Options{LocalDir: sourceDir, CacheBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	socketDir, err := stripenbd.CreatePrivateSocketDir()
	if err != nil {
		_ = baseDevice.Close()
		t.Fatal(err)
	}
	defer os.RemoveAll(socketDir)
	baseSocket := filepath.Join(socketDir, "b.sock")
	baseServer, err := stripenbd.StartReadOnly(baseSocket, baseDevice)
	if err != nil {
		_ = baseDevice.Close()
		t.Fatal(err)
	}
	defer baseServer.Close()
	defer baseDevice.Close()
	backingURI := (&url.URL{Scheme: "nbd+unix", Path: "/", RawQuery: "socket=" + url.QueryEscape(baseSocket)}).String()
	qemuImgCommand(t, backend, runDir, "create", "-f", "qcow2", "-F", "raw", "-b", backingURI,
		"-o", "cluster_size=4096,compression_type=zstd", runRootDisk, "65536")
	if err := os.Chmod(runRootDisk, 0o600); err != nil {
		t.Fatal(err)
	}
	qemuIO := filepath.Join(filepath.Dir(backend.QEMUImg), "qemu-io")
	writeCommand := exec.Command(qemuIO, "-f", "qcow2", "-c", "write -P 0xa5 0 4096", runRootDisk)
	writeCommand.Dir = runDir
	writeCommand.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + runDir, "TMPDIR=" + runDir, "LC_ALL=C", "LD_LIBRARY_PATH=" + backend.QEMURuntimeLibDir}
	if output, err := writeCommand.CombinedOutput(); err != nil {
		t.Fatalf("write synthetic retained root overlay: %v: %s", err, output)
	}
	if err := baseServer.Close(); err != nil {
		t.Fatalf("close first source range-backed NBD instance: %v", err)
	}
	writeFixtureFile(t, filepath.Join(runDir, "aux.img.trimmed"), auxBytes, 0o600)

	profileBytes, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	backendDigest := hashFixture(profileBytes)
	imageManifestDigest := hashFileBytes(t, manifestPath)
	runtime := runtimeconfig.Runtime{
		SchemaVersion: runtimeconfig.SchemaVersion, BackendID: backend.ID, ImageID: sourceImageID,
		Resources: runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 4096}, Graphics: "none",
		Network: runtimeconfig.Network{GuestEgress: "deny", SSHBind: "127.0.0.1"},
		Storage: runtimeconfig.Storage{
			ResetPolicy: "fresh-root-and-aux", CopyMode: "qualified-backend-default", RetainForPromotion: true,
			PromotionBootstrapCredentialRef: "secret://bootstrap/resealed",
		},
		Readiness: runtimeconfig.Readiness{Profile: readiness.NativeSmokeV1ID, Version: readiness.NativeSmokeV1Version},
		Timeouts:  runtimeconfig.Timeouts{Boot: 900, Readiness: 600, Idle: 300, Shutdown: 30},
	}
	if err := runtime.Validate(); err != nil {
		t.Fatal(err)
	}
	var runtimeCanonical []byte
	runtimeCanonical, err = json.Marshal(runtime)
	if err != nil {
		t.Fatal(err)
	}
	runtimeDigest := hashFixture(runtimeCanonical)
	buildManifest := runevidence.NewBuildManifest(runID, runevidence.BuildArtifacts{
		BackendID: backend.ID, BackendProfileSHA256: backendDigest, QEMUProgramSHA256: backend.QEMUProgramSHA256,
		QEMUImgSHA256: backend.QEMUImgSHA256, QEMUDataDirSHA256: backend.QEMUDataDirSHA256,
		QEMURuntimeLibDirSHA256: backend.QEMURuntimeLibDirSHA256, FirmwareSHA256: backend.FirmwareSHA256,
	})
	if err := runevidence.WriteBuildManifest(runDir, buildManifest); err != nil {
		t.Fatal(err)
	}
	runtimeResolved := runevidence.NewRuntimeResolved(runID, runtime, runtimeDigest, backendDigest, imageManifestDigest,
		rootDigest, auxDigest, verified.RootVirtualBytes, readiness.NativeSmokeV1ID, readiness.NativeSmokeV1Version, 900, 600, 300)
	if err := runevidence.WriteRuntimeResolved(runDir, runtimeResolved); err != nil {
		t.Fatal(err)
	}

	journalRoot := filepath.Join(runDir, "journal")
	journal, err := supervisor.NewJournal(journalRoot, runID)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	for _, state := range []supervisor.LifecycleState{supervisor.StatePreflight, supervisor.StatePreparing, supervisor.StateBooting} {
		if err := journal.Transition(state, "integration fixture"); err != nil {
			t.Fatal(err)
		}
	}
	ready := validSnapshotOSReady()
	ready.KnownHostsSHA256 = hashFixture(knownHostsData)
	if err := journal.TransitionWithOSReady("integration fixture", ready); err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(supervisor.StateValidatingCapabilities, "integration fixture"); err != nil {
		t.Fatal(err)
	}
	passed := passingSnapshotJournal().Result.NativeReadiness
	if err := os.WriteFile(filepath.Join(runDir, "native-smoke-v1"), []byte("native smoke fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := journal.TransitionWithValidationReady("integration fixture", *passed); err != nil {
		t.Fatal(err)
	}
	for _, state := range []supervisor.LifecycleState{supervisor.StateJobRunning, supervisor.StateCollecting, supervisor.StateStopping} {
		if err := journal.Transition(state, "integration fixture"); err != nil {
			t.Fatal(err)
		}
	}
	zeroExit := 0
	trueValue := true
	jobDigest := "sha256:" + strings.Repeat("f", 64)
	jobResult := &job.JobResultDocument{
		SchemaVersion: job.JobResultSchemaVersion, RunID: runID, JobID: "job-snapshot-001", RequestID: "request-snapshot-001",
		JobSpecDigest: jobDigest, SourceSHA256: "sha256:" + strings.Repeat("e", 64),
		Profile: job.Profile{Name: "native-cli", Version: 1}, Outcome: job.OutcomePassed,
		GuestJobOutcome: job.GuestJobPassed, GuestExitCode: &zeroExit,
	}
	version, guestBuild, arch := ready.GuestOSVersion, ready.GuestOSBuild, ready.GuestArchitecture
	bootIdentity, host, port := ready.BootIdentity, ready.Host, ready.Port
	authenticated, fileIO := ready.Authenticated, ready.FileIOVerified
	identityDigest, knownHostsDigest := ready.IdentityFileSHA256, ready.KnownHostsSHA256
	profileDigest := jobDigest
	evidence := supervisor.RunResultEvidence{
		BackendManifestSHA256: stringPointer("sha256:" + backendDigest),
		ImageManifestSHA256:   stringPointer("sha256:" + imageManifestDigest), RuntimeSHA256: stringPointer("sha256:" + runtimeDigest),
		ProfileSHA256: &profileDigest,
		Guest: supervisor.RunGuestIdentity{OSVersion: &version, OSBuild: &guestBuild, Arch: &arch, BootIdentity: &bootIdentity,
			SSHHost: &host, SSHPort: &port, SSHAuthenticated: &authenticated, FileIOVerified: &fileIO,
			IdentityFileSHA256: &identityDigest, KnownHostsSHA256: &knownHostsDigest},
		PhaseDeadlinesUTC: map[string]string{"boot": time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)},
		PhaseTimeoutsMS:   map[string]int64{"boot": 60_000},
		Capabilities:      map[string]string{"native_toolchain": "available", "guest_boot": "available", "gui_session": "unknown"},
		JobResult:         jobResult, NativeReadiness: passed,
		Cleanup: supervisor.RunCleanupEvidence{
			StopResult:        &supervisor.StopResult{ProcessExited: true, GuestShutdown: true, Method: "guest-powerdown", ExitCode: 0},
			QEMUProcessExited: &trueValue, QEMUExitCode: &zeroExit, GuestShutdown: &trueValue,
			ProcessCleanupVerified: &trueValue, PortCleanupVerified: &trueValue, BaseIntegrityVerified: &trueValue,
			RunDisksRetained: true, Errors: []string{},
		},
	}
	if err := journal.FinishWithEvidence(supervisor.OutcomePassed, "integration fixture", evidence); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	qmpLog := "{\"observed_at\":\"2026-12-13T00:00:00Z\",\"kind\":\"event\",\"record\":{\"name\":\"SHUTDOWN\",\"data\":{\"guest\":true,\"reason\":\"guest-shutdown\"},\"timestamp\":{\"seconds\":1797120000,\"microseconds\":123456}}}\n"
	writeFixtureFile(t, filepath.Join(runDir, "qmp.jsonl"), []byte(qmpLog), 0o600)
	authRotation := guestprobe.AuthRotationEvidence{
		SchemaVersion: 1, RunID: runID, GuestHostKeySHA256: ready.KnownHostsSHA256,
		BootstrapPublicKeySHA256: manifest.Qualification.BootstrapIdentitySHA256,
		PerRunPublicKeySHA256:    perRunIdentityDigest, PerRunAuthorizationInstalled: true,
		PerRunAuthorizationVerified: true, BootstrapAuthorizationRemoved: true,
		BootstrapAuthorizationRejected: true, KnownHostsUnchanged: true, PrivateIdentityRemoved: true,
	}
	authRotationBytes, err := json.Marshal(authRotation)
	if err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, filepath.Join(runDir, "auth-rotation.json"), append(authRotationBytes, '\n'), 0o600)
	runQualificationDir := filepath.Join(runDir, sealEvidenceDirectory)
	if err := os.Mkdir(runQualificationDir, 0o700); err != nil {
		t.Fatal(err)
	}
	bootstrapAuditBytes, err := encodeSealEvidence(BootstrapIdentityAudit{
		SchemaVersion: bootstrapIdentityAuditSchemaVersion, RunID: runID, ParentImageID: sourceImageID,
		PreviousBootstrapIdentitySHA256: manifest.Qualification.BootstrapIdentitySHA256,
		PerRunIdentitySHA256:            perRunIdentityDigest, PerRunIdentityRemoved: true,
		NewBootstrapIdentitySHA256: newBootstrapIdentityDigest, CredentialRef: newCredentialRef,
		HostKeyEnrollment: hostKeyRef, HostKeySHA256: ready.KnownHostsSHA256,
		PublicKeyInstalled: true, NewIdentityAuthenticated: true, PreviousIdentityRejected: true, PrivateKeyOutsideImage: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, filepath.Join(runQualificationDir, "bootstrap-identity.json"), bootstrapAuditBytes, 0o600)
	baselineChangesBytes, err := encodeSealEvidence(BaselineChangesAudit{
		SchemaVersion: sealEvidenceSchemaVersion, RunID: runID,
		AccountChanges: []string{"supplier authentication disabled"}, KeyChanges: []string{"bootstrap key rotated"},
		PackageChanges: []string{}, SettingChanges: []string{"headless ssh enabled"},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, filepath.Join(runQualificationDir, "baseline-changes.json"), baselineChangesBytes, 0o600)

	result, err := Create(context.Background(), Request{
		RunRoot: runRoot, RunID: runID, ImageStoreDir: imageStore, BackendProfile: profilePath,
		NewImageID: snapshotID, Timeout: 2 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.QualificationStatus != "unverified" || result.Manifest.Status != "unverified" || result.Manifest.Lineage == nil ||
		result.Manifest.Lineage.ParentImageID != sourceImageID || result.Manifest.Lineage.RunID != runID ||
		result.Manifest.Lineage.AuthRotationSHA256 != hashFixture(append(authRotationBytes, '\n')) ||
		result.Manifest.Lineage.BackendFlushReportSHA256 != result.BackendFlushReportSHA256 || result.Manifest.Root.Format != "raw" ||
		result.Manifest.Root.RangeBackedManifestPath == nil || *result.Manifest.Root.RangeBackedManifestPath != "range-map.json" {
		t.Fatalf("snapshot result=%+v", result)
	}
	composedMap, err := rangebacked.InspectManifest(filepath.Join(result.ImageDir, "range-map.json"), rangebacked.Options{LocalDir: result.ImageDir, CacheBytes: 64 << 20})
	if err != nil || composedMap.SourceRootSHA256 != result.RootSHA256 || len(composedMap.Extents) != 3 ||
		composedMap.Extents[0].LocalPath != "snapshot-root.delta.raw" || composedMap.Extents[1].LocalPath != "disk.raw" ||
		composedMap.Extents[1].LocalRootID == "" || composedMap.Extents[2].SourceID != "remote-root" {
		t.Fatalf("range-backed snapshot map=%+v err=%v", composedMap, err)
	}
	flushReportBytes, err := os.ReadFile(filepath.Join(result.ImageDir, sealEvidenceDirectory, "backend-flush-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var flushReport BackendFlushReport
	if err := json.Unmarshal(flushReportBytes, &flushReport); err != nil {
		t.Fatal(err)
	}
	if digestBytes(flushReportBytes) != result.BackendFlushReportSHA256 || flushReport.QMPLogSHA256 != hashFixture([]byte(qmpLog)) ||
		flushReport.RootSHA256 != result.RootSHA256 || flushReport.AuxSHA256 != result.AuxSHA256 ||
		!flushReport.RootFlushConfirmed || !flushReport.AuxFlushConfirmed {
		t.Fatalf("published backend flush report=%+v digest=%s", flushReport, digestBytes(flushReportBytes))
	}
	if err := imagemanifest.CheckUsable(result.Manifest, backend.ID); err == nil {
		t.Fatal("unverified snapshot was accepted as a runnable baseline")
	}
	if _, err := imagemanifest.VerifyFiles(context.Background(), result.ImageDir, result.Manifest); err != nil {
		t.Fatalf("published snapshot verification: %v", err)
	}
	if _, err := os.Stat(filepath.Join(imageStore, snapshotID, "manifest.json")); err != nil {
		t.Fatal(err)
	}
	wrongQMPLog := strings.Replace(qmpLog, `"seconds":1797120000`, `"seconds":1797120001`, 1)
	writeFixtureFile(t, filepath.Join(runDir, "qmp.jsonl"), []byte(wrongQMPLog), 0o600)
	_, err = Seal(context.Background(), SealRequest{
		RunRoot: runRoot, RunID: runID, ImageStoreDir: imageStore, BackendProfile: profilePath,
		CandidateImageID: snapshotID, NewImageID: "sealed-wrong-qmp-001", SecretRoot: secretRoot,
		SecretIndex: secretIndexPath, Timeout: 2 * time.Minute,
	})
	if err == nil || !strings.Contains(err.Error(), "backend-flush report") {
		t.Fatalf("seal accepted a QMP log with a different shutdown timestamp: %v", err)
	}
	if _, err := os.Stat(filepath.Join(imageStore, "sealed-wrong-qmp-001")); !os.IsNotExist(err) {
		t.Fatalf("failed seal left a destination behind: %v", err)
	}
	writeFixtureFile(t, filepath.Join(runDir, "qmp.jsonl"), []byte(qmpLog), 0o600)
	sealed, err := Seal(context.Background(), SealRequest{
		RunRoot: runRoot, RunID: runID, ImageStoreDir: imageStore, BackendProfile: profilePath,
		CandidateImageID: snapshotID, NewImageID: "sealed-image-001", SecretRoot: secretRoot,
		SecretIndex: secretIndexPath, Timeout: 2 * time.Minute,
	})
	if err != nil {
		t.Fatalf("seal synthetic evidence snapshot: %v", err)
	}
	if sealed.Manifest.Status != "qualified" || sealed.Manifest.Lineage != nil || sealed.Manifest.Qualification == nil ||
		sealed.Manifest.Qualification.BackendFlushReportSHA256 != result.BackendFlushReportSHA256 ||
		sealed.Manifest.Qualification.SupplierAuthenticationAuditSHA256 != digestBytes(supplierAudit) ||
		sealed.Manifest.Qualification.BootstrapIdentitySHA256 != newBootstrapIdentityDigest ||
		sealed.Manifest.Bootstrap.CredentialRef == nil || *sealed.Manifest.Bootstrap.CredentialRef != newCredentialRef {
		t.Fatalf("sealed result=%+v", sealed)
	}
	if err := imagemanifest.CheckUsable(sealed.Manifest, backend.ID); err != nil {
		t.Fatalf("qualified synthetic seal is not runnable: %v", err)
	}
	if _, err := imagemanifest.VerifyFiles(context.Background(), sealed.ImageDir, sealed.Manifest); err != nil {
		t.Fatalf("published sealed tuple verification: %v", err)
	}
	for _, relativePath := range []string{sealed.Manifest.Root.Path, sealed.Manifest.Aux.Path, "range-map.json", "snapshot-root.delta.raw"} {
		candidatePath := filepath.Join(imageStore, snapshotID, filepath.FromSlash(relativePath))
		sealedPath := filepath.Join(sealed.ImageDir, filepath.FromSlash(relativePath))
		candidateInfo, candidateErr := os.Stat(candidatePath)
		sealedInfo, sealedErr := os.Stat(sealedPath)
		if candidateErr != nil || sealedErr != nil || !os.SameFile(candidateInfo, sealedInfo) {
			t.Fatalf("sealed disk %q did not reuse the verified candidate inode: candidate=%v sealed=%v", relativePath, candidateErr, sealedErr)
		}
	}
	guestValidationPath := filepath.Join(sealed.ImageDir, sealEvidenceDirectory, "guest-validation.json")
	guestValidationBytes, err := os.ReadFile(guestValidationPath)
	if err != nil || digestBytes(guestValidationBytes) != sealed.GuestValidationSHA256 {
		t.Fatalf("published guest-validation evidence digest=%s err=%v", digestBytes(guestValidationBytes), err)
	}
	if _, err := imagemanifest.LoadPrivate(imageStore, snapshotID); err != nil {
		t.Fatalf("original unverified candidate changed during sealing: %v", err)
	}
}

func validSnapshotOSReady() supervisor.OSReadyEvidence {
	return supervisor.OSReadyEvidence{
		Authenticated: true, Host: "127.0.0.1", Port: 2222, GuestOSVersion: "14.6.1", GuestOSBuild: "23G93",
		GuestArchitecture: "arm64", BootIdentity: "boot-identity-fixture", FileIOVerified: true,
		IdentityFileSHA256: strings.Repeat("1", 64), KnownHostsSHA256: strings.Repeat("2", 64),
	}
}

func fixtureQualification(manifest *imagemanifest.Manifest, backendID string) {
	const digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	manifest.Qualification = &imagemanifest.Qualification{
		Kind: "baseline-seal-v1", ParentImageID: "fixture-parent-image", ParentManifestSHA256: digest,
		RunID: "fixture-seal-run-001", RunResultSHA256: digest, BackendID: backendID,
		BackendProfileSHA256: digest, BackendFlushReportSHA256: digest, GuestValidationSHA256: digest,
		SupplierAuthenticationAuditSHA256: digest, BootstrapIdentitySHA256: digest,
		RootSHA256: *manifest.Root.SHA256, AuxSHA256: *manifest.Aux.SHA256,
		GuestOSVersion: manifest.Guest.Version, GuestOSBuild: *manifest.Guest.Build,
		GuestArchitecture: manifest.Guest.Arch, SupplierAuthenticationRemoved: true,
		BootstrapIdentityRotated: true, RootAuxFlushConfirmed: true, GuestInitiatedShutdown: true, QEMUExitCode: 0,
	}
}

func writeFixtureFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func qemuImgCommand(t *testing.T, backend runconfig.Backend, cwd string, args ...string) {
	t.Helper()
	command := exec.Command(backend.QEMUImg, args...)
	command.Dir = cwd
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + cwd, "TMPDIR=" + cwd, "LC_ALL=C", "LD_LIBRARY_PATH=" + backend.QEMURuntimeLibDir}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("qemu-img %v failed: %v: %s", args, err, output)
	}
}

func hashFixture(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func hashFileBytes(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return hashFixture(data)
}
