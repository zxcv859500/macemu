package imagesnapshot

import (
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/runconfig"
	"github.com/zxcv859500/macemu/internal/supervisor"
)

func TestValidateSupplierAuthenticationAuditBindsQualifiedParent(t *testing.T) {
	audit := SupplierAuthenticationAudit{
		SchemaVersion: sealEvidenceSchemaVersion, ImageID: "parent-image", RunID: "initial-qualification-001",
		GuestOSVersion: "14.6.1", GuestOSBuild: "23G93", GuestArchitecture: "arm64",
		SupplierAuthenticationSHA256: strings.Repeat("1", 64), SupplierAuthenticationRemoved: true,
		SupplierAuthenticationRejected: true,
	}
	data, err := json.Marshal(audit)
	if err != nil {
		t.Fatal(err)
	}
	build := audit.GuestOSBuild
	parent := imagemanifest.Manifest{
		ImageID: "parent-image", Guest: imagemanifest.Guest{Version: audit.GuestOSVersion, Build: &build, Arch: audit.GuestArchitecture},
		Qualification: &imagemanifest.Qualification{RunID: audit.RunID, SupplierAuthenticationAuditSHA256: digestBytes(data)},
	}
	if _, err := validateSupplierAuthenticationAudit(data, parent); err != nil {
		t.Fatalf("valid supplier audit rejected: %v", err)
	}

	wrongDigest := parent
	wrongDigest.Qualification = &imagemanifest.Qualification{RunID: audit.RunID, SupplierAuthenticationAuditSHA256: strings.Repeat("f", 64)}
	if _, err := validateSupplierAuthenticationAudit(data, wrongDigest); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("audit with wrong manifest digest accepted: %v", err)
	}
	unknown := append(append([]byte(nil), data[:len(data)-1]...), []byte(`,"unreviewed":true}`)...)
	if _, err := validateSupplierAuthenticationAudit(unknown, parent); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("audit with an unknown field accepted: %v", err)
	}
}

func TestValidateBackendFlushReportRequiresExactGuestTupleAndShutdown(t *testing.T) {
	guest := imagemanifest.Guest{OS: "macos", Version: "14.6.1", Build: stringPointer("23G93"), Arch: "arm64"}
	backend := runconfig.Backend{ID: "qemu-test", QEMUProgramSHA256: strings.Repeat("a", 64)}
	shutdown := supervisor.QMPShutdownEvidence{Event: "SHUTDOWN", Guest: true, Reason: "guest-shutdown", Timestamp: supervisor.QMPShutdownTimestamp{Seconds: 1, Microseconds: 2}}
	report := BackendFlushReport{
		SchemaVersion: sealEvidenceSchemaVersion, RunID: "seal-run-001", BackendID: backend.ID,
		QEMUSHA256: backend.QEMUProgramSHA256, QMPLogSHA256: strings.Repeat("d", 64), GuestOSVersion: guest.Version, GuestOSBuild: *guest.Build,
		GuestArchitecture: guest.Arch, RootSHA256: strings.Repeat("b", 64), AuxSHA256: strings.Repeat("c", 64),
		RootFlushConfirmed: true, AuxFlushConfirmed: true, ShutdownEvent: "SHUTDOWN", ShutdownGuest: true,
		ShutdownReason: "guest-shutdown", ShutdownTimestamp: shutdown.Timestamp, QEMUExitCode: 0,
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateBackendFlushReport(data, report.RunID, backend, guest, report.RootSHA256, report.AuxSHA256, 0, shutdown, report.QMPLogSHA256); err != nil {
		t.Fatalf("valid backend flush report rejected: %v", err)
	}
	if _, err := validateBackendFlushReport(data, report.RunID, backend, guest, report.RootSHA256, report.AuxSHA256, 0,
		shutdown, strings.Repeat("e", 64)); err == nil {
		t.Fatal("backend flush report with a different QMP log digest accepted")
	}
	wrongTimestamp := shutdown
	wrongTimestamp.Timestamp.Seconds++
	if _, err := validateBackendFlushReport(data, report.RunID, backend, guest, report.RootSHA256, report.AuxSHA256, 0,
		wrongTimestamp, report.QMPLogSHA256); err == nil {
		t.Fatal("backend flush report with a different QMP shutdown timestamp accepted")
	}
	report.ShutdownGuest = false
	data, _ = json.Marshal(report)
	if _, err := validateBackendFlushReport(data, report.RunID, backend, guest, report.RootSHA256, report.AuxSHA256, 0, shutdown, report.QMPLogSHA256); err == nil {
		t.Fatal("backend flush report without guest shutdown accepted")
	}
}

func TestValidateBootstrapIdentityAuditSeparatesBaselineAndRunKeys(t *testing.T) {
	oldKey, runKey, newKey, hostKey := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64), strings.Repeat("4", 64)
	oldCredential, hostEnrollment := "secret://bootstrap/old", "hostkey://bootstrap/known"
	parent := imagemanifest.Manifest{
		ImageID: "parent-image", Qualification: &imagemanifest.Qualification{BootstrapIdentitySHA256: oldKey},
		Bootstrap: imagemanifest.Bootstrap{CredentialRef: &oldCredential, HostKeyEnrollment: &hostEnrollment},
	}
	ready := &supervisor.OSReadyEvidence{KnownHostsSHA256: hostKey}
	auth := guestprobe.AuthRotationEvidence{
		SchemaVersion: 1, RunID: "seal-run-001", GuestHostKeySHA256: hostKey,
		BootstrapPublicKeySHA256: oldKey, PerRunPublicKeySHA256: runKey,
		PerRunAuthorizationInstalled: true, PerRunAuthorizationVerified: true,
		BootstrapAuthorizationRemoved: true, BootstrapAuthorizationRejected: true,
		KnownHostsUnchanged: true, PrivateIdentityRemoved: true,
	}
	audit := BootstrapIdentityAudit{
		SchemaVersion: bootstrapIdentityAuditSchemaVersion, RunID: auth.RunID, ParentImageID: parent.ImageID,
		PreviousBootstrapIdentitySHA256: oldKey, NewBootstrapIdentitySHA256: newKey,
		PerRunIdentitySHA256: runKey, PerRunIdentityRemoved: true,
		CredentialRef: "secret://bootstrap/new", HostKeyEnrollment: hostEnrollment, HostKeySHA256: hostKey,
		PublicKeyInstalled: true, NewIdentityAuthenticated: true, PreviousIdentityRejected: true, PrivateKeyOutsideImage: true,
	}
	data, err := json.Marshal(audit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateBootstrapIdentityAudit(data, auth.RunID, parent, auth, ready); err != nil {
		t.Fatalf("valid bootstrap-identity audit rejected: %v", err)
	}
	audit.NewBootstrapIdentitySHA256 = runKey
	data, _ = json.Marshal(audit)
	if _, err := validateBootstrapIdentityAudit(data, auth.RunID, parent, auth, ready); err == nil {
		t.Fatal("bootstrap identity audit accepted the temporary per-run identity as the next baseline identity")
	}
	audit.NewBootstrapIdentitySHA256 = newKey
	audit.PerRunIdentityRemoved = false
	data, _ = json.Marshal(audit)
	if _, err := validateBootstrapIdentityAudit(data, auth.RunID, parent, auth, ready); err == nil {
		t.Fatal("bootstrap identity audit accepted a candidate retaining its temporary per-run identity")
	}
	audit.PerRunIdentityRemoved = true
	audit.CredentialRef = oldCredential
	data, _ = json.Marshal(audit)
	if _, err := validateBootstrapIdentityAudit(data, auth.RunID, parent, auth, ready); err == nil {
		t.Fatal("bootstrap identity audit accepted the parent's old credential reference")
	}
}

func TestValidateBaselineChangesRequiresExplicitBoundedLists(t *testing.T) {
	valid := BaselineChangesAudit{
		SchemaVersion: sealEvidenceSchemaVersion, RunID: "seal-run-001",
		AccountChanges: []string{}, KeyChanges: []string{"bootstrap authorization rotated"},
		PackageChanges: []string{}, SettingChanges: []string{},
	}
	data, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateBaselineChanges(data, valid.RunID); err != nil {
		t.Fatalf("valid baseline changes rejected: %v", err)
	}
	valid.SettingChanges = nil
	data, _ = json.Marshal(valid)
	if _, err := validateBaselineChanges(data, valid.RunID); err == nil {
		t.Fatal("baseline changes with a missing category accepted")
	}
}

func TestBuildGuestValidationEvidenceBindsRunAndEvidenceDigests(t *testing.T) {
	run := passingSnapshotJournal()
	digests := []string{
		strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64),
		strings.Repeat("4", 64), strings.Repeat("5", 64), strings.Repeat("6", 64),
	}
	changes := BaselineChangesAudit{
		SchemaVersion: sealEvidenceSchemaVersion, RunID: run.RunID,
		AccountChanges: []string{}, KeyChanges: []string{}, PackageChanges: []string{}, SettingChanges: []string{},
	}
	ready := validSnapshotOSReady()
	data, err := buildGuestValidationEvidence(run.RunID, digests[0], digests[1], digests[2], digests[3], digests[4], digests[5], &ready, *run.Result, changes)
	if err != nil {
		t.Fatalf("valid guest validation rejected: %v", err)
	}
	parsed, err := parseSealEvidence[GuestValidationEvidence](data, "guest-validation")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.RunID != run.RunID || parsed.RunResultSHA256 != digests[0] || parsed.BaselineChangesSHA256 != digests[5] ||
		parsed.OSReady != ready || parsed.BaselineChanges.RunID != run.RunID {
		t.Fatalf("guest validation evidence lost its bindings: %+v", parsed)
	}
	if _, err := buildGuestValidationEvidence("another-run", digests[0], digests[1], digests[2], digests[3], digests[4], digests[5], &ready, *run.Result, changes); err == nil {
		t.Fatal("guest validation accepted a different run ID")
	}
}

func TestParseSealEvidenceRejectsDuplicateAndTrailingJSON(t *testing.T) {
	for _, raw := range []string{
		`{"schema_version":1,"run_id":"first","run_id":"second"}`,
		`{"schema_version":1,"run_id":"one"} {"schema_version":1,"run_id":"two"}`,
	} {
		if _, err := parseSealEvidence[BaselineChangesAudit]([]byte(raw), "baseline-changes"); err == nil {
			t.Fatalf("ambiguous JSON accepted: %s", raw)
		}
	}
}

func TestPublicIdentityDigestUsesCanonicalOpenSSHKeyText(t *testing.T) {
	if _, err := exec.LookPath("/usr/bin/ssh-keygen"); err != nil {
		t.Skip("OpenSSH keygen is unavailable")
	}
	identityPath := filepath.Join(t.TempDir(), "id_ed25519")
	command := exec.Command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", identityPath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("generate test identity: %v: %s", err, output)
	}
	digest, err := publicIdentityDigest(context.Background(), identityPath)
	if err != nil {
		t.Fatal(err)
	}
	derive := exec.Command("/usr/bin/ssh-keygen", "-y", "-P", "", "-f", identityPath)
	public, err := derive.Output()
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(public))
	if len(fields) < 2 || digest != digestBytes([]byte(fields[0]+" "+fields[1])) {
		t.Fatalf("public key digest %q does not match canonical OpenSSH key text", digest)
	}
}

func TestSealRequiresDistinctCandidateAndOutputImageIDs(t *testing.T) {
	_, err := Seal(context.Background(), SealRequest{
		RunRoot: "/private/runs", RunID: "seal-run-001", ImageStoreDir: "/private/images",
		BackendProfile: "/private/backend.json", CandidateImageID: "snapshot-001", NewImageID: "snapshot-001",
		SecretRoot: "/private/secrets", SecretIndex: "/private/secrets/index.json",
	})
	if err == nil || !strings.Contains(err.Error(), "distinct") {
		t.Fatalf("seal accepted an in-place promotion: %v", err)
	}
}
