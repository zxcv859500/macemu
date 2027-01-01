package guestprobe

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthRotationEvidenceStrictlyBindsSuccessfulRotation(t *testing.T) {
	evidence := validAuthRotationEvidence()
	data, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseAuthRotationEvidence(data, evidence.RunID)
	if err != nil || parsed != evidence {
		t.Fatalf("ParseAuthRotationEvidence()=(%+v,%v), want %+v", parsed, err, evidence)
	}
	if _, err := ParseAuthRotationEvidence(data, "another-run"); err == nil {
		t.Fatal("auth rotation evidence accepted another run ID")
	}
	for name, mutate := range map[string]func(*AuthRotationEvidence){
		"missing revoked key":      func(e *AuthRotationEvidence) { e.BootstrapAuthorizationRemoved = false },
		"bootstrap still accepted": func(e *AuthRotationEvidence) { e.BootstrapAuthorizationRejected = false },
		"same identities":          func(e *AuthRotationEvidence) { e.PerRunPublicKeySHA256 = e.BootstrapPublicKeySHA256 },
		"invalid host key digest":  func(e *AuthRotationEvidence) { e.GuestHostKeySHA256 = "not-a-digest" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := evidence
			mutate(&invalid)
			if err := invalid.Validate(); err == nil {
				t.Fatal("invalid evidence passed validation")
			}
		})
	}
	unknown := bytes.Replace(data, []byte(`"schema_version":1`), []byte(`"schema_version":1,"unexpected":true`), 1)
	if _, err := ParseAuthRotationEvidence(unknown, evidence.RunID); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown field error=%v", err)
	}
	duplicate := bytes.Replace(data, []byte(`"schema_version":1`), []byte(`"schema_version":1,"schema_version":1`), 1)
	if _, err := ParseAuthRotationEvidence(duplicate, evidence.RunID); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate key error=%v", err)
	}
}

func TestAuthRotationPrivateDiagnosticIsBoundedAndNotPublic(t *testing.T) {
	probeErr := &ProbeError{Code: "GUEST_AUTH_ROTATION_FAILED"}
	appendAuthRotationPrivateDiagnostic(probeErr, "auth_rotation_stage=install_per_run_authorization; ssh_stderr=private detail")
	if got := probeErr.PrivateDiagnostic(); !strings.Contains(got, "auth_rotation_stage=install_per_run_authorization") || !strings.Contains(got, "ssh_stderr=private detail") {
		t.Fatalf("private diagnostic=%q; want rotation stage and bounded SSH detail", got)
	}
	if strings.Contains(probeErr.Error(), "private detail") {
		t.Fatalf("public error exposed private diagnostic: %q", probeErr.Error())
	}

	appendAuthRotationPrivateDiagnostic(probeErr, strings.Repeat("x", maximumAuthRotationPrivateDiagnosticBytes+256))
	if got := probeErr.PrivateDiagnostic(); len(got) > maximumAuthRotationPrivateDiagnosticBytes {
		t.Fatalf("private diagnostic has %d bytes; limit=%d", len(got), maximumAuthRotationPrivateDiagnosticBytes)
	}
}

func TestWrappedAuthRotationSSHErrorPreservesPrivateDiagnostic(t *testing.T) {
	inner := &ProbeError{
		Code:              "GUEST_AUTH_ROTATION_FAILED",
		Err:               errors.New("SSH command failed"),
		privateDiagnostic: "ssh_process_error=exit status 73",
	}
	wrapped := wrapAuthRotationSSHError("could not install the per-run public key with the bootstrap identity", inner)

	probeErr, ok := wrapped.(*ProbeError)
	if !ok {
		t.Fatalf("wrapped error type=%T; want *ProbeError", wrapped)
	}
	if got := probeErr.PrivateDiagnostic(); !strings.Contains(got, "ssh_process_error=exit status 73") {
		t.Fatalf("private diagnostic=%q; want wrapped SSH process detail", got)
	}
	if strings.Contains(probeErr.Error(), "exit status 73") {
		t.Fatalf("public error exposed private SSH detail: %q", probeErr.Error())
	}
}

func TestAuthRotationOutputOverflowDiagnosticNamesOnlyStreamAndBound(t *testing.T) {
	diagnostic := authRotationOutputOverflowPrivateDiagnostic(true, maximumAuthRotationCommandOutputBytes, false, 512)
	for _, want := range []string{
		"ssh_stdout_overflow=true", "ssh_stdout_captured_bytes=65536",
		"ssh_stderr_overflow=false", "ssh_stderr_captured_bytes=512",
	} {
		if !strings.Contains(diagnostic, want) {
			t.Fatalf("diagnostic=%q; want %q", diagnostic, want)
		}
	}
}

func TestAuthRotationEvidencePersistenceIsPrivateAndCreateOnly(t *testing.T) {
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(runDir, "auth-rotation.json")
	evidence := validAuthRotationEvidence()
	if err := writeAuthRotationEvidence(path, evidence, false); err != nil {
		t.Fatalf("write initial audit: %v", err)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("audit file info=%v, err=%v; want private regular mode 0600", info, err)
	}
	if err := writeAuthRotationEvidence(path, evidence, false); err == nil {
		t.Fatal("create-only audit write replaced an existing file")
	}
	evidence.PrivateIdentityRemoved = true
	if err := writeAuthRotationEvidence(path, evidence, true); err != nil {
		t.Fatalf("update cleanup audit: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseAuthRotationEvidence(data, evidence.RunID)
	if err != nil || !parsed.PrivateIdentityRemoved {
		t.Fatalf("cleanup evidence=(%+v,%v)", parsed, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(runDir, "outside"), path); err != nil {
		t.Fatal(err)
	}
	if err := writeAuthRotationEvidence(path, evidence, true); err == nil {
		t.Fatal("cleanup update followed an evidence symlink")
	}

	privateDirectory := filepath.Join(runDir, ".guest-auth-test")
	if err := os.Mkdir(privateDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	privateIdentity := filepath.Join(privateDirectory, "id_ed25519")
	if err := os.WriteFile(privateIdentity, []byte("private fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanupAuditPath := filepath.Join(runDir, "auth-rotation-cleanup.json")
	if err := writeAuthRotationEvidence(cleanupAuditPath, validAuthRotationEvidence(), false); err != nil {
		t.Fatal(err)
	}
	rotation := &PerRunAuthRotation{
		evidence: validAuthRotationEvidence(), evidencePath: cleanupAuditPath,
		privateDirectory: privateDirectory, runDirectory: runDir,
	}
	if err := rotation.Cleanup(); err != nil {
		t.Fatalf("PerRunAuthRotation.Cleanup(): %v", err)
	}
	if _, err := os.Lstat(privateDirectory); !os.IsNotExist(err) {
		t.Fatalf("private identity directory remains after cleanup: %v", err)
	}
	cleanupData, err := os.ReadFile(cleanupAuditPath)
	if err != nil {
		t.Fatal(err)
	}
	cleanupEvidence, err := ParseAuthRotationEvidence(cleanupData, evidence.RunID)
	if err != nil || !cleanupEvidence.PrivateIdentityRemoved {
		t.Fatalf("cleanup evidence=(%+v,%v)", cleanupEvidence, err)
	}
}

func validAuthRotationEvidence() AuthRotationEvidence {
	return AuthRotationEvidence{
		SchemaVersion: 1, RunID: "rotation-run-001",
		GuestHostKeySHA256: strings.Repeat("1", 64), BootstrapPublicKeySHA256: strings.Repeat("2", 64),
		PerRunPublicKeySHA256: strings.Repeat("3", 64), PerRunAuthorizationInstalled: true,
		PerRunAuthorizationVerified: true, BootstrapAuthorizationRemoved: true,
		BootstrapAuthorizationRejected: true, KnownHostsUnchanged: true,
	}
}
