package guestprobe

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// TestRotateToPerRunAndBaselineCredentialsRealSSH is an opt-in check against a
// disposable SSH guest. It requires a bootstrap key already authorized in that
// guest and a known_hosts file containing the HostKeyAlias entry.
func TestRotateToPerRunAndBaselineCredentialsRealSSH(t *testing.T) {
	portText := os.Getenv("MACEMU_T23_SSH_PORT")
	bootstrapIdentity := os.Getenv("MACEMU_T23_BOOTSTRAP_IDENTITY")
	knownHosts := os.Getenv("MACEMU_T23_KNOWN_HOSTS")
	hostKeyAlias := os.Getenv("MACEMU_T23_HOST_KEY_ALIAS")
	if portText == "" || bootstrapIdentity == "" || knownHosts == "" || hostKeyAlias == "" {
		t.Skip("set MACEMU_T23_SSH_PORT, MACEMU_T23_BOOTSTRAP_IDENTITY, MACEMU_T23_KNOWN_HOSTS, and MACEMU_T23_HOST_KEY_ALIAS for disposable guest integration")
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("invalid MACEMU_T23_SSH_PORT: %v", err)
	}
	username := os.Getenv("MACEMU_T23_USERNAME")
	if username == "" {
		username = "root"
	}
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	credentials := Credentials{
		Username: username, IdentityFile: bootstrapIdentity, KnownHostsFile: knownHosts, HostKeyAlias: hostKeyAlias,
	}
	knownHostsBefore, err := secureFileSHA256(knownHosts)
	if err != nil {
		t.Fatal(err)
	}
	rotation, err := RotateToPerRunCredentials(context.Background(), AuthRotationRequest{
		RunID: "auth-rotation-integration", Port: port, Bootstrap: credentials, RunDir: runDir, Timeout: time.Minute,
	})
	if err != nil {
		t.Fatalf("RotateToPerRunCredentials: %v", err)
	}
	t.Cleanup(func() {
		if err := rotation.Cleanup(); err != nil {
			t.Errorf("cleanup per-run identity: %v", err)
		}
	})
	if rotation.BootstrapPublicKeySHA256 == "" || rotation.PerRunPublicKeySHA256 == "" || rotation.BootstrapPublicKeySHA256 == rotation.PerRunPublicKeySHA256 {
		t.Fatal("rotation did not create distinct bootstrap and per-run public keys")
	}
	if rotation.KnownHostsSHA256 != knownHostsBefore {
		t.Fatal("rotation changed the enrolled guest host key")
	}
	if !filepath.IsAbs(rotation.Credentials.IdentityFile) || filepath.Dir(rotation.Credentials.IdentityFile) == runDir {
		t.Fatalf("per-run identity is not in a dedicated private run subdirectory: %q", rotation.Credentials.IdentityFile)
	}
	if _, err := secureFileSHA256(rotation.Credentials.IdentityFile); err != nil {
		t.Fatalf("per-run identity permissions: %v", err)
	}
	auditPath := filepath.Join(runDir, "auth-rotation.json")
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read auth rotation audit: %v", err)
	}
	if _, err := ParseAuthRotationEvidence(auditBytes, "auth-rotation-integration"); err != nil {
		t.Fatalf("parse auth rotation audit: %v", err)
	}
	newBaselineDir := t.TempDir()
	newBaselineIdentity := filepath.Join(newBaselineDir, "id_ed25519")
	keygen := exec.Command(DefaultSSHKeygenProgram, "-q", "-t", "ed25519", "-N", "", "-C", "macemu-next-baseline", "-f", newBaselineIdentity)
	keygen.Dir = newBaselineDir
	keygen.Env = []string{"HOME=" + newBaselineDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	if output, err := keygen.CombinedOutput(); err != nil {
		t.Fatalf("generate replacement baseline identity: %v: %s", err, output)
	}
	newBaseline := Credentials{
		Username: credentials.Username, IdentityFile: newBaselineIdentity,
		KnownHostsFile: credentials.KnownHostsFile, HostKeyAlias: credentials.HostKeyAlias,
	}
	baselineEvidence, err := RotateRunCloneToBaselineCredentials(context.Background(), BaselineAuthRotationRequest{
		RunID: "auth-rotation-integration", Port: port,
		PreviousBootstrap: credentials, PerRun: rotation.Credentials, NewBaseline: newBaseline,
		RunDir: runDir, Timeout: time.Minute,
	})
	if err != nil {
		t.Fatalf("RotateRunCloneToBaselineCredentials: %v", err)
	}
	if err := baselineEvidence.Validate(); err != nil {
		t.Fatalf("validate replacement baseline evidence: %v", err)
	}
	if baselineEvidence.PerRunPublicKeySHA256 != rotation.PerRunPublicKeySHA256 ||
		baselineEvidence.PreviousBootstrapPublicKeySHA256 != rotation.BootstrapPublicKeySHA256 ||
		baselineEvidence.GuestHostKeySHA256 != knownHostsBefore {
		t.Fatalf("baseline evidence does not bind the initial run rotation: %+v", baselineEvidence)
	}
}
