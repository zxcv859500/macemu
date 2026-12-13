package guestprobe

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// TestRotateToPerRunCredentialsRealSSH is an opt-in check against a disposable
// SSH guest. It requires a bootstrap key already authorized in that guest and
// a known_hosts file containing the HostKeyAlias entry.
func TestRotateToPerRunCredentialsRealSSH(t *testing.T) {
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
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	credentials := Credentials{
		Username: "root", IdentityFile: bootstrapIdentity, KnownHostsFile: knownHosts, HostKeyAlias: hostKeyAlias,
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
}
