package guestprobe

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthRotationScriptsInstallAndRevokeOnlyBootstrapKey(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	bootstrap := "ssh-ed25519 AQIDBA== bootstrap"
	perRun := "ssh-ed25519 BQYHCA== macemu-per-run"
	other := "ssh-ed25519 CQoLDA== unrelated"
	authorized := filepath.Join(sshDir, "authorized_keys")
	baseline := "# sealed baseline mentions " + bootstrap + "\ncommand=\"/usr/bin/true\" " + bootstrap + "\n" + other + "\n"
	if err := os.WriteFile(authorized, []byte(baseline), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := runAuthRotationScript(t, home, installPerRunPublicKeyCommand(bootstrap, perRun)); err != nil {
		t.Fatalf("install per-run key: %v", err)
	}
	installed, err := os.ReadFile(authorized)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(installed), "# sealed baseline mentions "+bootstrap) || !strings.Contains(string(installed), bootstrap) || !strings.Contains(string(installed), perRun) || !strings.Contains(string(installed), other) {
		t.Fatalf("install did not preserve bootstrap and unrelated keys while adding per-run key: %q", installed)
	}
	if count := strings.Count(string(installed), perRun); count != 1 {
		t.Fatalf("per-run key installed %d times, want once", count)
	}
	if err := runAuthRotationScript(t, home, installPerRunPublicKeyCommand(bootstrap, perRun)); err != nil {
		t.Fatalf("idempotent install: %v", err)
	}

	if err := runAuthRotationScript(t, home, revokeBootstrapPublicKeyCommand(bootstrap, perRun)); err != nil {
		t.Fatalf("revoke bootstrap key: %v", err)
	}
	after, err := os.ReadFile(authorized)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(after), "# sealed baseline mentions "+bootstrap) || strings.Contains(strings.TrimPrefix(string(after), "# sealed baseline mentions "+bootstrap+"\n"), bootstrap) || !strings.Contains(string(after), perRun) || !strings.Contains(string(after), other) {
		t.Fatalf("revoke did not remove only the bootstrap key: %q", after)
	}
	if count := strings.Count(string(after), perRun); count != 1 {
		t.Fatalf("per-run key occurs %d times after revocation, want once", count)
	}
	info, err := os.Stat(authorized)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("authorized_keys mode=%#o, want 0600", info.Mode().Perm())
	}
}

func TestAuthRotationScriptsFailClosedOnMissingBootstrapAndSymlinks(t *testing.T) {
	bootstrap := "ssh-ed25519 AQIDBA== bootstrap"
	perRun := "ssh-ed25519 BQYHCA== macemu-per-run"

	t.Run("missing bootstrap key", func(t *testing.T) {
		home := t.TempDir()
		sshDir := filepath.Join(home, ".ssh")
		if err := os.Mkdir(sshDir, 0o700); err != nil {
			t.Fatal(err)
		}
		authorized := filepath.Join(sshDir, "authorized_keys")
		if err := os.WriteFile(authorized, []byte("ssh-ed25519 CQoLDA== unrelated\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := runAuthRotationScript(t, home, installPerRunPublicKeyCommand(bootstrap, perRun)); err == nil {
			t.Fatal("install accepted a baseline without the bootstrap authorization")
		}
		if err := runAuthRotationScript(t, home, revokeBootstrapPublicKeyCommand(bootstrap, perRun)); err == nil {
			t.Fatal("revoke accepted a baseline without exactly one bootstrap key")
		}
		data, err := os.ReadFile(authorized)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != "ssh-ed25519 CQoLDA== unrelated\n" {
			t.Fatalf("failed rotation changed authorized_keys: %q", data)
		}
	})

	t.Run("authorized keys symlink", func(t *testing.T) {
		home := t.TempDir()
		sshDir := filepath.Join(home, ".ssh")
		if err := os.Mkdir(sshDir, 0o700); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(home, "outside")
		if err := os.WriteFile(outside, []byte(bootstrap+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(sshDir, "authorized_keys")); err != nil {
			t.Fatal(err)
		}
		if err := runAuthRotationScript(t, home, installPerRunPublicKeyCommand(bootstrap, perRun)); err == nil {
			t.Fatal("install accepted a symlinked authorized_keys file")
		}
		data, err := os.ReadFile(outside)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != bootstrap+"\n" {
			t.Fatalf("symlink target changed: %q", data)
		}
	})
}

func TestAuthRotationHandlesMissingFinalNewlineAndIgnoresCommentedKeys(t *testing.T) {
	bootstrap := "ssh-ed25519 AQIDBA== bootstrap"
	perRun := "ssh-ed25519 BQYHCA== macemu-per-run"

	t.Run("missing final newline", func(t *testing.T) {
		home := t.TempDir()
		sshDir := filepath.Join(home, ".ssh")
		if err := os.Mkdir(sshDir, 0o700); err != nil {
			t.Fatal(err)
		}
		authorized := filepath.Join(sshDir, "authorized_keys")
		if err := os.WriteFile(authorized, []byte(bootstrap), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := runAuthRotationScript(t, home, installPerRunPublicKeyCommand(bootstrap, perRun)); err != nil {
			t.Fatalf("install per-run key: %v", err)
		}
		installed, err := os.ReadFile(authorized)
		if err != nil {
			t.Fatal(err)
		}
		want := bootstrap + "\n" + perRun + "\n"
		if string(installed) != want {
			t.Fatalf("authorized_keys=%q, want %q", installed, want)
		}
		if err := runAuthRotationScript(t, home, revokeBootstrapPublicKeyCommand(bootstrap, perRun)); err != nil {
			t.Fatalf("revoke bootstrap key: %v", err)
		}
		after, err := os.ReadFile(authorized)
		if err != nil {
			t.Fatal(err)
		}
		if string(after) != perRun+"\n" {
			t.Fatalf("authorized_keys after revoke=%q, want only per-run key", after)
		}
	})

	t.Run("comment is not an authorized key", func(t *testing.T) {
		home := t.TempDir()
		sshDir := filepath.Join(home, ".ssh")
		if err := os.Mkdir(sshDir, 0o700); err != nil {
			t.Fatal(err)
		}
		authorized := filepath.Join(sshDir, "authorized_keys")
		baseline := "# " + bootstrap + "\n"
		if err := os.WriteFile(authorized, []byte(baseline), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := runAuthRotationScript(t, home, installPerRunPublicKeyCommand(bootstrap, perRun)); err == nil {
			t.Fatal("install accepted a bootstrap key mentioned only in a comment")
		}
		data, err := os.ReadFile(authorized)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != baseline {
			t.Fatalf("failed rotation changed authorized_keys: %q", data)
		}
	})
}

func TestParsePublicKeyNormalizesAndRejectsMalformedInput(t *testing.T) {
	got, err := parsePublicKey("ssh-ed25519 AQIDBA== test comment\n")
	if err != nil {
		t.Fatal(err)
	}
	if got != "ssh-ed25519 AQIDBA==" {
		t.Fatalf("parsePublicKey=%q", got)
	}
	for _, value := range []string{"", "ssh-ed25519 not-base64", "ssh-ed25519 AQID\nssh-ed25519 BQYH", "bad type AQID"} {
		if _, err := parsePublicKey(value); err == nil {
			t.Errorf("parsePublicKey(%q) succeeded", value)
		}
	}
}

func TestPerRunAuthRotationCleanupIsIdempotentAndRunConfined(t *testing.T) {
	runDir := t.TempDir()
	privateDir := filepath.Join(runDir, ".guest-auth-123")
	if err := os.Mkdir(privateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(privateDir, "id_ed25519")
	if err := os.WriteFile(identity, []byte("private"), 0o600); err != nil {
		t.Fatal(err)
	}
	rotation := &PerRunAuthRotation{privateDirectory: privateDir, runDirectory: runDir}
	if err := rotation.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if err := rotation.Cleanup(); err != nil {
		t.Fatalf("second cleanup: %v", err)
	}
	if _, err := os.Lstat(privateDir); !os.IsNotExist(err) {
		t.Fatalf("private key directory still exists: %v", err)
	}

	outside := t.TempDir()
	unauthorized := &PerRunAuthRotation{privateDirectory: filepath.Join(outside, "key"), runDirectory: runDir}
	if err := unauthorized.Cleanup(); err == nil {
		t.Fatal("cleanup accepted a key directory outside runDir")
	}
}

func runAuthRotationScript(t *testing.T, home, script string) error {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	return cmd.Run()
}
