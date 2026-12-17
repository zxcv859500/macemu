package guestprobe

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

func TestMacOSAccountBootstrapArchiveContainsOnlyPinnedScriptsAndPublicKey(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	accountScript, ramDiskScript, err := validateAppleStreamerResources(
		root, "scripts/bootstrap-macos-account.sh", macOSAccountScriptSHA256,
		"scripts/bootstrap-macos-toolchain-ramdisk.sh", macOSRAMDiskScriptSHA256,
	)
	if err != nil {
		t.Fatalf("validate bootstrap scripts: %v", err)
	}
	publicKey := []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixture MacEmu\n")
	var archive bytes.Buffer
	if err := writeMacOSAccountBootstrapArchive(&archive, accountScript, ramDiskScript, publicKey); err != nil {
		t.Fatalf("write bootstrap archive: %v", err)
	}
	gzipReader, err := gzip.NewReader(&archive)
	if err != nil {
		t.Fatal(err)
	}
	tarReader := tar.NewReader(gzipReader)
	want := map[string]bool{
		"bootstrap-macos-account.sh":           false,
		"bootstrap-macos-toolchain-ramdisk.sh": false,
		"macemu-bootstrap.pub":                 false,
	}
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := want[header.Name]; !ok || want[header.Name] {
			t.Fatalf("unexpected bootstrap archive member %q", header.Name)
		}
		want[header.Name] = true
		if header.Typeflag != tar.TypeReg {
			t.Fatalf("bootstrap archive member %q has type %d", header.Name, header.Typeflag)
		}
		contents, err := io.ReadAll(tarReader)
		if err != nil {
			t.Fatal(err)
		}
		if header.Name == "macemu-bootstrap.pub" && string(contents) != string(publicKey) {
			t.Fatalf("archived public key=%q, want %q", contents, publicKey)
		}
		if header.Name != "macemu-bootstrap.pub" && header.Mode != 0o700 {
			t.Fatalf("script %q mode=%#o, want 0700", header.Name, header.Mode)
		}
	}
	if err := gzipReader.Close(); err != nil {
		t.Fatal(err)
	}
	for name, found := range want {
		if !found {
			t.Errorf("bootstrap archive is missing %q", name)
		}
	}
}

func TestParseMacOSAccountBootstrapOutputRequiresAllGuestState(t *testing.T) {
	output := strings.Join([]string{
		"volume=/Volumes/MacEmuBuild",
		"size_bytes=2147483648",
		"owner=macemu",
		"account=macemu",
		"uid=505",
		"created=yes",
		"account_kind=admin",
		"Remote Login: On",
		macOSAccountBootstrapToken,
		"",
	}, "\n")
	result, err := parseMacOSAccountBootstrapOutput(output)
	if err != nil {
		t.Fatalf("parse valid account bootstrap result: %v", err)
	}
	if result.Username != "macemu" || result.UID != 505 || !result.Created || result.AccountKind != "admin" ||
		!result.RemoteLogin || result.RAMVolume != appleToolchainRAMVolume || result.RAMVolumeSize != 2147483648 {
		t.Fatalf("account bootstrap result=%+v", result)
	}
	if _, err := parseMacOSAccountBootstrapOutput(strings.Replace(output, "Remote Login: On", "Remote Login: Off", 1)); err == nil {
		t.Fatal("account bootstrap accepted Remote Login Off")
	}
}

func TestMacOSAccountBootstrapRemoteCommandCleansPrivateWorkspace(t *testing.T) {
	command := macOSAccountBootstrapRemoteCommand("/private/tmp/macemu-account-0123")
	for _, expected := range []string{
		"/bin/mkdir -m 0700",
		"trap '/bin/rm -rf",
		"/usr/bin/tar -xzf - -C",
		"/bin/bash",
		"macemu-bootstrap.pub",
		"MACEMU_FIRST_BOOT_ACCOUNT_V1_OK",
	} {
		if !strings.Contains(command, expected) {
			t.Errorf("bootstrap command %q does not contain %q", command, expected)
		}
	}
}
