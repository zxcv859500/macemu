package guestprobe

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMacOSAccountBootstrapArchiveContainsOnlyPinnedScriptsAndPublicKey(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	accountScript, buildVolumeScript, err := validateAppleStreamerResources(
		root, "scripts/bootstrap-macos-account.sh", macOSAccountScriptSHA256,
		"scripts/bootstrap-macos-toolchain-ramdisk.sh", macOSBuildVolumeScriptSHA256,
	)
	if err != nil {
		t.Fatalf("validate bootstrap scripts: %v", err)
	}
	buildVolumeScriptBytes, err := os.ReadFile(buildVolumeScript)
	if err != nil {
		t.Fatalf("read pinned build-volume bootstrap script: %v", err)
	}
	for _, required := range []string{
		"/Library/LaunchDaemons/com.macemu.toolchain-ramdisk.plist",
		"-size 2g -fs APFS -volname MacEmuBuild -type SPARSE",
		"guest-root-apfs-sparse-image",
		"ram://4194304",
		".macemu-build-volume-v1",
		"if [[ \"$current_storage\" == 'sparse' && \"$mode\" == 'ram' ]]; then",
		"The mounted marker and hdiutil path proved this is MacEmu's own",
		"the selected APFS build volume did not mount at the pinned path",
		"<key>RunAtLoad</key>",
		"<string>$installed_script</string>",
		"<key>SuccessfulExit</key>",
		"/bin/launchctl bootstrap system",
	} {
		if !strings.Contains(string(buildVolumeScriptBytes), required) {
			t.Fatalf("build-volume bootstrap script is missing persistence contract %q", required)
		}
	}
	publicKey := []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixture MacEmu\n")
	var archive bytes.Buffer
	if err := writeMacOSAccountBootstrapArchive(&archive, accountScript, buildVolumeScript, publicKey); err != nil {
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
		"max_bytes=2147483648",
		"storage=guest-root-apfs-sparse-image",
		"owner=macemu",
		"account=macemu",
		"uid=505",
		"created=yes",
		"account_kind=admin",
		"Remote Login: Off",
		"SSH service: pending host verification",
		macOSAccountBootstrapToken,
		"",
	}, "\n")
	result, err := parseMacOSAccountBootstrapOutput(output)
	if err != nil {
		t.Fatalf("parse valid account bootstrap result: %v", err)
	}
	if result.Username != "macemu" || result.UID != 505 || !result.Created || result.AccountKind != "admin" ||
		result.RemoteLogin || result.SSHServiceReady || result.BuildVolume != appleToolchainBuildVolume ||
		result.BuildVolumeMaxBytes != 2147483648 || result.BuildVolumeStorage != "guest-root-apfs-sparse-image" {
		t.Fatalf("account bootstrap result=%+v", result)
	}
	onResult, err := parseMacOSAccountBootstrapOutput(strings.Replace(output, "Remote Login: Off", "Remote Login: On", 1))
	if err != nil || !onResult.RemoteLogin {
		t.Fatalf("account bootstrap failed to preserve Remote Login On: result=%+v err=%v", onResult, err)
	}
	if _, err := parseMacOSAccountBootstrapOutput(strings.Replace(output, "SSH service: pending host verification", "SSH service: Off", 1)); err == nil {
		t.Fatal("account bootstrap accepted output without deferred SSH verification")
	}
	ramOutput := strings.Replace(output, "storage=guest-root-apfs-sparse-image", "storage=guest-ram-apfs", 1)
	ramResult, err := parseMacOSAccountBootstrapOutput(ramOutput)
	if err != nil || ramResult.BuildVolumeStorage != "guest-ram-apfs" {
		t.Fatalf("account bootstrap rejected the verified RAM-backed build volume: result=%+v err=%v", ramResult, err)
	}
	if _, err := parseMacOSAccountBootstrapOutput(strings.Replace(output, "storage=guest-root-apfs-sparse-image", "storage=guest-ramdisk", 1)); err == nil {
		t.Fatal("account bootstrap accepted an unknown build-volume storage type")
	}
	if _, err := parseMacOSAccountBootstrapOutput(strings.Replace(output, "max_bytes=2147483648", "max_bytes=4294967296", 1)); err == nil {
		t.Fatal("account bootstrap accepted a build volume above its 2 GiB bound")
	}
}

func TestVerifyManagedMacOSAccountSSHRequiresExpectedUID(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	sshProgram := filepath.Join(t.TempDir(), "ssh-check")
	script := "#!/bin/sh\ncase \"$*\" in *'macemu@127.0.0.1 /usr/bin/id -u'*) printf '501\\n';; *) exit 24;; esac\n"
	if err := os.WriteFile(sshProgram, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	request := Request{
		SSHProgram: sshProgram, Port: 2222, RunDir: root, Timeout: time.Second,
		Credentials: Credentials{
			Username: "root", IdentityFile: filepath.Join(root, "unused-identity"),
			KnownHostsFile: filepath.Join(root, "unused-known-hosts"), HostKeyAlias: HostKeyAlias("hostkey://test/account-bootstrap"),
		},
	}
	if err := verifyManagedMacOSAccountSSH(context.Background(), request, 501); err != nil {
		t.Fatalf("verify managed SSH account: %v", err)
	}
	if err := verifyManagedMacOSAccountSSH(context.Background(), request, 502); err == nil {
		t.Fatal("managed SSH verification accepted a different UID")
	}
}

func TestMacOSAccountBootstrapRemoteCommandCleansPrivateWorkspace(t *testing.T) {
	command := macOSAccountBootstrapRemoteCommand("/Library/MacEmu/macemu-account-0123", MacOSBuildVolumeModeRAM)
	for _, expected := range []string{
		"/bin/mkdir -m 0700",
		"trap '/bin/rm -rf",
		"/usr/bin/tar -xzf - -C",
		"/bin/bash",
		"macemu-bootstrap.pub",
		"admin 'ram'",
		"MACEMU_FIRST_BOOT_ACCOUNT_V1_OK",
	} {
		if !strings.Contains(command, expected) {
			t.Errorf("bootstrap command %q does not contain %q", command, expected)
		}
	}
	if strings.Contains(command, "/private/tmp") {
		t.Fatalf("bootstrap workspace depends on /private/tmp, which is absent during early guest boot: %q", command)
	}
}

func TestNormalizeMacOSBuildVolumeMode(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{input: "", want: MacOSBuildVolumeModeSparse},
		{input: MacOSBuildVolumeModeRAM, want: MacOSBuildVolumeModeRAM},
		{input: MacOSBuildVolumeModeSparse, want: MacOSBuildVolumeModeSparse},
	} {
		got, err := normalizeMacOSBuildVolumeMode(test.input)
		if err != nil || got != test.want {
			t.Errorf("normalizeMacOSBuildVolumeMode(%q)=(%q,%v), want %q", test.input, got, err, test.want)
		}
	}
	if _, err := normalizeMacOSBuildVolumeMode("tmpfs"); err == nil {
		t.Fatal("accepted unsupported build-volume mode")
	}
}

func TestMacOSAccountBootstrapDefersSSHVerificationToPinnedHostConnection(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(filepath.Join(root, "scripts", "bootstrap-macos-account.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"/usr/sbin/systemsetup -getremotelogin 2>&1 || true",
		"SSH service: pending host verification",
	} {
		if !strings.Contains(string(script), expected) {
			t.Errorf("account bootstrap script does not verify the SSH service with %q", expected)
		}
	}
	if strings.Contains(string(script), "/usr/bin/nc -n -w 1 127.0.0.1 22") {
		t.Fatal("account bootstrap probes guest loopback instead of the pinned host-side SSH connection")
	}
	if strings.Contains(string(script), "systemsetup -setremotelogin") || strings.Contains(string(script), "Remote Login did not report On") {
		t.Fatal("account bootstrap still depends on changing the protected SystemConfiguration preference")
	}
}

func TestMacOSAccountBootstrapReportsSSHExitInsteadOfSelfCancellation(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is unavailable")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	runDir := t.TempDir()
	identity := filepath.Join(runDir, "identity")
	keyCommand := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", identity)
	if output, err := keyCommand.CombinedOutput(); err != nil {
		t.Fatalf("generate temporary test identity: %v (%s)", err, output)
	}
	knownHosts := filepath.Join(runDir, "known_hosts")
	if err := os.WriteFile(knownHosts, []byte(HostKeyAlias("hostkey://test/account-bootstrap")+" ssh-ed25519 c3ludGhldGlj\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sshProgram := filepath.Join(runDir, "ssh-fails")
	if err := os.WriteFile(sshProgram, []byte("#!/bin/sh\n/bin/cat >/dev/null\nprintf '%s\\n' 'ssh client detail that must stay private' >&2\nprintf '%s\\n' 'macemu toolchain build volume: could not create the bounded APFS sparse image' >&2\nexit 23\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	_, err = BootstrapMacOSAccount(context.Background(), MacOSAccountBootstrapRequest{
		SSHProgram: sshProgram, ResourceRoot: root, Port: 2222, RunDir: runDir,
		Credentials: Credentials{
			Username: "root", IdentityFile: identity, KnownHostsFile: knownHosts,
			HostKeyAlias: HostKeyAlias("hostkey://test/account-bootstrap"),
		},
		ExpectedOSVersion: "14.6.1", ExpectedOSBuild: "23G93", ExpectedArchitecture: "arm64",
		Timeout: 5 * time.Second,
	})
	var probeErr *ProbeError
	if !errors.As(err, &probeErr) || probeErr.Code != "MACOS_ACCOUNT_BOOTSTRAP_FAILED" {
		t.Fatalf("bootstrap error=%v, want MACOS_ACCOUNT_BOOTSTRAP_FAILED", err)
	}
	if !strings.Contains(err.Error(), "SSH command exited with status 23") || strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("bootstrap error=%v, want the child exit status without self-cancellation", err)
	}
	if !strings.Contains(err.Error(), "macemu toolchain build volume: could not create the bounded APFS sparse image") {
		t.Fatalf("bootstrap error=%v, want the pinned guest script failure", err)
	}
	if strings.Contains(err.Error(), "ssh client detail that must stay private") {
		t.Fatalf("bootstrap error exposed unfiltered SSH stderr: %v", err)
	}
}

func TestMacOSAccountBootstrapRetriesAfterPinnedSSHRecovers(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is unavailable")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	runDir := t.TempDir()
	identity := filepath.Join(runDir, "identity")
	keyCommand := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", identity)
	if output, err := keyCommand.CombinedOutput(); err != nil {
		t.Fatalf("generate temporary test identity: %v (%s)", err, output)
	}
	knownHosts := filepath.Join(runDir, "known_hosts")
	if err := os.WriteFile(knownHosts, []byte(HostKeyAlias("hostkey://test/account-bootstrap-retry")+" ssh-ed25519 c3ludGhldGlj\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sshProgram := filepath.Join(runDir, "ssh-recovers")
	state := filepath.Join(runDir, "bootstrap-attempts")
	sshScript := "#!/bin/sh\nset -eu\n" +
		"remote=''\nfor arg in \"$@\"; do remote=\"$arg\"; done\n" +
		"if [ \"$remote\" = '/usr/bin/id -u' ]; then\n" +
		"  case \"$*\" in\n" +
		"    *root@127.0.0.1*) printf '0\\n' ;;\n" +
		"    *macemu@127.0.0.1*) printf '501\\n' ;;\n" +
		"    *) exit 90 ;;\n" +
		"  esac\n  exit 0\nfi\n" +
		"/bin/cat >/dev/null\n" +
		"attempt=0\nif [ -f " + shellQuote(state) + " ]; then attempt=$(/bin/cat " + shellQuote(state) + "); fi\n" +
		"attempt=$((attempt + 1))\nprintf '%s\\n' \"$attempt\" > " + shellQuote(state) + "\n" +
		"if [ \"$attempt\" -eq 1 ]; then printf '%s\\n' 'Connection reset by peer' >&2; exit 255; fi\n" +
		"printf '%s\\n' 'account=macemu' 'uid=501' 'created=yes' 'account_kind=admin' 'Remote Login: On' 'SSH service: pending host verification' 'volume=/Volumes/MacEmuBuild' 'max_bytes=2147483648' 'storage=guest-ram-apfs' 'owner=macemu' 'MACEMU_FIRST_BOOT_ACCOUNT_V1_OK'\n"
	if err := os.WriteFile(sshProgram, []byte(sshScript), 0o700); err != nil {
		t.Fatal(err)
	}

	result, err := BootstrapMacOSAccount(context.Background(), MacOSAccountBootstrapRequest{
		SSHProgram: sshProgram, ResourceRoot: root, Port: 2222, RunDir: runDir,
		Credentials: Credentials{
			Username: "root", IdentityFile: identity, KnownHostsFile: knownHosts,
			HostKeyAlias: HostKeyAlias("hostkey://test/account-bootstrap-retry"),
		},
		ExpectedOSVersion: "14.6.1", ExpectedOSBuild: "23G93", ExpectedArchitecture: "arm64",
		BuildVolumeMode: MacOSBuildVolumeModeRAM, Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("bootstrap after pinned SSH recovery: %v", err)
	}
	if result.UID != 501 || !result.ManagedAccountSSHAuthenticated || !result.SSHServiceReady || result.BuildVolumeStorage != "guest-ram-apfs" {
		t.Fatalf("bootstrap result after retry=%+v", result)
	}
	if got, err := os.ReadFile(state); err != nil || string(got) != "2\n" {
		t.Fatalf("bootstrap attempts=%q err=%v, want one replay after recovery", got, err)
	}
}
