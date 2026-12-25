package supervisor

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/guestprobe"
)

func TestEnrollFirstBootHostKeyCreatesPrivatePinFromSerialProof(t *testing.T) {
	root := t.TempDir()
	secrets := filepath.Join(root, "secrets")
	if err := os.Mkdir(secrets, 0o700); err != nil {
		t.Fatal(err)
	}
	hostKeys := filepath.Join(secrets, "hostkeys")
	if err := os.Mkdir(hostKeys, 0o700); err != nil {
		t.Fatal(err)
	}
	serialPath := filepath.Join(root, "serial.log")
	key := testFirstBootHostKey()
	if err := os.WriteFile(serialPath, []byte("MACEMU_FIRSTBOOT_SSH_HOSTKEY ssh-ed25519 "+key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	knownHosts := filepath.Join(hostKeys, "candidate")
	alias := guestprobe.HostKeyAlias("hostkey://macemu/candidate")
	config := DaemonConfig{
		QEMU: Config{SerialPath: serialPath},
		GuestReadiness: &GuestReadinessConfig{
			KnownHostsFile: knownHosts, HostKeyAlias: alias,
			FirstBootHostKeyEnrollment: true, FirstBootHostKeyEnrollmentRoot: secrets,
		},
	}

	enrolled, err := enrollFirstBootHostKey(config)
	if err != nil || !enrolled {
		t.Fatalf("first enrollment=(%v,%v), want enrolled", enrolled, err)
	}
	info, err := os.Stat(knownHosts)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("host-key pin mode=%v error=%v, want 0600", info, err)
	}
	content, err := os.ReadFile(knownHosts)
	if err != nil || string(content) != alias+" ssh-ed25519 "+key+"\n" {
		t.Fatalf("host-key pin=%q error=%v", content, err)
	}
	if enrolled, err := enrollFirstBootHostKey(config); err != nil || !enrolled {
		t.Fatalf("idempotent enrollment=(%v,%v)", enrolled, err)
	}
}

func TestEnrollFirstBootHostKeyRefusesConflictingPinAndSerialProof(t *testing.T) {
	config, knownHosts := firstBootEnrollmentFixture(t)
	if err := os.WriteFile(knownHosts, []byte(config.GuestReadiness.HostKeyAlias+" ssh-ed25519 "+base64.StdEncoding.EncodeToString([]byte("different"))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if enrolled, err := enrollFirstBootHostKey(config); err == nil || enrolled || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("conflicting pin result=(%v,%v), want fail closed", enrolled, err)
	}
}

func TestEnrollFirstBootHostKeyFillsOnlyAnEmptyPrivatePin(t *testing.T) {
	config, knownHosts := firstBootEnrollmentFixture(t)
	if err := os.WriteFile(knownHosts, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if enrolled, err := enrollFirstBootHostKey(config); err != nil || !enrolled {
		t.Fatalf("empty-target enrollment=(%v,%v), want enrolled", enrolled, err)
	}
	content, err := os.ReadFile(knownHosts)
	if err != nil || !strings.Contains(string(content), " ssh-ed25519 ") {
		t.Fatalf("empty-target pin=%q error=%v", content, err)
	}
}

func TestFirstBootHostKeySerialRejectsMalformedAndConflictingProof(t *testing.T) {
	if _, _, err := firstBootHostKeyFromSerial([]byte("MACEMU_FIRSTBOOT_SSH_HOSTKEY ssh-ed25519 bad!\n")); err == nil {
		t.Fatal("malformed serial host key was accepted")
	}
	first, second := testFirstBootHostKey(), testFirstBootHostKeyWithByte(2)
	serial := "MACEMU_FIRSTBOOT_SSH_HOSTKEY ssh-ed25519 " + first + "\nMACEMU_FIRSTBOOT_SSH_HOSTKEY ssh-ed25519 " + second + "\n"
	if _, _, err := firstBootHostKeyFromSerial([]byte(serial)); err == nil || !strings.Contains(err.Error(), "conflicting") {
		t.Fatalf("conflicting serial proof error=%v", err)
	}
}

func firstBootEnrollmentFixture(t *testing.T) (DaemonConfig, string) {
	t.Helper()
	root := t.TempDir()
	secrets := filepath.Join(root, "secrets")
	if err := os.Mkdir(secrets, 0o700); err != nil {
		t.Fatal(err)
	}
	hostKeys := filepath.Join(secrets, "hostkeys")
	if err := os.Mkdir(hostKeys, 0o700); err != nil {
		t.Fatal(err)
	}
	serialPath := filepath.Join(root, "serial.log")
	if err := os.WriteFile(serialPath, []byte("MACEMU_FIRSTBOOT_SSH_HOSTKEY ssh-ed25519 "+testFirstBootHostKey()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	knownHosts := filepath.Join(hostKeys, "candidate")
	return DaemonConfig{QEMU: Config{SerialPath: serialPath}, GuestReadiness: &GuestReadinessConfig{
		KnownHostsFile: knownHosts, HostKeyAlias: guestprobe.HostKeyAlias("hostkey://macemu/candidate"),
		FirstBootHostKeyEnrollment: true, FirstBootHostKeyEnrollmentRoot: secrets,
	}}, knownHosts
}

func testFirstBootHostKey() string { return testFirstBootHostKeyWithByte(1) }

func testFirstBootHostKeyWithByte(value byte) string {
	typeName := []byte("ssh-ed25519")
	blob := make([]byte, 4+len(typeName)+4+ed25519PublicKeyBytes)
	binary.BigEndian.PutUint32(blob[:4], uint32(len(typeName)))
	copy(blob[4:], typeName)
	offset := 4 + len(typeName)
	binary.BigEndian.PutUint32(blob[offset:offset+4], ed25519PublicKeyBytes)
	for index := offset + 4; index < len(blob); index++ {
		blob[index] = value
	}
	return base64.StdEncoding.EncodeToString(blob)
}

const ed25519PublicKeyBytes = 32
