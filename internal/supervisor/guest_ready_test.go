package supervisor

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
)

func TestWaitForGuestReadinessEnrollsSerialProvenFirstBootHostKey(t *testing.T) {
	config := guestReadinessFixture(t, "printf '%s\\n' '14.6.1' '23G93' 'arm64' '{ sec = 123, usec = 0 }'\n")
	root := filepath.Dir(config.GuestReadiness.IdentityFile)
	if err := os.Remove(config.GuestReadiness.KnownHostsFile); err != nil {
		t.Fatal(err)
	}
	serialPath := filepath.Join(filepath.Dir(config.QEMU.QMPPath), "serial.log")
	if err := os.WriteFile(serialPath, []byte("MACEMU_FIRSTBOOT_SSH_HOSTKEY ssh-ed25519 "+testReadyHostKey()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config.QEMU.SerialPath = serialPath
	config.GuestReadiness.FirstBootHostKeyEnrollment = true
	config.GuestReadiness.FirstBootHostKeyEnrollmentRoot = root
	got, err := waitForGuestReadiness(context.Background(), config, 0)
	if err != nil || !got.Authenticated || !got.FileIOVerified {
		t.Fatalf("guest readiness=%+v error=%v", got, err)
	}
	content, err := os.ReadFile(config.GuestReadiness.KnownHostsFile)
	if err != nil || !strings.Contains(string(content), " ssh-ed25519 ") {
		t.Fatalf("enrolled host-key pin=%q error=%v", content, err)
	}
}

func TestWaitForGuestReadinessRetriesUntilSerialHostKeyProofArrives(t *testing.T) {
	config := guestReadinessFixture(t, "printf '%s\\n' '14.6.1' '23G93' 'arm64' '{ sec = 123, usec = 0 }'\\n")
	root := filepath.Dir(config.GuestReadiness.IdentityFile)
	if err := os.WriteFile(config.GuestReadiness.KnownHostsFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	serialPath := filepath.Join(filepath.Dir(config.QEMU.QMPPath), "serial.log")
	if err := os.WriteFile(serialPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	config.QEMU.SerialPath = serialPath
	config.GuestReadiness.FirstBootHostKeyEnrollment = true
	config.GuestReadiness.FirstBootHostKeyEnrollmentRoot = root

	proofWritten := make(chan error, 1)
	go func() {
		time.Sleep(25 * time.Millisecond)
		proofWritten <- os.WriteFile(serialPath, []byte("MACEMU_FIRSTBOOT_SSH_HOSTKEY ssh-ed25519 "+testReadyHostKey()+"\n"), 0o600)
	}()
	got, err := waitForGuestReadiness(context.Background(), config, 10*time.Millisecond)
	if err != nil || !got.Authenticated || !got.FileIOVerified {
		t.Fatalf("guest readiness=%+v error=%v; readiness should wait for the guest serial proof", got, err)
	}
	if err := <-proofWritten; err != nil {
		t.Fatalf("write delayed serial proof: %v", err)
	}
	content, err := os.ReadFile(config.GuestReadiness.KnownHostsFile)
	if err != nil || !strings.Contains(string(content), " ssh-ed25519 ") {
		t.Fatalf("enrolled host-key pin=%q error=%v", content, err)
	}
}

func testReadyHostKey() string {
	typeName := []byte("ssh-ed25519")
	blob := make([]byte, 4+len(typeName)+4+32)
	binary.BigEndian.PutUint32(blob[:4], uint32(len(typeName)))
	copy(blob[4:], typeName)
	offset := 4 + len(typeName)
	binary.BigEndian.PutUint32(blob[offset:offset+4], 32)
	for index := offset + 4; index < len(blob); index++ {
		blob[index] = 7
	}
	return base64.StdEncoding.EncodeToString(blob)
}

func validTestOSReadyEvidence() OSReadyEvidence {
	return OSReadyEvidence{
		Authenticated: true, Host: "127.0.0.1", Port: 10022,
		GuestOSVersion: "14.6.1", GuestOSBuild: "23G93", GuestArchitecture: "arm64",
		BootIdentity: "{ sec = 123, usec = 0 }", FileIOVerified: true,
		IdentityFileSHA256: strings.Repeat("a", 64), KnownHostsSHA256: strings.Repeat("b", 64),
	}
}

func TestWaitForGuestReadinessRunsProbeAndRetriesTransientSSHFailure(t *testing.T) {
	state := filepath.Join(t.TempDir(), "first-attempt")
	program := "if [ ! -e '" + state + "' ]; then touch '" + state + "'; printf '%s\\n' 'connect to host 127.0.0.1 port 10022: Connection refused' >&2; exit 255; fi\nprintf '%s\\n' '14.6.1' '23G93' 'arm64' '{ sec = 123, usec = 0 }'\n"
	config := guestReadinessFixture(t, program)
	got, err := waitForGuestReadiness(context.Background(), config, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("waitForGuestReadiness: %v", err)
	}
	if !got.Authenticated || got.GuestOSVersion != "14.6.1" || got.GuestOSBuild != "23G93" || !got.FileIOVerified || got.Port != 10022 {
		t.Fatalf("readiness evidence=%+v", got)
	}
	if _, err := os.Stat(state); err != nil {
		t.Fatalf("shim did not exercise its transient first attempt: %v", err)
	}
}

func TestWaitForGuestReadinessFailsClosedOnManifestMismatch(t *testing.T) {
	config := guestReadinessFixture(t, "printf '%s\\n' '14.6.1' '23G94' 'arm64' '{ sec = 123, usec = 0 }'\n")
	_, err := waitForGuestReadiness(context.Background(), config, 0)
	if err == nil || !strings.Contains(err.Error(), "GUEST_IDENTITY_MISMATCH") {
		t.Fatalf("waitForGuestReadiness error=%v, want a stable identity mismatch", err)
	}
}

func TestWaitForGuestReadinessAcceptsUnverifiedCandidateForProvisioningOrResumableReadiness(t *testing.T) {
	config := guestReadinessFixture(t, "printf '%s\\n' '14.6.1' '23G93' 'arm64' '{ sec = 123, usec = 0 }'\n")
	manifest := validOSReadyManifest()
	manifest.Status = "unverified"
	manifest.Qualification = nil
	manifest.Bootstrap = imagemanifest.Bootstrap{}
	if err := os.RemoveAll(config.VMappleDisks.ImageStoreDir); err != nil {
		t.Fatal(err)
	}
	if _, err := imagemanifest.SavePrivate(config.VMappleDisks.ImageStoreDir, manifest); err != nil {
		t.Fatal(err)
	}
	if _, err := waitForGuestReadiness(context.Background(), config, 0); err == nil || !strings.Contains(err.Error(), "image is not usable") {
		t.Fatalf("ordinary run accepted an unverified image: %v", err)
	}
	config.VMappleDisks.Qualification = true
	config.VMappleDisks.QualificationProvisioning = true
	config.Network.Mode = NetworkModeProvisioning
	config.Network.ProvisioningHosts = []string{"swcdn.apple.com"}
	got, err := waitForGuestReadiness(context.Background(), config, 0)
	if err != nil || !got.Authenticated || !got.FileIOVerified || got.GuestOSBuild != "23G93" {
		t.Fatalf("candidate OS_READY=%+v error=%v; want authenticated readiness before qualification", got, err)
	}
	config.VMappleDisks.QualificationProvisioning = false
	config.VMappleDisks.QualificationGuestReadiness = true
	config.Network.Mode = NetworkModeOfflineValidation
	config.Network.ProvisioningHosts = nil
	got, err = waitForGuestReadiness(context.Background(), config, 0)
	if err != nil || !got.Authenticated || !got.FileIOVerified || got.GuestOSBuild != "23G93" {
		t.Fatalf("resumable candidate OS_READY=%+v error=%v; want authenticated readiness over SSH-only networking", got, err)
	}
}

func guestReadinessFixture(t *testing.T, shimBody string) DaemonConfig {
	t.Helper()
	root := t.TempDir()
	store := filepath.Join(root, "images")
	manifest := validOSReadyManifest()
	if _, err := imagemanifest.SavePrivate(store, manifest); err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(root, "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(root, "id_ed25519")
	if err := os.WriteFile(identity, []byte("synthetic private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	knownHosts := filepath.Join(root, "known_hosts")
	knownHostEntry := guestprobe.HostKeyAlias("hostkey://macemu/baseline") + " ssh-ed25519 c3ludGhldGlj\n"
	if err := os.WriteFile(knownHosts, []byte(knownHostEntry), 0o600); err != nil {
		t.Fatal(err)
	}
	sshShim := filepath.Join(root, "ssh-shim")
	if err := os.WriteFile(sshShim, []byte("#!/bin/sh\nset -eu\n"+shimBody), 0o700); err != nil {
		t.Fatal(err)
	}
	return DaemonConfig{
		Network: NetworkConfig{Mode: NetworkModeOfflineValidation, SSHHostPort: 10022},
		GuestReadiness: &GuestReadinessConfig{
			SSHProgram: sshShim, Username: "macemu", IdentityFile: identity,
			KnownHostsFile: knownHosts, HostKeyAlias: guestprobe.HostKeyAlias("hostkey://macemu/baseline"), TimeoutSeconds: 2,
		},
		VMappleDisks: &VMappleDiskConfig{ImageStoreDir: store, ImageID: manifest.ImageID, BackendID: "backend-ready-001"},
		QEMU:         Config{QMPPath: filepath.Join(runDir, "qmp.sock")},
	}
}

func TestOSReadyEvidenceValidatesAndMapsToRunGuest(t *testing.T) {
	evidence := validTestOSReadyEvidence()
	if err := evidence.Validate(); err != nil {
		t.Fatal(err)
	}
	guest := evidence.runGuestIdentity()
	if guest.OSVersion == nil || *guest.OSVersion != evidence.GuestOSVersion || guest.SSHAuthenticated == nil || !*guest.SSHAuthenticated ||
		guest.FileIOVerified == nil || !*guest.FileIOVerified || guest.SSHPort == nil || *guest.SSHPort != evidence.Port ||
		guest.IdentityFileSHA256 == nil || *guest.IdentityFileSHA256 != evidence.IdentityFileSHA256 {
		t.Fatalf("mapped run guest identity=%+v", guest)
	}
	if err := validateRunGuestIdentity(guest); err != nil {
		t.Fatalf("validateRunGuestIdentity: %v", err)
	}
}

func TestOSReadyEvidenceRejectsIncompleteOrUnsafeValues(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*OSReadyEvidence)
	}{
		{name: "unauthenticated", mutate: func(e *OSReadyEvidence) { e.Authenticated = false }},
		{name: "file I/O missing", mutate: func(e *OSReadyEvidence) { e.FileIOVerified = false }},
		{name: "nonloopback", mutate: func(e *OSReadyEvidence) { e.Host = "192.0.2.10" }},
		{name: "bad port", mutate: func(e *OSReadyEvidence) { e.Port = 22 }},
		{name: "version mismatch shape", mutate: func(e *OSReadyEvidence) { e.GuestOSVersion = "14.6; id" }},
		{name: "bad build", mutate: func(e *OSReadyEvidence) { e.GuestOSBuild = "23G93\nforged" }},
		{name: "wrong architecture", mutate: func(e *OSReadyEvidence) { e.GuestArchitecture = "x86_64" }},
		{name: "control in boot identity", mutate: func(e *OSReadyEvidence) { e.BootIdentity = "boot\nforged" }},
		{name: "oversized boot identity", mutate: func(e *OSReadyEvidence) { e.BootIdentity = strings.Repeat("x", 257) }},
		{name: "invalid identity digest", mutate: func(e *OSReadyEvidence) { e.IdentityFileSHA256 = "not-a-digest" }},
		{name: "uppercase digest", mutate: func(e *OSReadyEvidence) { e.KnownHostsSHA256 = strings.Repeat("B", 64) }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			evidence := validTestOSReadyEvidence()
			test.mutate(&evidence)
			if err := evidence.Validate(); err == nil {
				t.Fatal("invalid evidence was accepted")
			}
		})
	}
}

func TestValidateOSReadyEvidenceMatchesRestrictedRunAndQualifiedImage(t *testing.T) {
	store := filepath.Join(t.TempDir(), "images")
	manifest := validOSReadyManifest()
	if _, err := imagemanifest.SavePrivate(store, manifest); err != nil {
		t.Fatal(err)
	}
	config := DaemonConfig{
		Network:      NetworkConfig{Mode: NetworkModeOfflineValidation, SSHHostPort: 10022},
		VMappleDisks: &VMappleDiskConfig{ImageStoreDir: store, ImageID: manifest.ImageID, BackendID: "backend-ready-001"},
	}
	evidence := validTestOSReadyEvidence()
	if err := validateOSReadyForRun(config, evidence); err != nil {
		t.Fatalf("validateOSReadyForRun: %v", err)
	}

	wrongPort := evidence
	wrongPort.Port = 10023
	if err := validateOSReadyForRun(config, wrongPort); err == nil {
		t.Fatal("evidence for a different forwarded port was accepted")
	}
	wrongBuild := evidence
	wrongBuild.GuestOSBuild = "23G94"
	if err := validateOSReadyForRun(config, wrongBuild); err == nil {
		t.Fatal("guest identity not matching the pinned manifest was accepted")
	}
	wrongBackend := config
	wrongBackend.VMappleDisks = &VMappleDiskConfig{ImageStoreDir: store, ImageID: manifest.ImageID, BackendID: "backend-other-001"}
	if err := validateOSReadyForRun(wrongBackend, evidence); err == nil {
		t.Fatal("image not qualified for the active backend was accepted")
	}
	sharedNetwork := config
	sharedNetwork.Network = NetworkConfig{Mode: NetworkModeDisabled}
	if err := validateOSReadyForRun(sharedNetwork, evidence); err == nil {
		t.Fatal("OS_READY over a non-forwarded network was accepted")
	}
}

func TestValidateOSReadyEvidenceMatchesProvisioningRun(t *testing.T) {
	store := filepath.Join(t.TempDir(), "images")
	manifest := validOSReadyManifest()
	if _, err := imagemanifest.SavePrivate(store, manifest); err != nil {
		t.Fatal(err)
	}
	config := DaemonConfig{
		Network: NetworkConfig{
			Mode: NetworkModeProvisioning, SSHHostPort: 10022,
			ProvisioningHosts: []string{"packages.example"},
		},
		VMappleDisks: &VMappleDiskConfig{ImageStoreDir: store, ImageID: manifest.ImageID, BackendID: "backend-ready-001"},
	}
	if err := validateOSReadyForRun(config, validTestOSReadyEvidence()); err != nil {
		t.Fatalf("validateOSReadyForRun provisioning mode: %v", err)
	}
}

func validOSReadyManifest() imagemanifest.Manifest {
	build := "23G93"
	sshEnabled := true
	headerBytes := uint64(0)
	normalizer := "test-normalizer-v1"
	sourceDigest := "sha256:" + strings.Repeat("c", 64)
	rootDigest := strings.Repeat("d", 64)
	auxDigest := strings.Repeat("e", 64)
	auxSourceDigest := strings.Repeat("f", 64)
	ecID := "1"
	credentialRef := "secret://fixture/bootstrap"
	hostKeyRef := "hostkey://fixture/host-key"
	manifest := imagemanifest.Manifest{
		SchemaVersion: imagemanifest.SchemaVersion, ImageID: "image-ready-001", Status: "qualified",
		Source: imagemanifest.Source{Digest: &sourceDigest},
		Guest:  imagemanifest.Guest{OS: "macos", Version: "14.6.1", Build: &build, Arch: "arm64"},
		Root:   imagemanifest.Root{Path: "root.qcow2", Format: "qcow2", SHA256: &rootDigest},
		Aux: imagemanifest.Aux{
			Path: "aux.img", Format: "normalized-chrp-nvram", SHA256: &auxDigest, SourceSHA256: &auxSourceDigest,
			HeaderRemovedBytes: &headerBytes, NormalizerVersion: &normalizer,
		},
		Machine:      imagemanifest.Machine{ECIDDecimal: &ecID, CompatibleBackendIDs: []string{"backend-ready-001"}},
		Bootstrap:    imagemanifest.Bootstrap{SSHEnabled: &sshEnabled, CredentialRef: &credentialRef, HostKeyEnrollment: &hostKeyRef},
		Capabilities: imagemanifest.Capabilities{NativeToolchain: "unknown", GUISession: "unknown"},
	}
	fixtureQualification(&manifest, "backend-ready-001")
	return manifest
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
