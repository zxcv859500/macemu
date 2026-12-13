package guestprobe

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprotocol"
	"github.com/zxcv859500/macemu/internal/provisioning"
)

func TestInstallProvisioningPackagesUsesFixedRunnerAndCorrelatesResult(t *testing.T) {
	manifest, transfer, session := guestProvisionInstallFixture(t)
	request := guestprotocol.ProvisioningInstallRequest{
		Version: guestprotocol.ProvisioningInstallVersion, RunID: "run-install-001", PlanID: manifest.PlanID,
		TransferID: transfer.TransferID, RunRoot: session.Deployment.RemoteDirectory,
		Packages: []guestprotocol.ProvisioningPackage{
			{ArtifactID: "swift.pkg", Path: transfer.Artifacts[0].Path, SizeBytes: transfer.Artifacts[0].SizeBytes, SHA256: transfer.Artifacts[0].SHA256, PackageID: manifest.Packages[0].PackageID, Version: manifest.Packages[0].Version, TeamID: manifest.Packages[0].TeamID},
		},
	}
	encoded, err := guestprotocol.EncodeProvisioningInstallResult(guestprotocol.ProvisioningInstallResult{
		Version: request.Version, RunID: request.RunID, PlanID: request.PlanID, TransferID: request.TransferID,
		Status: "installed", Packages: []guestprotocol.ProvisioningPackageResult{{
			ArtifactID: "swift.pkg", PackageID: "org.example.swift", ExpectedVersion: "6.2.1",
			ReceiptVersion: "6.2.1", TeamID: "A1B2C3D4E5", Status: "installed",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	installSSHShim(t, &session, encoded, 0)
	result, err := InstallProvisioningPackages(context.Background(), session, request.RunID, manifest, transfer)
	if err != nil || !guestprotocol.ProvisioningInstallResultMatches(request, result) {
		t.Fatalf("InstallProvisioningPackages() = %+v, %v", result, err)
	}
	remoteCommand, err := os.ReadFile(filepath.Join(session.RunDir, "provisioning-install-remote-command"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(remoteCommand), "--install-packages") || strings.Contains(string(remoteCommand), "org.example.swift") {
		t.Fatalf("remote command contains more than the fixed runner operation: %q", remoteCommand)
	}
	requestBytes, err := os.ReadFile(filepath.Join(session.RunDir, "provisioning-install-request.json"))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := guestprotocol.DecodeProvisioningInstallRequest(requestBytes)
	if err != nil || decoded.RunID != request.RunID || decoded.Packages[0].PackageID != request.Packages[0].PackageID {
		t.Fatalf("guest request=%+v error=%v", decoded, err)
	}
}

func TestInstallProvisioningPackagesPropagatesCertificateSignerPin(t *testing.T) {
	manifest, transfer, session := guestProvisionInstallFixture(t)
	manifest.Packages[0].TeamID = ""
	manifest.Packages[0].SignerCertificateSHA256 = "e074d204ac2498e9dc904a7bc7ced8464119b79d05668028920583b1e896ebb4"
	request := guestprotocol.ProvisioningInstallRequest{
		Version: guestprotocol.ProvisioningInstallVersion, RunID: "run-install-001", PlanID: manifest.PlanID,
		TransferID: transfer.TransferID, RunRoot: session.Deployment.RemoteDirectory,
		Packages: []guestprotocol.ProvisioningPackage{{
			ArtifactID: "swift.pkg", Path: transfer.Artifacts[0].Path, SizeBytes: transfer.Artifacts[0].SizeBytes,
			SHA256: transfer.Artifacts[0].SHA256, PackageID: manifest.Packages[0].PackageID,
			Version: manifest.Packages[0].Version, SignerCertificateSHA256: manifest.Packages[0].SignerCertificateSHA256,
		}},
	}
	encoded, err := guestprotocol.EncodeProvisioningInstallResult(guestprotocol.ProvisioningInstallResult{
		Version: request.Version, RunID: request.RunID, PlanID: request.PlanID, TransferID: request.TransferID,
		Status: "installed", Packages: []guestprotocol.ProvisioningPackageResult{{
			ArtifactID: "swift.pkg", PackageID: "org.example.swift", ExpectedVersion: "6.2.1", ReceiptVersion: "6.2.1",
			SignerCertificateSHA256: manifest.Packages[0].SignerCertificateSHA256, Status: "installed",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	installSSHShim(t, &session, encoded, 0)
	result, err := InstallProvisioningPackages(context.Background(), session, request.RunID, manifest, transfer)
	if err != nil || !guestprotocol.ProvisioningInstallResultMatches(request, result) {
		t.Fatalf("InstallProvisioningPackages() = %+v, %v", result, err)
	}
	requestBytes, err := os.ReadFile(filepath.Join(session.RunDir, "provisioning-install-request.json"))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := guestprotocol.DecodeProvisioningInstallRequest(requestBytes)
	if err != nil || decoded.Packages[0].SignerCertificateSHA256 != manifest.Packages[0].SignerCertificateSHA256 || decoded.Packages[0].TeamID != "" {
		t.Fatalf("guest request signer pin=%+v error=%v", decoded.Packages, err)
	}
}

func TestInstallProvisioningPackagesRetainsPartialGuestOutcome(t *testing.T) {
	manifest, transfer, session := guestProvisionInstallFixture(t)
	request := guestprotocol.ProvisioningInstallRequest{
		Version: guestprotocol.ProvisioningInstallVersion, RunID: "run-install-001", PlanID: manifest.PlanID,
		TransferID: transfer.TransferID, RunRoot: session.Deployment.RemoteDirectory,
		Packages: []guestprotocol.ProvisioningPackage{{
			ArtifactID: "swift.pkg", Path: transfer.Artifacts[0].Path, SizeBytes: transfer.Artifacts[0].SizeBytes,
			SHA256: transfer.Artifacts[0].SHA256, PackageID: manifest.Packages[0].PackageID,
			Version: manifest.Packages[0].Version, TeamID: manifest.Packages[0].TeamID,
		}},
	}
	partial := guestprotocol.ProvisioningInstallResult{
		Version: request.Version, RunID: request.RunID, PlanID: request.PlanID, TransferID: request.TransferID,
		Status: "failed", FailureCode: "PROVISIONING_INSTALL_FAILED", Packages: []guestprotocol.ProvisioningPackageResult{{
			ArtifactID: "swift.pkg", PackageID: "org.example.swift", ExpectedVersion: "6.2.1", TeamID: "A1B2C3D4E5", Status: "failed",
		}},
	}
	encoded, err := guestprotocol.EncodeProvisioningInstallResult(partial)
	if err != nil {
		t.Fatal(err)
	}
	installSSHShim(t, &session, encoded, 4)
	result, err := InstallProvisioningPackages(context.Background(), session, request.RunID, manifest, transfer)
	var probeErr *ProbeError
	if !errors.As(err, &probeErr) || probeErr.Code != "GUEST_PROVISIONING_INSTALL_FAILED" || !guestprotocol.ProvisioningInstallResultCorrelates(request, result) {
		t.Fatalf("InstallProvisioningPackages() = %+v, %v", result, err)
	}
}

func TestInstallProvisioningPackagesRejectsMissingTransferArtifacts(t *testing.T) {
	manifest, transfer, session := guestProvisionInstallFixture(t)
	transfer.Artifacts = nil
	if _, err := InstallProvisioningPackages(context.Background(), session, "run-install-001", manifest, transfer); err == nil {
		t.Fatal("installer accepted a package plan without verified staged artifacts")
	}
}

func guestProvisionInstallFixture(t *testing.T) (provisioning.Manifest, ProvisioningArtifactTransferResult, GuestCommandSession) {
	t.Helper()
	request := newProbeFixture(t, "exit 0\n")
	identitySHA, err := secureFileSHA256(request.Credentials.IdentityFile)
	if err != nil {
		t.Fatal(err)
	}
	knownHostsSHA, err := secureFileSHA256(request.Credentials.KnownHostsFile)
	if err != nil {
		t.Fatal(err)
	}
	nonce := strings.Repeat("b", 64)
	directory := guestprotocol.GuestRunnerRemotePrefix + nonce
	session := GuestCommandSession{
		SSHProgram: request.SSHProgram, SFTPProgram: DefaultSFTPProgram, Port: request.Port,
		Credentials: request.Credentials, RunDir: request.RunDir, Timeout: time.Minute,
		Deployment: RunnerDeployment{
			ProtocolVersion: guestprotocol.Version, Nonce: nonce, RemoteDirectory: directory,
			RemoteRunnerPath: directory + "/macemu-guest-runner", RunnerSHA256: strings.Repeat("a", 64),
			IdentityFileSHA256: identitySHA, KnownHostsSHA256: knownHostsSHA,
		},
	}
	manifest := provisioning.Manifest{
		SchemaVersion: provisioning.ManifestVersion, PlanID: "toolchain-001", SourceHosts: []string{"packages.example"},
		Artifacts: []provisioning.Artifact{{ID: "swift.pkg", URL: "https://packages.example/swift.pkg", SizeBytes: 16, SHA256: strings.Repeat("c", 64)}},
		Packages:  []provisioning.Package{{ArtifactID: "swift.pkg", PackageID: "org.example.swift", Version: "6.2.1", TeamID: "A1B2C3D4E5"}},
	}
	transferID := strings.Repeat("d", 24)
	transfer := ProvisioningArtifactTransferResult{
		PlanID: manifest.PlanID, TransferID: transferID,
		Artifacts: []StagedProvisioningArtifact{{ID: "swift.pkg", Path: directory + "/.macemu-provisioning-" + transferID + "-swift.pkg", SizeBytes: 16, SHA256: strings.Repeat("c", 64)}},
	}
	return manifest, transfer, session
}

func installSSHShim(t *testing.T, session *GuestCommandSession, output []byte, exitCode int) {
	t.Helper()
	outputPath := filepath.Join(session.RunDir, "provisioning-install-fixture-result.json")
	if err := os.WriteFile(outputPath, output, 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(session.RunDir, "provisioning-install-ssh-shim")
	result := shellQuote(outputPath)
	script := "#!/bin/sh\nset -eu\nremote_command=''\nfor arg do remote_command=$arg; done\nprintf '%s' \"$remote_command\" > \"$PWD/provisioning-install-remote-command\"\ncat > \"$PWD/provisioning-install-request.json\"\ncat " + result + "\nexit " + strconv.Itoa(exitCode) + "\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	session.SSHProgram = path
}
