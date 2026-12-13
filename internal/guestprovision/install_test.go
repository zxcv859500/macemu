package guestprovision

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/guestprotocol"
)

func TestInstallPackagesVerifiesAllSignaturesBeforeFixedInstalls(t *testing.T) {
	request, root, contents := guestPackageFixture(t)
	runner := &fakeCommandRunner{}
	result, err := installPackagesAtRoot(context.Background(), request, root, runner)
	if err != nil || result.Status != "installed" || len(result.Packages) != 2 {
		t.Fatalf("InstallPackages() = %+v, %v", result, err)
	}
	for _, pkg := range result.Packages {
		if pkg.Status != "installed" || pkg.ReceiptVersion != pkg.ExpectedVersion {
			t.Fatalf("package result=%+v", pkg)
		}
	}
	want := []string{
		"/usr/sbin/pkgutil --check-signature " + request.Packages[0].Path,
		"/usr/sbin/pkgutil --check-signature " + request.Packages[1].Path,
		"/usr/sbin/pkgutil --check-signature " + request.Packages[0].Path,
		"/usr/bin/sudo -n /usr/sbin/installer -pkg " + request.Packages[0].Path + " -target /",
		"/usr/sbin/pkgutil --pkg-info " + request.Packages[0].PackageID,
		"/usr/sbin/pkgutil --check-signature " + request.Packages[1].Path,
		"/usr/bin/sudo -n /usr/sbin/installer -pkg " + request.Packages[1].Path + " -target /",
		"/usr/sbin/pkgutil --pkg-info " + request.Packages[1].PackageID,
	}
	if fmt.Sprint(runner.commands) != fmt.Sprint(want) {
		t.Fatalf("commands=%q, want fixed package-only sequence %q", runner.commands, want)
	}
	for index, pkg := range request.Packages {
		if got := sha256.Sum256(contents[index]); hex.EncodeToString(got[:]) != pkg.SHA256 {
			t.Fatalf("fixture digest changed for %s", pkg.ArtifactID)
		}
	}
}

func TestInstallPackagesVerifiesPinnedAppleSignerCertificate(t *testing.T) {
	request, root, _ := guestPackageFixture(t)
	pkg := &request.Packages[1]
	packageBytes, fingerprint := makeTestXAR(t)
	pkg.TeamID = ""
	pkg.SignerCertificateSHA256 = fingerprint
	pkg.SizeBytes = uint64(len(packageBytes))
	digest := sha256.Sum256(packageBytes)
	pkg.SHA256 = hex.EncodeToString(digest[:])
	if err := os.WriteFile(filepath.Join(root, filepath.Base(pkg.Path)), packageBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &fakeCommandRunner{certificateSignerArtifact: pkg.ArtifactID}
	result, err := installPackagesAtRoot(context.Background(), request, root, runner)
	if err != nil || result.Status != "installed" || result.Packages[1].SignerCertificateSHA256 != fingerprint {
		t.Fatalf("pinned Apple certificate install result=%+v err=%v", result, err)
	}

	request.Packages[1].SignerCertificateSHA256 = strings.Repeat("0", 64)
	runner = &fakeCommandRunner{certificateSignerArtifact: pkg.ArtifactID}
	result, err = installPackagesAtRoot(context.Background(), request, root, runner)
	if err == nil || result.FailureCode != "PROVISIONING_PACKAGE_SIGNATURE_INVALID" || strings.Contains(strings.Join(runner.commands, "\n"), "/usr/bin/sudo") {
		t.Fatalf("mismatched Apple signer certificate result=%+v err=%v commands=%q", result, err, runner.commands)
	}
}

func TestInstallPackagesRevalidatesLaterFilesAfterRootPackageScripts(t *testing.T) {
	request, root, _ := guestPackageFixture(t)
	runner := &fakeCommandRunner{}
	runner.afterFirstInstall = func() {
		path := filepath.Join(root, filepath.Base(request.Packages[1].Path))
		if err := os.WriteFile(path, []byte("modified by earlier root installer"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := installPackagesAtRoot(context.Background(), request, root, runner)
	if err == nil || result.FailureCode != "PROVISIONING_PACKAGE_INTEGRITY_FAILED" ||
		result.Packages[0].Status != "installed" || result.Packages[1].Status != "failed" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	for _, command := range runner.commands {
		if strings.Contains(command, request.Packages[1].Path+" -target /") {
			t.Fatalf("modified later package reached installer: %q", runner.commands)
		}
	}
}

func TestInstallPackagesFailsBeforeAnyInstallOnSignatureMismatch(t *testing.T) {
	request, root, _ := guestPackageFixture(t)
	runner := &fakeCommandRunner{badSignerArtifact: "two.pkg"}
	result, err := installPackagesAtRoot(context.Background(), request, root, runner)
	if err == nil || result.Status != "failed" || result.FailureCode != "PROVISIONING_PACKAGE_SIGNATURE_INVALID" {
		t.Fatalf("InstallPackages() = %+v, %v; want signature failure", result, err)
	}
	if strings.Contains(strings.Join(runner.commands, "\n"), "/usr/bin/sudo") {
		t.Fatalf("installer ran before all signatures passed: %q", runner.commands)
	}
	if result.Packages[1].Status != "failed" {
		t.Fatalf("failed package outcome=%+v", result.Packages)
	}
}

func TestInstallPackagesRecordsPartialInstallFailure(t *testing.T) {
	request, root, _ := guestPackageFixture(t)
	runner := &fakeCommandRunner{failInstallerID: request.Packages[1].PackageID}
	result, err := installPackagesAtRoot(context.Background(), request, root, runner)
	if err == nil || result.Status != "failed" || result.FailureCode != "PROVISIONING_INSTALL_FAILED" {
		t.Fatalf("InstallPackages() = %+v, %v; want partial install failure", result, err)
	}
	if result.Packages[0].Status != "installed" || result.Packages[0].ReceiptVersion != request.Packages[0].Version ||
		result.Packages[1].Status != "failed" {
		t.Fatalf("partial package outcomes=%+v", result.Packages)
	}
	if _, err := guestprotocol.EncodeProvisioningInstallResult(result); err != nil {
		t.Fatalf("partial result cannot be durably returned: %v", err)
	}
}

func TestInstallPackagesRejectsDigestSymlinkAndReceiptMismatch(t *testing.T) {
	t.Run("digest mismatch", func(t *testing.T) {
		request, root, _ := guestPackageFixture(t)
		request.Packages[0].SHA256 = strings.Repeat("0", 64)
		runner := &fakeCommandRunner{}
		result, err := installPackagesAtRoot(context.Background(), request, root, runner)
		if err == nil || result.FailureCode != "PROVISIONING_PACKAGE_INTEGRITY_FAILED" || len(runner.commands) != 0 {
			t.Fatalf("result=%+v err=%v commands=%q", result, err, runner.commands)
		}
	})
	t.Run("symlink", func(t *testing.T) {
		request, root, _ := guestPackageFixture(t)
		path := filepath.Join(root, filepath.Base(request.Packages[0].Path))
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, filepath.Base(request.Packages[1].Path)), path); err != nil {
			t.Fatal(err)
		}
		result, err := installPackagesAtRoot(context.Background(), request, root, &fakeCommandRunner{})
		if err == nil || result.FailureCode != "PROVISIONING_PACKAGE_INTEGRITY_FAILED" {
			t.Fatalf("result=%+v err=%v", result, err)
		}
	})
	t.Run("receipt mismatch", func(t *testing.T) {
		request, root, _ := guestPackageFixture(t)
		runner := &fakeCommandRunner{badReceiptID: request.Packages[0].PackageID}
		result, err := installPackagesAtRoot(context.Background(), request, root, runner)
		if err == nil || result.FailureCode != "PROVISIONING_PACKAGE_RECEIPT_MISMATCH" || result.Packages[0].Status != "failed" {
			t.Fatalf("result=%+v err=%v", result, err)
		}
	})
}

func TestTrustedInstallerTeamRequiresGatekeeperAndExactLeafTeam(t *testing.T) {
	good := "Package \"fixture.pkg\":\n   Status: signed by a certificate trusted by Gatekeeper\n   Certificate Chain:\n    1. Developer ID Installer: Example Inc. (A1B2C3D4E5)\n"
	if !trustedInstallerTeam(good, "A1B2C3D4E5") {
		t.Fatal("trusted installer signature was rejected")
	}
	for _, output := range []string{
		strings.ReplaceAll(good, "trusted by Gatekeeper", "not trusted by Gatekeeper"),
		strings.ReplaceAll(good, "A1B2C3D4E5", "F1E2D3C4B5"),
		good + "    2. Developer ID Installer: Other Inc. (F1E2D3C4B5)\n",
	} {
		if trustedInstallerTeam(output, "A1B2C3D4E5") {
			t.Errorf("accepted invalid package signer output: %q", output)
		}
	}
}

func TestTrustedPackageSignatureRequiresGatekeeperAndSelectedSignerPin(t *testing.T) {
	teamOutput := "Status: signed by a certificate trusted by Gatekeeper\nCertificate Chain:\n    1. Developer ID Installer: Example Inc. (A1B2C3D4E5)\n"
	teamPackage := guestprotocol.ProvisioningPackage{TeamID: "A1B2C3D4E5"}
	if !trustedPackageSignature(teamOutput, teamPackage) {
		t.Fatal("trusted Developer ID signature was rejected")
	}
	certificateOutput := "Status: signed by a certificate trusted by Gatekeeper\nCertificate Chain:\n    1. Software Update, Apple Inc.\n    2. Apple Software Update Certification Authority\n"
	certificatePackage := guestprotocol.ProvisioningPackage{SignerCertificateSHA256: strings.Repeat("a", 64)}
	if !trustedPackageSignature(certificateOutput, certificatePackage) {
		t.Fatal("Gatekeeper-trusted certificate signature was rejected")
	}
	for _, output := range []string{
		strings.ReplaceAll(certificateOutput, "trusted by Gatekeeper", "not trusted by Gatekeeper"),
		"Status: signed by a certificate trusted by Gatekeeper\nCertificate Chain:\n",
	} {
		if trustedPackageSignature(output, certificatePackage) {
			t.Errorf("accepted incomplete or untrusted certificate result %q", output)
		}
	}
}

func guestPackageFixture(t *testing.T) (guestprotocol.ProvisioningInstallRequest, string, [][]byte) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	contents := [][]byte{[]byte("signed package one"), []byte("signed package two")}
	transfer := strings.Repeat("a", 24)
	packages := []guestprotocol.ProvisioningPackage{
		{ArtifactID: "one.pkg", PackageID: "org.example.one", Version: "1.2.3", TeamID: "A1B2C3D4E5"},
		{ArtifactID: "two.pkg", PackageID: "org.example.two", Version: "4.5.6", TeamID: "F1E2D3C4B5"},
	}
	for index := range packages {
		name := ".macemu-provisioning-" + transfer + "-" + packages[index].ArtifactID
		localPath := filepath.Join(root, name)
		if err := os.WriteFile(localPath, contents[index], 0o600); err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(contents[index])
		packages[index].Path = filepath.Join(guestprotocol.GuestRunnerRemotePrefix+strings.Repeat("b", 64), name)
		packages[index].SizeBytes = uint64(len(contents[index]))
		packages[index].SHA256 = hex.EncodeToString(hash[:])
	}
	request := guestprotocol.ProvisioningInstallRequest{
		Version: guestprotocol.ProvisioningInstallVersion, RunID: "run-001", PlanID: "plan-1", TransferID: transfer,
		RunRoot: guestprotocol.GuestRunnerRemotePrefix + strings.Repeat("b", 64), Packages: packages,
	}
	if _, err := guestprotocol.EncodeProvisioningInstallRequest(request); err != nil {
		t.Fatal(err)
	}
	return request, root, contents
}

type fakeCommandRunner struct {
	commands                  []string
	badSignerArtifact         string
	certificateSignerArtifact string
	failInstallerID           string
	badReceiptID              string
	afterFirstInstall         func()
}

func (runner *fakeCommandRunner) Run(_ context.Context, _, program string, args ...string) ([]byte, []byte, error) {
	command := program + " " + strings.Join(args, " ")
	runner.commands = append(runner.commands, command)
	switch program {
	case "/usr/sbin/pkgutil":
		switch args[0] {
		case "--check-signature":
			if runner.certificateSignerArtifact != "" && strings.Contains(args[1], runner.certificateSignerArtifact) {
				return []byte("Status: signed by a certificate trusted by Gatekeeper\nCertificate Chain:\n    1. Software Update, Apple Inc.\n    2. Apple Software Update Certification Authority\n"), nil, nil
			}
			teamID := "A1B2C3D4E5"
			if strings.Contains(args[1], "two.pkg") {
				teamID = "F1E2D3C4B5"
			}
			if runner.badSignerArtifact != "" && strings.Contains(args[1], runner.badSignerArtifact) {
				teamID = "0000000000"
			}
			return []byte("Status: signed by a certificate trusted by Gatekeeper\n1. Developer ID Installer: Fixture Inc. (" + teamID + ")\n"), nil, nil
		case "--pkg-info":
			packageID := args[1]
			version := "1.2.3"
			if packageID == "org.example.two" {
				version = "4.5.6"
			}
			if runner.badReceiptID == packageID {
				version = "0.0.0"
			}
			return []byte(fmt.Sprintf("package-id: %s\nversion: %s\n", packageID, version)), nil, nil
		}
	case "/usr/bin/sudo":
		packageID := ""
		if strings.Contains(command, "two.pkg") {
			packageID = "org.example.two"
		} else {
			packageID = "org.example.one"
		}
		if runner.failInstallerID == packageID {
			return nil, []byte("installer failed"), errors.New("command failed")
		}
		if packageID == "org.example.one" && runner.afterFirstInstall != nil {
			runner.afterFirstInstall()
		}
		return nil, nil, nil
	}
	return nil, nil, errors.New("unexpected command")
}
