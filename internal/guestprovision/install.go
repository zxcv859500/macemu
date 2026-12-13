// Package guestprovision applies a strict, package-only provisioning plan in
// the macOS guest. It accepts no arbitrary commands, script paths, or targets.
package guestprovision

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/zxcv859500/macemu/internal/guestprotocol"
)

const maxToolOutputBytes = 64 << 10

var installerTeamIDLine = regexp.MustCompile(`(?m)^\s*[0-9]+\.\s+Developer ID Installer:[^\r\n]*\(([A-Z0-9]{10})\)\s*$`)
var installerLeafCertificateLine = regexp.MustCompile(`(?m)^\s*1\.\s+[^\r\n]+$`)

var errPinnedSignerCertificateMismatch = errors.New("pinned signer certificate does not match the package")

type CommandRunner interface {
	Run(context.Context, string, string, ...string) ([]byte, []byte, error)
}

type ExecCommandRunner struct{}

func (ExecCommandRunner) Run(ctx context.Context, workingDirectory, program string, args ...string) ([]byte, []byte, error) {
	if ctx == nil || !filepath.IsAbs(workingDirectory) || filepath.Clean(workingDirectory) != workingDirectory || !filepath.IsAbs(program) || filepath.Clean(program) != program {
		return nil, nil, errors.New("command input is invalid")
	}
	command := exec.CommandContext(ctx, program, args...)
	command.Dir = workingDirectory
	command.Env = []string{"HOME=" + workingDirectory, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	stdout := &limitedOutput{limit: maxToolOutputBytes}
	stderr := &limitedOutput{limit: maxToolOutputBytes}
	command.Stdout = stdout
	command.Stderr = stderr
	err := command.Run()
	if stdout.overflow || stderr.overflow {
		return stdout.Bytes(), stderr.Bytes(), errors.New("command output exceeded its limit")
	}
	return stdout.Bytes(), stderr.Bytes(), err
}

type limitedOutput struct {
	bytes.Buffer
	limit    int
	overflow bool
}

func (output *limitedOutput) Write(data []byte) (int, error) {
	remaining := output.limit - output.Len()
	if remaining <= 0 {
		output.overflow = true
		return len(data), nil
	}
	if len(data) > remaining {
		_, _ = output.Buffer.Write(data[:remaining])
		output.overflow = true
		return len(data), nil
	}
	return output.Buffer.Write(data)
}

// InstallPackages verifies every staged file and signed package before it
// invokes the fixed macOS installer. If a later install fails, it returns a
// durable partial outcome describing prior receipts and the failure position.
func InstallPackages(ctx context.Context, request guestprotocol.ProvisioningInstallRequest, runner CommandRunner) (guestprotocol.ProvisioningInstallResult, error) {
	return installPackagesAtRoot(ctx, request, request.RunRoot, runner)
}

func installPackagesAtRoot(ctx context.Context, request guestprotocol.ProvisioningInstallRequest, filesystemRoot string, runner CommandRunner) (guestprotocol.ProvisioningInstallResult, error) {
	if ctx == nil || runner == nil {
		return guestprotocol.ProvisioningInstallResult{}, errors.New("provisioning install requires a context and command runner")
	}
	if err := ctx.Err(); err != nil {
		return guestprotocol.ProvisioningInstallResult{}, err
	}
	if _, err := guestprotocol.EncodeProvisioningInstallRequest(request); err != nil {
		return guestprotocol.ProvisioningInstallResult{}, err
	}
	if !guestprotocol.ValidCleanupRunRoot(request.RunRoot) {
		return guestprotocol.ProvisioningInstallResult{}, errors.New("PROVISIONING_RUN_ROOT_INVALID: run root path is invalid")
	}
	if err := validatePrivateDirectory(filesystemRoot); err != nil {
		return guestprotocol.ProvisioningInstallResult{}, fmt.Errorf("PROVISIONING_RUN_ROOT_INVALID: %w", err)
	}
	result := guestprotocol.ProvisioningInstallResult{
		Version: request.Version, RunID: request.RunID, PlanID: request.PlanID,
		TransferID: request.TransferID, Packages: make([]guestprotocol.ProvisioningPackageResult, len(request.Packages)),
	}
	for index, pkg := range request.Packages {
		result.Packages[index] = guestprotocol.ProvisioningPackageResult{
			ArtifactID: pkg.ArtifactID, PackageID: pkg.PackageID, ExpectedVersion: pkg.Version,
			TeamID: pkg.TeamID, SignerCertificateSHA256: pkg.SignerCertificateSHA256, Status: "not_started",
		}
	}
	fail := func(index int, code string) (guestprotocol.ProvisioningInstallResult, error) {
		result.Status = "failed"
		result.FailureCode = code
		if index >= 0 {
			result.Packages[index].Status = "failed"
			result.Packages[index].ReceiptVersion = ""
		}
		return result, errors.New(code)
	}

	for index, pkg := range request.Packages {
		if err := verifyStagedPackage(request.RunRoot, filesystemRoot, pkg); err != nil {
			if errors.Is(err, errPinnedSignerCertificateMismatch) {
				return fail(index, "PROVISIONING_PACKAGE_SIGNATURE_INVALID")
			}
			return fail(index, "PROVISIONING_PACKAGE_INTEGRITY_FAILED")
		}
		stdout, stderr, err := runner.Run(ctx, request.RunRoot, "/usr/sbin/pkgutil", "--check-signature", pkg.Path)
		if err != nil {
			return fail(index, commandFailureCode(ctx, err, "PROVISIONING_PACKAGE_SIGNATURE_FAILED"))
		}
		if len(stdout) > maxToolOutputBytes || len(stderr) > maxToolOutputBytes || !trustedPackageSignature(string(stdout), pkg) {
			return fail(index, "PROVISIONING_PACKAGE_SIGNATURE_INVALID")
		}
	}

	for index, pkg := range request.Packages {
		if err := ctx.Err(); err != nil {
			return fail(index, commandFailureCode(ctx, err, "PROVISIONING_INSTALL_CANCELLED"))
		}
		// Earlier package scripts run as root and may have changed later staged
		// files. Recheck the exact bytes and signer immediately before use.
		if err := verifyStagedPackage(request.RunRoot, filesystemRoot, pkg); err != nil {
			if errors.Is(err, errPinnedSignerCertificateMismatch) {
				return fail(index, "PROVISIONING_PACKAGE_SIGNATURE_INVALID")
			}
			return fail(index, "PROVISIONING_PACKAGE_INTEGRITY_FAILED")
		}
		stdout, stderr, err := runner.Run(ctx, request.RunRoot, "/usr/sbin/pkgutil", "--check-signature", pkg.Path)
		if err != nil {
			return fail(index, commandFailureCode(ctx, err, "PROVISIONING_PACKAGE_SIGNATURE_FAILED"))
		}
		if len(stdout) > maxToolOutputBytes || len(stderr) > maxToolOutputBytes || !trustedPackageSignature(string(stdout), pkg) {
			return fail(index, "PROVISIONING_PACKAGE_SIGNATURE_INVALID")
		}
		_, _, err = runner.Run(ctx, request.RunRoot, "/usr/bin/sudo", "-n", "/usr/sbin/installer", "-pkg", pkg.Path, "-target", "/")
		if err != nil {
			return fail(index, commandFailureCode(ctx, err, "PROVISIONING_INSTALL_FAILED"))
		}
		stdout, stderr, err = runner.Run(ctx, request.RunRoot, "/usr/sbin/pkgutil", "--pkg-info", pkg.PackageID)
		if err != nil {
			return fail(index, commandFailureCode(ctx, err, "PROVISIONING_PACKAGE_RECEIPT_FAILED"))
		}
		if len(stdout) > maxToolOutputBytes || len(stderr) > maxToolOutputBytes || !receiptMatches(string(stdout), pkg.PackageID, pkg.Version) {
			return fail(index, "PROVISIONING_PACKAGE_RECEIPT_MISMATCH")
		}
		result.Packages[index].Status = "installed"
		result.Packages[index].ReceiptVersion = pkg.Version
	}
	result.Status = "installed"
	if _, err := guestprotocol.EncodeProvisioningInstallResult(result); err != nil {
		return guestprotocol.ProvisioningInstallResult{}, err
	}
	return result, nil
}

func verifyStagedPackage(runRoot, filesystemRoot string, pkg guestprotocol.ProvisioningPackage) error {
	if !guestprotocol.ValidCleanupRunRoot(runRoot) {
		return errors.New("guest runner root is not a nonce-owned directory")
	}
	info, err := os.Lstat(filesystemRoot)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("guest runner root is not a private real directory")
	}
	root, err := os.OpenRoot(filesystemRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	openedRoot, err := root.Stat(".")
	if err != nil || !os.SameFile(info, openedRoot) || !openedRoot.IsDir() || openedRoot.Mode().Perm()&0o077 != 0 {
		return errors.New("guest runner root changed while opening")
	}
	name := filepath.Base(pkg.Path)
	before, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Size() < 0 || uint64(before.Size()) != pkg.SizeBytes || before.Mode().Perm()&0o077 != 0 {
		return errors.New("staged package is not a private regular file with the pinned size")
	}
	file, err := root.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) || opened.Size() != before.Size() {
		return errors.New("staged package changed while opening")
	}
	hash := sha256.New()
	readBytes, err := io.Copy(hash, io.LimitReader(file, before.Size()+1))
	if err != nil {
		return err
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || after.Size() != before.Size() || readBytes != before.Size() || hex.EncodeToString(hash.Sum(nil)) != pkg.SHA256 {
		return errors.New("staged package changed or its SHA-256 does not match")
	}
	if pkg.SignerCertificateSHA256 != "" {
		fingerprint, err := xarSignerCertificateSHA256(file, before.Size())
		if err != nil || fingerprint != pkg.SignerCertificateSHA256 {
			return errPinnedSignerCertificateMismatch
		}
	}
	return nil
}

func validatePrivateDirectory(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("run root path must be absolute and clean")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("run root must be a private non-symlink directory")
	}
	return nil
}

func trustedInstallerTeam(output, expectedTeamID string) bool {
	lines := strings.Split(output, "\n")
	trustedStatus := false
	for _, line := range lines {
		if strings.TrimSpace(line) == "Status: signed by a certificate trusted by Gatekeeper" {
			trustedStatus = true
		}
	}
	matches := installerTeamIDLine.FindAllStringSubmatch(output, -1)
	return trustedStatus && len(matches) == 1 && matches[0][1] == expectedTeamID
}

func trustedPackageSignature(output string, pkg guestprotocol.ProvisioningPackage) bool {
	if pkg.TeamID != "" {
		return trustedInstallerTeam(output, pkg.TeamID)
	}
	if pkg.SignerCertificateSHA256 == "" || strings.Count(output, "Status: signed by a certificate trusted by Gatekeeper") != 1 ||
		strings.Count(output, "Certificate Chain:") != 1 {
		return false
	}
	chainStart := strings.Index(output, "Certificate Chain:") + len("Certificate Chain:")
	leafLines := installerLeafCertificateLine.FindAllString(output[chainStart:], -1)
	return len(leafLines) == 1
}

func receiptMatches(output, packageID, version string) bool {
	fields := make(map[string]string)
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "package-id" || key == "version" {
			if _, exists := fields[key]; exists {
				return false
			}
			fields[key] = strings.TrimSpace(value)
		}
	}
	return fields["package-id"] == packageID && fields["version"] == version
}

func commandFailureCode(ctx context.Context, err error, fallback string) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "PROVISIONING_INSTALL_TIMEOUT"
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return "PROVISIONING_INSTALL_CANCELLED"
	}
	if strings.Contains(err.Error(), "output exceeded") {
		return "PROVISIONING_TOOL_OUTPUT_TOO_LARGE"
	}
	return fallback
}
