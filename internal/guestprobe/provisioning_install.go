package guestprobe

import (
	"bytes"
	"context"
	"errors"
	"os/exec"

	"github.com/zxcv859500/macemu/internal/guestprotocol"
	"github.com/zxcv859500/macemu/internal/provisioning"
)

// InstallProvisioningPackages invokes the guest runner's fixed signed-package
// operation. It never builds a shell command from package metadata.
func InstallProvisioningPackages(ctx context.Context, session GuestCommandSession, runID string, manifest provisioning.Manifest, transfer ProvisioningArtifactTransferResult) (guestprotocol.ProvisioningInstallResult, error) {
	if ctx == nil {
		return guestprotocol.ProvisioningInstallResult{}, probeError("GUEST_PROVISIONING_INSTALL_INVALID", errors.New("context is required"))
	}
	if err := ctx.Err(); err != nil {
		return guestprotocol.ProvisioningInstallResult{}, err
	}
	if err := manifest.Validate(); err != nil || len(manifest.Packages) == 0 {
		return guestprotocol.ProvisioningInstallResult{}, probeError("GUEST_PROVISIONING_INSTALL_INVALID", errors.New("manifest package plan is invalid or empty"))
	}
	if session.SFTPProgram == "" {
		session.SFTPProgram = DefaultSFTPProgram
	}
	if err := validateGuestCommandSession(session); err != nil {
		return guestprotocol.ProvisioningInstallResult{}, probeError("GUEST_PROVISIONING_INSTALL_INVALID", err)
	}
	if err := validateProvisioningTransferResult(session, transfer); err != nil || transfer.PlanID != manifest.PlanID {
		return guestprotocol.ProvisioningInstallResult{}, probeError("GUEST_PROVISIONING_INSTALL_INVALID", errors.New("transfer identity does not match the package plan"))
	}
	staged := make(map[string]StagedProvisioningArtifact, len(transfer.Artifacts))
	for _, artifact := range transfer.Artifacts {
		staged[artifact.ID] = artifact
	}
	request := guestprotocol.ProvisioningInstallRequest{
		Version: guestprotocol.ProvisioningInstallVersion, RunID: runID, PlanID: manifest.PlanID,
		TransferID: transfer.TransferID, RunRoot: session.Deployment.RemoteDirectory,
		Packages: make([]guestprotocol.ProvisioningPackage, 0, len(manifest.Packages)),
	}
	for _, pkg := range manifest.Packages {
		artifact, ok := staged[pkg.ArtifactID]
		if !ok {
			return guestprotocol.ProvisioningInstallResult{}, probeError("GUEST_PROVISIONING_INSTALL_INVALID", errors.New("package plan references an artifact absent from the verified transfer"))
		}
		request.Packages = append(request.Packages, guestprotocol.ProvisioningPackage{
			ArtifactID: artifact.ID, Path: artifact.Path, SizeBytes: artifact.SizeBytes, SHA256: artifact.SHA256,
			PackageID: pkg.PackageID, Version: pkg.Version, TeamID: pkg.TeamID,
			SignerCertificateSHA256: pkg.SignerCertificateSHA256,
		})
	}
	encoded, err := guestprotocol.EncodeProvisioningInstallRequest(request)
	if err != nil {
		return guestprotocol.ProvisioningInstallResult{}, probeError("GUEST_PROVISIONING_INSTALL_INVALID", err)
	}
	remoteCommand := "exec " + shellQuote(session.Deployment.RemoteRunnerPath) + " --install-packages " + shellQuote(session.Deployment.RemoteDirectory)
	operation, cancel := context.WithTimeout(ctx, session.Timeout)
	defer cancel()
	target := Request{Port: session.Port, Credentials: session.Credentials, Timeout: boundedConnectTimeout(session.Timeout)}
	command := exec.CommandContext(operation, session.SSHProgram, sshCommandArgs(target, remoteCommand)...)
	command.Dir = session.RunDir
	command.Env = []string{"HOME=" + session.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	command.Stdin = bytes.NewReader(encoded)
	stdout := &boundedBuffer{limit: guestprotocol.MaxProvisioningInstallResultBytes}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	command.Stdout = stdout
	command.Stderr = stderr
	commandErr := command.Run()
	if stdout.Overflow || stderr.Overflow {
		return guestprotocol.ProvisioningInstallResult{}, probeError("GUEST_PROVISIONING_INSTALL_OUTPUT_TOO_LARGE", errors.New("guest package installer response exceeded its output limit"))
	}
	result, decodeErr := guestprotocol.DecodeProvisioningInstallResult([]byte(stdout.String()))
	if decodeErr != nil {
		if commandErr != nil {
			return guestprotocol.ProvisioningInstallResult{}, classifyGuestSourceFailure(ctx, operation, "SSH", stderr.String(), commandErr)
		}
		return guestprotocol.ProvisioningInstallResult{}, probeError("GUEST_PROVISIONING_INSTALL_PROTOCOL_INVALID", errors.New("guest runner returned an invalid package installation result"))
	}
	if !guestprotocol.ProvisioningInstallResultCorrelates(request, result) {
		return guestprotocol.ProvisioningInstallResult{}, probeError("GUEST_PROVISIONING_INSTALL_PROTOCOL_INVALID", errors.New("guest package installation result does not match the request"))
	}
	if commandErr != nil || result.Status != "installed" || !guestprotocol.ProvisioningInstallResultMatches(request, result) {
		code := result.FailureCode
		if code == "" {
			code = "PROVISIONING_INSTALL_FAILED"
		}
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if errors.Is(operation.Err(), context.DeadlineExceeded) {
			return result, probeError("GUEST_PROVISIONING_INSTALL_TIMEOUT", errors.New("guest package installation exceeded its deadline"))
		}
		return result, probeError("GUEST_PROVISIONING_INSTALL_FAILED", errors.New("guest package installation failed with code "+code))
	}
	return result, nil
}
