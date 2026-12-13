package guestprobe

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/provisioning"
)

const (
	maxProvisioningArtifactBytes = uint64(8) << 30
	maxProvisioningArtifactCount = 64
)

// ProvisioningArtifactTransferRequest binds a fetched plan to one authenticated
// guest session. Artifact paths must be the files created by provisioning.Fetch.
type ProvisioningArtifactTransferRequest struct {
	Session   GuestCommandSession
	PlanID    string
	Artifacts []provisioning.ArtifactResult
}

// StagedProvisioningArtifact identifies one verified file uploaded into the
// current guest runner's private directory. The path is temporary to this run.
type StagedProvisioningArtifact struct {
	ID        string `json:"id"`
	Path      string `json:"path"`
	SizeBytes uint64 `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

// ProvisioningArtifactTransferResult contains only plan and artifact identity;
// it never returns source URLs or host credential paths.
type ProvisioningArtifactTransferResult struct {
	PlanID     string                       `json:"plan_id"`
	TransferID string                       `json:"transfer_id"`
	Artifacts  []StagedProvisioningArtifact `json:"artifacts"`
}

// TransferProvisioningArtifacts rechecks each host artifact and uploads it
// through host-key-pinned SFTP. A unique guest path avoids overwriting files
// from another transfer attempt. Partial uploads are removed on failure.
func TransferProvisioningArtifacts(ctx context.Context, request ProvisioningArtifactTransferRequest) (ProvisioningArtifactTransferResult, error) {
	if ctx == nil {
		return ProvisioningArtifactTransferResult{}, probeError("GUEST_PROVISIONING_TRANSFER_INVALID", errors.New("context is required"))
	}
	if err := ctx.Err(); err != nil {
		return ProvisioningArtifactTransferResult{}, err
	}
	if !validProvisioningID(request.PlanID) || len(request.Artifacts) == 0 || len(request.Artifacts) > maxProvisioningArtifactCount {
		return ProvisioningArtifactTransferResult{}, probeError("GUEST_PROVISIONING_TRANSFER_INVALID", errors.New("plan identity or artifact count is invalid"))
	}
	if request.Session.SFTPProgram == "" {
		request.Session.SFTPProgram = DefaultSFTPProgram
	}
	if err := validateGuestCommandSession(request.Session); err != nil {
		return ProvisioningArtifactTransferResult{}, probeError("GUEST_PROVISIONING_TRANSFER_INVALID", err)
	}
	if err := requirePrivateDirectory(filepath.Join(request.Session.RunDir, "provisioning-artifacts")); err != nil {
		return ProvisioningArtifactTransferResult{}, probeError("GUEST_PROVISIONING_ARTIFACT_INVALID", errors.New("artifact staging directory is unavailable or unsafe"))
	}
	if err := requirePrivateDirectory(filepath.Join(request.Session.RunDir, "provisioning-artifacts", request.PlanID)); err != nil {
		return ProvisioningArtifactTransferResult{}, probeError("GUEST_PROVISIONING_ARTIFACT_INVALID", errors.New("artifact plan directory is unavailable or unsafe"))
	}
	seen := make(map[string]struct{}, len(request.Artifacts))
	localPaths := make([]string, len(request.Artifacts))
	for index, artifact := range request.Artifacts {
		if !validProvisioningID(artifact.ID) {
			return ProvisioningArtifactTransferResult{}, probeError("GUEST_PROVISIONING_TRANSFER_INVALID", errors.New("artifact identity is invalid"))
		}
		if _, exists := seen[artifact.ID]; exists {
			return ProvisioningArtifactTransferResult{}, probeError("GUEST_PROVISIONING_TRANSFER_INVALID", errors.New("artifact identifiers must be unique"))
		}
		seen[artifact.ID] = struct{}{}
		if artifact.SizeBytes == 0 || artifact.SizeBytes > maxProvisioningArtifactBytes || !validSHA256(artifact.SHA256) {
			return ProvisioningArtifactTransferResult{}, probeError("GUEST_PROVISIONING_TRANSFER_INVALID", errors.New("artifact size or digest is invalid"))
		}
		want := filepath.Join(request.Session.RunDir, "provisioning-artifacts", request.PlanID, artifact.ID)
		if !filepath.IsAbs(artifact.Path) || filepath.Clean(artifact.Path) != artifact.Path || artifact.Path != want {
			return ProvisioningArtifactTransferResult{}, probeError("GUEST_PROVISIONING_TRANSFER_INVALID", errors.New("artifact path is outside its plan directory"))
		}
		if err := verifyProvisioningArtifactFile(artifact); err != nil {
			return ProvisioningArtifactTransferResult{}, probeError("GUEST_PROVISIONING_ARTIFACT_INVALID", err)
		}
		localPaths[index] = artifact.Path
	}
	nonce, err := provisioningTransferNonce()
	if err != nil {
		return ProvisioningArtifactTransferResult{}, probeError("GUEST_PROVISIONING_TRANSFER_FAILED", errors.New("could not create private transfer identity"))
	}
	result := ProvisioningArtifactTransferResult{PlanID: request.PlanID, TransferID: nonce, Artifacts: make([]StagedProvisioningArtifact, 0, len(request.Artifacts))}
	commands := make([]string, 0, len(request.Artifacts)*2)
	for index, artifact := range request.Artifacts {
		remotePath := request.Session.Deployment.RemoteDirectory + "/.macemu-provisioning-" + nonce + "-" + artifact.ID
		local, quoteErr := sftpQuote(localPaths[index])
		if quoteErr != nil {
			return ProvisioningArtifactTransferResult{}, probeError("GUEST_PROVISIONING_TRANSFER_INVALID", quoteErr)
		}
		remote, quoteErr := sftpQuote(remotePath)
		if quoteErr != nil {
			return ProvisioningArtifactTransferResult{}, probeError("GUEST_PROVISIONING_TRANSFER_INVALID", quoteErr)
		}
		commands = append(commands, "put "+local+" "+remote, "chmod 600 "+remote)
		result.Artifacts = append(result.Artifacts, StagedProvisioningArtifact{ID: artifact.ID, Path: remotePath, SizeBytes: artifact.SizeBytes, SHA256: artifact.SHA256})
	}
	transportRequest := GuestSourceTransferRequest{
		SSHProgram: request.Session.SSHProgram, SFTPProgram: request.Session.SFTPProgram,
		Port: request.Session.Port, Credentials: request.Session.Credentials, RunDir: request.Session.RunDir,
		Deployment: request.Session.Deployment, Timeout: request.Session.Timeout,
	}
	operationContext, cancel := context.WithTimeout(ctx, request.Session.Timeout)
	err = runGuestSFTP(operationContext, transportRequest, Request{
		Port: request.Session.Port, Credentials: request.Session.Credentials, Timeout: boundedConnectTimeout(request.Session.Timeout),
	}, strings.Join(commands, "\n")+"\n")
	if err != nil {
		cleanupProvisioningArtifacts(request.Session, result)
		classified := classifyGuestProvisioningTransferFailure(ctx, operationContext, guestSourceFailureStderr(err), err)
		cancel()
		return ProvisioningArtifactTransferResult{}, classified
	}
	for _, artifact := range result.Artifacts {
		if err := verifyProvisioningArtifactRemote(ctx, operationContext, request.Session, artifact); err != nil {
			cleanupProvisioningArtifacts(request.Session, result)
			cancel()
			return ProvisioningArtifactTransferResult{}, err
		}
	}
	cancel()
	if err := ctx.Err(); err != nil {
		cleanupProvisioningArtifacts(request.Session, result)
		return ProvisioningArtifactTransferResult{}, err
	}
	return result, nil
}

func verifyProvisioningArtifactRemote(parent, operation context.Context, session GuestCommandSession, artifact StagedProvisioningArtifact) error {
	remoteCommand := "exec /usr/bin/shasum -a 256 -- " + shellQuote(artifact.Path)
	request := Request{Port: session.Port, Credentials: session.Credentials, Timeout: boundedConnectTimeout(session.Timeout)}
	command := exec.CommandContext(operation, session.SSHProgram, sshCommandArgs(request, remoteCommand)...)
	command.Dir = session.RunDir
	command.Env = []string{"HOME=" + session.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	stdout := &boundedBuffer{limit: maximumOutputSize}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	command.Stdout = stdout
	command.Stderr = stderr
	if err := command.Run(); err != nil {
		return classifyGuestProvisioningTransferFailure(parent, operation, stderr.String(), err)
	}
	if stdout.Overflow || stderr.Overflow {
		return probeError("GUEST_PROVISIONING_TRANSFER_FAILED", errors.New("remote artifact verification output exceeded its limit"))
	}
	want := artifact.SHA256 + "  " + artifact.Path + "\n"
	if stdout.String() != want {
		return probeError("GUEST_PROVISIONING_ARTIFACT_MISMATCH", errors.New("guest artifact size or SHA-256 does not match its pinned result"))
	}
	return nil
}

// CleanupProvisioningArtifacts removes only the files named by a matching
// transfer result from this deployed runner directory.
func CleanupProvisioningArtifacts(ctx context.Context, session GuestCommandSession, result ProvisioningArtifactTransferResult) error {
	if ctx == nil {
		return probeError("GUEST_PROVISIONING_TRANSFER_INVALID", errors.New("context is required"))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if session.SFTPProgram == "" {
		session.SFTPProgram = DefaultSFTPProgram
	}
	if err := validateGuestCommandSession(session); err != nil {
		return probeError("GUEST_PROVISIONING_TRANSFER_INVALID", err)
	}
	if err := validateProvisioningTransferResult(session, result); err != nil {
		return probeError("GUEST_PROVISIONING_TRANSFER_INVALID", err)
	}
	commands := make([]string, 0, len(result.Artifacts))
	for _, artifact := range result.Artifacts {
		remote, err := sftpQuote(artifact.Path)
		if err != nil {
			return probeError("GUEST_PROVISIONING_TRANSFER_INVALID", err)
		}
		commands = append(commands, "-rm "+remote)
	}
	operationContext, cancel := context.WithTimeout(ctx, session.Timeout)
	request := GuestSourceTransferRequest{
		SSHProgram: session.SSHProgram, SFTPProgram: session.SFTPProgram,
		Port: session.Port, Credentials: session.Credentials, RunDir: session.RunDir,
		Deployment: session.Deployment, Timeout: session.Timeout,
	}
	err := runGuestSFTP(operationContext, request, Request{
		Port: session.Port, Credentials: session.Credentials, Timeout: boundedConnectTimeout(session.Timeout),
	}, strings.Join(commands, "\n")+"\n")
	if err != nil {
		classified := classifyGuestProvisioningTransferFailure(ctx, operationContext, guestSourceFailureStderr(err), err)
		cancel()
		return classified
	}
	cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func classifyGuestProvisioningTransferFailure(parent, operation context.Context, stderr string, err error) error {
	classified := classifyGuestSourceFailure(parent, operation, "SFTP", stderr, err)
	var probeErr *ProbeError
	if !errors.As(classified, &probeErr) {
		return probeError("GUEST_PROVISIONING_TRANSFER_FAILED", errors.New("SFTP upload failed"))
	}
	switch probeErr.Code {
	case "GUEST_SOURCE_TRANSFER_CANCELLED":
		return probeError("GUEST_PROVISIONING_TRANSFER_CANCELLED", probeErr.Err)
	case "GUEST_SOURCE_TRANSFER_TIMEOUT":
		return probeError("GUEST_PROVISIONING_TRANSFER_TIMEOUT", probeErr.Err)
	case "GUEST_SOURCE_TRANSFER_FAILED":
		return probeError("GUEST_PROVISIONING_TRANSFER_FAILED", errors.New("SFTP upload failed"))
	default:
		return classified
	}
}

func verifyProvisioningArtifactFile(artifact provisioning.ArtifactResult) error {
	fileInfo, err := os.Lstat(artifact.Path)
	if err != nil {
		return errors.New("artifact file is unavailable")
	}
	if fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() || fileInfo.Mode().Perm() != 0o600 || fileInfo.Size() < 0 || uint64(fileInfo.Size()) != artifact.SizeBytes {
		return errors.New("artifact file is not a matching private regular file")
	}
	file, err := os.Open(artifact.Path)
	if err != nil {
		return errors.New("artifact file could not be opened")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(fileInfo, opened) || !opened.Mode().IsRegular() || opened.Mode().Perm() != 0o600 || uint64(opened.Size()) != artifact.SizeBytes {
		return errors.New("artifact file changed while opening")
	}
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(file, int64(artifact.SizeBytes)+1))
	if err != nil || uint64(written) != artifact.SizeBytes || hex.EncodeToString(hash.Sum(nil)) != artifact.SHA256 {
		return errors.New("artifact file size or SHA-256 does not match its pinned result")
	}
	return nil
}

func cleanupProvisioningArtifacts(session GuestCommandSession, result ProvisioningArtifactTransferResult) {
	if len(result.Artifacts) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session.Timeout = 5 * time.Second
	_ = CleanupProvisioningArtifacts(ctx, session, result)
}

func validateProvisioningTransferResult(session GuestCommandSession, result ProvisioningArtifactTransferResult) error {
	if !validProvisioningID(result.PlanID) || len(result.TransferID) != 24 || strings.ToLower(result.TransferID) != result.TransferID {
		return errors.New("provisioning transfer identity is invalid")
	}
	if decoded, err := hex.DecodeString(result.TransferID); err != nil || len(decoded) != 12 {
		return errors.New("provisioning transfer identity is invalid")
	}
	if len(result.Artifacts) == 0 || len(result.Artifacts) > maxProvisioningArtifactCount {
		return errors.New("provisioning transfer artifact count is invalid")
	}
	seen := make(map[string]struct{}, len(result.Artifacts))
	for _, artifact := range result.Artifacts {
		if !validProvisioningID(artifact.ID) || artifact.SizeBytes == 0 || artifact.SizeBytes > maxProvisioningArtifactBytes ||
			!validSHA256(artifact.SHA256) || strings.ToLower(artifact.SHA256) != artifact.SHA256 {
			return errors.New("provisioning transfer artifact is invalid")
		}
		if _, exists := seen[artifact.ID]; exists {
			return errors.New("provisioning transfer artifact identifiers are not unique")
		}
		seen[artifact.ID] = struct{}{}
		want := session.Deployment.RemoteDirectory + "/.macemu-provisioning-" + result.TransferID + "-" + artifact.ID
		if artifact.Path != want {
			return errors.New("provisioning transfer path does not match its private identity")
		}
	}
	return nil
}

func validProvisioningID(value string) bool {
	if value == "" || len(value) > 128 || value == "." || value == ".." || strings.TrimSpace(value) != value {
		return false
	}
	for index, character := range value {
		valid := character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '-' || character == '_' || character == '.'
		if !valid || index == 0 && !(character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9') {
			return false
		}
	}
	return true
}

func provisioningTransferNonce() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func boundedConnectTimeout(timeout time.Duration) time.Duration {
	if timeout > 10*time.Second {
		return 10 * time.Second
	}
	return timeout
}
