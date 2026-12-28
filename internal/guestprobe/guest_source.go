package guestprobe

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
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprotocol"
	"github.com/zxcv859500/macemu/internal/job"
)

const guestSourceCleanupTimeout = 2 * time.Minute

// GuestSourceTransferRequest supplies the canonical dispatch ticket, verified
// source archive, and deployed runner needed to extract a job in the guest.
type GuestSourceTransferRequest struct {
	SSHProgram        string
	SFTPProgram       string
	Port              int
	Credentials       Credentials
	RunDir            string
	Deployment        RunnerDeployment
	Ticket            job.DispatchTicket
	Spec              job.Spec
	SourceArchivePath string
	Timeout           time.Duration
}

// GuestSourceTransferResult contains the identity and digest-bound extraction
// report returned by the guest runner.
type GuestSourceTransferResult struct {
	JobRoot string            `json:"job_root"`
	Archive job.ArchiveResult `json:"archive"`
}

// TransferAndExtractGuestSource securely uploads a spec-bound archive with
// SFTP, asks the runner to extract it with the shared safe archive validator,
// and removes the transferred archive before returning.
func TransferAndExtractGuestSource(ctx context.Context, request GuestSourceTransferRequest) (GuestSourceTransferResult, error) {
	if ctx == nil {
		return GuestSourceTransferResult{}, probeError("GUEST_SOURCE_TRANSFER_INVALID", errors.New("context is required"))
	}
	if request.SFTPProgram == "" {
		request.SFTPProgram = DefaultSFTPProgram
	}
	if request.Timeout <= 0 || request.Timeout > maximumGuestCommandSessionTimeout {
		return GuestSourceTransferResult{}, probeError("GUEST_SOURCE_TRANSFER_INVALID", errors.New("source transfer timeout is out of range"))
	}
	if err := validateGuestCommandSession(GuestCommandSession{
		SSHProgram: request.SSHProgram, Port: request.Port, Credentials: request.Credentials,
		RunDir: request.RunDir, Deployment: request.Deployment, Timeout: request.Timeout,
	}); err != nil {
		return GuestSourceTransferResult{}, probeError("GUEST_SOURCE_TRANSFER_INVALID", err)
	}
	if err := requireRegularExecutable(request.SFTPProgram); err != nil {
		return GuestSourceTransferResult{}, probeError("GUEST_SOURCE_TRANSFER_INVALID", fmt.Errorf("SFTP program: %w", err))
	}
	if err := request.Spec.Validate(job.DefaultPolicy()); err != nil {
		return GuestSourceTransferResult{}, probeError("GUEST_SOURCE_TRANSFER_INVALID", err)
	}
	if request.Timeout < time.Duration(request.Spec.TimeoutSeconds)*time.Second+5*time.Second {
		return GuestSourceTransferResult{}, probeError("GUEST_SOURCE_TRANSFER_INVALID", errors.New("source transfer timeout must cover the extraction deadline and cleanup"))
	}
	if err := validateGuestSourceArchivePath(request.Spec.Source.Archive); err != nil {
		return GuestSourceTransferResult{}, probeError("GUEST_SOURCE_TRANSFER_INVALID", err)
	}
	wireRequest, err := guestprotocol.NewSourceExtractRequest(request.Ticket, request.Spec)
	if err != nil {
		return GuestSourceTransferResult{}, probeError("GUEST_SOURCE_TRANSFER_INVALID", err)
	}
	encodedRequest, err := guestprotocol.EncodeSourceExtractRequest(wireRequest)
	if err != nil {
		return GuestSourceTransferResult{}, probeError("GUEST_SOURCE_TRANSFER_INVALID", err)
	}
	uploadNonce, err := guestRunnerNonce()
	if err != nil {
		return GuestSourceTransferResult{}, probeError("GUEST_SOURCE_TRANSFER_FAILED", errors.New("could not create private source staging identity"))
	}
	stagedPath, sourceSize, sourceSHA, err := stageGuestSourceArchive(request.RunDir, request.SourceArchivePath, request.Spec.Source.SHA256, uploadNonce)
	if err != nil {
		return GuestSourceTransferResult{}, probeError("GUEST_SOURCE_ARCHIVE_INVALID", err)
	}
	defer os.Remove(stagedPath)
	remoteArchivePath := request.Deployment.RemoteDirectory + "/" + request.Spec.Source.Archive
	transportTimeout := request.Timeout
	if transportTimeout > 10*time.Second {
		transportTimeout = 10 * time.Second
	}
	transport := Request{Port: request.Port, Credentials: request.Credentials, Timeout: transportTimeout}
	uploadContext, cancelUpload := context.WithTimeout(ctx, request.Timeout)
	uploadErr := uploadGuestSourceArchive(uploadContext, request, transport, stagedPath, remoteArchivePath)
	cancelUpload()
	if uploadErr != nil {
		cleanupPartialGuestSourceArchive(request, transport, remoteArchivePath)
		return GuestSourceTransferResult{}, classifyGuestSourceFailure(ctx, uploadContext, "SFTP", guestSourceFailureStderr(uploadErr), uploadErr)
	}

	extractContext, cancelExtract := context.WithTimeout(ctx, request.Timeout)
	response, extractErr := extractGuestSourceArchive(extractContext, request, transport, encodedRequest)
	cancelExtract()
	if extractErr != nil {
		cleanupPartialGuestSourceArchive(request, transport, remoteArchivePath)
		return GuestSourceTransferResult{}, classifyGuestSourceFailure(ctx, extractContext, "SSH", extractErr.stderr, extractErr.err)
	}
	if response.RunID != request.Ticket.RunID || response.JobID != request.Ticket.JobID || response.RequestID != request.Ticket.RequestID ||
		response.Nonce != request.Ticket.Nonce || response.SpecDigest != request.Ticket.SpecDigest ||
		response.JobRoot != request.Deployment.RemoteDirectory+"/"+guestprotocol.GuestJobRootName ||
		!strings.EqualFold(response.Archive.SHA256, request.Spec.Source.SHA256) || response.Archive.ArchiveBytes != sourceSize {
		cleanupPartialGuestSourceArchive(request, transport, remoteArchivePath)
		return GuestSourceTransferResult{}, guestCommandProtocolError("guest source extraction result does not match its dispatch ticket or archive")
	}
	cleanupTransport := transport
	cleanupTransport.Timeout = guestSourceCleanupTimeout
	cleanupContext, cancelCleanup := context.WithTimeout(ctx, guestSourceCleanupTimeout)
	cleanupErr := cleanupGuestSourceArchiveContext(cleanupContext, request, cleanupTransport, remoteArchivePath)
	cancelCleanup()
	if cleanupErr != nil {
		cleanupPartialGuestSourceArchive(request, transport, remoteArchivePath)
		return GuestSourceTransferResult{}, probeError("GUEST_SOURCE_CLEANUP_FAILED", errors.New("could not remove the transferred guest source archive"))
	}
	if err := os.Remove(stagedPath); err != nil {
		return GuestSourceTransferResult{}, probeError("GUEST_SOURCE_TRANSFER_FAILED", errors.New("could not remove the private staged source archive"))
	}
	if !strings.EqualFold(sourceSHA, request.Spec.Source.SHA256) {
		return GuestSourceTransferResult{}, probeError("GUEST_SOURCE_ARCHIVE_INVALID", errors.New("staged source archive digest changed before completion"))
	}
	return GuestSourceTransferResult{JobRoot: response.JobRoot, Archive: response.Archive}, nil
}

func validateGuestSourceArchivePath(value string) error {
	if value == "" || filepath.IsAbs(value) || strings.Contains(value, "\\") || strings.ContainsAny(value, "\x00\r\n") {
		return errors.New("source archive path is invalid for private guest upload")
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == ".." || part == "." {
			return errors.New("source archive path contains an unsafe component")
		}
	}
	first := strings.Split(value, "/")[0]
	if first == guestprotocol.GuestJobRootName || first == "macemu-guest-runner" {
		return errors.New("source archive path collides with a reserved guest runner path")
	}
	return nil
}

func stageGuestSourceArchive(runDir, sourcePath, expectedSHA, nonce string) (string, int64, string, error) {
	if !filepath.IsAbs(sourcePath) || filepath.Clean(sourcePath) != sourcePath {
		return "", 0, "", errors.New("source archive path must be absolute and clean")
	}
	if err := requirePrivateDirectory(runDir); err != nil {
		return "", 0, "", err
	}
	relative, err := filepath.Rel(runDir, sourcePath)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", 0, "", errors.New("source archive must be staged beneath the private run directory")
	}
	current := runDir
	parts := strings.Split(relative, string(filepath.Separator))
	for index, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return "", 0, "", err
		}
		if info.Mode()&os.ModeSymlink != 0 || index < len(parts)-1 && (!info.IsDir() || info.Mode().Perm()&0o077 != 0) {
			return "", 0, "", errors.New("source archive path contains a symlink or non-private directory")
		}
		if index == len(parts)-1 && (!info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0) {
			return "", 0, "", errors.New("source archive must be a private regular file")
		}
	}
	sourceInfo, err := os.Lstat(sourcePath)
	if err != nil {
		return "", 0, "", err
	}
	if err := job.ValidateArchiveSize(sourceInfo.Size(), job.DefaultPolicy()); err != nil {
		return "", 0, "", err
	}
	source, err := os.Open(sourcePath)
	if err != nil {
		return "", 0, "", err
	}
	defer source.Close()
	openedInfo, err := source.Stat()
	if err != nil || !os.SameFile(sourceInfo, openedInfo) || openedInfo.Size() != sourceInfo.Size() {
		if err != nil {
			return "", 0, "", err
		}
		return "", 0, "", errors.New("source archive changed while opening")
	}
	stagePath := filepath.Join(runDir, ".macemu-source-upload-"+nonce+".tmp")
	staged, err := os.OpenFile(stagePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", 0, "", err
	}
	hash := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(staged, hash), io.LimitReader(source, job.DefaultPolicy().MaxArchiveBytes+1))
	if copyErr == nil && written != sourceInfo.Size() {
		copyErr = errors.New("source archive size changed while staging")
	}
	actualSHA := hex.EncodeToString(hash.Sum(nil))
	if copyErr == nil && !strings.EqualFold(actualSHA, expectedSHA) {
		copyErr = job.ErrArchiveDigestMismatch
	}
	if copyErr == nil {
		copyErr = staged.Sync()
	}
	closeErr := staged.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(stagePath)
		return "", 0, "", errors.Join(copyErr, closeErr)
	}
	return stagePath, written, actualSHA, nil
}

func uploadGuestSourceArchive(ctx context.Context, request GuestSourceTransferRequest, transport Request, stagedPath, remoteArchivePath string) error {
	commands := make([]string, 0, strings.Count(request.Spec.Source.Archive, "/")*2+3)
	components := strings.Split(request.Spec.Source.Archive, "/")
	remoteParent := request.Deployment.RemoteDirectory
	for _, component := range components[:len(components)-1] {
		remoteParent += "/" + component
		quoted, err := sftpQuote(remoteParent)
		if err != nil {
			return err
		}
		commands = append(commands, "mkdir "+quoted, "chmod 700 "+quoted)
	}
	local, err := sftpQuote(stagedPath)
	if err != nil {
		return err
	}
	remote, err := sftpQuote(remoteArchivePath)
	if err != nil {
		return err
	}
	commands = append(commands, "put "+local+" "+remote, "chmod 600 "+remote)
	return runGuestSFTP(ctx, request, transport, strings.Join(commands, "\n")+"\n")
}

func runGuestSFTP(ctx context.Context, request GuestSourceTransferRequest, transport Request, batch string) error {
	cmd := exec.CommandContext(ctx, request.SFTPProgram, sftpCommandArgs(transport)...)
	cmd.Dir = request.RunDir
	cmd.Env = []string{"HOME=" + request.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin = strings.NewReader(batch)
	stdout := &boundedBuffer{limit: maximumOutputSize}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if stdout.Overflow || stderr.Overflow {
		return &guestSourceTransportFailure{err: errors.New("SFTP diagnostics exceeded their size limit"), stderr: stderr.String()}
	}
	if err != nil {
		return &guestSourceTransportFailure{err: err, stderr: stderr.String()}
	}
	return nil
}

type guestSourceTransportFailure struct {
	err    error
	stderr string
}

func (failure *guestSourceTransportFailure) Error() string { return "guest source SFTP failed" }
func (failure *guestSourceTransportFailure) Unwrap() error { return failure.err }

func guestSourceFailureStderr(err error) string {
	var failure *guestSourceTransportFailure
	if errors.As(err, &failure) {
		return failure.stderr
	}
	return ""
}

type guestSourceExtractFailure struct {
	err    error
	stderr string
}

func extractGuestSourceArchive(ctx context.Context, request GuestSourceTransferRequest, transport Request, encodedRequest []byte) (guestprotocol.SourceExtractResult, *guestSourceExtractFailure) {
	remoteCommand := "exec " + request.Deployment.RemoteRunnerPath + " --extract " + request.Deployment.RemoteDirectory
	cmd := exec.CommandContext(ctx, request.SSHProgram, sshCommandArgs(transport, remoteCommand)...)
	cmd.Dir = request.RunDir
	cmd.Env = []string{"HOME=" + request.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(encodedRequest)
	stdout := &boundedBuffer{limit: guestprotocol.MaxExtractResponseBytes}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return guestprotocol.SourceExtractResult{}, &guestSourceExtractFailure{err: err, stderr: stderr.String()}
	}
	if stdout.Overflow || stderr.Overflow {
		return guestprotocol.SourceExtractResult{}, &guestSourceExtractFailure{err: errors.New("guest source extraction output exceeded its limit"), stderr: stderr.String()}
	}
	result, err := guestprotocol.DecodeSourceExtractResult(stdout.buffer.Bytes())
	if err != nil {
		return guestprotocol.SourceExtractResult{}, &guestSourceExtractFailure{err: err, stderr: stderr.String()}
	}
	return result, nil
}

func cleanupGuestSourceArchiveContext(ctx context.Context, request GuestSourceTransferRequest, transport Request, remoteArchivePath string) error {
	return cleanupGuestSourceArchiveContextMode(ctx, request, transport, remoteArchivePath, false)
}

func cleanupPartialGuestSourceArchive(request GuestSourceTransferRequest, transport Request, remoteArchivePath string) {
	ctx, cancel := context.WithTimeout(context.Background(), guestSourceCleanupTimeout)
	defer cancel()
	transport.Timeout = guestSourceCleanupTimeout
	_ = cleanupGuestSourceArchiveContextMode(ctx, request, transport, remoteArchivePath, true)
}

func cleanupGuestSourceArchiveContextMode(ctx context.Context, request GuestSourceTransferRequest, transport Request, remoteArchivePath string, ignoreMissing bool) error {
	remote, err := sftpQuote(remoteArchivePath)
	if err != nil {
		return err
	}
	removePrefix := ""
	if ignoreMissing {
		removePrefix = "-"
	}
	commands := []string{removePrefix + "rm " + remote}
	components := strings.Split(request.Spec.Source.Archive, "/")
	parents := make([]string, 0, len(components)-1)
	parent := request.Deployment.RemoteDirectory
	for _, component := range components[:len(components)-1] {
		parent += "/" + component
		parents = append(parents, parent)
	}
	for index := len(parents) - 1; index >= 0; index-- {
		quoted, err := sftpQuote(parents[index])
		if err != nil {
			return err
		}
		commands = append(commands, removePrefix+"rmdir "+quoted)
	}
	return runGuestSFTP(ctx, request, transport, strings.Join(commands, "\n")+"\n")
}

func classifyGuestSourceFailure(parent, operation context.Context, phase, stderr string, err error) error {
	if parent.Err() != nil {
		return probeError("GUEST_SOURCE_TRANSFER_CANCELLED", parent.Err())
	}
	if operation.Err() != nil && errors.Is(operation.Err(), context.DeadlineExceeded) {
		return probeError("GUEST_SOURCE_TRANSFER_TIMEOUT", context.DeadlineExceeded)
	}
	message := strings.ToLower(stderr)
	if phase == "SSH" && strings.Contains(message, "guest runner source extraction failed") {
		return probeError("GUEST_SOURCE_EXTRACTION_FAILED", errors.New("guest source archive failed validation or extraction"))
	}
	if strings.Contains(message, "host key verification failed") || strings.Contains(message, "remote host identification has changed") {
		return probeError("SSH_HOST_KEY_REJECTED", errors.New("OpenSSH rejected the enrolled guest host key"))
	}
	if strings.Contains(message, "permission denied") {
		return probeError("SSH_AUTHENTICATION_FAILED", errors.New("public-key authentication was rejected"))
	}
	if strings.Contains(message, "connection refused") || strings.Contains(message, "connection timed out") || strings.Contains(message, "no route to host") {
		return probeError("SSH_UNAVAILABLE", errors.New("loopback SSH forwarding is not reachable"))
	}
	failure := probeError("GUEST_SOURCE_TRANSFER_FAILED", fmt.Errorf("%s phase failed", phase))
	failure.privateDiagnostic = guestSourceTransferPrivateDiagnostic(phase, stderr, err)
	return failure
}

const maximumGuestSourcePrivateDiagnosticBytes = 4096

func guestSourceTransferPrivateDiagnostic(phase, stderr string, err error) string {
	parts := []string{phase + " phase failed"}
	if err != nil {
		rootErr := err
		for errors.Unwrap(rootErr) != nil {
			rootErr = errors.Unwrap(rootErr)
		}
		parts = append(parts, "process_error="+rootErr.Error())
	}
	if stderr = strings.TrimSpace(stderr); stderr != "" {
		parts = append(parts, "stderr="+stderr)
	}
	diagnostic := strings.Join(parts, "; ")
	if len(diagnostic) > maximumGuestSourcePrivateDiagnosticBytes {
		diagnostic = strings.ToValidUTF8(diagnostic[:maximumGuestSourcePrivateDiagnosticBytes], "")
	}
	return diagnostic
}
