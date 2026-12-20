package guestprobe

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"debug/macho"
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
)

const (
	DefaultSFTPProgram       = "/usr/bin/sftp"
	maxGuestRunnerBinarySize = 64 << 20
	guestRunnerRemotePrefix  = guestprotocol.GuestRunnerRemotePrefix
)

// RunnerDeploymentRequest supplies only host-side inputs needed to copy the
// pinned Darwin/arm64 helper and authenticate its protocol handshake.
type RunnerDeploymentRequest struct {
	SSHProgram       string
	SFTPProgram      string
	Port             int
	Credentials      Credentials
	RunDir           string
	RunnerBinaryPath string
	RunnerSHA256     string
	Timeout          time.Duration
}

// RunnerDeployment records the exact per-session remote path and verified
// inputs. It contains no private-key bytes or secret values.
type RunnerDeployment struct {
	ProtocolVersion    int    `json:"protocol_version"`
	Nonce              string `json:"nonce"`
	RemoteDirectory    string `json:"remote_directory"`
	RemoteRunnerPath   string `json:"remote_runner_path"`
	RunnerSHA256       string `json:"runner_sha256"`
	IdentityFileSHA256 string `json:"identity_file_sha256"`
	KnownHostsSHA256   string `json:"known_hosts_sha256"`
}

// DeployGuestRunner uploads an exact, locally verified Darwin/arm64 runner
// through strict OpenSSH SFTP and proves that the copied helper returns the
// expected protocol version and fresh nonce over pinned-key SSH.
func DeployGuestRunner(ctx context.Context, request RunnerDeploymentRequest) (RunnerDeployment, error) {
	if ctx == nil {
		return RunnerDeployment{}, probeError("GUEST_RUNNER_DEPLOY_INVALID", errors.New("context is required"))
	}
	if err := validateRunnerDeploymentRequest(request); err != nil {
		return RunnerDeployment{}, probeError("GUEST_RUNNER_DEPLOY_INVALID", err)
	}
	runnerSHA, err := verifyRunnerBinary(request.RunnerBinaryPath, request.RunnerSHA256)
	if err != nil {
		return RunnerDeployment{}, probeError("GUEST_RUNNER_BINARY_INVALID", err)
	}
	identitySHA, err := secureFileSHA256(request.Credentials.IdentityFile)
	if err != nil {
		return RunnerDeployment{}, probeError("SSH_CREDENTIAL_UNAVAILABLE", fmt.Errorf("inspect private identity: %w", err))
	}
	knownHostsSHA, err := secureFileSHA256(request.Credentials.KnownHostsFile)
	if err != nil {
		return RunnerDeployment{}, probeError("SSH_HOST_KEY_UNAVAILABLE", fmt.Errorf("inspect pinned host keys: %w", err))
	}
	nonce, err := guestRunnerNonce()
	if err != nil {
		return RunnerDeployment{}, probeError("GUEST_RUNNER_DEPLOY_FAILED", errors.New("could not create a deployment nonce"))
	}
	remoteDirectory := guestRunnerRemotePrefix + nonce
	remoteRunner := remoteDirectory + "/macemu-guest-runner"
	uploadPath, err := stageRunnerBinary(request.RunDir, request.RunnerBinaryPath, runnerSHA, nonce)
	if err != nil {
		return RunnerDeployment{}, probeError("GUEST_RUNNER_BINARY_INVALID", err)
	}
	deployCtx, cancel := context.WithTimeout(ctx, request.Timeout)
	defer cancel()
	transportRequest := Request{Port: request.Port, Credentials: request.Credentials, Timeout: request.Timeout}
	uploadRequest := request
	uploadRequest.RunnerBinaryPath = uploadPath
	uploadErr := uploadGuestRunner(deployCtx, uploadRequest, transportRequest, remoteDirectory, remoteRunner)
	removeErr := os.Remove(uploadPath)
	if uploadErr != nil {
		if ctx.Err() == nil && deployCtx.Err() == nil {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = cleanupGuestRunner(cleanupCtx, request, transportRequest, remoteDirectory, remoteRunner)
			cleanupCancel()
		}
		return RunnerDeployment{}, classifyRunnerDeploymentFailure(ctx, deployCtx, "SFTP", uploadErr)
	}
	if removeErr != nil {
		if ctx.Err() == nil && deployCtx.Err() == nil {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = cleanupGuestRunner(cleanupCtx, request, transportRequest, remoteDirectory, remoteRunner)
			cleanupCancel()
		}
		return RunnerDeployment{}, probeError("GUEST_RUNNER_DEPLOY_FAILED", errors.New("could not remove the private staged runner copy"))
	}
	if err := signGuestRunner(deployCtx, request, transportRequest, remoteRunner); err != nil {
		if ctx.Err() == nil && deployCtx.Err() == nil {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = cleanupGuestRunner(cleanupCtx, request, transportRequest, remoteDirectory, remoteRunner)
			cleanupCancel()
		}
		return RunnerDeployment{}, classifyGuestRunnerSigningFailure(ctx, deployCtx, err)
	}
	if err := verifyGuestRunnerHandshake(deployCtx, request, transportRequest, remoteRunner, nonce); err != nil {
		if ctx.Err() == nil && deployCtx.Err() == nil {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = cleanupGuestRunner(cleanupCtx, request, transportRequest, remoteDirectory, remoteRunner)
			cleanupCancel()
		}
		return RunnerDeployment{}, classifyRunnerDeploymentFailure(ctx, deployCtx, "SSH", err)
	}
	return RunnerDeployment{
		ProtocolVersion: 1, Nonce: nonce, RemoteDirectory: remoteDirectory, RemoteRunnerPath: remoteRunner,
		RunnerSHA256: runnerSHA, IdentityFileSHA256: identitySHA, KnownHostsSHA256: knownHostsSHA,
	}, nil
}

func stageRunnerBinary(runDir, sourcePath, expectedSHA, nonce string) (string, error) {
	sourceInfo, err := os.Lstat(sourcePath)
	if err != nil {
		return "", err
	}
	source, err := os.Open(sourcePath)
	if err != nil {
		return "", err
	}
	defer source.Close()
	openedInfo, err := source.Stat()
	if err != nil || !os.SameFile(sourceInfo, openedInfo) || openedInfo.Size() != sourceInfo.Size() {
		if err != nil {
			return "", err
		}
		return "", errors.New("pinned runner changed while staging")
	}
	stagePath := filepath.Join(runDir, ".macemu-runner-upload-"+nonce+".tmp")
	staged, err := os.OpenFile(stagePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(staged, hash), io.LimitReader(source, maxGuestRunnerBinarySize+1))
	if copyErr == nil && written != sourceInfo.Size() {
		copyErr = errors.New("pinned runner size changed while staging")
	}
	if copyErr == nil && hex.EncodeToString(hash.Sum(nil)) != expectedSHA {
		copyErr = errors.New("staged runner digest differs from the pinned binary")
	}
	if copyErr == nil {
		copyErr = staged.Sync()
	}
	closeErr := staged.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(stagePath)
		return "", errors.Join(copyErr, closeErr)
	}
	return stagePath, nil
}

func validateRunnerDeploymentRequest(request RunnerDeploymentRequest) error {
	if !filepath.IsAbs(request.SSHProgram) || !filepath.IsAbs(request.SFTPProgram) || !filepath.IsAbs(request.RunDir) || !filepath.IsAbs(request.RunnerBinaryPath) {
		return errors.New("SSH, SFTP, run, and runner-binary paths must be absolute")
	}
	if filepath.Clean(request.RunnerBinaryPath) != request.RunnerBinaryPath || request.Port < 1024 || request.Port > 65535 {
		return errors.New("runner-binary path or loopback port is invalid")
	}
	if request.Timeout <= 0 || request.Timeout > maximumSSHTimeout {
		return fmt.Errorf("deployment timeout must be between 1ns and %s", maximumSSHTimeout)
	}
	if !validSHA256(request.RunnerSHA256) || strings.ToLower(request.RunnerSHA256) != request.RunnerSHA256 {
		return errors.New("pinned runner SHA-256 must be 64 lowercase hexadecimal characters")
	}
	if err := ValidateInputs(request.SSHProgram, request.Credentials); err != nil {
		return err
	}
	if err := requireRegularExecutable(request.SFTPProgram); err != nil {
		return fmt.Errorf("SFTP program: %w", err)
	}
	if err := requirePrivateDirectory(request.RunDir); err != nil {
		return fmt.Errorf("run directory: %w", err)
	}
	return nil
}

func verifyRunnerBinary(path, expectedSHA string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("inspect pinned runner: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxGuestRunnerBinarySize || info.Mode().Perm()&0o111 == 0 || info.Mode().Perm()&0o022 != 0 {
		return "", errors.New("pinned runner must be a bounded executable regular file without group/world write permission")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() != info.Size() {
		if err != nil {
			return "", err
		}
		return "", errors.New("pinned runner changed while opening")
	}
	binary, err := macho.NewFile(file)
	if err != nil {
		return "", errors.New("pinned runner is not a thin Mach-O executable")
	}
	defer binary.Close()
	if binary.Cpu != macho.CpuArm64 || binary.Type != macho.TypeExec {
		return "", errors.New("pinned runner must be an ARM64 Mach-O executable")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(file, maxGuestRunnerBinarySize+1)); err != nil {
		return "", err
	}
	actual := hex.EncodeToString(hash.Sum(nil))
	if actual != expectedSHA {
		return "", errors.New("pinned runner digest does not match the expected SHA-256")
	}
	return actual, nil
}

func uploadGuestRunner(ctx context.Context, deployment RunnerDeploymentRequest, target Request, remoteDirectory, remoteRunner string) error {
	localPath, err := sftpQuote(deployment.RunnerBinaryPath)
	if err != nil {
		return err
	}
	remoteDirQuoted, err := sftpQuote(remoteDirectory)
	if err != nil {
		return err
	}
	remoteRunnerQuoted, err := sftpQuote(remoteRunner)
	if err != nil {
		return err
	}
	batch := "mkdir " + remoteDirQuoted + "\n" +
		"chmod 700 " + remoteDirQuoted + "\n" +
		"put " + localPath + " " + remoteRunnerQuoted + "\n" +
		"chmod 700 " + remoteRunnerQuoted + "\n"
	stdout := &boundedBuffer{limit: maximumOutputSize}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	cmd := exec.CommandContext(ctx, deployment.SFTPProgram, sftpCommandArgs(target)...)
	cmd.Dir = deployment.RunDir
	cmd.Env = []string{"HOME=" + deployment.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin = strings.NewReader(batch)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("SFTP batch failed: %w: %s", err, stderr.String())
	}
	if stdout.Overflow || stderr.Overflow {
		return errors.New("SFTP batch output exceeded its limit")
	}
	return nil
}

func cleanupGuestRunner(ctx context.Context, deployment RunnerDeploymentRequest, target Request, remoteDirectory, remoteRunner string) error {
	directory, err := sftpQuote(remoteDirectory)
	if err != nil {
		return err
	}
	runner, err := sftpQuote(remoteRunner)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, deployment.SFTPProgram, sftpCommandArgs(target)...)
	cmd.Dir = deployment.RunDir
	cmd.Env = []string{"HOME=" + deployment.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin = strings.NewReader("rm " + runner + "\nrmdir " + directory + "\n")
	cmd.Stdout = &boundedBuffer{limit: maximumOutputSize}
	cmd.Stderr = &boundedBuffer{limit: maximumOutputSize}
	return cmd.Run()
}

func sftpCommandArgs(request Request) []string {
	connectTimeout := int((request.Timeout + time.Second - 1) / time.Second)
	if connectTimeout < 1 {
		connectTimeout = 1
	}
	return []string{
		"-F", "/dev/null", "-b", "-", "-q",
		"-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "IdentityFile=none",
		"-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", "-o", "PreferredAuthentications=publickey",
		"-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "HostKeyAlias=" + request.Credentials.HostKeyAlias,
		"-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile=" + request.Credentials.KnownHostsFile,
		"-o", "CheckHostIP=no", "-o", "LogLevel=ERROR", "-o", fmt.Sprintf("ConnectTimeout=%d", connectTimeout),
		"-i", request.Credentials.IdentityFile, "-P", fmt.Sprintf("%d", request.Port), request.Credentials.Username + "@127.0.0.1",
	}
}

func sftpQuote(value string) (string, error) {
	if value == "" || strings.ContainsAny(value, "\x00\r\n") {
		return "", errors.New("SFTP path is empty or contains a control character")
	}
	value = strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(value)
	return "\"" + value + "\"", nil
}

// signGuestRunner adds a local ad hoc code signature after the pinned binary
// has been transferred and digest-checked. macOS AMFI rejects unsigned Mach-O
// executables even when they are launched from a user-writable data directory.
func signGuestRunner(ctx context.Context, deployment RunnerDeploymentRequest, target Request, remoteRunner string) error {
	remoteCommand := "/usr/bin/codesign --force --sign - --timestamp=none " + remoteRunner +
		" && /usr/bin/codesign --verify --strict " + remoteRunner
	stdout := &boundedBuffer{limit: maximumOutputSize}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	cmd := exec.CommandContext(ctx, deployment.SSHProgram, sshCommandArgs(target, remoteCommand)...)
	cmd.Dir = deployment.RunDir
	cmd.Env = []string{"HOME=" + deployment.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("guest runner ad hoc signing command failed: %w: %s", err, stderr.String())
	}
	if stdout.Overflow || stderr.Overflow {
		return errors.New("guest runner signing output exceeded its limit")
	}
	return nil
}

func verifyGuestRunnerHandshake(ctx context.Context, deployment RunnerDeploymentRequest, target Request, remoteRunner, nonce string) error {
	remoteCommand := "exec " + remoteRunner + " --handshake " + nonce
	stdout := &boundedBuffer{limit: maximumOutputSize}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	cmd := exec.CommandContext(ctx, deployment.SSHProgram, sshCommandArgs(target, remoteCommand)...)
	cmd.Dir = deployment.RunDir
	cmd.Env = []string{"HOME=" + deployment.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("runner handshake SSH command failed: %w: %s", err, stderr.String())
	}
	if stdout.Overflow || stderr.Overflow {
		return errors.New("runner handshake output exceeded its limit")
	}
	expected := fmt.Sprintf("{\"protocol_version\":1,\"nonce\":\"%s\"}\n", nonce)
	if !bytes.Equal([]byte(stdout.String()), []byte(expected)) {
		return probeError("GUEST_RUNNER_PROTOCOL_MISMATCH", errors.New("runner handshake did not match protocol version and deployment nonce"))
	}
	return nil
}

func classifyRunnerDeploymentFailure(parent, operation context.Context, phase string, err error) *ProbeError {
	var probeErr *ProbeError
	if errors.As(err, &probeErr) {
		return probeErr
	}
	message := strings.ToLower(err.Error())
	switch {
	case errors.Is(parent.Err(), context.Canceled):
		return probeError("GUEST_RUNNER_DEPLOY_CANCELLED", context.Canceled)
	case errors.Is(operation.Err(), context.DeadlineExceeded):
		return probeError("GUEST_RUNNER_DEPLOY_TIMEOUT", context.DeadlineExceeded)
	case strings.Contains(message, "host key verification failed"), strings.Contains(message, "remote host identification has changed"):
		return probeError("SSH_HOST_KEY_REJECTED", errors.New("OpenSSH rejected the enrolled guest host key"))
	case phase == "SFTP" && strings.Contains(message, "no such file"):
		return probeError("GUEST_RUNNER_REMOTE_DIRECTORY_UNAVAILABLE", errors.New("guest runner directory is missing or its parent is unavailable"))
	case phase == "SFTP" && strings.Contains(message, "permission denied") && !strings.Contains(message, "publickey"):
		return probeError("GUEST_RUNNER_REMOTE_DIRECTORY_UNAVAILABLE", errors.New("guest account cannot create the private runner directory"))
	case phase == "SSH" && (strings.Contains(message, "no such file") || strings.Contains(message, "not found")):
		return probeError("GUEST_RUNNER_REMOTE_EXECUTABLE_UNAVAILABLE", errors.New("the copied guest runner executable could not be started"))
	case strings.Contains(message, "permission denied"):
		return probeError("SSH_AUTHENTICATION_FAILED", errors.New("public-key authentication was rejected"))
	case strings.Contains(message, "connection refused"), strings.Contains(message, "connection timed out"), strings.Contains(message, "no route to host"):
		return probeError("SSH_UNAVAILABLE", errors.New("loopback SSH forwarding is not reachable"))
	case strings.Contains(message, "bad owner or permissions"), strings.Contains(message, "invalid format"):
		return probeError("GUEST_RUNNER_UNAVAILABLE", errors.New("the guest runner or SSH inputs could not be opened"))
	default:
		return probeError("GUEST_RUNNER_DEPLOY_FAILED", fmt.Errorf("%s operation failed", phase))
	}
}

func classifyGuestRunnerSigningFailure(parent, operation context.Context, err error) *ProbeError {
	message := strings.ToLower(err.Error())
	switch {
	case errors.Is(parent.Err(), context.Canceled):
		return probeError("GUEST_RUNNER_DEPLOY_CANCELLED", context.Canceled)
	case errors.Is(operation.Err(), context.DeadlineExceeded):
		return probeError("GUEST_RUNNER_DEPLOY_TIMEOUT", context.DeadlineExceeded)
	case strings.Contains(message, "host key verification failed"), strings.Contains(message, "remote host identification has changed"):
		return probeError("SSH_HOST_KEY_REJECTED", errors.New("OpenSSH rejected the enrolled guest host key"))
	case strings.Contains(message, "permission denied") && strings.Contains(message, "publickey"):
		return probeError("SSH_AUTHENTICATION_FAILED", errors.New("public-key authentication was rejected"))
	case strings.Contains(message, "connection refused"), strings.Contains(message, "connection timed out"), strings.Contains(message, "no route to host"):
		return probeError("SSH_UNAVAILABLE", errors.New("loopback SSH forwarding is not reachable"))
	case strings.Contains(message, "codesign: no such file"), strings.Contains(message, "codesign: command not found"):
		return probeError("GUEST_RUNNER_SIGNING_UNAVAILABLE", errors.New("guest macOS does not provide the required codesign tool"))
	default:
		return probeError("GUEST_RUNNER_SIGNING_FAILED", errors.New("guest macOS could not ad hoc sign and verify the runner"))
	}
}

func guestRunnerNonce() (string, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(nonce[:]), nil
}
