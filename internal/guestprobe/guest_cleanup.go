package guestprobe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprotocol"
	"github.com/zxcv859500/macemu/internal/job"
)

const (
	guestJobCleanupTimeout     = 45 * time.Second
	guestJobTreeCleanupTimeout = 2 * guestJobCleanupTimeout
)

// CleanupDeployedGuestRunner removes the verified per-session helper directory
// when a provisioning operation fails before it can reuse the runner.
func CleanupDeployedGuestRunner(ctx context.Context, session GuestCommandSession) error {
	if ctx == nil {
		return probeError("GUEST_RUNNER_CLEANUP_INVALID", errors.New("context is required"))
	}
	if session.SFTPProgram == "" {
		session.SFTPProgram = DefaultSFTPProgram
	}
	if err := validateGuestCommandSession(session); err != nil {
		return probeError("GUEST_RUNNER_CLEANUP_INVALID", err)
	}
	cleanupCtx, cancel := context.WithTimeout(ctx, guestJobCleanupTimeout)
	defer cancel()
	target := Request{Port: session.Port, Credentials: session.Credentials, Timeout: guestJobCleanupTimeout}
	deployment := RunnerDeploymentRequest{
		SSHProgram: session.SSHProgram, SFTPProgram: session.SFTPProgram,
		Port: session.Port, Credentials: session.Credentials, RunDir: session.RunDir,
		Timeout: guestJobCleanupTimeout,
	}
	if err := cleanupGuestRunner(cleanupCtx, deployment, target, session.Deployment.RemoteDirectory, session.Deployment.RemoteRunnerPath); err != nil {
		return probeError("GUEST_RUNNER_CLEANUP_FAILED", errors.New("could not remove the deployed guest runner directory"))
	}
	return nil
}

// CleanupGuestJobTree removes the nonce-owned extracted source/output tree and
// then removes the deployed helper directory through the enrolled SFTP path.
func CleanupGuestJobTree(ctx context.Context, session GuestCommandSession, ticket job.DispatchTicket) error {
	if ctx == nil {
		return probeError("GUEST_JOB_TREE_CLEANUP_INVALID", errors.New("context is required"))
	}
	if err := validateGuestCommandSession(session); err != nil {
		return probeError("GUEST_JOB_TREE_CLEANUP_INVALID", err)
	}
	request, err := guestprotocol.NewCleanupRequest(ticket, session.Deployment.RemoteDirectory)
	if err != nil {
		return probeError("GUEST_JOB_TREE_CLEANUP_INVALID", err)
	}
	encoded, err := guestprotocol.EncodeCleanupRequest(request)
	if err != nil {
		return probeError("GUEST_JOB_TREE_CLEANUP_INVALID", err)
	}
	cleanupCtx, cancel := context.WithTimeout(ctx, guestJobTreeCleanupTimeout)
	defer cancel()
	target := Request{Port: session.Port, Credentials: session.Credentials, Timeout: guestJobCleanupTimeout}
	treeErr := cleanupRemoteJobTree(cleanupCtx, session, target, request, encoded)
	if treeErr != nil {
		return treeErr
	}
	sftpProgram := session.SFTPProgram
	if sftpProgram == "" {
		sftpProgram = DefaultSFTPProgram
	}
	deployment := RunnerDeploymentRequest{
		SSHProgram: session.SSHProgram, SFTPProgram: sftpProgram, Port: session.Port,
		Credentials: session.Credentials, RunDir: session.RunDir, Timeout: guestJobCleanupTimeout,
	}
	runnerErr := cleanupGuestRunner(cleanupCtx, deployment, target, session.Deployment.RemoteDirectory, session.Deployment.RemoteRunnerPath)
	if runnerErr != nil {
		runnerErr = probeError("GUEST_RUNNER_CLEANUP_FAILED", errors.New("could not remove the deployed guest runner directory"))
	}
	return runnerErr
}

func cleanupRemoteJobTree(ctx context.Context, session GuestCommandSession, target Request, request guestprotocol.CleanupRequest, encoded []byte) error {
	remoteCommand := "exec " + session.Deployment.RemoteRunnerPath + " --cleanup-job-tree " + session.Deployment.RemoteDirectory
	commandContext, cancel := context.WithTimeout(ctx, guestJobCleanupTimeout)
	defer cancel()
	stdout := &boundedBuffer{limit: guestprotocol.MaxCleanupMessageBytes}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	cmd := exec.CommandContext(commandContext, session.SSHProgram, sshCommandArgs(target, remoteCommand)...)
	cmd.Dir = session.RunDir
	cmd.Env = []string{"HOME=" + session.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(encoded)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return classifyGuestCleanupFailure(ctx, commandContext, stderr.String(), err)
	}
	if stdout.Overflow || stderr.Overflow {
		return probeError("GUEST_JOB_TREE_CLEANUP_FAILED", errors.New("guest cleanup response exceeded its limit"))
	}
	result, err := guestprotocol.DecodeCleanupResult(stdout.buffer.Bytes())
	if err != nil || !guestprotocol.CleanupResultMatches(request, result) {
		return probeError("GUEST_JOB_TREE_CLEANUP_FAILED", errors.New("guest cleanup response did not match its ticket"))
	}
	return nil
}

func classifyGuestCleanupFailure(parent, operation context.Context, stderr string, err error) error {
	if parent.Err() != nil {
		return probeError("GUEST_JOB_TREE_CLEANUP_FAILED", parent.Err())
	}
	if operation.Err() != nil {
		return probeError("GUEST_JOB_TREE_CLEANUP_FAILED", operation.Err())
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		message := strings.ToLower(stderr)
		switch {
		case strings.Contains(message, "host key verification failed"), strings.Contains(message, "remote host identification has changed"):
			return probeError("SSH_HOST_KEY_REJECTED", errors.New("OpenSSH rejected the enrolled guest host key during cleanup"))
		case strings.Contains(message, "permission denied"):
			return probeError("SSH_AUTHENTICATION_FAILED", errors.New("public-key authentication failed during guest cleanup"))
		}
		return probeError("GUEST_JOB_TREE_CLEANUP_FAILED", fmt.Errorf("OpenSSH exited with status %d", exitErr.ExitCode()))
	}
	return probeError("GUEST_JOB_TREE_CLEANUP_FAILED", errors.New("could not run the guest cleanup command"))
}
