package guestprobe

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
)

// Ask launchd to halt the guest. launchctl returns after it starts teardown;
// QMP's guest-initiated shutdown event remains the completion signal.
const guestShutdownRemoteCommand = "/bin/launchctl reboot halt"

// RequestShutdown asks an authenticated, pinned SSH guest to halt. The caller
// must still verify the QMP SHUTDOWN guest=true event before treating the VM as
// cleanly stopped; an SSH exit alone is not shutdown evidence.
func RequestShutdown(ctx context.Context, request Request) error {
	if ctx == nil {
		return probeError("GUEST_SHUTDOWN_INVALID", errors.New("nil context"))
	}
	if err := validateRequest(request); err != nil {
		return probeError("GUEST_SHUTDOWN_INVALID", err)
	}
	shutdownRequest := request
	shutdownRequest.Credentials.Username = "root"
	shutdownCtx, cancel := context.WithTimeout(ctx, request.Timeout)
	defer cancel()
	stdout := &boundedBuffer{limit: maximumOutputSize}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	command := exec.CommandContext(shutdownCtx, shutdownRequest.SSHProgram, sshCommandArgs(shutdownRequest, guestShutdownRemoteCommand)...)
	command.Dir = request.RunDir
	command.Env = []string{"HOME=" + request.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	command.Stdout = stdout
	command.Stderr = stderr
	if err := command.Run(); err != nil {
		return classifyGuestShutdownFailure(ctx, shutdownCtx, err)
	}
	if stdout.Overflow || stderr.Overflow {
		return probeError("GUEST_SHUTDOWN_REQUEST_FAILED", errors.New("SSH shutdown response exceeded its limit"))
	}
	return nil
}

func classifyGuestShutdownFailure(parent, operation context.Context, err error) error {
	if parent.Err() != nil {
		return probeError("GUEST_SHUTDOWN_REQUEST_FAILED", parent.Err())
	}
	if operation.Err() != nil {
		return probeError("GUEST_SHUTDOWN_REQUEST_FAILED", operation.Err())
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return probeError("GUEST_SHUTDOWN_REQUEST_FAILED", fmt.Errorf("OpenSSH exited with status %d", exitErr.ExitCode()))
	}
	return probeError("GUEST_SHUTDOWN_REQUEST_FAILED", errors.New("OpenSSH could not request guest shutdown"))
}
