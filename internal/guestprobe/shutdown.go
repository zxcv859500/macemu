package guestprobe

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
)

// Run shutdown in the authenticated SSH session. Backgrounding it can let
// sshd tear down the session process group before macOS starts its shutdown;
// the caller treats the QMP guest shutdown event as the authoritative result.
const guestShutdownRemoteCommand = "sync && /sbin/shutdown -h now"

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
	shutdownCtx, cancel := context.WithTimeout(ctx, request.Timeout)
	defer cancel()
	stdout := &boundedBuffer{limit: maximumOutputSize}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	command := exec.CommandContext(shutdownCtx, request.SSHProgram, sshCommandArgs(request, guestShutdownRemoteCommand)...)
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
