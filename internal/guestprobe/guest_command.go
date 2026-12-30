package guestprobe

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprotocol"
	"github.com/zxcv859500/macemu/internal/job"
)

const (
	guestCommandCancelGrace    = 3 * time.Second
	guestCommandConnectTimeout = 60 * time.Second
)

// A job may run for one hour, with a small host-side margin for cancellation
// and source extraction. Keep the SSH session bound above that full budget.
const maximumGuestCommandSessionTimeout = 61 * time.Minute

// GuestCommandSession binds one authenticated SSH session to a previously
// deployed runner. The job root is the private nonce directory created during
// deployment; source extraction populates that directory in a later stage.
type GuestCommandSession struct {
	SSHProgram  string
	SFTPProgram string
	Port        int
	Credentials Credentials
	RunDir      string
	Deployment  RunnerDeployment
	Timeout     time.Duration
}

// AcknowledgeGuestCommand must durably record the complete matching guest ACK.
// RunGuestCommand will not send COMMIT unless this callback succeeds.
type AcknowledgeGuestCommand func(context.Context, guestprotocol.Ack) error

// DurableJobAcknowledger adapts the private one-job store's synchronous
// acknowledgment transaction to the guest protocol callback.
func DurableJobAcknowledger(store *job.Store, ticket job.DispatchTicket) AcknowledgeGuestCommand {
	return func(ctx context.Context, ack guestprotocol.Ack) error {
		if ctx == nil || ctx.Err() != nil {
			if ctx == nil {
				return errors.New("job acknowledgment context is required")
			}
			return ctx.Err()
		}
		if store == nil {
			return errors.New("job store is required")
		}
		if ack.Version != guestprotocol.Version || ack.RunID != ticket.RunID || ack.JobID != ticket.JobID ||
			ack.RequestID != ticket.RequestID || ack.SpecDigest != ticket.SpecDigest || ack.Nonce != ticket.Nonce {
			return errors.New("guest acknowledgment does not match the durable dispatch ticket")
		}
		_, err := store.Acknowledge(ticket.JobID, ticket.Nonce)
		return err
	}
}

// RunGuestCommand streams one structured argv request through the deployed
// runner. It never joins job values into the SSH remote command.
func RunGuestCommand(ctx context.Context, session GuestCommandSession, request job.CommandRequest, stdout, stderr io.Writer, acknowledge AcknowledgeGuestCommand) (job.CommandTermination, error) {
	if ctx == nil || stdout == nil || stderr == nil || acknowledge == nil {
		return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_COMMAND_CALL_INVALID", errors.New("context, output writers, and durable acknowledgment callback are required"))
	}
	if err := validateGuestCommandSession(session); err != nil {
		return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_COMMAND_SESSION_INVALID", err)
	}
	protocolRequest := guestprotocol.Request{
		Version: guestprotocol.Version, RunID: request.RunID, JobID: request.JobID,
		RequestID: request.RequestID, Nonce: request.Nonce, SpecDigest: request.SpecDigest,
		Index: request.Index, Argv: append([]string(nil), request.Argv...),
		WorkingDirectory: request.WorkingDirectory, Environment: cloneGuestCommandEnvironment(request.Environment),
		SecretRefs: append([]string(nil), request.SecretRefs...), SecretEnvironment: cloneGuestCommandEnvironment(request.SecretEnvironment),
		TimeoutSeconds: request.TimeoutSeconds,
	}
	var encodedSecrets []byte
	defer func() { clear(encodedSecrets) }()
	if len(request.SecretRefs) != 0 {
		var marshalErr error
		encodedSecrets, marshalErr = json.Marshal(request.SecretValues)
		if marshalErr != nil || len(encodedSecrets) == 0 || len(encodedSecrets) > guestprotocol.MaxSecretFrameBytes {
			return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_SECRET_DELIVERY_INVALID", errors.New("job secret values are not bounded for the private channel"))
		}
		validated, validateErr := guestprotocol.DecodeSecretValues(encodedSecrets, protocolRequest)
		if validateErr != nil {
			clear(encodedSecrets)
			return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_SECRET_DELIVERY_INVALID", errors.New("job secret values do not match the declared references"))
		}
		for reference, value := range validated {
			clear(value)
			delete(validated, reference)
		}
	} else if len(request.SecretValues) != 0 || len(protocolRequest.SecretEnvironment) != 0 {
		return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_SECRET_DELIVERY_INVALID", errors.New("job secret values have no declared references"))
	}
	if err := protocolRequest.Validate(); err != nil {
		return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_COMMAND_REQUEST_INVALID", err)
	}
	commandTimeout := time.Duration(request.TimeoutSeconds) * time.Second
	operationTimeout := commandTimeout + guestCommandCancelGrace + 5*time.Second
	if session.Timeout < operationTimeout {
		return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_COMMAND_SESSION_TIMEOUT_INVALID", errors.New("SSH session timeout must include the guest command deadline and cancellation grace"))
	}
	encodedRequest, err := json.Marshal(protocolRequest)
	if err != nil || len(encodedRequest) == 0 || len(encodedRequest) > guestprotocol.MaxRequestBytes {
		return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_COMMAND_REQUEST_INVALID", errors.New("guest command request is not bounded JSON"))
	}

	commandContext, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	connectTimeout := session.Timeout
	if connectTimeout > guestCommandConnectTimeout {
		connectTimeout = guestCommandConnectTimeout
	}
	target := Request{Port: session.Port, Credentials: session.Credentials, Timeout: connectTimeout}
	remoteCommand := "exec " + session.Deployment.RemoteRunnerPath + " --run " + session.Deployment.RemoteDirectory + "/" + guestprotocol.GuestJobRootName
	cmd := exec.Command(session.SSHProgram, sshCommandArgs(target, remoteCommand)...)
	cmd.Dir = session.RunDir
	cmd.Env = []string{"HOME=" + session.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	remoteStdout, err := cmd.StdoutPipe()
	if err != nil {
		return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_COMMAND_TRANSPORT_ERROR", errors.New("could not open SSH stdout"))
	}
	remoteStdin, err := cmd.StdinPipe()
	if err != nil {
		return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_COMMAND_TRANSPORT_ERROR", errors.New("could not open SSH stdin"))
	}
	remoteStderr := &boundedBuffer{limit: maximumOutputSize}
	cmd.Stderr = remoteStderr
	if err := cmd.Start(); err != nil {
		return job.CommandTermination{Kind: job.TerminationUnknown}, classifySSHFailure(ctx, commandContext, err, remoteStderr.String())
	}

	processDone := make(chan struct{})
	var waitErr error
	var waitOnce sync.Once
	waitProcess := func() error {
		waitOnce.Do(func() {
			waitErr = cmd.Wait()
			close(processDone)
		})
		return waitErr
	}
	var inputMu sync.Mutex
	writeInput := func(data []byte) error {
		inputMu.Lock()
		defer inputMu.Unlock()
		_, writeErr := writeGuestCommandAll(remoteStdin, data)
		return writeErr
	}
	var committed atomic.Bool
	cancelDone := make(chan struct{})
	stopCancellation := context.AfterFunc(commandContext, func() {
		defer close(cancelDone)
		inputMu.Lock()
		if committed.Load() {
			_, _ = writeGuestCommandAll(remoteStdin, []byte{guestprotocol.ControlCancel})
		} else {
			_ = remoteStdin.Close()
		}
		inputMu.Unlock()
		timer := time.NewTimer(guestCommandCancelGrace)
		defer timer.Stop()
		select {
		case <-processDone:
		case <-timer.C:
			_ = cmd.Process.Kill()
		}
	})
	defer func() {
		if !stopCancellation() {
			<-cancelDone
		}
		_ = remoteStdin.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = waitProcess()
		}
	}()

	reader := bufio.NewReader(remoteStdout)
	preamble := make([]byte, len(guestprotocol.Preamble))
	if _, err := io.ReadFull(reader, preamble); err != nil {
		_ = remoteStdin.Close()
		waitErr := waitProcess()
		if waitErr != nil {
			return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandTransportError(ctx, commandContext, remoteStderr.String(), waitErr)
		}
		return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("guest runner preamble is missing")
	}
	if string(preamble) != guestprotocol.Preamble {
		_ = remoteStdin.Close()
		_ = waitProcess()
		return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("guest runner preamble is missing or invalid")
	}
	if _, err := writeGuestCommandAll(remoteStdin, append(encodedRequest, '\n')); err != nil {
		_ = remoteStdin.Close()
		_ = waitProcess()
		return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_COMMAND_TRANSPORT_ERROR", errors.New("could not send the bounded guest command request"))
	}

	frameType, payload, err := guestprotocol.ReadFrame(reader)
	if err != nil {
		_ = remoteStdin.Close()
		_ = waitProcess()
		return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandTransportError(ctx, commandContext, remoteStderr.String(), err)
	}
	if frameType == guestprotocol.FrameError {
		_ = remoteStdin.Close()
		_ = waitProcess()
		return job.CommandTermination{Kind: job.TerminationUnknown}, decodeGuestRunnerError(payload)
	}
	if frameType != guestprotocol.FrameAck {
		_ = remoteStdin.Close()
		_ = waitProcess()
		return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("guest runner did not acknowledge the command first")
	}
	ack, err := guestprotocol.DecodeAck(payload)
	if err != nil || ack != protocolRequest.Ack() {
		_ = writeInput([]byte{guestprotocol.ControlAbort})
		_ = remoteStdin.Close()
		_ = waitProcess()
		return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("guest acknowledgment does not match the command ticket")
	}
	if err := acknowledge(commandContext, ack); err != nil {
		_ = writeInput([]byte{guestprotocol.ControlAbort})
		_ = remoteStdin.Close()
		_ = waitProcess()
		return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_COMMAND_ACK_PERSIST_FAILED", errors.New("durable guest acknowledgment failed; command was not committed"))
	}
	if err := commandContext.Err(); err != nil {
		_ = writeInput([]byte{guestprotocol.ControlAbort})
		_ = remoteStdin.Close()
		_ = waitProcess()
		return job.CommandTermination{Kind: job.TerminationUnknown}, err
	}
	inputMu.Lock()
	if err := commandContext.Err(); err != nil {
		_, _ = writeGuestCommandAll(remoteStdin, []byte{guestprotocol.ControlAbort})
		inputMu.Unlock()
		_ = remoteStdin.Close()
		_ = waitProcess()
		return job.CommandTermination{Kind: job.TerminationUnknown}, err
	}
	if len(encodedSecrets) != 0 {
		if err := guestprotocol.WriteFrame(remoteStdin, guestprotocol.FrameSecrets, encodedSecrets); err != nil {
			inputMu.Unlock()
			_ = remoteStdin.Close()
			_ = waitProcess()
			return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_SECRET_DELIVERY_FAILED", errors.New("could not send job secret values over the private guest channel"))
		}
		clear(encodedSecrets)
	}
	if err := commandContext.Err(); err != nil {
		_, _ = writeGuestCommandAll(remoteStdin, []byte{guestprotocol.ControlAbort})
		inputMu.Unlock()
		_ = remoteStdin.Close()
		_ = waitProcess()
		return job.CommandTermination{Kind: job.TerminationUnknown}, err
	}
	_, err = writeGuestCommandAll(remoteStdin, []byte{guestprotocol.ControlCommit})
	if err == nil {
		committed.Store(true)
	}
	inputMu.Unlock()
	if err != nil {
		_ = remoteStdin.Close()
		_ = waitProcess()
		return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_COMMAND_TRANSPORT_ERROR", errors.New("could not commit the durably acknowledged guest command"))
	}
	var captured int64
	var termination job.CommandTermination
	var result guestprotocol.Result
	for {
		frameType, payload, err = guestprotocol.ReadFrame(reader)
		if err != nil {
			_ = cmd.Process.Kill()
			_ = waitProcess()
			return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandTransportError(ctx, commandContext, remoteStderr.String(), err)
		}
		switch frameType {
		case guestprotocol.FrameStdout:
			captured += int64(len(payload))
			if captured > guestprotocol.MaxOutputBytes {
				_ = cmd.Process.Kill()
				_ = waitProcess()
				return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("guest output exceeds the aggregate limit")
			}
			if _, err := writeGuestCommandAll(stdout, payload); err != nil {
				_ = cmd.Process.Kill()
				_ = waitProcess()
				return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_COMMAND_OUTPUT_CAPTURE_FAILED", errors.New("could not persist guest stdout"))
			}
		case guestprotocol.FrameStderr:
			captured += int64(len(payload))
			if captured > guestprotocol.MaxOutputBytes {
				_ = cmd.Process.Kill()
				_ = waitProcess()
				return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("guest output exceeds the aggregate limit")
			}
			if _, err := writeGuestCommandAll(stderr, payload); err != nil {
				_ = cmd.Process.Kill()
				_ = waitProcess()
				return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_COMMAND_OUTPUT_CAPTURE_FAILED", errors.New("could not persist guest stderr"))
			}
		case guestprotocol.FrameResult:
			result, err = guestprotocol.DecodeResult(payload)
			if err != nil || !guestCommandResultMatches(result, protocolRequest) || result.CapturedBytes != captured {
				_ = cmd.Process.Kill()
				_ = waitProcess()
				return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("guest result does not match the acknowledged command or streamed output")
			}
			termination, err = guestCommandTermination(result)
			if err != nil {
				_ = waitProcess()
				return job.CommandTermination{Kind: job.TerminationUnknown}, err
			}
			goto resultReceived
		case guestprotocol.FrameError:
			_ = cmd.Process.Kill()
			_ = waitProcess()
			return job.CommandTermination{Kind: job.TerminationUnknown}, decodeGuestRunnerError(payload)
		default:
			_ = cmd.Process.Kill()
			_ = waitProcess()
			return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("guest runner sent an unexpected frame")
		}
	}

resultReceived:
	_ = remoteStdin.Close()
	waitErr = waitProcess()
	if remoteStderr.Overflow {
		return termination, probeError("GUEST_COMMAND_TRANSPORT_ERROR", errors.New("SSH diagnostics exceeded their output limit"))
	}
	if waitErr != nil {
		return termination, guestCommandTransportError(ctx, commandContext, remoteStderr.String(), waitErr)
	}
	if reader.Buffered() > 0 {
		return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("guest runner sent data after its result")
	}
	return termination, nil
}

func validateGuestCommandSession(session GuestCommandSession) error {
	if !filepath.IsAbs(session.SSHProgram) || !filepath.IsAbs(session.RunDir) || filepath.Clean(session.RunDir) != session.RunDir ||
		session.Port < 1024 || session.Port > 65535 || session.Timeout <= 0 || session.Timeout > maximumGuestCommandSessionTimeout {
		return errors.New("SSH program, private run directory, loopback port, or timeout is invalid")
	}
	if err := ValidateInputs(session.SSHProgram, session.Credentials); err != nil {
		return err
	}
	if session.SFTPProgram != "" {
		if !filepath.IsAbs(session.SFTPProgram) {
			return errors.New("SFTP program path must be absolute")
		}
		if err := requireRegularExecutable(session.SFTPProgram); err != nil {
			return fmt.Errorf("SFTP program: %w", err)
		}
	}
	if err := requirePrivateDirectory(session.RunDir); err != nil {
		return fmt.Errorf("run directory: %w", err)
	}
	deployment := session.Deployment
	if deployment.ProtocolVersion != guestprotocol.Version || !validSHA256(deployment.RunnerSHA256) ||
		!validSHA256(deployment.IdentityFileSHA256) || !validSHA256(deployment.KnownHostsSHA256) || len(deployment.Nonce) != 64 {
		return errors.New("runner deployment identity is incomplete")
	}
	decodedNonce, err := hex.DecodeString(deployment.Nonce)
	if err != nil || len(decodedNonce) != 32 || strings.ToLower(deployment.Nonce) != deployment.Nonce {
		return errors.New("runner deployment nonce is invalid")
	}
	wantDirectory := guestRunnerRemotePrefix + deployment.Nonce
	if deployment.RemoteDirectory != wantDirectory || deployment.RemoteRunnerPath != wantDirectory+"/macemu-guest-runner" {
		return errors.New("runner deployment path does not match its nonce")
	}
	identitySHA, err := secureFileSHA256(session.Credentials.IdentityFile)
	if err != nil || identitySHA != deployment.IdentityFileSHA256 {
		return errors.New("SSH identity differs from the deployment identity")
	}
	knownHostsSHA, err := secureFileSHA256(session.Credentials.KnownHostsFile)
	if err != nil || knownHostsSHA != deployment.KnownHostsSHA256 {
		return errors.New("pinned host keys differ from the deployment host keys")
	}
	return nil
}

func guestCommandResultMatches(result guestprotocol.Result, request guestprotocol.Request) bool {
	return result.Version == guestprotocol.Version && result.RunID == request.RunID && result.JobID == request.JobID &&
		result.RequestID == request.RequestID && result.Nonce == request.Nonce && result.SpecDigest == request.SpecDigest && result.Index == request.Index
}

func guestCommandTermination(result guestprotocol.Result) (job.CommandTermination, error) {
	switch result.Status {
	case "exited":
		if result.ExitCode == nil || result.Signal != "" || result.ReasonCode != "" {
			return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("normal guest exit has inconsistent status fields")
		}
		return job.CommandTermination{Kind: job.TerminationExited, ExitCode: cloneGuestExitCode(result.ExitCode)}, nil
	case "signaled":
		if result.ExitCode != nil || !validGuestSignal(result.Signal) || result.ReasonCode != "" {
			return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("signaled guest exit has inconsistent status fields")
		}
		return job.CommandTermination{Kind: job.TerminationSignaled, Signal: result.Signal}, nil
	case "timed_out", "cancelled":
		if result.ReasonCode != "" {
			return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("interrupted guest exit has an unexpected reason code")
		}
		if result.Signal != "" {
			if result.ExitCode != nil || !validGuestSignal(result.Signal) {
				return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("interrupted guest exit has inconsistent signal fields")
			}
			return job.CommandTermination{Kind: job.TerminationSignaled, Signal: result.Signal}, nil
		}
		if result.ExitCode != nil {
			return job.CommandTermination{Kind: job.TerminationExited, ExitCode: cloneGuestExitCode(result.ExitCode)}, nil
		}
		return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("interrupted guest exit lacks termination evidence")
	case "start_failed":
		if result.ExitCode != nil || result.Signal != "" {
			return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("guest start failure has inconsistent status fields")
		}
		switch result.ReasonCode {
		case "GUEST_COMMAND_NOT_FOUND":
			return job.CommandTermination{Kind: job.TerminationUnknown}, probeError(result.ReasonCode, errors.New("requested guest executable or its interpreter was not found"))
		case "GUEST_COMMAND_PERMISSION_DENIED":
			return job.CommandTermination{Kind: job.TerminationUnknown}, probeError(result.ReasonCode, errors.New("guest denied execution permission for the requested executable"))
		case "GUEST_COMMAND_INVALID_EXECUTABLE":
			return job.CommandTermination{Kind: job.TerminationUnknown}, probeError(result.ReasonCode, errors.New("requested guest executable has an unsupported format"))
		case "GUEST_COMMAND_START_FAILED":
			return job.CommandTermination{Kind: job.TerminationUnknown}, probeError(result.ReasonCode, errors.New("guest could not start the requested executable"))
		default:
			return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("guest start failure has an unsupported reason code")
		}
	case "result_unknown":
		if result.ReasonCode == "" {
			return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("unknown guest result omitted its reason code")
		}
		return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_COMMAND_RESULT_UNKNOWN", errors.New("guest runner could not establish process completion"))
	case "aborted":
		return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("guest runner aborted after the host committed the command")
	default:
		return job.CommandTermination{Kind: job.TerminationUnknown}, guestCommandProtocolError("guest runner returned an unsupported result status")
	}
}

func decodeGuestRunnerError(payload []byte) error {
	response, err := guestprotocol.DecodeErrorFrame(payload)
	if err != nil {
		return guestCommandProtocolError("guest runner returned an invalid error frame")
	}
	switch response.ReasonCode {
	case "GUEST_RUNNER_ROOT_INVALID":
		return probeError(response.ReasonCode, errors.New("guest runner rejected the private job root"))
	case "GUEST_RUNNER_TEMP_UNAVAILABLE":
		return probeError(response.ReasonCode, errors.New("guest runner could not create its private command temporary directory"))
	}
	return probeError(response.ReasonCode, errors.New("guest runner rejected or failed the command session"))
}

func guestCommandProtocolError(message string) error {
	return probeError("GUEST_RUNNER_PROTOCOL_ERROR", errors.New(message))
}

func guestCommandTransportError(parent, operation context.Context, stderr string, err error) error {
	if parent.Err() != nil {
		return parent.Err()
	}
	if operation.Err() != nil {
		if errors.Is(operation.Err(), context.DeadlineExceeded) {
			return probeError("GUEST_COMMAND_TIMEOUT", context.DeadlineExceeded)
		}
		return operation.Err()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		message := strings.ToLower(stderr)
		switch {
		case strings.Contains(message, "host key verification failed"), strings.Contains(message, "remote host identification has changed"):
			return probeError("SSH_HOST_KEY_REJECTED", errors.New("OpenSSH rejected the enrolled guest host key"))
		case strings.Contains(message, "permission denied"):
			return probeError("SSH_AUTHENTICATION_FAILED", errors.New("public-key authentication was rejected"))
		case strings.Contains(message, "connection refused"), strings.Contains(message, "connection timed out"), strings.Contains(message, "no route to host"):
			return probeError("SSH_UNAVAILABLE", errors.New("loopback SSH forwarding is not reachable"))
		}
		return probeError("GUEST_COMMAND_TRANSPORT_ERROR", fmt.Errorf("OpenSSH exited with status %d", exitErr.ExitCode()))
	}
	return probeError("GUEST_COMMAND_TRANSPORT_ERROR", errors.New("SSH command stream ended before a valid guest result"))
}

func cloneGuestCommandEnvironment(source map[string]string) map[string]string {
	if len(source) == 0 {
		return map[string]string{}
	}
	result := make(map[string]string, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}

func cloneGuestExitCode(code *int) *int {
	if code == nil {
		return nil
	}
	copy := *code
	return &copy
}

func validGuestSignal(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for _, char := range value {
		if !(char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '_') {
			return false
		}
	}
	return strings.HasPrefix(value, "SIG")
}

func writeGuestCommandAll(writer io.Writer, data []byte) (int, error) {
	total := 0
	for len(data) > 0 {
		written, err := writer.Write(data)
		if written > 0 {
			total += written
			data = data[written:]
		}
		if err != nil {
			return total, err
		}
		if written == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

var _ job.GuestCommandRunner = (*SSHGuestCommandRunner)(nil)

// SSHGuestCommandRunner adapts one authenticated guest session to the job
// package's argv-only runner interface.
type SSHGuestCommandRunner struct {
	Session     GuestCommandSession
	Acknowledge AcknowledgeGuestCommand
}

func (runner *SSHGuestCommandRunner) RunCommand(ctx context.Context, request job.CommandRequest, stdout, stderr io.Writer) (job.CommandTermination, error) {
	if runner == nil {
		return job.CommandTermination{Kind: job.TerminationUnknown}, probeError("GUEST_COMMAND_CALL_INVALID", errors.New("runner is nil"))
	}
	return RunGuestCommand(ctx, runner.Session, request, stdout, stderr, runner.Acknowledge)
}
