package job

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	CommandNotStarted = "not_started"
	CommandRunning    = "running"
	CommandExited     = "exited"
	CommandSignaled   = "signaled"
	CommandUnknown    = "unknown"
)

const (
	ExecutionCompleted           = "completed"
	ExecutionResultUnknown       = "result_unknown"
	ExecutionTimedOut            = "timed_out"
	ExecutionCancelled           = "cancelled"
	ExecutionInfrastructureError = "infrastructure_error"
)

const (
	ExecutionReasonCommandFailed  = "COMMAND_EXIT_NONZERO"
	ExecutionReasonCommandSignal  = "COMMAND_SIGNALED"
	ExecutionReasonCommandTimeout = "COMMAND_TIMEOUT"
	ExecutionReasonJobTimeout     = "JOB_TIMEOUT"
	ExecutionReasonCancelled      = "USER_CANCELLATION"
	ExecutionReasonResultUnknown  = "RESULT_UNKNOWN"
	ExecutionReasonTransportError = "GUEST_COMMAND_TRANSPORT_ERROR"
	ExecutionReasonRunnerProtocol = "GUEST_RUNNER_PROTOCOL_ERROR"
	ExecutionReasonOutputSetup    = "COMMAND_OUTPUT_SETUP_FAILED"
	ExecutionReasonOutputCapture  = "COMMAND_OUTPUT_CAPTURE_FAILED"
)

const (
	TerminationExited   = "exited"
	TerminationSignaled = "signaled"
	TerminationUnknown  = "unknown"
)

// CommandRequest is an argv-only request for one guest command. Implementations must not
// invoke a shell and must resolve all paths below the source extraction root.
type CommandRequest struct {
	RunID             string
	JobID             string
	RequestID         string
	Nonce             string
	SpecDigest        string
	Index             int
	Argv              []string
	WorkingDirectory  string
	Environment       map[string]string
	SecretRefs        []string
	SecretEnvironment map[string]string
	SecretValues      map[string][]byte
	TimeoutSeconds    int
}

// CommandTermination separates a guest process exit from transport/host process failures.
type CommandTermination struct {
	Kind     string
	ExitCode *int
	Signal   string
}

// GuestCommandRunner executes one argv vector inside the guest and streams its output to writers.
// It must honor ctx, stop writing before it returns, and report TerminationUnknown when guest
// completion cannot be established after a transport or host-side failure.
type GuestCommandRunner interface {
	RunCommand(context.Context, CommandRequest, io.Writer, io.Writer) (CommandTermination, error)
}

// CommandOutput records the bounded guest output saved for one stream.
type CommandOutput struct {
	Path            string `json:"path"`
	SizeBytes       int64  `json:"size_bytes"`
	SHA256          string `json:"sha256"`
	DiscardedBytes  int64  `json:"discarded_bytes"`
	Truncated       bool   `json:"truncated"`
	CollectionError bool   `json:"collection_error"`
}

// CommandRecord records host-observed timing and the guest process termination separately.
type CommandRecord struct {
	Index              int            `json:"index"`
	Status             string         `json:"status"`
	RunnerErrorCode    string         `json:"runner_error_code,omitempty"`
	TimeoutSeconds     int            `json:"timeout_seconds"`
	ExitCode           *int           `json:"exit_code"`
	TerminationSignal  string         `json:"termination_signal"`
	StartedAtUTC       string         `json:"started_at_utc"`
	EndedAtUTC         string         `json:"ended_at_utc"`
	DurationNanos      int64          `json:"duration_nanos"`
	Stdout             *CommandOutput `json:"stdout"`
	Stderr             *CommandOutput `json:"stderr"`
	TransportError     bool           `json:"transport_error"`
	OutputCaptureError bool           `json:"output_capture_error"`
}

// CommandExecutionSummary is the command phase result. It is not the final job outcome;
// assertions, artifact collection, guest shutdown, and run cleanup are separate gates.
type CommandExecutionSummary struct {
	State                 string          `json:"state"`
	PrimaryReasonCode     string          `json:"primary_reason_code"`
	GuestExitCode         *int            `json:"guest_exit_code"`
	TerminationSignal     string          `json:"termination_signal"`
	CommandFailure        bool            `json:"command_failure"`
	OutputDirectory       string          `json:"output_directory"`
	BytesCaptured         int64           `json:"bytes_captured"`
	BytesDiscarded        int64           `json:"bytes_discarded"`
	InfrastructureReasons []string        `json:"infrastructure_reasons"`
	Commands              []CommandRecord `json:"commands"`
}

// ExecuteCommandSequence runs commands sequentially under host-monotonic job and command
// deadlines, records every command state, stops after the first failure, and keeps bounded logs.
func ExecuteCommandSequence(ctx context.Context, runDir string, spec Spec, ticket DispatchTicket, resolvedSecrets map[string][]byte, runner GuestCommandRunner, policy Policy) (CommandExecutionSummary, error) {
	if ctx == nil || runner == nil {
		return CommandExecutionSummary{}, errors.New("job execution: context and guest runner are required")
	}
	defer wipeSecretValues(resolvedSecrets)
	if err := spec.Validate(policy); err != nil {
		return CommandExecutionSummary{}, err
	}
	if err := spec.ValidateResolvedJobSecrets(resolvedSecrets); err != nil {
		return CommandExecutionSummary{}, err
	}
	if err := validateDispatchTicket(spec, ticket); err != nil {
		return CommandExecutionSummary{}, err
	}
	summary := CommandExecutionSummary{
		State:                 ExecutionCompleted,
		InfrastructureReasons: []string{},
		Commands:              make([]CommandRecord, len(spec.Commands)),
	}
	for index, command := range spec.Commands {
		summary.Commands[index] = CommandRecord{
			Index: index, Status: CommandNotStarted, TimeoutSeconds: command.TimeoutSeconds,
			TerminationSignal: "", StartedAtUTC: "", EndedAtUTC: "",
		}
	}
	if err := ctx.Err(); err != nil {
		setExecutionInterruption(&summary, err, ExecutionReasonCancelled)
		return summary, nil
	}
	jobStarted := time.Now()
	jobContext, cancelJob := context.WithTimeout(ctx, time.Duration(spec.TimeoutSeconds)*time.Second)
	defer cancelJob()

	runRoot, err := openPrivateDirectory(runDir)
	if err != nil {
		return CommandExecutionSummary{}, fmt.Errorf("job execution: open private run directory: %w", err)
	}
	defer runRoot.Close()
	if err := ensurePrivateSubdirectory(runRoot, "jobs"); err != nil {
		return CommandExecutionSummary{}, fmt.Errorf("job execution: prepare output root: %w", err)
	}
	outputDirectory := JobOutputDirectory(ticket)
	if err := runRoot.Mkdir(filepath.FromSlash(outputDirectory), 0o700); err != nil {
		return CommandExecutionSummary{}, fmt.Errorf("job execution: create output directory: %w", err)
	}
	if err := runRoot.Chmod(filepath.FromSlash(outputDirectory), 0o700); err != nil {
		_ = runRoot.RemoveAll(filepath.FromSlash(outputDirectory))
		return CommandExecutionSummary{}, fmt.Errorf("job execution: set output directory mode: %w", err)
	}
	outputRoot, err := runRoot.OpenRoot(filepath.FromSlash(outputDirectory))
	if err != nil {
		_ = runRoot.RemoveAll(filepath.FromSlash(outputDirectory))
		return CommandExecutionSummary{}, fmt.Errorf("job execution: open output directory: %w", err)
	}
	defer outputRoot.Close()
	summary.OutputDirectory = outputDirectory

	budget := &outputBudget{remaining: policy.MaxCommandOutputBytes}
	for index, command := range spec.Commands {
		if err := jobContext.Err(); err != nil {
			reason := ExecutionReasonJobTimeout
			if errors.Is(ctx.Err(), context.Canceled) {
				reason = ExecutionReasonCancelled
			}
			setExecutionInterruption(&summary, err, reason)
			break
		}
		commandDir := fmt.Sprintf("commands/%03d", index)
		if err := outputRoot.MkdirAll(filepath.FromSlash(commandDir), 0o700); err != nil {
			setExecutionInfrastructure(&summary, ExecutionReasonOutputSetup)
			break
		}
		if err := outputRoot.Chmod("commands", 0o700); err != nil {
			setExecutionInfrastructure(&summary, ExecutionReasonOutputSetup)
			break
		}
		if err := outputRoot.Chmod(filepath.FromSlash(commandDir), 0o700); err != nil {
			setExecutionInfrastructure(&summary, ExecutionReasonOutputSetup)
			break
		}
		stdoutPath := commandDir + "/stdout.log"
		stderrPath := commandDir + "/stderr.log"
		stdout, stderr, err := openCommandCaptures(outputRoot, stdoutPath, stderrPath, budget)
		if err != nil {
			setExecutionInfrastructure(&summary, ExecutionReasonOutputSetup)
			break
		}

		commandContext, cancelCommand := context.WithTimeout(jobContext, time.Duration(command.TimeoutSeconds)*time.Second)
		started := time.Now()
		summary.Commands[index].Status = CommandRunning
		summary.Commands[index].StartedAtUTC = started.UTC().Format(time.RFC3339Nano)
		request := CommandRequest{
			RunID: ticket.RunID, JobID: ticket.JobID, RequestID: ticket.RequestID, Nonce: ticket.Nonce,
			SpecDigest: ticket.SpecDigest, Index: index, Argv: append([]string(nil), command.Argv...),
			WorkingDirectory: spec.WorkingDirectory, Environment: map[string]string{}, SecretRefs: append([]string(nil), spec.SecretRefs...),
			SecretEnvironment: map[string]string{}, SecretValues: map[string][]byte{}, TimeoutSeconds: command.TimeoutSeconds,
		}
		for key, value := range spec.Environment {
			if _, secret := resolvedSecrets[value]; secret {
				request.SecretEnvironment[key] = value
				if _, copied := request.SecretValues[value]; !copied {
					request.SecretValues[value] = append([]byte(nil), resolvedSecrets[value]...)
				}
				continue
			}
			request.Environment[key] = value
		}
		stdoutRedactor := newSecretRedactor(stdout, request.SecretValues)
		stderrRedactor := newSecretRedactor(stderr, request.SecretValues)
		termination, runnerErr := runner.RunCommand(commandContext, request, stdoutRedactor, stderrRedactor)
		if runnerErr != nil {
			var codedError interface{ ReasonCode() string }
			if errors.As(runnerErr, &codedError) {
				summary.Commands[index].RunnerErrorCode = codedError.ReasonCode()
			}
		}
		stdoutRedactErr := stdoutRedactor.Flush()
		stderrRedactErr := stderrRedactor.Flush()
		wipeSecretValues(request.SecretValues)
		ended := time.Now()
		commandContextErr := commandContext.Err()
		jobContextErr := jobContext.Err()
		cancelCommand()
		stdoutOutput, stdoutErr := stdout.finish()
		stderrOutput, stderrErr := stderr.finish()
		record := &summary.Commands[index]
		record.EndedAtUTC = ended.UTC().Format(time.RFC3339Nano)
		record.DurationNanos = ended.Sub(started).Nanoseconds()
		record.Stdout = &stdoutOutput
		record.Stderr = &stderrOutput
		summary.BytesCaptured += stdoutOutput.SizeBytes + stderrOutput.SizeBytes
		summary.BytesDiscarded += stdoutOutput.DiscardedBytes + stderrOutput.DiscardedBytes
		captureFailed := stdoutErr != nil || stderrErr != nil || stdoutRedactErr != nil || stderrRedactErr != nil || stdoutOutput.CollectionError || stderrOutput.CollectionError
		record.OutputCaptureError = captureFailed
		if captureFailed {
			appendInfrastructureReason(&summary, ExecutionReasonOutputCapture)
		}
		deadlineErr := firstExecutionDeadline(ctx, jobContextErr, commandContextErr)

		if terminationErr := validateTermination(termination); terminationErr != nil {
			record.Status = CommandUnknown
			if deadlineErr != nil {
				reason := ExecutionReasonJobTimeout
				if errors.Is(ctx.Err(), context.Canceled) {
					reason = ExecutionReasonCancelled
				} else if jobContextErr == nil {
					reason = ExecutionReasonCommandTimeout
				}
				setExecutionInterruption(&summary, deadlineErr, reason)
			} else {
				setExecutionUnknown(&summary)
			}
			appendInfrastructureReason(&summary, ExecutionReasonRunnerProtocol)
			if runnerErr != nil && deadlineErr == nil {
				record.TransportError = true
				appendInfrastructureReason(&summary, ExecutionReasonTransportError)
			}
			break
		}
		applyTermination(record, termination)
		if runnerErr != nil && deadlineErr == nil {
			record.TransportError = true
			appendInfrastructureReason(&summary, ExecutionReasonTransportError)
		}
		if deadlineErr != nil {
			reason := ExecutionReasonJobTimeout
			if errors.Is(ctx.Err(), context.Canceled) {
				reason = ExecutionReasonCancelled
			} else if jobContextErr == nil {
				reason = ExecutionReasonCommandTimeout
			}
			setExecutionInterruption(&summary, deadlineErr, reason)
			break
		}
		if termination.Kind == TerminationUnknown {
			setExecutionUnknown(&summary)
			break
		}
		if runnerErr != nil || captureFailed {
			if runnerErr != nil {
				setExecutionInfrastructure(&summary, ExecutionReasonTransportError)
			}
			if captureFailed {
				appendInfrastructureReason(&summary, ExecutionReasonOutputCapture)
				if summary.PrimaryReasonCode == "" {
					summary.State = ExecutionInfrastructureError
					summary.PrimaryReasonCode = ExecutionReasonOutputCapture
				}
			}
			break
		}
		if termination.Kind == TerminationSignaled {
			summary.CommandFailure = true
			summary.TerminationSignal = termination.Signal
			summary.PrimaryReasonCode = ExecutionReasonCommandSignal
			break
		}
		if termination.ExitCode != nil && *termination.ExitCode != 0 {
			summary.CommandFailure = true
			summary.GuestExitCode = cloneInt(termination.ExitCode)
			summary.PrimaryReasonCode = ExecutionReasonCommandFailed
			break
		}
		if index == len(spec.Commands)-1 {
			zero := 0
			summary.GuestExitCode = &zero
		}
		if time.Since(jobStarted) >= time.Duration(spec.TimeoutSeconds)*time.Second {
			setExecutionInterruption(&summary, context.DeadlineExceeded, ExecutionReasonJobTimeout)
			break
		}
	}
	finalizeCommandAggregate(&summary)
	return summary, nil
}

func validateDispatchTicket(spec Spec, ticket DispatchTicket) error {
	if !validIdentifier(ticket.RunID, 128) || !validIdentifier(ticket.JobID, 128) || !strings.HasPrefix(ticket.JobID, "job-") || ticket.RequestID != spec.RequestID {
		return errors.New("job execution: dispatch ticket has invalid run/job/request identity")
	}
	if len(ticket.Nonce) != 64 {
		return errors.New("job execution: dispatch ticket nonce is invalid")
	}
	if nonce, err := hex.DecodeString(ticket.Nonce); err != nil || len(nonce) != 32 {
		return errors.New("job execution: dispatch ticket nonce is invalid")
	}
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		return err
	}
	if identity.Digest != ticket.SpecDigest || !strings.HasPrefix(ticket.SpecDigest, "sha256:") || !stringEqual(identity.JSON, ticket.SpecJSON) {
		return errors.New("job execution: dispatch ticket does not match canonical job specification")
	}
	return nil
}

func ensurePrivateSubdirectory(root *os.Root, name string) error {
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		if err := root.Mkdir(name, 0o700); err != nil {
			return err
		}
		return root.Chmod(name, 0o700)
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("existing output root is not a private real directory")
	}
	return nil
}

func openCommandCaptures(root *os.Root, stdoutPath, stderrPath string, budget *outputBudget) (*commandCapture, *commandCapture, error) {
	stdout, err := newCommandCapture(root, stdoutPath, budget)
	if err != nil {
		return nil, nil, err
	}
	stderr, err := newCommandCapture(root, stderrPath, budget)
	if err != nil {
		_ = stdout.abort()
		_ = root.Remove(filepath.FromSlash(stdoutPath))
		return nil, nil, err
	}
	return stdout, stderr, nil
}

type outputBudget struct {
	mu        sync.Mutex
	remaining int64
}

func (b *outputBudget) reserve(requested int64) int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if requested > b.remaining {
		requested = b.remaining
	}
	b.remaining -= requested
	return requested
}

func (b *outputBudget) refund(amount int64) {
	if amount <= 0 {
		return
	}
	b.mu.Lock()
	b.remaining += amount
	b.mu.Unlock()
}

type commandCapture struct {
	mu        sync.Mutex
	file      *os.File
	name      string
	budget    *outputBudget
	hash      hash.Hash
	stored    int64
	discarded int64
	err       error
	closed    bool
}

func newCommandCapture(root *os.Root, name string, budget *outputBudget) (*commandCapture, error) {
	file, err := root.OpenFile(filepath.FromSlash(name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		_ = root.Remove(filepath.FromSlash(name))
		return nil, err
	}
	return &commandCapture{file: file, name: name, budget: budget, hash: sha256.New()}, nil
}

func (c *commandCapture) Write(data []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, os.ErrClosed
	}
	if len(data) == 0 {
		return 0, nil
	}
	if c.err != nil {
		c.discarded += int64(len(data))
		return len(data), nil
	}
	reserved := c.budget.reserve(int64(len(data)))
	if reserved == 0 {
		c.discarded += int64(len(data))
		return len(data), nil
	}
	count, err := c.file.Write(data[:reserved])
	if count > 0 {
		_, _ = c.hash.Write(data[:count])
		c.stored += int64(count)
	}
	if count < int(reserved) {
		c.budget.refund(reserved - int64(count))
		c.discarded += int64(len(data) - count)
		if err == nil {
			err = io.ErrShortWrite
		}
		c.err = err
		return len(data), nil
	}
	c.discarded += int64(len(data)) - reserved
	if err != nil {
		c.err = err
	}
	return len(data), nil
}

func (c *commandCapture) finish() (CommandOutput, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		if c.err == nil {
			c.err = c.file.Sync()
		}
		closeErr := c.file.Close()
		if c.err == nil {
			c.err = closeErr
		}
		c.closed = true
	}
	digest := hex.EncodeToString(c.hash.Sum(nil))
	return CommandOutput{
		Path: c.name, SizeBytes: c.stored, SHA256: "sha256:" + digest,
		DiscardedBytes: c.discarded, Truncated: c.discarded > 0,
		CollectionError: c.err != nil,
	}, c.err
}

func (c *commandCapture) abort() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		_ = c.file.Close()
		c.closed = true
	}
	return nil
}

func applyTermination(record *CommandRecord, termination CommandTermination) {
	switch termination.Kind {
	case TerminationExited:
		record.Status = CommandExited
		record.ExitCode = cloneInt(termination.ExitCode)
	case TerminationSignaled:
		record.Status = CommandSignaled
		record.TerminationSignal = termination.Signal
	case TerminationUnknown:
		record.Status = CommandUnknown
	}
}

func validateTermination(termination CommandTermination) error {
	switch termination.Kind {
	case TerminationExited:
		if termination.ExitCode == nil || *termination.ExitCode < 0 || *termination.ExitCode > 255 || termination.Signal != "" {
			return errors.New("invalid normal exit observation")
		}
	case TerminationSignaled:
		if termination.ExitCode != nil || !validSignalName(termination.Signal) {
			return errors.New("invalid signal observation")
		}
	case TerminationUnknown:
		if termination.ExitCode != nil || termination.Signal != "" {
			return errors.New("invalid unknown termination observation")
		}
	default:
		return errors.New("unknown termination kind")
	}
	return nil
}

func validSignalName(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for _, char := range value {
		if (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '_' {
			continue
		}
		return false
	}
	return true
}

func firstExecutionDeadline(parent context.Context, jobErr, commandErr error) error {
	if parent.Err() != nil {
		return parent.Err()
	}
	if errors.Is(jobErr, context.DeadlineExceeded) {
		return jobErr
	}
	if errors.Is(commandErr, context.DeadlineExceeded) {
		return commandErr
	}
	return nil
}

func setExecutionInterruption(summary *CommandExecutionSummary, err error, reason string) {
	if errors.Is(err, context.Canceled) || reason == ExecutionReasonCancelled {
		summary.State = ExecutionCancelled
		summary.PrimaryReasonCode = ExecutionReasonCancelled
		return
	}
	summary.State = ExecutionTimedOut
	summary.PrimaryReasonCode = reason
}

func setExecutionUnknown(summary *CommandExecutionSummary) {
	summary.State = ExecutionResultUnknown
	if summary.PrimaryReasonCode == "" {
		summary.PrimaryReasonCode = ExecutionReasonResultUnknown
	}
}

func setExecutionInfrastructure(summary *CommandExecutionSummary, reason string) {
	summary.State = ExecutionInfrastructureError
	if summary.PrimaryReasonCode == "" {
		summary.PrimaryReasonCode = reason
	}
	appendInfrastructureReason(summary, reason)
}

func finalizeCommandAggregate(summary *CommandExecutionSummary) {
	for _, command := range summary.Commands {
		switch command.Status {
		case CommandExited:
			if command.ExitCode != nil && *command.ExitCode != 0 {
				code := *command.ExitCode
				summary.GuestExitCode = &code
				summary.CommandFailure = true
				if summary.PrimaryReasonCode == "" {
					summary.PrimaryReasonCode = ExecutionReasonCommandFailed
				}
				return
			}
		case CommandSignaled:
			summary.GuestExitCode = nil
			summary.TerminationSignal = command.TerminationSignal
			summary.CommandFailure = true
			if summary.PrimaryReasonCode == "" {
				summary.PrimaryReasonCode = ExecutionReasonCommandSignal
			}
			return
		case CommandUnknown:
			summary.GuestExitCode = nil
			return
		default:
			summary.GuestExitCode = nil
			return
		}
	}
	if len(summary.Commands) != 0 {
		zero := 0
		summary.GuestExitCode = &zero
	}
}

func appendInfrastructureReason(summary *CommandExecutionSummary, reason string) {
	for _, existing := range summary.InfrastructureReasons {
		if existing == reason {
			return
		}
	}
	summary.InfrastructureReasons = append(summary.InfrastructureReasons, reason)
}

func cloneEnvironment(environment map[string]string) map[string]string {
	copy := make(map[string]string, len(environment))
	for key, value := range environment {
		copy[key] = value
	}
	return copy
}

func cloneInt(value *int) *int {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func stringEqual(left []byte, right []byte) bool {
	return string(left) == string(right)
}
