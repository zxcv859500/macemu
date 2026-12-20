package job

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const JobResultSchemaVersion = 1

// JobCommandResult is the versioned result representation of one command observation.
// Pointer fields encode unavailable exit, signal, or timestamp evidence as JSON null.
type JobCommandResult struct {
	Index              int            `json:"index"`
	Status             string         `json:"status"`
	RunnerErrorCode    string         `json:"runner_error_code,omitempty"`
	TimeoutSeconds     int            `json:"timeout_seconds"`
	ExitCode           *int           `json:"exit_code"`
	TerminationSignal  *string        `json:"termination_signal"`
	StartedAtUTC       *string        `json:"started_at_utc"`
	EndedAtUTC         *string        `json:"ended_at_utc"`
	DurationNanos      int64          `json:"duration_nanos"`
	Stdout             *CommandOutput `json:"stdout"`
	Stderr             *CommandOutput `json:"stderr"`
	TransportError     bool           `json:"transport_error"`
	OutputCaptureError bool           `json:"output_capture_error"`
}

// JobResultDocument is a versioned job-level result nested by the run-level result.
// Host/guest identity, backend/image inputs, capabilities, and run cleanup evidence
// remain fields of the separate final run result.
type JobResultDocument struct {
	SchemaVersion         int                  `json:"schema_version"`
	RunID                 string               `json:"run_id"`
	JobID                 string               `json:"job_id"`
	RequestID             string               `json:"request_id"`
	JobSpecDigest         string               `json:"job_spec_digest"`
	Profile               Profile              `json:"profile"`
	SourceSHA256          string               `json:"source_sha256"`
	JobTimeoutSeconds     int                  `json:"job_timeout_seconds"`
	AcceptedAtUTC         string               `json:"accepted_at_utc"`
	StartedAtUTC          *string              `json:"started_at_utc"`
	CompletedAtUTC        string               `json:"completed_at_utc"`
	ElapsedNanos          int64                `json:"elapsed_nanos"`
	Outcome               Outcome              `json:"outcome"`
	PrimaryReasonCode     string               `json:"primary_reason_code"`
	GuestJobOutcome       GuestJobOutcome      `json:"guest_job_outcome"`
	GuestExitCode         *int                 `json:"guest_exit_code"`
	TerminationSignal     *string              `json:"termination_signal"`
	ExecutionState        *string              `json:"execution_state"`
	OutputDirectory       *string              `json:"output_directory"`
	BytesCaptured         int64                `json:"bytes_captured"`
	BytesDiscarded        int64                `json:"bytes_discarded"`
	TransportError        bool                 `json:"transport_error"`
	InfrastructureReasons []string             `json:"infrastructure_reasons"`
	Warnings              []string             `json:"warnings"`
	Commands              []JobCommandResult   `json:"commands"`
	Assertions            []JobAssertionResult `json:"assertions"`
	ExpectedArtifacts     []Artifact           `json:"expected_artifacts"`
	Collection            *CollectionResult    `json:"collection"`
	CleanupReasonCodes    []string             `json:"cleanup_reason_codes"`
}

// BuildJobResult creates compact deterministic JSON for Store.Complete and returns the
// same typed document for inclusion in the final run result.
func BuildJobResult(ticket DispatchTicket, spec Spec, input OutcomeInput, acceptedAt, completedAt time.Time, elapsed time.Duration) (JobResultDocument, []byte, error) {
	if err := spec.Validate(DefaultPolicy()); err != nil {
		return JobResultDocument{}, nil, err
	}
	if err := validateDispatchTicket(spec, ticket); err != nil {
		return JobResultDocument{}, nil, err
	}
	if acceptedAt.IsZero() || completedAt.IsZero() || completedAt.Before(acceptedAt) || elapsed < 0 {
		return JobResultDocument{}, nil, errors.New("job result: accepted/completed times or monotonic duration are invalid")
	}
	if !sameArtifactDeclarations(spec.Artifacts, input.ExpectedArtifacts) {
		return JobResultDocument{}, nil, errors.New("job result: expected artifacts do not match the canonical job specification")
	}

	outcome, err := ResolveOutcome(input)
	if err != nil {
		return JobResultDocument{}, nil, fmt.Errorf("job result: resolve outcome: %w", err)
	}
	commands := make([]JobCommandResult, 0, len(spec.Commands))
	var executionState *string
	var outputDirectory *string
	var startedAt *string
	var bytesCaptured, bytesDiscarded int64
	transportError := false
	var previousCommandEnd time.Time
	if input.Execution == nil {
		for index, command := range spec.Commands {
			commands = append(commands, JobCommandResult{Index: index, Status: CommandNotStarted, TimeoutSeconds: command.TimeoutSeconds})
		}
	} else {
		execution := input.Execution
		if len(execution.Commands) != len(spec.Commands) {
			return JobResultDocument{}, nil, errors.New("job result: execution command count differs from the job specification")
		}
		state := execution.State
		executionState = &state
		if execution.OutputDirectory != "" {
			if err := validateRelativePath(execution.OutputDirectory, "job output directory", false); err != nil {
				return JobResultDocument{}, nil, err
			}
			outputDirectory = stringPointer(execution.OutputDirectory)
		}
		for index, command := range execution.Commands {
			if command.TimeoutSeconds != spec.Commands[index].TimeoutSeconds {
				return JobResultDocument{}, nil, errors.New("job result: command timeout differs from the job specification")
			}
			converted, err := convertCommandResult(command)
			if err != nil {
				return JobResultDocument{}, nil, fmt.Errorf("job result: command %d: %w", index, err)
			}
			if converted.StartedAtUTC != nil && startedAt == nil {
				startedAt = stringPointer(*converted.StartedAtUTC)
			}
			for _, stamp := range []*string{converted.StartedAtUTC, converted.EndedAtUTC} {
				if stamp == nil {
					continue
				}
				instant := endedAtTime(*stamp)
				if instant.Before(acceptedAt) || instant.After(completedAt) {
					return JobResultDocument{}, nil, errors.New("job result: command timestamp lies outside the accepted/completed interval")
				}
			}
			if converted.StartedAtUTC != nil {
				commandStart := endedAtTime(*converted.StartedAtUTC)
				if !previousCommandEnd.IsZero() && commandStart.Before(previousCommandEnd) {
					return JobResultDocument{}, nil, errors.New("job result: sequential command timestamps overlap or reverse")
				}
			}
			if converted.EndedAtUTC != nil {
				previousCommandEnd = endedAtTime(*converted.EndedAtUTC)
			}
			for _, output := range []*CommandOutput{command.Stdout, command.Stderr} {
				if output == nil {
					continue
				}
				if output.SizeBytes > DefaultPolicy().MaxCommandOutputBytes-bytesCaptured || output.DiscardedBytes > int64(^uint64(0)>>1)-bytesDiscarded {
					return JobResultDocument{}, nil, errors.New("job result: captured output counters exceed policy or overflow")
				}
				bytesCaptured += output.SizeBytes
				bytesDiscarded += output.DiscardedBytes
			}
			transportError = transportError || command.TransportError
			commands = append(commands, converted)
		}
		if bytesCaptured != execution.BytesCaptured || bytesDiscarded != execution.BytesDiscarded || bytesCaptured > DefaultPolicy().MaxCommandOutputBytes {
			return JobResultDocument{}, nil, errors.New("job result: aggregate output accounting differs from command records")
		}
	}

	var signal *string
	if outcome.TerminationSignal != "" {
		signal = stringPointer(outcome.TerminationSignal)
	}
	if input.Execution != nil {
		for _, reason := range input.Execution.InfrastructureReasons {
			if reason == ExecutionReasonTransportError {
				transportError = true
			}
		}
	}
	if input.Collection != nil {
		for _, reason := range input.Collection.InfrastructureReasons {
			if reason == ArtifactReasonTransferFailed {
				transportError = true
			}
		}
	}
	document := JobResultDocument{
		SchemaVersion: JobResultSchemaVersion,
		RunID:         ticket.RunID, JobID: ticket.JobID, RequestID: ticket.RequestID, JobSpecDigest: ticket.SpecDigest,
		Profile: spec.Profile, SourceSHA256: spec.Source.SHA256, JobTimeoutSeconds: spec.TimeoutSeconds,
		AcceptedAtUTC: acceptedAt.UTC().Format(time.RFC3339Nano), StartedAtUTC: startedAt,
		CompletedAtUTC: completedAt.UTC().Format(time.RFC3339Nano), ElapsedNanos: elapsed.Nanoseconds(),
		Outcome: outcome.Outcome, PrimaryReasonCode: outcome.PrimaryReasonCode,
		GuestJobOutcome: outcome.GuestJobOutcome, GuestExitCode: cloneInt(outcome.GuestExitCode),
		TerminationSignal: signal, ExecutionState: executionState, OutputDirectory: outputDirectory,
		BytesCaptured: bytesCaptured, BytesDiscarded: bytesDiscarded, TransportError: transportError,
		InfrastructureReasons: append([]string{}, outcome.InfrastructureReasons...), Warnings: append([]string{}, outcome.Warnings...),
		Commands: commands, Assertions: append([]JobAssertionResult{}, input.Assertions...),
		ExpectedArtifacts: append([]Artifact{}, input.ExpectedArtifacts...),
		Collection:        cloneCollectionResult(input.Collection), CleanupReasonCodes: append([]string{}, input.CleanupReasonCodes...),
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		return JobResultDocument{}, nil, fmt.Errorf("job result: encode versioned document: %w", err)
	}
	if _, err := canonicalJSONObject(encoded, maxJobResultBytes); err != nil {
		return JobResultDocument{}, nil, fmt.Errorf("job result: encoded document is invalid: %w", err)
	}
	return document, encoded, nil
}

// CompleteOutcome stores a versioned result, or durably marks unknown completion without
// redispatch. The returned record is private-store state; the final run result must still
// persist the returned outcome document separately, including when the store marks unknown.
func (s *Store) CompleteOutcome(ticket DispatchTicket, spec Spec, input OutcomeInput, completedAt time.Time, elapsed time.Duration) (Record, JobResultDocument, error) {
	record, exists, err := s.Get()
	if err != nil {
		return Record{}, JobResultDocument{}, err
	}
	if !exists || record.JobID != ticket.JobID {
		return Record{}, JobResultDocument{}, ErrJobNotFound
	}
	identity, identityErr := spec.CanonicalIdentity()
	if identityErr != nil || record.RunID != ticket.RunID || record.RequestID != ticket.RequestID ||
		record.SpecDigest != ticket.SpecDigest || !bytes.Equal(record.SpecJSON, ticket.SpecJSON) || identity.Digest != record.SpecDigest || !bytes.Equal(identity.JSON, record.SpecJSON) {
		return Record{}, JobResultDocument{}, errors.New("job result: ticket/spec identity does not match the durable job record")
	}
	acceptedAt, err := time.Parse(time.RFC3339Nano, record.AcceptedAt)
	if err != nil {
		return Record{}, JobResultDocument{}, errors.New("job result: durable acceptance time is invalid")
	}
	document, encoded, err := BuildJobResult(ticket, spec, input, acceptedAt, completedAt, elapsed)
	if err != nil {
		return Record{}, JobResultDocument{}, err
	}
	if document.Outcome == OutcomeBlocked {
		return Record{}, document, ErrJobStateConflict
	}
	if document.Outcome == OutcomeResultUnknown {
		updated, err := s.MarkUnknownWithResult(ticket.JobID, ticket.Nonce, document.PrimaryReasonCode, encoded)
		return updated, document, err
	}
	updated, err := s.Complete(ticket.JobID, ticket.Nonce, encoded)
	return updated, document, err
}

func convertCommandResult(command CommandRecord) (JobCommandResult, error) {
	if command.RunnerErrorCode != "" && !validReasonCode(command.RunnerErrorCode) {
		return JobCommandResult{}, errors.New("runner error code is invalid")
	}
	startedAt, err := optionalRFC3339(command.StartedAtUTC)
	if err != nil {
		return JobCommandResult{}, errors.New("start timestamp is invalid")
	}
	endedAt, err := optionalRFC3339(command.EndedAtUTC)
	if err != nil {
		return JobCommandResult{}, errors.New("end timestamp is invalid")
	}
	if command.DurationNanos < 0 {
		return JobCommandResult{}, errors.New("duration is negative")
	}
	switch command.Status {
	case CommandNotStarted:
		if startedAt != nil || endedAt != nil || command.DurationNanos != 0 || command.Stdout != nil || command.Stderr != nil || command.TransportError || command.OutputCaptureError {
			return JobCommandResult{}, errors.New("not-started command contains execution evidence")
		}
	case CommandRunning:
		if startedAt == nil || endedAt != nil {
			return JobCommandResult{}, errors.New("running command timestamps are inconsistent")
		}
	case CommandExited, CommandSignaled, CommandUnknown:
		if startedAt == nil || endedAt == nil || endedAtTime(*endedAt).Before(endedAtTime(*startedAt)) {
			return JobCommandResult{}, errors.New("finished command timestamps are missing or reversed")
		}
	default:
		return JobCommandResult{}, errors.New("command status is invalid")
	}
	if command.Stdout != nil {
		if err := validateCommandOutput(*command.Stdout); err != nil {
			return JobCommandResult{}, fmt.Errorf("stdout: %w", err)
		}
	}
	if command.Stderr != nil {
		if err := validateCommandOutput(*command.Stderr); err != nil {
			return JobCommandResult{}, fmt.Errorf("stderr: %w", err)
		}
	}
	if command.Status == CommandNotStarted {
		return JobCommandResult{Index: command.Index, Status: command.Status, TimeoutSeconds: command.TimeoutSeconds}, nil
	}
	var signal *string
	if command.TerminationSignal != "" {
		signal = stringPointer(command.TerminationSignal)
	}
	return JobCommandResult{
		Index: command.Index, Status: command.Status, RunnerErrorCode: command.RunnerErrorCode, TimeoutSeconds: command.TimeoutSeconds,
		ExitCode: cloneInt(command.ExitCode), TerminationSignal: signal,
		StartedAtUTC: startedAt, EndedAtUTC: endedAt, DurationNanos: command.DurationNanos,
		Stdout: cloneCommandOutput(command.Stdout), Stderr: cloneCommandOutput(command.Stderr),
		TransportError: command.TransportError, OutputCaptureError: command.OutputCaptureError,
	}, nil
}

func validReasonCode(value string) bool {
	if len(value) == 0 || len(value) > 96 {
		return false
	}
	for _, char := range value {
		if !(char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '_') {
			return false
		}
	}
	return true
}

func validateCommandOutput(output CommandOutput) error {
	if err := validateRelativePath(output.Path, "command output path", false); err != nil {
		return err
	}
	if output.SizeBytes < 0 || output.DiscardedBytes < 0 || !validPrefixedSHA256(output.SHA256) || output.Truncated != (output.DiscardedBytes > 0) {
		return errors.New("output metadata is invalid")
	}
	return nil
}

func optionalRFC3339(value string) (*string, error) {
	if value == "" {
		return nil, nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return nil, err
	}
	return stringPointer(parsed.UTC().Format(time.RFC3339Nano)), nil
}

func endedAtTime(value string) time.Time {
	parsed, _ := time.Parse(time.RFC3339Nano, value)
	return parsed
}

func stringPointer(value string) *string { return &value }

func sameArtifactDeclarations(left, right []Artifact) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func cloneCommandOutput(value *CommandOutput) *CommandOutput {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func cloneCollectionResult(value *CollectionResult) *CollectionResult {
	if value == nil {
		return nil
	}
	copy := *value
	copy.RequiredMissing = append([]string{}, value.RequiredMissing...)
	copy.Warnings = append([]string{}, value.Warnings...)
	copy.InfrastructureReasons = append([]string{}, value.InfrastructureReasons...)
	copy.Items = append([]ArtifactItemResult{}, value.Items...)
	return &copy
}
