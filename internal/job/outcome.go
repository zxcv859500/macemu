package job

import (
	"errors"
	"fmt"
	"strings"
)

// Outcome is the final job-level result, distinct from command and run lifecycle states.
type Outcome string

const (
	OutcomePassed              Outcome = "PASSED"
	OutcomeFailed              Outcome = "FAILED"
	OutcomeBlocked             Outcome = "BLOCKED"
	OutcomeTimedOut            Outcome = "TIMED_OUT"
	OutcomeCancelled           Outcome = "CANCELLED"
	OutcomeInfrastructureError Outcome = "INFRASTRUCTURE_ERROR"
	OutcomeResultUnknown       Outcome = "RESULT_UNKNOWN"
)

// GuestJobOutcome preserves the observed guest result when collection or cleanup fails.
type GuestJobOutcome string

const (
	GuestJobNotStarted GuestJobOutcome = "not_started"
	GuestJobPassed     GuestJobOutcome = "passed"
	GuestJobFailed     GuestJobOutcome = "failed"
	GuestJobTimedOut   GuestJobOutcome = "timed_out"
	GuestJobCancelled  GuestJobOutcome = "cancelled"
	GuestJobIncomplete GuestJobOutcome = "incomplete"
	GuestJobUnknown    GuestJobOutcome = "unknown"
)

const (
	AssertionPassed  = "passed"
	AssertionFailed  = "failed"
	AssertionUnknown = "unknown"
)

const (
	OutcomeReasonMissingExecution        = "JOB_EXECUTION_RESULT_MISSING"
	OutcomeReasonExecutionInvalid        = "JOB_EXECUTION_RESULT_INVALID"
	OutcomeReasonUnknown                 = "RESULT_UNKNOWN"
	OutcomeReasonInfrastructure          = "JOB_INFRASTRUCTURE_ERROR"
	OutcomeReasonMissingCollection       = "ARTIFACT_COLLECTION_NOT_ATTEMPTED"
	OutcomeReasonInvalidCollection       = "ARTIFACT_COLLECTION_RESULT_INVALID"
	OutcomeReasonIncompleteCollect       = "ARTIFACT_COLLECTION_RESULT_INCOMPLETE"
	OutcomeReasonAssertionUnknown        = "ASSERTION_RESULT_UNKNOWN"
	OutcomeReasonAssertionFailed         = "ASSERTION_FAILED"
	OutcomeReasonCleanupFailed           = "CLEANUP_FAILED"
	OutcomeReasonCommandFailed           = "COMMAND_EXIT_NONZERO"
	OutcomeReasonCommandSignaled         = "COMMAND_SIGNALED"
	OutcomeReasonRequiredArtifactMissing = "REQUIRED_ARTIFACT_MISSING"
)

// JobAssertionResult is one profile assertion presented to the outcome resolver.
// Observations are bounded text; callers should not place secrets in this field.
type JobAssertionResult struct {
	Name       string `json:"name"`
	Required   bool   `json:"required"`
	Status     string `json:"status"`
	ReasonCode string `json:"reason_code,omitempty"`
	Observed   string `json:"observed,omitempty"`
}

// OutcomeInput gathers the independent job, assertion, collection, and cleanup results.
// A non-empty BlockedReasonCode means execution did not start because a prerequisite failed.
type OutcomeInput struct {
	Execution              *CommandExecutionSummary
	Assertions             []JobAssertionResult
	ExpectedArtifacts      []Artifact
	Collection             *CollectionResult
	CleanupReasonCodes     []string
	BlockedReasonCode      string
	InterruptionOutcome    Outcome
	InterruptionReasonCode string
}

// OutcomeSummary applies SPEC §13.1 precedence while keeping guest outcome and secondary
// infrastructure reasons available to the eventual versioned result document.
type OutcomeSummary struct {
	Outcome               Outcome         `json:"outcome"`
	PrimaryReasonCode     string          `json:"primary_reason_code"`
	GuestJobOutcome       GuestJobOutcome `json:"guest_job_outcome"`
	GuestExitCode         *int            `json:"guest_exit_code"`
	TerminationSignal     string          `json:"termination_signal"`
	InfrastructureReasons []string        `json:"infrastructure_reasons"`
	Warnings              []string        `json:"warnings"`
}

// ResolveOutcome applies the V1 outcome precedence without performing I/O or guest actions.
func ResolveOutcome(input OutcomeInput) (OutcomeSummary, error) {
	if err := validateOutcomeInput(input); err != nil {
		return OutcomeSummary{}, err
	}

	result := OutcomeSummary{
		GuestJobOutcome:       deriveGuestJobOutcome(input.Execution),
		InfrastructureReasons: []string{},
		Warnings:              []string{},
	}
	if input.Execution != nil {
		result.GuestExitCode = cloneInt(input.Execution.GuestExitCode)
		result.TerminationSignal = input.Execution.TerminationSignal
		for _, reason := range input.Execution.InfrastructureReasons {
			appendUnique(&result.InfrastructureReasons, reason)
		}
		if input.Execution.State == ExecutionInfrastructureError {
			appendUnique(&result.InfrastructureReasons, firstNonEmpty(input.Execution.PrimaryReasonCode, OutcomeReasonInfrastructure))
		}
	}

	assertionFailed, assertionReason := collectAssertionOutcome(input.Assertions, &result)
	artifactFailed, artifactReason := collectArtifactOutcome(input.ExpectedArtifacts, input.Collection, &result)
	for _, reason := range input.CleanupReasonCodes {
		appendUnique(&result.InfrastructureReasons, reason)
	}
	if len(input.CleanupReasonCodes) != 0 {
		appendUnique(&result.InfrastructureReasons, OutcomeReasonCleanupFailed)
	}

	if input.BlockedReasonCode != "" {
		result.Outcome = OutcomeBlocked
		result.PrimaryReasonCode = input.BlockedReasonCode
		return result, nil
	}
	if input.InterruptionOutcome != "" {
		result.Outcome = input.InterruptionOutcome
		result.PrimaryReasonCode = input.InterruptionReasonCode
		if result.PrimaryReasonCode == "" {
			if input.InterruptionOutcome == OutcomeTimedOut {
				result.PrimaryReasonCode = ExecutionReasonJobTimeout
			} else {
				result.PrimaryReasonCode = ExecutionReasonCancelled
			}
		}
		return result, nil
	}
	if input.Execution == nil {
		result.Outcome = OutcomeInfrastructureError
		result.PrimaryReasonCode = OutcomeReasonMissingExecution
		appendUnique(&result.InfrastructureReasons, OutcomeReasonMissingExecution)
		return result, nil
	}

	switch input.Execution.State {
	case ExecutionTimedOut:
		result.Outcome = OutcomeTimedOut
		result.PrimaryReasonCode = firstNonEmpty(input.Execution.PrimaryReasonCode, ExecutionReasonJobTimeout)
		return result, nil
	case ExecutionCancelled:
		result.Outcome = OutcomeCancelled
		result.PrimaryReasonCode = firstNonEmpty(input.Execution.PrimaryReasonCode, ExecutionReasonCancelled)
		return result, nil
	case ExecutionResultUnknown:
		result.Outcome = OutcomeResultUnknown
		result.PrimaryReasonCode = firstNonEmpty(input.Execution.PrimaryReasonCode, OutcomeReasonUnknown)
		return result, nil
	case ExecutionInfrastructureError:
		if result.GuestJobOutcome == GuestJobUnknown {
			result.Outcome = OutcomeResultUnknown
			result.PrimaryReasonCode = OutcomeReasonUnknown
			return result, nil
		}
		result.Outcome = OutcomeInfrastructureError
		result.PrimaryReasonCode = firstNonEmpty(input.Execution.PrimaryReasonCode, firstReason(result.InfrastructureReasons, OutcomeReasonInfrastructure))
		return result, nil
	case ExecutionCompleted:
		// Continue below: known guest completion still needs collection and cleanup checks.
	default:
		result.Outcome = OutcomeInfrastructureError
		result.PrimaryReasonCode = OutcomeReasonExecutionInvalid
		appendUnique(&result.InfrastructureReasons, OutcomeReasonExecutionInvalid)
		return result, nil
	}

	if result.GuestJobOutcome == GuestJobUnknown {
		result.Outcome = OutcomeResultUnknown
		result.PrimaryReasonCode = OutcomeReasonUnknown
		return result, nil
	}
	if result.GuestJobOutcome == GuestJobNotStarted {
		result.Outcome = OutcomeInfrastructureError
		result.PrimaryReasonCode = OutcomeReasonMissingExecution
		appendUnique(&result.InfrastructureReasons, OutcomeReasonMissingExecution)
		return result, nil
	}
	if len(result.InfrastructureReasons) != 0 {
		result.Outcome = OutcomeInfrastructureError
		result.PrimaryReasonCode = firstReason(result.InfrastructureReasons, OutcomeReasonInfrastructure)
		return result, nil
	}
	if result.GuestJobOutcome == GuestJobFailed {
		result.Outcome = OutcomeFailed
		result.PrimaryReasonCode = firstNonEmpty(input.Execution.PrimaryReasonCode, firstNonEmpty(artifactReason, firstNonEmpty(assertionReason, OutcomeReasonCommandFailed)))
		if result.TerminationSignal != "" && input.Execution.PrimaryReasonCode == "" {
			result.PrimaryReasonCode = OutcomeReasonCommandSignaled
		}
		return result, nil
	}
	if artifactFailed {
		result.Outcome = OutcomeFailed
		result.PrimaryReasonCode = firstNonEmpty(artifactReason, OutcomeReasonRequiredArtifactMissing)
		return result, nil
	}
	if assertionFailed {
		result.Outcome = OutcomeFailed
		result.PrimaryReasonCode = firstNonEmpty(assertionReason, OutcomeReasonAssertionFailed)
		return result, nil
	}
	if result.GuestJobOutcome != GuestJobPassed {
		result.Outcome = OutcomeInfrastructureError
		result.PrimaryReasonCode = OutcomeReasonInfrastructure
		appendUnique(&result.InfrastructureReasons, OutcomeReasonInfrastructure)
		return result, nil
	}
	result.Outcome = OutcomePassed
	return result, nil
}

func validateOutcomeInput(input OutcomeInput) error {
	if !validOutcomeCode(input.BlockedReasonCode) {
		return errors.New("job outcome: blocked reason code is invalid")
	}
	if input.BlockedReasonCode != "" && input.InterruptionOutcome != "" {
		return errors.New("job outcome: blocked and interrupted states are contradictory")
	}
	if input.InterruptionOutcome != "" && input.InterruptionOutcome != OutcomeTimedOut && input.InterruptionOutcome != OutcomeCancelled {
		return errors.New("job outcome: interruption outcome must be TIMED_OUT or CANCELLED")
	}
	if !validOutcomeCode(input.InterruptionReasonCode) || (input.InterruptionOutcome == "" && input.InterruptionReasonCode != "") {
		return errors.New("job outcome: interruption reason code is invalid")
	}
	if len(input.Assertions) > maxArtifactsHard {
		return errors.New("job outcome: too many assertion results")
	}
	seenAssertions := make(map[string]struct{}, len(input.Assertions))
	for _, assertion := range input.Assertions {
		if assertion.Name == "" || len(assertion.Name) > 256 || strings.ContainsAny(assertion.Name, "\x00\r\n") || len(assertion.Observed) > 4096 || !validOutcomeCode(assertion.ReasonCode) {
			return errors.New("job outcome: assertion result contains an invalid field")
		}
		if _, exists := seenAssertions[assertion.Name]; exists {
			return fmt.Errorf("job outcome: duplicate assertion %q", assertion.Name)
		}
		seenAssertions[assertion.Name] = struct{}{}
		switch assertion.Status {
		case AssertionPassed, AssertionFailed, AssertionUnknown:
		default:
			return fmt.Errorf("job outcome: assertion %q has an invalid status", assertion.Name)
		}
	}
	if len(input.ExpectedArtifacts) > maxArtifactsHard {
		return errors.New("job outcome: too many expected artifacts")
	}
	seenArtifacts := make(map[string]struct{}, len(input.ExpectedArtifacts))
	for _, artifact := range input.ExpectedArtifacts {
		if err := validateRelativePath(artifact.Path, "expected artifact path", false); err != nil {
			return err
		}
		if _, exists := seenArtifacts[artifact.Path]; exists {
			return fmt.Errorf("job outcome: duplicate expected artifact %q", artifact.Path)
		}
		seenArtifacts[artifact.Path] = struct{}{}
	}
	for _, reason := range input.CleanupReasonCodes {
		if !validOutcomeCode(reason) {
			return errors.New("job outcome: cleanup reason code is invalid")
		}
	}
	if input.Execution != nil && !validExecutionState(input.Execution.State) {
		return errors.New("job outcome: execution state is invalid")
	}
	if input.Execution != nil {
		if !validOutcomeCode(input.Execution.PrimaryReasonCode) || (input.Execution.GuestExitCode != nil && (*input.Execution.GuestExitCode < 0 || *input.Execution.GuestExitCode > 255)) {
			return errors.New("job outcome: execution result contains an invalid primary reason or exit code")
		}
		if input.Execution.TerminationSignal != "" && !validSignalName(input.Execution.TerminationSignal) {
			return errors.New("job outcome: execution termination signal is invalid")
		}
		if input.Execution.GuestExitCode != nil && input.Execution.TerminationSignal != "" {
			return errors.New("job outcome: execution cannot have both an exit code and termination signal")
		}
		for _, reason := range input.Execution.InfrastructureReasons {
			if !validOutcomeCode(reason) || reason == "" {
				return errors.New("job outcome: execution infrastructure reason is invalid")
			}
		}
		if err := validateCommandRecords(input.Execution.Commands); err != nil {
			return err
		}
		if err := validateCommandAggregate(input.Execution); err != nil {
			return err
		}
	}
	return nil
}

func validExecutionState(state string) bool {
	switch state {
	case ExecutionCompleted, ExecutionResultUnknown, ExecutionTimedOut, ExecutionCancelled, ExecutionInfrastructureError:
		return true
	default:
		return false
	}
}

func validOutcomeCode(value string) bool {
	if value == "" {
		return true
	}
	if len(value) > 128 {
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

func validateCommandRecords(commands []CommandRecord) error {
	stopped := false
	for index, command := range commands {
		if command.Index != index {
			return errors.New("job outcome: command record indexes are not contiguous")
		}
		if stopped && command.Status != CommandNotStarted {
			return errors.New("job outcome: command started after the recorded stop point")
		}
		switch command.Status {
		case CommandNotStarted:
			if command.ExitCode != nil || command.TerminationSignal != "" {
				return errors.New("job outcome: not-started command has termination data")
			}
			stopped = true
		case CommandRunning, CommandUnknown:
			if command.ExitCode != nil || command.TerminationSignal != "" {
				return errors.New("job outcome: uncertain command has termination data")
			}
			stopped = true
		case CommandExited:
			if command.ExitCode == nil || *command.ExitCode < 0 || *command.ExitCode > 255 || command.TerminationSignal != "" {
				return errors.New("job outcome: exited command has invalid termination data")
			}
			if *command.ExitCode != 0 {
				stopped = true
			}
		case CommandSignaled:
			if command.ExitCode != nil || !validSignalName(command.TerminationSignal) {
				return errors.New("job outcome: signaled command has invalid termination data")
			}
			stopped = true
		default:
			return errors.New("job outcome: command record has an invalid status")
		}
	}
	return nil
}

func validateCommandAggregate(execution *CommandExecutionSummary) error {
	var expectedExitCode *int
	expectedSignal := ""
	allExitedSuccessfully := len(execution.Commands) != 0
	commandFailed := false
	for _, command := range execution.Commands {
		switch command.Status {
		case CommandExited:
			if command.ExitCode != nil && *command.ExitCode != 0 {
				code := *command.ExitCode
				expectedExitCode = &code
				commandFailed = true
				allExitedSuccessfully = false
				break
			}
		case CommandSignaled:
			expectedSignal = command.TerminationSignal
			commandFailed = true
			allExitedSuccessfully = false
		case CommandNotStarted, CommandUnknown, CommandRunning:
			allExitedSuccessfully = false
		}
		if commandFailed {
			break
		}
	}
	if !commandFailed && allExitedSuccessfully {
		zero := 0
		expectedExitCode = &zero
	}
	if !sameOptionalInt(execution.GuestExitCode, expectedExitCode) || execution.TerminationSignal != expectedSignal || execution.CommandFailure != commandFailed {
		return errors.New("job outcome: aggregate guest result conflicts with command records")
	}
	return nil
}

func sameOptionalInt(left, right *int) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

func deriveGuestJobOutcome(execution *CommandExecutionSummary) GuestJobOutcome {
	if execution == nil {
		return GuestJobNotStarted
	}
	started := false
	allCommandsPassed := len(execution.Commands) != 0
	for _, command := range execution.Commands {
		switch command.Status {
		case CommandRunning, CommandUnknown:
			started = true
			return GuestJobUnknown
		case CommandExited:
			started = true
			if command.ExitCode != nil && *command.ExitCode != 0 {
				return GuestJobFailed
			}
		case CommandSignaled:
			started = true
			return GuestJobFailed
		case CommandNotStarted:
			allCommandsPassed = false
		default:
			return GuestJobUnknown
		}
	}
	if execution.CommandFailure {
		return GuestJobFailed
	}
	if execution.TerminationSignal != "" || (execution.GuestExitCode != nil && *execution.GuestExitCode != 0) {
		return GuestJobFailed
	}
	if execution.State == ExecutionResultUnknown {
		return GuestJobUnknown
	}
	if execution.GuestExitCode != nil && *execution.GuestExitCode == 0 && allCommandsPassed {
		return GuestJobPassed
	}
	if !started {
		return GuestJobNotStarted
	}
	if execution.State == ExecutionTimedOut {
		return GuestJobTimedOut
	}
	if execution.State == ExecutionCancelled {
		return GuestJobCancelled
	}
	return GuestJobIncomplete
}

func collectAssertionOutcome(assertions []JobAssertionResult, result *OutcomeSummary) (failed bool, reason string) {
	for _, assertion := range assertions {
		switch assertion.Status {
		case AssertionFailed:
			if assertion.Required {
				failed = true
				if reason == "" {
					reason = firstNonEmpty(assertion.ReasonCode, OutcomeReasonAssertionFailed)
				}
			} else {
				appendUnique(&result.Warnings, firstNonEmpty(assertion.ReasonCode, "OPTIONAL_ASSERTION_FAILED"))
			}
		case AssertionUnknown:
			if assertion.Required {
				appendUnique(&result.InfrastructureReasons, OutcomeReasonAssertionUnknown)
			} else {
				appendUnique(&result.Warnings, firstNonEmpty(assertion.ReasonCode, "OPTIONAL_ASSERTION_UNKNOWN"))
			}
		}
	}
	return failed, reason
}

func collectArtifactOutcome(expected []Artifact, collection *CollectionResult, result *OutcomeSummary) (failed bool, reason string) {
	if collection == nil {
		if len(expected) != 0 {
			appendUnique(&result.InfrastructureReasons, OutcomeReasonMissingCollection)
		}
		return false, ""
	}
	if collection.Status != "complete" && collection.Status != "partial" {
		appendUnique(&result.InfrastructureReasons, OutcomeReasonInvalidCollection)
	}
	if (collection.Status == "complete" && len(collection.InfrastructureReasons) != 0) || (collection.Status == "partial" && len(collection.InfrastructureReasons) == 0) {
		appendUnique(&result.InfrastructureReasons, OutcomeReasonInvalidCollection)
	}
	for _, code := range collection.InfrastructureReasons {
		if !validOutcomeCode(code) {
			appendUnique(&result.InfrastructureReasons, OutcomeReasonInvalidCollection)
			continue
		}
		appendUnique(&result.InfrastructureReasons, code)
	}
	for _, warning := range collection.Warnings {
		appendUnique(&result.Warnings, warning)
	}
	expectedByPath := make(map[string]Artifact, len(expected))
	for _, artifact := range expected {
		expectedByPath[artifact.Path] = artifact
	}
	requiredMissing := make(map[string]struct{}, len(collection.RequiredMissing))
	confirmedMissing := make(map[string]struct{}, len(collection.RequiredMissing))
	for _, missing := range collection.RequiredMissing {
		artifact, exists := expectedByPath[missing]
		if !exists || !artifact.Required || validateRelativePath(missing, "required missing path", false) != nil {
			appendUnique(&result.InfrastructureReasons, OutcomeReasonInvalidCollection)
			continue
		}
		if _, duplicate := requiredMissing[missing]; duplicate {
			appendUnique(&result.InfrastructureReasons, OutcomeReasonInvalidCollection)
			continue
		}
		requiredMissing[missing] = struct{}{}
	}
	items := make(map[string]ArtifactItemResult, len(collection.Items))
	for _, item := range collection.Items {
		if item.Path == "" || !validOutcomeCode(item.ReasonCode) {
			appendUnique(&result.InfrastructureReasons, OutcomeReasonInvalidCollection)
			continue
		}
		if _, duplicate := items[item.Path]; duplicate {
			appendUnique(&result.InfrastructureReasons, OutcomeReasonInvalidCollection)
			continue
		}
		items[item.Path] = item
	}
	for itemPath := range items {
		if _, expected := expectedByPath[itemPath]; !expected {
			appendUnique(&result.InfrastructureReasons, OutcomeReasonInvalidCollection)
		}
	}
	for _, artifact := range expected {
		item, exists := items[artifact.Path]
		if !exists || item.Required != artifact.Required {
			appendUnique(&result.InfrastructureReasons, OutcomeReasonIncompleteCollect)
			continue
		}
		delete(items, artifact.Path)
		switch item.Status {
		case ArtifactCollected:
		case ArtifactConfirmedAbsent:
			if artifact.Required {
				if _, listed := requiredMissing[artifact.Path]; !listed {
					appendUnique(&result.InfrastructureReasons, OutcomeReasonInvalidCollection)
					continue
				}
				confirmedMissing[artifact.Path] = struct{}{}
				failed = true
				if reason == "" {
					reason = firstNonEmpty(item.ReasonCode, OutcomeReasonRequiredArtifactMissing)
				}
			} else {
				appendUnique(&result.Warnings, artifact.Path)
			}
		case ArtifactWarning:
			if artifact.Required {
				appendUnique(&result.InfrastructureReasons, OutcomeReasonInvalidCollection)
			} else {
				appendUnique(&result.Warnings, artifact.Path)
			}
		case ArtifactCollectionError:
			if item.Required || item.ReasonCode == ArtifactReasonGuestUnknown || item.ReasonCode == ArtifactReasonIntegrityFailed || item.ReasonCode == ArtifactReasonLimitExceeded || item.ReasonCode == ArtifactReasonStoreFailed || item.ReasonCode == ArtifactReasonCancelled {
				appendUnique(&result.InfrastructureReasons, firstNonEmpty(item.ReasonCode, OutcomeReasonInvalidCollection))
			} else {
				appendUnique(&result.Warnings, artifact.Path)
			}
		default:
			appendUnique(&result.InfrastructureReasons, OutcomeReasonInvalidCollection)
		}
	}
	if len(items) != 0 {
		appendUnique(&result.InfrastructureReasons, OutcomeReasonInvalidCollection)
	}
	for missing := range requiredMissing {
		if _, exists := confirmedMissing[missing]; !exists {
			appendUnique(&result.InfrastructureReasons, OutcomeReasonInvalidCollection)
		}
	}
	return failed, reason
}

func appendUnique(items *[]string, value string) {
	if value == "" {
		return
	}
	for _, existing := range *items {
		if existing == value {
			return
		}
	}
	*items = append(*items, value)
}

func firstReason(reasons []string, fallback string) string {
	if len(reasons) == 0 {
		return fallback
	}
	return reasons[0]
}

func firstNonEmpty(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}
