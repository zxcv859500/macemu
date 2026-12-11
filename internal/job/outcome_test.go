package job

import (
	"testing"
)

func TestResolveOutcomePassedRequiresKnownSuccessAndCollectedRequirements(t *testing.T) {
	expected := []Artifact{{Path: "project/app", Required: true}}
	result, err := ResolveOutcome(OutcomeInput{
		Execution:         successfulExecution(),
		Assertions:        []JobAssertionResult{{Name: "native-smoke", Required: true, Status: AssertionPassed}},
		ExpectedArtifacts: expected,
		Collection:        collectedResult(expected),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != OutcomePassed || result.PrimaryReasonCode != "" || result.GuestJobOutcome != GuestJobPassed || result.GuestExitCode == nil || *result.GuestExitCode != 0 {
		t.Fatalf("outcome=%+v", result)
	}
}

func TestResolveOutcomeUsesRequiredArtifactEvidenceAndOptionalWarnings(t *testing.T) {
	t.Run("required confirmed missing is guest failure", func(t *testing.T) {
		expected := []Artifact{{Path: "project/app", Required: true}}
		collection := &CollectionResult{
			Status: "complete", RequiredMissing: []string{"project/app"},
			Warnings: []string{}, InfrastructureReasons: []string{},
			Items: []ArtifactItemResult{{Path: "project/app", Required: true, Status: ArtifactConfirmedAbsent, ReasonCode: ArtifactReasonRequiredMissing}},
		}
		result, err := ResolveOutcome(OutcomeInput{Execution: successfulExecution(), ExpectedArtifacts: expected, Collection: collection})
		if err != nil {
			t.Fatal(err)
		}
		if result.Outcome != OutcomeFailed || result.PrimaryReasonCode != OutcomeReasonRequiredArtifactMissing || result.GuestJobOutcome != GuestJobPassed {
			t.Fatalf("outcome=%+v", result)
		}
	})
	t.Run("optional absence is warning", func(t *testing.T) {
		expected := []Artifact{{Path: "project/cache", Required: false}}
		collection := &CollectionResult{
			Status: "complete", RequiredMissing: []string{}, Warnings: []string{"project/cache"}, InfrastructureReasons: []string{},
			Items: []ArtifactItemResult{{Path: "project/cache", Required: false, Status: ArtifactWarning, ReasonCode: ArtifactReasonOptionalMissing}},
		}
		result, err := ResolveOutcome(OutcomeInput{Execution: successfulExecution(), ExpectedArtifacts: expected, Collection: collection})
		if err != nil {
			t.Fatal(err)
		}
		if result.Outcome != OutcomePassed || len(result.Warnings) != 1 || result.Warnings[0] != "project/cache" {
			t.Fatalf("outcome=%+v", result)
		}
	})
}

func TestResolveOutcomeInfrastructurePreservesGuestFailure(t *testing.T) {
	expected := []Artifact{{Path: "project/log", Required: true}}
	collection := &CollectionResult{
		Status: "partial", RequiredMissing: []string{}, Warnings: []string{},
		InfrastructureReasons: []string{ArtifactReasonTransferFailed},
		Items:                 []ArtifactItemResult{{Path: "project/log", Required: true, Status: ArtifactCollectionError, ReasonCode: ArtifactReasonTransferFailed}},
	}
	result, err := ResolveOutcome(OutcomeInput{
		Execution:          failedExecution(17),
		ExpectedArtifacts:  expected,
		Collection:         collection,
		CleanupReasonCodes: []string{"QEMU_EXIT_UNCONFIRMED"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != OutcomeInfrastructureError || result.GuestJobOutcome != GuestJobFailed || result.GuestExitCode == nil || *result.GuestExitCode != 17 || result.PrimaryReasonCode != ArtifactReasonTransferFailed {
		t.Fatalf("outcome=%+v", result)
	}
}

func TestResolveOutcomeCleanupFailurePreservesGuestSuccess(t *testing.T) {
	result, err := ResolveOutcome(OutcomeInput{Execution: successfulExecution(), CleanupReasonCodes: []string{"QEMU_EXIT_UNCONFIRMED"}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != OutcomeInfrastructureError || result.GuestJobOutcome != GuestJobPassed || result.GuestExitCode == nil || *result.GuestExitCode != 0 || result.PrimaryReasonCode != "QEMU_EXIT_UNCONFIRMED" {
		t.Fatalf("outcome=%+v", result)
	}
}

func TestResolveOutcomePreservesSignalsAndKnownPartialExecution(t *testing.T) {
	t.Run("signal is a guest failure without a fabricated exit code", func(t *testing.T) {
		execution := &CommandExecutionSummary{
			State: ExecutionCompleted, CommandFailure: true, InfrastructureReasons: []string{},
			TerminationSignal: "SIGTERM",
			Commands:          []CommandRecord{{Index: 0, Status: CommandSignaled, TerminationSignal: "SIGTERM"}},
		}
		result, err := ResolveOutcome(OutcomeInput{Execution: execution})
		if err != nil {
			t.Fatal(err)
		}
		if result.Outcome != OutcomeFailed || result.GuestJobOutcome != GuestJobFailed || result.GuestExitCode != nil || result.TerminationSignal != "SIGTERM" {
			t.Fatalf("outcome=%+v", result)
		}
	})
	t.Run("known partial command sequence remains infrastructure", func(t *testing.T) {
		zero := 0
		execution := &CommandExecutionSummary{
			State: ExecutionInfrastructureError, PrimaryReasonCode: ExecutionReasonOutputCapture,
			InfrastructureReasons: []string{ExecutionReasonOutputCapture},
			Commands: []CommandRecord{
				{Index: 0, Status: CommandExited, ExitCode: &zero},
				{Index: 1, Status: CommandNotStarted},
			},
		}
		result, err := ResolveOutcome(OutcomeInput{Execution: execution})
		if err != nil {
			t.Fatal(err)
		}
		if result.Outcome != OutcomeInfrastructureError || result.GuestJobOutcome != GuestJobIncomplete || result.PrimaryReasonCode != ExecutionReasonOutputCapture {
			t.Fatalf("outcome=%+v", result)
		}
	})
}

func TestResolveOutcomeUnknownCompletionPrecedesCollectionAndCleanup(t *testing.T) {
	expected := []Artifact{{Path: "project/log", Required: true}}
	collection := &CollectionResult{Status: "partial", RequiredMissing: []string{}, Warnings: []string{}, InfrastructureReasons: []string{ArtifactReasonTransferFailed}, Items: []ArtifactItemResult{{Path: "project/log", Required: true, Status: ArtifactCollectionError, ReasonCode: ArtifactReasonTransferFailed}}}
	execution := &CommandExecutionSummary{
		State: ExecutionResultUnknown, PrimaryReasonCode: ExecutionReasonResultUnknown,
		InfrastructureReasons: []string{ExecutionReasonTransportError}, Commands: []CommandRecord{{Status: CommandUnknown}},
	}
	result, err := ResolveOutcome(OutcomeInput{Execution: execution, ExpectedArtifacts: expected, Collection: collection, CleanupReasonCodes: []string{"CLEANUP_INTERRUPTED"}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != OutcomeResultUnknown || result.PrimaryReasonCode != ExecutionReasonResultUnknown || result.GuestJobOutcome != GuestJobUnknown || !hasReason(result.InfrastructureReasons, ArtifactReasonTransferFailed) || !hasReason(result.InfrastructureReasons, "CLEANUP_INTERRUPTED") {
		t.Fatalf("outcome=%+v", result)
	}
}

func TestResolveOutcomeTimeoutAndCancellationKeepPrimaryReason(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		execution := &CommandExecutionSummary{State: ExecutionTimedOut, PrimaryReasonCode: ExecutionReasonCommandTimeout, Commands: []CommandRecord{{Status: CommandUnknown}}}
		result, err := ResolveOutcome(OutcomeInput{Execution: execution, CleanupReasonCodes: []string{"QEMU_EXIT_UNCONFIRMED"}})
		if err != nil {
			t.Fatal(err)
		}
		if result.Outcome != OutcomeTimedOut || result.PrimaryReasonCode != ExecutionReasonCommandTimeout || result.GuestJobOutcome != GuestJobUnknown || !hasReason(result.InfrastructureReasons, OutcomeReasonCleanupFailed) {
			t.Fatalf("outcome=%+v", result)
		}
	})
	t.Run("cancellation retains observed command failure", func(t *testing.T) {
		execution := failedExecution(23)
		execution.State = ExecutionCancelled
		execution.PrimaryReasonCode = ExecutionReasonCancelled
		result, err := ResolveOutcome(OutcomeInput{Execution: execution, CleanupReasonCodes: []string{"SHUTDOWN_FAILED"}})
		if err != nil {
			t.Fatal(err)
		}
		if result.Outcome != OutcomeCancelled || result.PrimaryReasonCode != ExecutionReasonCancelled || result.GuestJobOutcome != GuestJobFailed || result.GuestExitCode == nil || *result.GuestExitCode != 23 {
			t.Fatalf("outcome=%+v", result)
		}
	})
	t.Run("collection timeout preserves completed guest result", func(t *testing.T) {
		result, err := ResolveOutcome(OutcomeInput{
			Execution:           successfulExecution(),
			InterruptionOutcome: OutcomeTimedOut, InterruptionReasonCode: "ARTIFACT_COLLECTION_TIMEOUT",
			CleanupReasonCodes: []string{"QEMU_EXIT_UNCONFIRMED"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if result.Outcome != OutcomeTimedOut || result.PrimaryReasonCode != "ARTIFACT_COLLECTION_TIMEOUT" || result.GuestJobOutcome != GuestJobPassed {
			t.Fatalf("outcome=%+v", result)
		}
	})
	t.Run("cancel before first command is not a guest failure", func(t *testing.T) {
		execution := &CommandExecutionSummary{State: ExecutionCancelled, PrimaryReasonCode: ExecutionReasonCancelled, Commands: []CommandRecord{{Status: CommandNotStarted}}}
		result, err := ResolveOutcome(OutcomeInput{Execution: execution})
		if err != nil {
			t.Fatal(err)
		}
		if result.Outcome != OutcomeCancelled || result.GuestJobOutcome != GuestJobNotStarted {
			t.Fatalf("outcome=%+v", result)
		}
	})
}

func TestResolveOutcomeMissingPrerequisiteAndMissingExecution(t *testing.T) {
	blocked, err := ResolveOutcome(OutcomeInput{BlockedReasonCode: "IMAGE_NOT_QUALIFIED"})
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Outcome != OutcomeBlocked || blocked.PrimaryReasonCode != "IMAGE_NOT_QUALIFIED" || blocked.GuestJobOutcome != GuestJobNotStarted {
		t.Fatalf("blocked=%+v", blocked)
	}

	missing, err := ResolveOutcome(OutcomeInput{})
	if err != nil {
		t.Fatal(err)
	}
	if missing.Outcome != OutcomeInfrastructureError || missing.PrimaryReasonCode != OutcomeReasonMissingExecution {
		t.Fatalf("missing=%+v", missing)
	}
}

func TestResolveOutcomeRequiredAssertionAndCollectionRecordIntegrity(t *testing.T) {
	t.Run("required assertion failure", func(t *testing.T) {
		result, err := ResolveOutcome(OutcomeInput{Execution: successfulExecution(), Assertions: []JobAssertionResult{{Name: "binary-digest", Required: true, Status: AssertionFailed, ReasonCode: "DIGEST_MISMATCH"}}})
		if err != nil {
			t.Fatal(err)
		}
		if result.Outcome != OutcomeFailed || result.PrimaryReasonCode != "DIGEST_MISMATCH" || result.GuestJobOutcome != GuestJobPassed {
			t.Fatalf("outcome=%+v", result)
		}
	})
	t.Run("required assertion unknown is infrastructure", func(t *testing.T) {
		result, err := ResolveOutcome(OutcomeInput{Execution: successfulExecution(), Assertions: []JobAssertionResult{{Name: "guest-sdk", Required: true, Status: AssertionUnknown}}})
		if err != nil {
			t.Fatal(err)
		}
		if result.Outcome != OutcomeInfrastructureError || result.PrimaryReasonCode != OutcomeReasonAssertionUnknown {
			t.Fatalf("outcome=%+v", result)
		}
	})
	t.Run("required artifact transfer record missing", func(t *testing.T) {
		expected := []Artifact{{Path: "project/app", Required: true}}
		result, err := ResolveOutcome(OutcomeInput{Execution: successfulExecution(), ExpectedArtifacts: expected, Collection: &CollectionResult{Status: "complete", InfrastructureReasons: []string{}, RequiredMissing: []string{}, Warnings: []string{}, Items: []ArtifactItemResult{}}})
		if err != nil {
			t.Fatal(err)
		}
		if result.Outcome != OutcomeInfrastructureError || result.PrimaryReasonCode != OutcomeReasonIncompleteCollect {
			t.Fatalf("outcome=%+v", result)
		}
	})
	t.Run("foreign required-missing path is malformed", func(t *testing.T) {
		expected := []Artifact{{Path: "project/app", Required: true}}
		collection := &CollectionResult{Status: "complete", InfrastructureReasons: []string{}, RequiredMissing: []string{"project/other"}, Warnings: []string{}, Items: []ArtifactItemResult{}}
		result, err := ResolveOutcome(OutcomeInput{Execution: successfulExecution(), ExpectedArtifacts: expected, Collection: collection})
		if err != nil {
			t.Fatal(err)
		}
		if result.Outcome != OutcomeInfrastructureError || result.PrimaryReasonCode != OutcomeReasonInvalidCollection {
			t.Fatalf("outcome=%+v", result)
		}
	})
}

func TestResolveOutcomeRejectsInvalidEvidenceShape(t *testing.T) {
	tests := []struct {
		name  string
		input OutcomeInput
	}{
		{name: "duplicate assertions", input: OutcomeInput{Assertions: []JobAssertionResult{{Name: "a", Status: AssertionPassed}, {Name: "a", Status: AssertionPassed}}}},
		{name: "unknown execution state", input: OutcomeInput{Execution: &CommandExecutionSummary{State: "surprise"}}},
		{name: "exited command lacks exit code", input: OutcomeInput{Execution: &CommandExecutionSummary{State: ExecutionCompleted, Commands: []CommandRecord{{Index: 0, Status: CommandExited}}}}},
		{name: "command indexes are not contiguous", input: OutcomeInput{Execution: &CommandExecutionSummary{State: ExecutionCompleted, Commands: []CommandRecord{{Index: 1, Status: CommandNotStarted}}}}},
		{name: "invalid assertion status", input: OutcomeInput{Assertions: []JobAssertionResult{{Name: "a", Status: "maybe"}}}},
		{name: "invalid cleanup reason", input: OutcomeInput{CleanupReasonCodes: []string{"cleanup failed"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ResolveOutcome(test.input); err == nil {
				t.Fatal("ResolveOutcome accepted malformed evidence")
			}
		})
	}
	t.Run("aggregate exit conflicts with command record", func(t *testing.T) {
		code := 1
		zero := 0
		execution := &CommandExecutionSummary{
			State: ExecutionCompleted, GuestExitCode: &zero, InfrastructureReasons: []string{},
			Commands: []CommandRecord{{Index: 0, Status: CommandExited, ExitCode: &code}},
		}
		if _, err := ResolveOutcome(OutcomeInput{Execution: execution}); err == nil {
			t.Fatal("ResolveOutcome accepted a conflicting aggregate exit code")
		}
	})
}

func successfulExecution() *CommandExecutionSummary {
	zero := 0
	return &CommandExecutionSummary{
		State: ExecutionCompleted, GuestExitCode: &zero, InfrastructureReasons: []string{},
		Commands: []CommandRecord{{Status: CommandExited, ExitCode: &zero}},
	}
}

func failedExecution(exitCode int) *CommandExecutionSummary {
	code := exitCode
	return &CommandExecutionSummary{
		State: ExecutionCompleted, PrimaryReasonCode: ExecutionReasonCommandFailed,
		GuestExitCode: &code, CommandFailure: true, InfrastructureReasons: []string{},
		Commands: []CommandRecord{{Status: CommandExited, ExitCode: &code}},
	}
}

func collectedResult(expected []Artifact) *CollectionResult {
	items := make([]ArtifactItemResult, len(expected))
	for index, artifact := range expected {
		items[index] = ArtifactItemResult{Path: artifact.Path, Required: artifact.Required, Status: ArtifactCollected}
	}
	return &CollectionResult{Status: "complete", Items: items, RequiredMissing: []string{}, Warnings: []string{}, InfrastructureReasons: []string{}}
}

func hasReason(reasons []string, wanted string) bool {
	for _, reason := range reasons {
		if reason == wanted {
			return true
		}
	}
	return false
}
