package job

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestBuildJobResultIsVersionedDeterministicAndRetainsEvidence(t *testing.T) {
	spec, ticket := resultFixture(t)
	accepted := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	completed := accepted.Add(4 * time.Second)
	input := passedResultInput(spec, accepted)

	document, encoded, err := BuildJobResult(ticket, spec, input, accepted, completed, 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, replay, err := BuildJobResult(ticket, spec, input, accepted, completed, 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded, replay) {
		t.Fatalf("result JSON is not deterministic:\n%s\n%s", encoded, replay)
	}
	if document.SchemaVersion != JobResultSchemaVersion || document.RunID != "run-result" || document.JobID != ticket.JobID ||
		document.RequestID != spec.RequestID || document.JobSpecDigest != ticket.SpecDigest || document.JobTimeoutSeconds != spec.TimeoutSeconds ||
		document.Outcome != OutcomePassed || document.GuestJobOutcome != GuestJobPassed || document.GuestExitCode == nil || *document.GuestExitCode != 0 ||
		document.StartedAtUTC == nil || len(document.Commands) != len(spec.Commands) || len(document.Assertions) != 1 ||
		len(document.ExpectedArtifacts) != len(spec.Artifacts) || document.Collection == nil {
		t.Fatalf("document missing required job evidence: %+v", document)
	}
	if document.Commands[0].Stdout == nil || document.Commands[0].Stdout.SizeBytes != 5 || document.Commands[1].Status != CommandExited {
		t.Fatalf("command evidence not retained: %+v", document.Commands)
	}
	var decoded JobResultDocument
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.GuestExitCode == nil || *decoded.GuestExitCode != 0 || decoded.Commands[0].Stderr != nil {
		t.Fatalf("JSON null/pointer fields were not preserved: %+v", decoded)
	}
}

func TestBuildJobResultRejectsInvalidTimingAndOutputAccounting(t *testing.T) {
	spec, ticket := resultFixture(t)
	accepted := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	completed := accepted.Add(4 * time.Second)
	t.Run("command after completion", func(t *testing.T) {
		input := passedResultInput(spec, accepted)
		input.Execution.Commands[1].StartedAtUTC = completed.Add(time.Second).Format(time.RFC3339Nano)
		if _, _, err := BuildJobResult(ticket, spec, input, accepted, completed, 4*time.Second); err == nil {
			t.Fatal("accepted command timestamp after completed_at")
		}
	})
	t.Run("overlapping commands", func(t *testing.T) {
		input := passedResultInput(spec, accepted)
		input.Execution.Commands[1].StartedAtUTC = accepted.Add(time.Second).Format(time.RFC3339Nano)
		if _, _, err := BuildJobResult(ticket, spec, input, accepted, completed, 4*time.Second); err == nil {
			t.Fatal("accepted overlapping sequential command timestamps")
		}
	})
	t.Run("aggregate output mismatch", func(t *testing.T) {
		input := passedResultInput(spec, accepted)
		input.Execution.BytesCaptured++
		if _, _, err := BuildJobResult(ticket, spec, input, accepted, completed, 4*time.Second); err == nil {
			t.Fatal("accepted inconsistent output accounting")
		}
	})
}

func TestBuildJobResultIncludesDeclaredArtifactsAndCollectionTransportFailure(t *testing.T) {
	spec, ticket := resultFixture(t)
	accepted := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	completed := accepted.Add(4 * time.Second)
	input := passedResultInput(spec, accepted)
	input.Collection.Status = "partial"
	input.Collection.InfrastructureReasons = []string{ArtifactReasonTransferFailed}
	input.Collection.Items[0].Status = ArtifactCollectionError
	input.Collection.Items[0].ReasonCode = ArtifactReasonTransferFailed

	document, _, err := BuildJobResult(ticket, spec, input, accepted, completed, 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !document.TransportError || document.Outcome != OutcomeInfrastructureError || len(document.ExpectedArtifacts) != len(spec.Artifacts) ||
		document.Collection == nil || document.Collection.Items[0].ReasonCode != ArtifactReasonTransferFailed {
		t.Fatalf("artifact transport failure or declarations were lost: %+v", document)
	}
}

func TestStoreCompleteOutcomePersistsVersionedJobResult(t *testing.T) {
	store, spec, ticket := openResultStore(t, "run-result-persist")
	acceptedRecord, exists, err := store.Get()
	if err != nil || !exists {
		t.Fatalf("get accepted record: exists=%t err=%v", exists, err)
	}
	acceptedAt, err := time.Parse(time.RFC3339Nano, acceptedRecord.AcceptedAt)
	if err != nil {
		t.Fatal(err)
	}
	completedAt := acceptedAt.Add(4 * time.Second)
	record, document, err := store.CompleteOutcome(ticket, spec, passedResultInput(spec, acceptedAt), completedAt, 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if record.State != StateCompleted || document.Outcome != OutcomePassed || record.ResultSHA256 == "" ||
		!bytes.Contains(record.Result, []byte(`"schema_version":1`)) || !bytes.Contains(record.Result, []byte(ticket.SpecDigest)) {
		t.Fatalf("completed record does not contain its versioned result: state=%s digest=%q result=%s", record.State, record.ResultSHA256, record.Result)
	}
	if record.AcceptedAt != acceptedRecord.AcceptedAt {
		t.Fatalf("completion changed accepted time: got %s want %s", record.AcceptedAt, acceptedRecord.AcceptedAt)
	}
	replay, replayDocument, err := store.CompleteOutcome(ticket, spec, passedResultInput(spec, acceptedAt), completedAt, 4*time.Second)
	if err != nil || replay.State != StateCompleted || !bytes.Equal(replay.Result, record.Result) || replayDocument.Outcome != OutcomePassed {
		t.Fatalf("idempotent completion replay=%+v outcome=%s err=%v", replay, replayDocument.Outcome, err)
	}
}

func TestStoreCompleteOutcomePersistsUnknownThenReconcilesLateEvidence(t *testing.T) {
	store, spec, ticket := openResultStore(t, "run-result-unknown")
	record, exists, err := store.Get()
	if err != nil || !exists {
		t.Fatalf("get accepted record: exists=%t err=%v", exists, err)
	}
	acceptedAt, err := time.Parse(time.RFC3339Nano, record.AcceptedAt)
	if err != nil {
		t.Fatal(err)
	}
	unknownTime := acceptedAt.Add(3 * time.Second)
	unknownInput := OutcomeInput{
		Execution: &CommandExecutionSummary{
			State: ExecutionResultUnknown, PrimaryReasonCode: ExecutionReasonResultUnknown,
			InfrastructureReasons: []string{ExecutionReasonTransportError},
			Commands: []CommandRecord{
				{Index: 0, Status: CommandUnknown, TimeoutSeconds: spec.Commands[0].TimeoutSeconds,
					RunnerErrorCode: "GUEST_COMMAND_CHANNEL_CLOSED",
					StartedAtUTC:    acceptedAt.Add(time.Second).Format(time.RFC3339Nano), EndedAtUTC: acceptedAt.Add(2 * time.Second).Format(time.RFC3339Nano), DurationNanos: int64(time.Second)},
				{Index: 1, Status: CommandNotStarted, TimeoutSeconds: spec.Commands[1].TimeoutSeconds},
			},
		},
		ExpectedArtifacts: spec.Artifacts,
	}
	unknown, unknownDocument, err := store.CompleteOutcome(ticket, spec, unknownInput, unknownTime, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if unknown.State != StateResultUnknown || unknownDocument.Outcome != OutcomeResultUnknown || unknownDocument.Commands[0].RunnerErrorCode != "GUEST_COMMAND_CHANNEL_CLOSED" || unknown.ResultSHA256 == "" ||
		!bytes.Contains(unknown.Result, []byte(`"outcome":"RESULT_UNKNOWN"`)) {
		t.Fatalf("unknown result not durably preserved: state=%s result=%s", unknown.State, unknown.Result)
	}
	runDir := store.runDir
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenStore(runDir, ticket.RunID)
	if err != nil {
		t.Fatalf("reopen unknown-result store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	recovered, exists, err := store.Get()
	if err != nil || !exists || recovered.State != StateResultUnknown || !bytes.Equal(recovered.Result, unknown.Result) || recovered.ResultSHA256 != unknown.ResultSHA256 {
		t.Fatalf("reopened unknown result=%+v exists=%t err=%v", recovered, exists, err)
	}
	if _, err := store.MarkUnknown(ticket.JobID, ticket.Nonce, "DIFFERENT_UNKNOWN_REASON"); !errors.Is(err, ErrJobStateConflict) {
		t.Fatalf("changed unknown-result reason error=%v, want state conflict", err)
	}
	legacyRetry, err := store.MarkUnknown(ticket.JobID, ticket.Nonce, unknownDocument.PrimaryReasonCode)
	if err != nil || !bytes.Equal(legacyRetry.Result, unknown.Result) || legacyRetry.ResultSHA256 != unknown.ResultSHA256 {
		t.Fatalf("reason-only retry did not preserve the structured unknown result: %+v err=%v", legacyRetry, err)
	}
	if _, err := store.MarkUnknownWithResult(ticket.JobID, ticket.Nonce, unknownDocument.PrimaryReasonCode, mustMarshalJobResult(t, unknownDocument)); err != nil {
		t.Fatalf("idempotent unknown result: %v", err)
	}
	running, err := store.Acknowledge(ticket.JobID, ticket.Nonce)
	if err != nil || running.State != StateRunning || len(running.Result) != 0 || running.ResultSHA256 != "" {
		t.Fatalf("late acknowledgment did not clear unresolved snapshot: state=%s result=%s err=%v", running.State, running.Result, err)
	}
	completed, resolved, err := store.CompleteOutcome(ticket, spec, passedResultInput(spec, acceptedAt), acceptedAt.Add(5*time.Second), 5*time.Second)
	if err != nil || completed.State != StateCompleted || resolved.Outcome != OutcomePassed || bytes.Equal(completed.Result, unknown.Result) {
		t.Fatalf("late completion did not replace unknown snapshot: state=%s outcome=%s err=%v", completed.State, resolved.Outcome, err)
	}
}

func TestStoreCompleteOutcomeRejectsBlockedAndMismatchedTicket(t *testing.T) {
	t.Run("blocked cannot close dispatched job", func(t *testing.T) {
		store, spec, ticket := openResultStore(t, "run-result-blocked")
		input := OutcomeInput{BlockedReasonCode: "IMAGE_NOT_QUALIFIED", ExpectedArtifacts: spec.Artifacts}
		if _, document, err := store.CompleteOutcome(ticket, spec, input, time.Now().UTC().Add(time.Second), time.Second); !errors.Is(err, ErrJobStateConflict) || document.Outcome != OutcomeBlocked {
			t.Fatalf("blocked dispatched job result=%+v err=%v", document, err)
		}
		record, _, err := store.Get()
		if err != nil || record.State != StateDispatching || len(record.Result) != 0 {
			t.Fatalf("blocked attempt changed durable state: %+v err=%v", record, err)
		}
	})
	t.Run("ticket identity mismatch", func(t *testing.T) {
		store, spec, ticket := openResultStore(t, "run-result-ticket-mismatch")
		bad := ticket
		bad.SpecDigest = "sha256:" + string(bytes.Repeat([]byte{'0'}, 64))
		if _, _, err := store.CompleteOutcome(bad, spec, passedResultInput(spec, time.Now().UTC().Add(-time.Second)), time.Now().UTC().Add(time.Second), 2*time.Second); err == nil {
			t.Fatal("accepted mismatched dispatch ticket")
		}
	})
}

func resultFixture(t *testing.T) (Spec, DispatchTicket) {
	t.Helper()
	spec, err := Decode([]byte(validJobJSON))
	if err != nil {
		t.Fatal(err)
	}
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ticket := DispatchTicket{
		RunID: "run-result", JobID: "job-0123456789abcdef0123456789abcdef", RequestID: spec.RequestID,
		SpecDigest: identity.Digest, Nonce: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", SpecJSON: identity.JSON,
	}
	return spec, ticket
}

func passedResultInput(spec Spec, accepted time.Time) OutcomeInput {
	zero := 0
	firstStart := accepted.Add(time.Second)
	firstEnd := accepted.Add(2 * time.Second)
	secondStart := accepted.Add(2 * time.Second)
	secondEnd := accepted.Add(3 * time.Second)
	stdoutDigest := sha256.Sum256([]byte("swift"))
	return OutcomeInput{
		Execution: &CommandExecutionSummary{
			State: ExecutionCompleted, GuestExitCode: &zero, OutputDirectory: "jobs/job-result",
			BytesCaptured: 5, BytesDiscarded: 7, InfrastructureReasons: []string{},
			Commands: []CommandRecord{
				{Index: 0, Status: CommandExited, TimeoutSeconds: spec.Commands[0].TimeoutSeconds, ExitCode: &zero,
					StartedAtUTC: firstStart.Format(time.RFC3339Nano), EndedAtUTC: firstEnd.Format(time.RFC3339Nano), DurationNanos: int64(time.Second),
					Stdout: &CommandOutput{Path: "commands/000/stdout.log", SizeBytes: 5, SHA256: "sha256:" + hex.EncodeToString(stdoutDigest[:]), DiscardedBytes: 7, Truncated: true}},
				{Index: 1, Status: CommandExited, TimeoutSeconds: spec.Commands[1].TimeoutSeconds, ExitCode: &zero,
					StartedAtUTC: secondStart.Format(time.RFC3339Nano), EndedAtUTC: secondEnd.Format(time.RFC3339Nano), DurationNanos: int64(time.Second)},
			},
		},
		Assertions:        []JobAssertionResult{{Name: "native-smoke", Required: true, Status: AssertionPassed}},
		ExpectedArtifacts: spec.Artifacts, Collection: collectedResult(spec.Artifacts),
	}
}

func openResultStore(t *testing.T, runID string) (*Store, Spec, DispatchTicket) {
	t.Helper()
	runDir := privateTempDir(t)
	store, err := OpenStore(runDir, runID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	spec, err := Decode([]byte(validJobJSON))
	if err != nil {
		t.Fatal(err)
	}
	submission, err := store.Accept(spec, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := store.BeginDispatch(submission.Record.JobID)
	if err != nil {
		t.Fatal(err)
	}
	return store, spec, ticket
}

func mustMarshalJobResult(t *testing.T, document JobResultDocument) []byte {
	t.Helper()
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
