package supervisor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func privateJournalRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "runs")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestJournalPersistsLifecycleAndFinalResult(t *testing.T) {
	root := privateJournalRoot(t)
	journal, err := NewJournal(root, "run-test-001")
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []LifecycleState{
		StatePreflight,
		StatePreparing,
		StateBooting,
		StateOSReady,
		StateValidatingCapabilities,
		StateValidationReady,
		StateStopping,
	} {
		if err := journal.Transition(state, "controller test only"); err != nil {
			t.Fatalf("Transition(%s): %v", state, err)
		}
	}
	if err := journal.Finish(OutcomeCancelled, "test cancellation"); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	recovered, err := ReadJournal(root, "run-test-001")
	if err != nil {
		t.Fatalf("ReadJournal: %v", err)
	}
	if recovered.State != StateFinished || recovered.Outcome != OutcomeCancelled || recovered.Finalization != "complete" || recovered.Sequence != 9 {
		t.Fatalf("recovered=%+v, want complete cancelled run", recovered)
	}
	if recovered.Result == nil || recovered.Result.TerminationReason != "test cancellation" {
		t.Fatalf("result=%+v, want persisted termination reason", recovered.Result)
	}
	for _, path := range []string{filepath.Join(journal.RunDir(), "events.jsonl"), filepath.Join(journal.RunDir(), "result.json")} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("private file %s info=%v err=%v, want mode 600", path, info, err)
		}
	}
	entries, err := os.ReadDir(journal.RunDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("run directory entries=%v, want only journal and atomic result", entries)
	}
}

func TestJournalAllowsBlockedPreflightFinalization(t *testing.T) {
	root := privateJournalRoot(t)
	journal, err := NewJournal(root, "blocked-run")
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(StatePreflight, ""); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(OutcomeBlocked, "missing external prerequisite"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	recovered, err := ReadJournal(root, "blocked-run")
	if err != nil {
		t.Fatal(err)
	}
	if recovered.State != StateFinished || recovered.Outcome != OutcomeBlocked || recovered.Finalization != "complete" {
		t.Fatalf("recovered=%+v, want complete BLOCKED result", recovered)
	}
}

func TestJournalRejectsInvalidTransitionsAndRunIDs(t *testing.T) {
	root := privateJournalRoot(t)
	if _, err := NewJournal(root, "../escape"); err == nil {
		t.Fatal("NewJournal accepted a traversal run ID")
	}
	journal, err := NewJournal(root, "valid-run")
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(StateBooting, "skip preflight"); err == nil {
		t.Fatal("Transition accepted CREATED -> BOOTING")
	}
	if err := journal.Transition(StateFinished, ""); err == nil || !strings.Contains(err.Error(), "use Finish") {
		t.Fatalf("Transition(FINISHED) error=%v, want Finish-only error", err)
	}
	if journal.State() != StateCreated {
		t.Fatalf("state=%s after rejected transition, want CREATED", journal.State())
	}
	if err := journal.Finish(OutcomePassed, ""); err == nil {
		t.Fatal("Finish accepted a terminal result before STOPPING")
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestJournalDetectsMissingResultAfterFinishedRecord(t *testing.T) {
	root := privateJournalRoot(t)
	journal, err := NewJournal(root, "missing-result")
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(StatePreflight, ""); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(OutcomeBlocked, "blocked"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(journal.RunDir(), "result.json")); err != nil {
		t.Fatal(err)
	}
	recovered, err := ReadJournal(root, "missing-result")
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Finalization != "incomplete_missing_result" {
		t.Fatalf("finalization=%q, want incomplete_missing_result", recovered.Finalization)
	}
}

func TestJournalDetectsChangedFinalResult(t *testing.T) {
	root := privateJournalRoot(t)
	journal, err := NewJournal(root, "changed-result")
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(StatePreflight, ""); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(OutcomeBlocked, "blocked"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(journal.RunDir(), "result.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, ' ')
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	recovered, err := ReadJournal(root, "changed-result")
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Finalization != "result_hash_mismatch" {
		t.Fatalf("finalization=%q, want result_hash_mismatch", recovered.Finalization)
	}
}

func TestJournalDoesNotFollowResultSymlink(t *testing.T) {
	root := privateJournalRoot(t)
	journal, err := NewJournal(root, "symlink-result")
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(StatePreflight, ""); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(OutcomeBlocked, "blocked"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(journal.RunDir(), "result.json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(root, "external-result.json")
	if err := os.WriteFile(external, []byte("private external data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, path); err != nil {
		t.Fatal(err)
	}
	recovered, err := ReadJournal(root, "symlink-result")
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Finalization != "invalid_result_file" {
		t.Fatalf("finalization=%q, want invalid_result_file", recovered.Finalization)
	}
}

func TestJournalDetectsUncommittedResult(t *testing.T) {
	root := privateJournalRoot(t)
	complete, err := NewJournal(root, "finished-run")
	if err != nil {
		t.Fatal(err)
	}
	if err := complete.Transition(StatePreflight, ""); err != nil {
		t.Fatal(err)
	}
	if err := complete.Finish(OutcomeBlocked, "blocked"); err != nil {
		t.Fatal(err)
	}
	if err := complete.Close(); err != nil {
		t.Fatal(err)
	}
	inProgress, err := NewJournal(root, "interrupted-run")
	if err != nil {
		t.Fatal(err)
	}
	if err := inProgress.Transition(StatePreflight, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(complete.RunDir(), "result.json"), filepath.Join(inProgress.RunDir(), "result.json")); err != nil {
		t.Fatal(err)
	}
	if err := inProgress.Close(); err != nil {
		t.Fatal(err)
	}
	recovered, err := ReadJournal(root, "interrupted-run")
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Finalization != "uncommitted_result" {
		t.Fatalf("finalization=%q, want uncommitted_result", recovered.Finalization)
	}
}

func TestJournalRejectsTruncatedTail(t *testing.T) {
	root := privateJournalRoot(t)
	journal, err := NewJournal(root, "truncated-run")
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(filepath.Join(journal.RunDir(), "events.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(`{"partial"`); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadJournal(root, "truncated-run"); err == nil || !strings.Contains(err.Error(), "incomplete final record") {
		t.Fatalf("ReadJournal error=%v, want incomplete-tail error", err)
	}
}
