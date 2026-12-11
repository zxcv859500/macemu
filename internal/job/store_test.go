package job

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestStoreAcceptsOneJobAndDeduplicatesByRequestAndDigest(t *testing.T) {
	runDir := privateTempDir(t)
	store, err := OpenStore(runDir, "run-001")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	spec, err := Decode([]byte(validJobJSON))
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.Accept(spec, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if first.Existing || first.Record.State != StateAccepted || !strings.HasPrefix(first.Record.JobID, "job-") || len(first.Record.Nonce) != 64 {
		t.Fatalf("first submission=%+v", first)
	}
	info, err := os.Stat(filepath.Join(runDir, "job.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("durable record mode=%v err=%v", info.Mode(), err)
	}
	lockInfo, err := os.Stat(filepath.Join(runDir, "job.lock"))
	if err != nil || lockInfo.Mode().Perm() != 0o600 {
		t.Fatalf("store lock mode=%v err=%v", lockInfo.Mode(), err)
	}
	if _, err := OpenStore(runDir, "run-001"); !errors.Is(err, ErrJobStoreInUse) {
		t.Fatalf("second store error=%v, want store-in-use", err)
	}

	caseVariant := spec
	caseVariant.Source.SHA256 = strings.ToUpper(caseVariant.Source.SHA256)
	replay, err := store.Accept(caseVariant, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if !replay.Existing || replay.Record.JobID != first.Record.JobID || replay.Record.Nonce != first.Record.Nonce {
		t.Fatalf("idempotent replay=%+v, original=%+v", replay, first)
	}

	conflictingSpec := spec
	conflictingSpec.Environment = map[string]string{"LANG": "ko_KR.UTF-8"}
	if _, err := store.Accept(conflictingSpec, DefaultPolicy()); !errors.Is(err, ErrRequestConflict) {
		t.Fatalf("same request with different digest error=%v", err)
	}
	otherRequest := spec
	otherRequest.RequestID = "request-002"
	if _, err := store.Accept(otherRequest, DefaultPolicy()); !errors.Is(err, ErrRunAlreadyHasJob) {
		t.Fatalf("different request in same run error=%v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenStore(runDir, "run-001")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	recovered, exists, err := reopened.Get()
	if err != nil || !exists || recovered.JobID != first.Record.JobID || recovered.State != StateAccepted {
		t.Fatalf("recovered record=%+v exists=%t err=%v", recovered, exists, err)
	}
}

func TestStorePersistsDispatchAcknowledgmentAndIdempotentCompletion(t *testing.T) {
	runDir := privateTempDir(t)
	store, err := OpenStore(runDir, "run-002")
	if err != nil {
		t.Fatal(err)
	}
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
	if ticket.RunID != "run-002" || ticket.JobID != submission.Record.JobID || ticket.Nonce != submission.Record.Nonce || ticket.SpecDigest != submission.Record.SpecDigest || !bytes.Equal(ticket.SpecJSON, submission.Record.SpecJSON) {
		t.Fatalf("dispatch ticket=%+v", ticket)
	}
	if _, err := store.BeginDispatch(ticket.JobID); !errors.Is(err, ErrJobAlreadyStarted) {
		t.Fatalf("duplicate dispatch error=%v", err)
	}
	if _, err := store.Acknowledge(ticket.JobID, strings.Repeat("0", 64)); !errors.Is(err, ErrJobNonceMismatch) {
		t.Fatalf("wrong acknowledgment nonce error=%v", err)
	}
	running, err := store.Acknowledge(ticket.JobID, ticket.Nonce)
	if err != nil || running.State != StateRunning {
		t.Fatalf("acknowledged record=%+v err=%v", running, err)
	}
	if _, err := store.Acknowledge(ticket.JobID, ticket.Nonce); err != nil {
		t.Fatalf("idempotent acknowledgment: %v", err)
	}

	completed, err := store.Complete(ticket.JobID, ticket.Nonce, []byte(`{"guest_exit_code":0,"outcome":"PASSED"}`))
	if err != nil || completed.State != StateCompleted || completed.ResultSHA256 == "" {
		t.Fatalf("completed record=%+v err=%v", completed, err)
	}
	replayed, err := store.Complete(ticket.JobID, ticket.Nonce, []byte("{\n \"outcome\": \"PASSED\", \"guest_exit_code\": 0 }"))
	if err != nil || !bytes.Equal(replayed.Result, completed.Result) {
		t.Fatalf("idempotent completion=%+v err=%v", replayed, err)
	}
	if _, err := store.Complete(ticket.JobID, ticket.Nonce, []byte(`{"outcome":"FAILED"}`)); !errors.Is(err, ErrRequestConflict) {
		t.Fatalf("conflicting completion error=%v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenStore(runDir, "run-002")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	recovered, exists, err := reopened.Get()
	if err != nil || !exists || recovered.State != StateCompleted || !bytes.Equal(recovered.Result, completed.Result) || recovered.ResultSHA256 != completed.ResultSHA256 {
		t.Fatalf("recovered completion=%+v exists=%t err=%v", recovered, exists, err)
	}
	replay, err := reopened.Accept(spec, DefaultPolicy())
	if err != nil || !replay.Existing || replay.Record.JobID != ticket.JobID || !bytes.Equal(replay.Record.Result, completed.Result) {
		t.Fatalf("completed idempotent replay=%+v err=%v", replay, err)
	}
}

func TestStoreDoesNotRedispatchAmbiguousJobAndCanResolveLateEvidence(t *testing.T) {
	runDir := privateTempDir(t)
	store, err := OpenStore(runDir, "run-003")
	if err != nil {
		t.Fatal(err)
	}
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
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	recovered, err := OpenStore(runDir, "run-003")
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()
	if _, err := recovered.BeginDispatch(ticket.JobID); !errors.Is(err, ErrJobAlreadyStarted) {
		t.Fatalf("recovered dispatch intent was replayed: %v", err)
	}
	unknown, err := recovered.MarkUnknown(ticket.JobID, ticket.Nonce, "runner status unavailable")
	if err != nil || unknown.State != StateResultUnknown {
		t.Fatalf("unknown record=%+v err=%v", unknown, err)
	}
	if _, err := recovered.MarkUnknown(ticket.JobID, ticket.Nonce, "runner status unavailable"); err != nil {
		t.Fatalf("idempotent unknown result: %v", err)
	}
	running, err := recovered.Acknowledge(ticket.JobID, ticket.Nonce)
	if err != nil || running.State != StateRunning || running.UnknownReason != "" {
		t.Fatalf("late matching acknowledgment=%+v err=%v", running, err)
	}
	if _, err := recovered.MarkUnknown(ticket.JobID, ticket.Nonce, ""); err == nil {
		t.Fatal("empty unknown reason accepted")
	}
}

func TestStoreConcurrentAcceptCreatesExactlyOneJob(t *testing.T) {
	runDir := privateTempDir(t)
	store, err := OpenStore(runDir, "run-concurrent")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	const callers = 32
	var wg sync.WaitGroup
	var mu sync.Mutex
	created := 0
	jobIDs := map[string]struct{}{}
	errs := make([]error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			spec, decodeErr := Decode([]byte(validJobJSON))
			if decodeErr != nil {
				errs[index] = decodeErr
				return
			}
			submission, acceptErr := store.Accept(spec, DefaultPolicy())
			errs[index] = acceptErr
			if acceptErr == nil {
				mu.Lock()
				defer mu.Unlock()
				if !submission.Existing {
					created++
				}
				jobIDs[submission.Record.JobID] = struct{}{}
			}
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d: %v", i, err)
		}
	}
	if created != 1 || len(jobIDs) != 1 {
		t.Fatalf("created=%d distinct job IDs=%d", created, len(jobIDs))
	}
}

func TestStoreRejectsCorruptOrTamperedDurableRecords(t *testing.T) {
	t.Run("unknown field", func(t *testing.T) {
		runDir := privateTempDir(t)
		store, err := OpenStore(runDir, "run-corrupt")
		if err != nil {
			t.Fatal(err)
		}
		spec, _ := Decode([]byte(validJobJSON))
		if _, err := store.Accept(spec, DefaultPolicy()); err != nil {
			t.Fatal(err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(runDir, "job.json"))
		if err != nil {
			t.Fatal(err)
		}
		data[len(data)-1] = ','
		data = append(data, []byte(`"unexpected":true}`)...)
		if err := os.WriteFile(filepath.Join(runDir, "job.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenStore(runDir, "run-corrupt"); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("corrupt record error=%v", err)
		}
	})
	t.Run("result digest mismatch", func(t *testing.T) {
		runDir := privateTempDir(t)
		store, err := OpenStore(runDir, "run-tampered")
		if err != nil {
			t.Fatal(err)
		}
		spec, _ := Decode([]byte(validJobJSON))
		submission, err := store.Accept(spec, DefaultPolicy())
		if err != nil {
			t.Fatal(err)
		}
		ticket, err := store.BeginDispatch(submission.Record.JobID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Complete(ticket.JobID, ticket.Nonce, []byte(`{"outcome":"PASSED"}`)); err != nil {
			t.Fatal(err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		var value map[string]json.RawMessage
		data, err := os.ReadFile(filepath.Join(runDir, "job.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &value); err != nil {
			t.Fatal(err)
		}
		value["result"] = json.RawMessage(`{"outcome":"FAILED"}`)
		data, err = json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(runDir, "job.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenStore(runDir, "run-tampered"); err == nil || !strings.Contains(err.Error(), "result digest mismatch") {
			t.Fatalf("tampered result error=%v", err)
		}
	})
	t.Run("symlink record", func(t *testing.T) {
		runDir := privateTempDir(t)
		outside := filepath.Join(privateTempDir(t), "record")
		if err := os.WriteFile(outside, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(runDir, "job.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenStore(runDir, "run-symlink"); err == nil || !strings.Contains(err.Error(), "mode-0600 regular file") {
			t.Fatalf("symlink record error=%v", err)
		}
	})
}

func TestStoreCloseDisablesOperations(t *testing.T) {
	store, err := OpenStore(privateTempDir(t), "run-close")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Get(); !errors.Is(err, ErrJobStoreClosed) {
		t.Fatalf("Get on closed store error=%v", err)
	}
}
