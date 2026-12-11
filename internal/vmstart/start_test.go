package vmstart

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/supervisor"
)

func TestWaitForOSReadyReturnsAuthenticatedJournalObservation(t *testing.T) {
	config, journal := bootingJournal(t)
	if err := journal.TransitionWithOSReady("test observation", validOSReadyEvidence()); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	recovered, err := waitForOSReady(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.State != supervisor.StateOSReady || recovered.OSReady == nil || !recovered.OSReady.Authenticated || !recovered.OSReady.FileIOVerified {
		t.Fatalf("recovered run=%+v", recovered)
	}
}

func TestWaitForOSReadyReturnsTerminalRunWithoutClaimingReadiness(t *testing.T) {
	config, journal := bootingJournal(t)
	if err := journal.Transition(supervisor.StateStopping, "test stop"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(supervisor.OutcomeTimedOut, "guest did not reach OS_READY"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	recovered, err := waitForOSReady(context.Background(), config)
	if err == nil || !strings.Contains(err.Error(), string(supervisor.OutcomeTimedOut)) {
		t.Fatalf("wait error=%v, want terminal timeout", err)
	}
	if recovered.State != supervisor.StateFinished || recovered.OSReady != nil || recovered.Outcome != supervisor.OutcomeTimedOut {
		t.Fatalf("recovered run=%+v", recovered)
	}
}

func TestWaitForOSReadyHonorsDeadline(t *testing.T) {
	config, journal := bootingJournal(t)
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err := waitForOSReady(ctx, config)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wait error=%v, want context deadline", err)
	}
}

func TestRecoverTerminalLaunchFailurePreservesBlockedJournalResult(t *testing.T) {
	config, journal := bootingJournal(t)
	if err := journal.Transition(supervisor.StateStopping, "host capacity admission failed"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(supervisor.OutcomeBlocked, "HOST_CAPACITY_INSUFFICIENT"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	result, err, ok := recoverTerminalLaunchFailure(config, Result{RunID: config.RunID})
	var startErr *StartError
	if !ok || !errors.As(err, &startErr) || startErr.Code != "RUN_BLOCKED" || startErr.ExitCode != 3 {
		t.Fatalf("recovered result=%+v error=%v found=%v, want preserved blocked prerequisite result", result, err, ok)
	}
	if result.Recovered == nil || result.Recovered.Outcome != supervisor.OutcomeBlocked || result.ProcessRunning {
		t.Fatalf("recovered result=%+v, want terminal blocked journal and stopped process", result)
	}
}

func TestNewRunIDIsSafeAndUnique(t *testing.T) {
	seen := map[string]bool{}
	for range 20 {
		id, err := newRunID()
		if err != nil {
			t.Fatal(err)
		}
		if id == "" || len(id) > 128 || strings.ContainsAny(id, "/\\.") || seen[id] {
			t.Fatalf("unsafe or duplicate run ID %q", id)
		}
		seen[id] = true
	}
}

func TestStartHonorsCancellationBeforeReadingRuntimeConfig(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := Start(ctx, Inputs{RuntimePath: "/does-not-exist/runtime.json"})
	var startErr *StartError
	if !errors.As(err, &startErr) || startErr.Code != "USER_CANCELLED" || startErr.ExitCode != 7 || !errors.Is(err, context.Canceled) {
		t.Fatalf("Start result=%+v error=%v, want early USER_CANCELLED", result, err)
	}
}

func bootingJournal(t *testing.T) (supervisor.DaemonConfig, *supervisor.Journal) {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(root, "run")
	config := supervisor.DaemonConfig{
		RunID: "run-vmstart-test-001",
		QEMU:  supervisor.Config{QMPPath: filepath.Join(runDir, "qmp.sock")},
	}
	journal, err := supervisor.NewJournal(filepath.Join(runDir, "journal"), config.RunID)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []supervisor.LifecycleState{supervisor.StatePreflight, supervisor.StatePreparing, supervisor.StateBooting} {
		if err := journal.Transition(state, "test setup"); err != nil {
			t.Fatal(err)
		}
	}
	return config, journal
}

func validOSReadyEvidence() supervisor.OSReadyEvidence {
	return supervisor.OSReadyEvidence{
		Authenticated: true, Host: "127.0.0.1", Port: 12000,
		GuestOSVersion: "14.6.1", GuestOSBuild: "23G93", GuestArchitecture: "arm64",
		BootIdentity: "{ sec = 123, usec = 0 }", FileIOVerified: true,
		IdentityFileSHA256: strings.Repeat("a", 64), KnownHostsSHA256: strings.Repeat("b", 64),
	}
}
