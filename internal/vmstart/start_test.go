package vmstart

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/readiness"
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

func TestWaitForNativeReadinessRequiresDurableValidationReady(t *testing.T) {
	t.Run("does not return on OS_READY alone", func(t *testing.T) {
		config, journal := bootingJournal(t)
		if err := journal.TransitionWithOSReady("guest ready", validOSReadyEvidence()); err != nil {
			t.Fatal(err)
		}
		if err := journal.Close(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		if recovered, err := waitForReadiness(ctx, config, "native-smoke"); !errors.Is(err, context.DeadlineExceeded) || recovered.ValidationReady != nil {
			t.Fatalf("wait result=%+v error=%v; OS_READY must not satisfy native-smoke", recovered, err)
		}
	})
	t.Run("returns only after validated evidence", func(t *testing.T) {
		config, journal := bootingJournal(t)
		if err := journal.TransitionWithOSReady("guest ready", validOSReadyEvidence()); err != nil {
			t.Fatal(err)
		}
		if err := journal.Transition(supervisor.StateValidatingCapabilities, "fixed native profile"); err != nil {
			t.Fatal(err)
		}
		if err := journal.TransitionWithValidationReady("assertions passed", validNativeReadinessEvidence()); err != nil {
			t.Fatal(err)
		}
		writeNativeReadinessArtifact(t, filepath.Dir(config.QEMU.QMPPath))
		if err := journal.Close(); err != nil {
			t.Fatal(err)
		}
		recovered, err := waitForReadiness(context.Background(), config, "native-smoke")
		if err != nil || recovered.State != supervisor.StateValidationReady || recovered.ValidationReady == nil {
			t.Fatalf("wait result=%+v error=%v", recovered, err)
		}
	})
	t.Run("does not return a run that finalized after readiness", func(t *testing.T) {
		config, journal := bootingJournal(t)
		if err := journal.TransitionWithOSReady("guest ready", validOSReadyEvidence()); err != nil {
			t.Fatal(err)
		}
		if err := journal.Transition(supervisor.StateValidatingCapabilities, "fixed native profile"); err != nil {
			t.Fatal(err)
		}
		if err := journal.TransitionWithValidationReady("assertions passed", validNativeReadinessEvidence()); err != nil {
			t.Fatal(err)
		}
		writeNativeReadinessArtifact(t, filepath.Dir(config.QEMU.QMPPath))
		if err := journal.Transition(supervisor.StateStopping, "QEMU exited after readiness"); err != nil {
			t.Fatal(err)
		}
		if err := journal.Finish(supervisor.OutcomeInfrastructureError, "QEMU exited unexpectedly"); err != nil {
			t.Fatal(err)
		}
		if err := journal.Close(); err != nil {
			t.Fatal(err)
		}
		if recovered, err := waitForReadiness(context.Background(), config, "native-smoke"); err == nil || recovered.State != supervisor.StateFinished {
			t.Fatalf("wait result=%+v error=%v; a finalized run cannot satisfy start", recovered, err)
		}
	})
}

func TestRecoverTerminalLaunchFailureDoesNotTreatOSReadyAsNativeReadiness(t *testing.T) {
	config, journal := bootingJournal(t)
	if err := journal.TransitionWithOSReady("guest ready", validOSReadyEvidence()); err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(supervisor.StateStopping, "native validation failed"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(supervisor.OutcomeBlocked, "NATIVE_SMOKE_FAILED"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	result, err, ok := recoverTerminalLaunchFailure(config, Result{RunID: config.RunID})
	var startErr *StartError
	if !ok || !errors.As(err, &startErr) || startErr.Code != "RUN_BLOCKED" || result.Recovered == nil || result.Recovered.ValidationReady != nil {
		t.Fatalf("recovered result=%+v error=%v found=%v; OS_READY cannot satisfy native-smoke", result, err, ok)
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

func validNativeReadinessEvidence() supervisor.NativeReadinessEvidence {
	profile := readiness.NativeSmokeV1()
	executable := []byte("native-smoke-v1 fixture executable")
	executableHash := sha256.Sum256(executable)
	digest := hex.EncodeToString(executableHash[:])
	zero := 0
	observation := readiness.Observation{
		SourceSHA256: profile.SourceSHA256, CompilerVersion: "Apple Swift version test",
		SDKIdentity: "14.6", SDKPath: "/Applications/Xcode.app/SDKs/MacOSX14.6.sdk",
		GuestOSVersion: "14.6.1", GuestOSBuild: "23G93", GuestArchitecture: "arm64",
		CompileTarget: profile.Target, CompilerOutput: "compile output\n",
		Compile: readiness.CommandOutcome{ExitCode: &zero}, ExecutableArchitecture: "arm64",
		ExecutableSHA256: digest, Execution: readiness.CommandOutcome{ExitCode: &zero},
		ExecutionStdout: profile.SuccessText,
	}
	return supervisor.NativeReadinessEvidence{
		Observation: observation, Evaluation: readiness.EvaluateNativeSmokeV1(observation),
		ExecutableArtifact: "native-smoke-v1", ExecutableSizeBytes: int64(len(executable)), ExecutableSHA256: digest,
	}
}

func writeNativeReadinessArtifact(t *testing.T, runDir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(runDir, "native-smoke-v1"), []byte("native-smoke-v1 fixture executable"), 0o600); err != nil {
		t.Fatal(err)
	}
}
