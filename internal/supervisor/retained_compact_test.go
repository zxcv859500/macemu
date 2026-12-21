package supervisor

import (
	"context"
	"errors"
	"testing"
)

func TestCompactRetainedEACSRejectsActiveRunRoot(t *testing.T) {
	root := privateRunRoot(t)
	lock, err := acquireActiveRunRootLock(root)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if _, err := CompactRetainedEACS(context.Background(), root, "run-compact-001", false); !errors.Is(err, ErrVMAlreadyActive) {
		t.Fatalf("compaction error=%v, want ErrVMAlreadyActive", err)
	}
}

func TestValidateRetainedEACSCompactionEvidence(t *testing.T) {
	runID := "run-compact-001"
	runDir := "/private/runs/" + runID
	exited, shutdown := true, true
	config := DaemonConfig{
		RunID:        runID,
		QEMU:         Config{QMPPath: runDir + "/qmp.sock"},
		VMappleDisks: &VMappleDiskConfig{Qualification: true, RetainForEACS: true},
	}
	stop := &StopResult{
		Method: "guest-shutdown", ProcessExited: true, GuestShutdown: true, ExitCode: 0,
	}
	recovered := RecoveredRun{
		RunID: runID, State: StateFinished, Finalization: "complete",
		Result: &FinalRunResult{Cleanup: RunCleanupEvidence{
			EACSOverlayRetained: true, QEMUProcessExited: &exited, QEMUExitCode: intPointer(0),
			GuestShutdown: &shutdown, StopResult: stop,
		}},
	}
	if err := validateRetainedEACSCompactionEvidence(runDir, runID, config, recovered); err != nil {
		t.Fatalf("valid finalized retained EACS evidence rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*DaemonConfig, *RecoveredRun)
	}{
		{name: "wrong run", mutate: func(_ *DaemonConfig, run *RecoveredRun) { run.RunID = "run-other" }},
		{name: "not finalized", mutate: func(_ *DaemonConfig, run *RecoveredRun) { run.Finalization = "in_progress" }},
		{name: "not retained", mutate: func(_ *DaemonConfig, run *RecoveredRun) { run.Result.Cleanup.EACSOverlayRetained = false }},
		{name: "forced shutdown", mutate: func(_ *DaemonConfig, run *RecoveredRun) { run.Result.Cleanup.StopResult.Forced = true }},
		{name: "nonzero exit", mutate: func(_ *DaemonConfig, run *RecoveredRun) { run.Result.Cleanup.QEMUExitCode = intPointer(1) }},
		{name: "not qualification", mutate: func(cfg *DaemonConfig, _ *RecoveredRun) { cfg.VMappleDisks.Qualification = false }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidateConfig := config
			candidateDisks := *config.VMappleDisks
			candidateConfig.VMappleDisks = &candidateDisks
			candidateRun := recovered
			candidateResult := *recovered.Result
			candidateCleanup := recovered.Result.Cleanup
			candidateStop := *stop
			candidateCleanup.StopResult = &candidateStop
			candidateResult.Cleanup = candidateCleanup
			candidateRun.Result = &candidateResult
			test.mutate(&candidateConfig, &candidateRun)
			if err := validateRetainedEACSCompactionEvidence(runDir, runID, candidateConfig, candidateRun); err == nil {
				t.Fatal("invalid retained EACS evidence was accepted")
			}
		})
	}
}
