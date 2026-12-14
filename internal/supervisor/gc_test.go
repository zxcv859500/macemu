package supervisor

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestGarbageCollectDefaultsToDryRunAndProtectsIncompleteRuns(t *testing.T) {
	root := privateRunRoot(t)
	writeGarbageCollectionRun(t, root, "run-gc-finalized", true, nil)
	writeGarbageCollectionRun(t, root, "run-gc-incomplete", false, nil)

	result, err := GarbageCollect(root, "")
	if err != nil {
		t.Fatal(err)
	}
	if !result.DryRun || len(result.Deleted) != 0 || len(result.Runs) != 2 {
		t.Fatalf("dry-run result=%+v", result)
	}
	statuses := map[string]string{}
	for _, run := range result.Runs {
		statuses[run.RunID] = run.Status
	}
	if statuses["run-gc-finalized"] != "eligible" || statuses["run-gc-incomplete"] != "not_finalized" {
		t.Fatalf("run statuses=%v", statuses)
	}
	for _, runID := range []string{"run-gc-finalized", "run-gc-incomplete"} {
		if _, err := os.Stat(filepath.Join(root, runID)); err != nil {
			t.Fatalf("dry-run removed %s: %v", runID, err)
		}
	}
}

func TestGarbageCollectDeletesOnlyExplicitFinalizedRun(t *testing.T) {
	root := privateRunRoot(t)
	writeGarbageCollectionRun(t, root, "run-gc-delete-me", true, nil)
	writeGarbageCollectionRun(t, root, "run-gc-keep", true, nil)

	result, err := GarbageCollect(root, "run-gc-delete-me")
	if err != nil {
		t.Fatal(err)
	}
	if result.DryRun || len(result.Deleted) != 1 || result.Deleted[0] != "run-gc-delete-me" {
		t.Fatalf("delete result=%+v", result)
	}
	if _, err := os.Lstat(filepath.Join(root, "run-gc-delete-me")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("selected run still exists: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "run-gc-keep")); err != nil {
		t.Fatalf("unselected run was removed: %v", err)
	}
}

func TestGarbageCollectUsesFinalizedJournalsWithoutDaemonConfig(t *testing.T) {
	root := privateRunRoot(t)
	finalizedDir := writeGarbageCollectionRun(t, root, "run-gc-final-without-config", true, nil)
	incompleteDir := writeGarbageCollectionRun(t, root, "run-gc-incomplete-without-config", false, nil)
	for _, runDir := range []string{finalizedDir, incompleteDir} {
		if err := os.Remove(filepath.Join(runDir, "daemon.json")); err != nil {
			t.Fatal(err)
		}
	}

	result, err := GarbageCollect(root, "")
	if err != nil {
		t.Fatal(err)
	}
	statuses := map[string]string{}
	for _, run := range result.Runs {
		statuses[run.RunID] = run.Status
	}
	if statuses["run-gc-final-without-config"] != "eligible" || statuses["run-gc-incomplete-without-config"] != "not_finalized" {
		t.Fatalf("journal-only run statuses=%v", statuses)
	}

	result, err = GarbageCollect(root, "run-gc-final-without-config")
	if err != nil || result.DryRun || len(result.Deleted) != 1 || result.Deleted[0] != "run-gc-final-without-config" {
		t.Fatalf("journal-only selected delete result=%+v err=%v", result, err)
	}
	if _, err := os.Lstat(finalizedDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("finalized journal-only run still exists: %v", err)
	}
	if _, err := os.Stat(incompleteDir); err != nil {
		t.Fatalf("incomplete journal-only run was removed: %v", err)
	}
}

func TestGarbageCollectRefusesActiveRunRoot(t *testing.T) {
	root := privateRunRoot(t)
	runDir := writeGarbageCollectionRun(t, root, "run-gc-active", true, nil)
	lock, err := acquireActiveRunLock(runDir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if _, err := GarbageCollect(root, ""); !errors.Is(err, ErrVMAlreadyActive) {
		t.Fatalf("active root gc error=%v, want ErrVMAlreadyActive", err)
	}
}

func TestGarbageCollectPreservesReferencedRun(t *testing.T) {
	root := privateRunRoot(t)
	candidateDir := filepath.Join(root, "run-gc-base")
	writeGarbageCollectionRun(t, root, "run-gc-base", true, nil)
	if err := os.Remove(filepath.Join(candidateDir, "daemon.json")); err != nil {
		t.Fatal(err)
	}
	writeGarbageCollectionRun(t, root, "run-gc-reference", true, []string{"-name", candidateDir})

	result, err := GarbageCollect(root, "")
	if err != nil {
		t.Fatal(err)
	}
	statuses := map[string]string{}
	for _, run := range result.Runs {
		statuses[run.RunID] = run.Status
	}
	if statuses["run-gc-base"] != "referenced" || statuses["run-gc-reference"] != "eligible" {
		t.Fatalf("run statuses=%v", statuses)
	}
	if _, err := GarbageCollect(root, "run-gc-base"); err == nil {
		t.Fatal("referenced run deletion succeeded")
	}
	if _, err := os.Stat(candidateDir); err != nil {
		t.Fatalf("referenced run was removed: %v", err)
	}
}

func TestGarbageCollectRejectsSymlinkedRootAndUnfinishedDelete(t *testing.T) {
	t.Run("symlinked root", func(t *testing.T) {
		realRoot := privateRunRoot(t)
		alias := filepath.Join(t.TempDir(), "alias")
		if err := os.Symlink(realRoot, alias); err != nil {
			t.Fatal(err)
		}
		if _, err := GarbageCollect(alias, ""); err == nil {
			t.Fatal("symlinked run root was accepted")
		}
	})
	t.Run("unfinished delete", func(t *testing.T) {
		root := privateRunRoot(t)
		runDir := writeGarbageCollectionRun(t, root, "run-gc-unfinished", false, nil)
		if _, err := GarbageCollect(root, "run-gc-unfinished"); err == nil {
			t.Fatal("unfinished run deletion succeeded")
		}
		if _, err := os.Stat(runDir); err != nil {
			t.Fatalf("unfinished run was removed: %v", err)
		}
	})
}

func writeGarbageCollectionRun(t *testing.T, root, runID string, finalized bool, args []string) string {
	t.Helper()
	runDir := filepath.Join(root, runID)
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	journal, err := NewJournal(filepath.Join(runDir, "journal"), runID)
	if err != nil {
		t.Fatal(err)
	}
	config, _ := testDaemonConfig(t)
	config.RunID = runID
	config.ControlSocketPath = filepath.Join(runDir, "control.sock")
	config.Storage.Directory = runDir
	config.QEMU.Args = append([]string{}, args...)
	config.QEMU.QMPPath = filepath.Join(runDir, "qmp.sock")
	config.QEMU.Stdout = filepath.Join(runDir, "stdout.log")
	config.QEMU.Stderr = filepath.Join(runDir, "stderr.log")
	config.QEMU.QMPLogPath = filepath.Join(runDir, "qmp.jsonl")
	if err := WriteDaemonConfig(filepath.Join(runDir, "daemon.json"), config); err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(StatePreflight, "gc fixture preflight"); err != nil {
		t.Fatal(err)
	}
	if finalized {
		if err := journal.Finish(OutcomeBlocked, "gc fixture finalized blocked run"); err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	return runDir
}
