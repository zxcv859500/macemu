package supervisor

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/stripenbd"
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

func TestAutomaticGarbageCollectionDeletesOldestFailedRunAndKeepsRecentThree(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC().Add(-time.Hour)
	for index, runID := range []string{"run-auto-gc-01", "run-auto-gc-02", "run-auto-gc-03", "run-auto-gc-04", "run-auto-gc-05"} {
		runDir := writeGarbageCollectionRun(t, root, runID, true, nil)
		stamp := base.Add(time.Duration(index) * time.Minute)
		if err := os.Chtimes(runDir, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}

	result, err := garbageCollectOldestEligibleRunLocked(root, 3)
	if err != nil {
		t.Fatalf("automatic collection: %v", err)
	}
	if result.DryRun || len(result.Deleted) != 1 || result.Deleted[0] != "run-auto-gc-01" {
		t.Fatalf("automatic collection result = %+v", result)
	}
	if _, err := os.Stat(filepath.Join(root, "run-auto-gc-01")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oldest failed run still exists: %v", err)
	}
	for _, runID := range []string{"run-auto-gc-02", "run-auto-gc-03", "run-auto-gc-04", "run-auto-gc-05"} {
		if _, err := os.Stat(filepath.Join(root, runID)); err != nil {
			t.Fatalf("recent failed run %q was removed: %v", runID, err)
		}
	}

	result, err = garbageCollectOldestEligibleRunLocked(root, 3)
	if err != nil {
		t.Fatalf("automatic collection with retention floor: %v", err)
	}
	if result.DryRun || len(result.Deleted) != 1 || result.Deleted[0] != "run-auto-gc-02" {
		t.Fatalf("automatic collection did not continue to the three-run retention floor: %+v", result)
	}
	result, err = garbageCollectOldestEligibleRunLocked(root, 3)
	if err != nil {
		t.Fatalf("automatic collection at retention floor: %v", err)
	}
	if !result.DryRun || len(result.Deleted) != 0 {
		t.Fatalf("automatic collection deleted within recent-run retention floor: %+v", result)
	}
}

func TestAutomaticFailedEACSGarbageCollectionArchivesOldestAndKeepsRecentTwo(t *testing.T) {
	root := privateRunRoot(t)
	base := time.Now().UTC().Add(-time.Hour)
	runIDs := []string{"run-auto-eacs-01", "run-auto-eacs-02", "run-auto-eacs-03", "run-auto-eacs-04"}
	for index, runID := range runIDs {
		qemuExited := true
		processCleanupVerified := true
		runDir := writeGarbageCollectionRunWithEvidence(t, root, runID, true, nil, RunResultEvidence{
			Cleanup: RunCleanupEvidence{
				QEMUProcessExited:      &qemuExited,
				ProcessCleanupVerified: &processCleanupVerified,
				EACSOverlayRetained:    true,
				Errors:                 []string{},
			},
		})
		if err := os.WriteFile(filepath.Join(runDir, "serial.log"), []byte("failed EACS diagnostics\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if index == 0 {
			if err := os.WriteFile(filepath.Join(runDir, "root-guest.access.json.gz"), []byte("compressed access evidence"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(runDir, "root-overlay.qcow2"), make([]byte, 1<<20), 0o600); err != nil {
			t.Fatal(err)
		}
		stamp := base.Add(time.Duration(index) * time.Minute)
		if err := os.Chtimes(runDir, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	lock, err := acquireActiveRunRootLock(root)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()

	result, err := garbageCollectOldestFailedEACSRunLocked(root, 2)
	if err != nil {
		t.Fatalf("automatic failed-EACS collection: %v", err)
	}
	if result.DryRun || len(result.Deleted) != 1 || result.Deleted[0] != runIDs[0] || result.Archive == nil {
		t.Fatalf("automatic failed-EACS collection result=%+v", result)
	}
	privateRoot := filepath.Dir(root)
	relativeArchive, err := filepath.Rel(privateRoot, result.Archive.Path)
	if err != nil || !strings.HasPrefix(filepath.ToSlash(relativeArchive), "evidence/automatic-failed-eacs/") {
		t.Fatalf("automatic archive path=%q relative=%q err=%v", result.Archive.Path, relativeArchive, err)
	}
	archiveInfo, err := os.Lstat(result.Archive.Path)
	if err != nil || archiveInfo.Mode().Perm() != 0o600 || result.Archive.Bytes <= 0 || result.Archive.SHA256 == "" {
		t.Fatalf("automatic private archive stat=%v result=%+v err=%v", archiveInfo, result.Archive, err)
	}
	if _, err := os.Lstat(filepath.Join(root, runIDs[0])); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oldest failed-EACS run remains: %v", err)
	}
	if !containsString(result.Archive.Files, "serial.log") || !containsString(result.Archive.Files, "root-guest.access.json.gz") || !containsString(result.Archive.OmittedFiles, "root-overlay.qcow2") {
		t.Fatalf("automatic archive selection=%+v", result.Archive)
	}

	result, err = garbageCollectOldestFailedEACSRunLocked(root, 2)
	if err != nil || len(result.Deleted) != 1 || result.Deleted[0] != runIDs[1] || result.Archive == nil {
		t.Fatalf("automatic failed-EACS collection did not reclaim the next old candidate: result=%+v err=%v", result, err)
	}
	result, err = garbageCollectOldestFailedEACSRunLocked(root, 2)
	if err != nil || !result.DryRun || len(result.Deleted) != 0 {
		t.Fatalf("automatic failed-EACS collection crossed its two-run retention floor: result=%+v err=%v", result, err)
	}
	for _, runID := range runIDs[2:] {
		if _, err := os.Stat(filepath.Join(root, runID)); err != nil {
			t.Fatalf("recent failed-EACS run %q was removed: %v", runID, err)
		}
	}
}

func TestAutomaticFailedEACSGarbageCollectionRefusesUnsafeEvidenceRoot(t *testing.T) {
	root := privateRunRoot(t)
	qemuExited := true
	processCleanupVerified := true
	runID := "run-auto-eacs-unsafe-01"
	runDir := writeGarbageCollectionRunWithEvidence(t, root, runID, true, nil, RunResultEvidence{
		Cleanup: RunCleanupEvidence{
			QEMUProcessExited:      &qemuExited,
			ProcessCleanupVerified: &processCleanupVerified,
			EACSOverlayRetained:    true,
			Errors:                 []string{},
		},
	})
	if err := os.Symlink(t.TempDir(), filepath.Join(filepath.Dir(root), "evidence")); err != nil {
		t.Fatal(err)
	}
	if _, err := garbageCollectOldestFailedEACSRunLocked(root, 0); err == nil {
		t.Fatal("automatic failed-EACS collection accepted a symlinked evidence root")
	}
	if _, err := os.Stat(runDir); err != nil {
		t.Fatalf("failed-EACS run was removed after archive-root rejection: %v", err)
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

func TestGarbageCollectDeletesFinalizedRunOverlayShards(t *testing.T) {
	root := privateRunRoot(t)
	runDir := writeGarbageCollectionRun(t, root, "run-gc-overlay-delete", true, nil)
	shardRoot := filepath.Join(t.TempDir(), "macemu-m0-http-shard-gc")
	if err := os.Mkdir(shardRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	overlayDir := filepath.Join(shardRoot, ".macemu-overlay-gc1234")
	if err := os.Mkdir(overlayDir, 0o700); err != nil {
		t.Fatal(err)
	}
	shardPath := filepath.Join(overlayDir, "macemu-disk-00.shard")
	shard, err := os.OpenFile(shardPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := shard.Truncate(1 << 20); err != nil {
		_ = shard.Close()
		t.Fatal(err)
	}
	if err := shard.Close(); err != nil {
		t.Fatal(err)
	}
	descriptor := stripenbd.Descriptor{
		Version: stripenbd.DescriptorVersion, SizeBytes: 1 << 20, StripeSizeBytes: 64 << 10,
		Shards: []stripenbd.DescriptorShard{{Path: shardPath, SizeBytes: 1 << 20, StripeWeight: 1}},
	}
	if err := stripenbd.WriteDescriptor(filepath.Join(runDir, "root-overlay.shards.json"), descriptor); err != nil {
		t.Fatal(err)
	}

	result, err := GarbageCollect(root, "run-gc-overlay-delete")
	if err != nil {
		t.Fatal(err)
	}
	if result.DryRun || len(result.Deleted) != 1 {
		t.Fatalf("delete result=%+v", result)
	}
	if _, err := os.Lstat(overlayDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("selected run overlay directory still exists: %v", err)
	}
}

func TestGarbageCollectHandlesPreviouslyRemovedOverlayDirectory(t *testing.T) {
	root := privateRunRoot(t)
	runDir := writeGarbageCollectionRun(t, root, "run-gc-stale-overlay", true, nil)
	shardRoot := filepath.Join(t.TempDir(), "macemu-m0-http-shard-stale")
	if err := os.Mkdir(shardRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	overlayDir := filepath.Join(shardRoot, ".macemu-overlay-stale1234")
	if err := os.Mkdir(overlayDir, 0o700); err != nil {
		t.Fatal(err)
	}
	shardPath := filepath.Join(overlayDir, "macemu-disk-00.shard")
	shard, err := os.OpenFile(shardPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := shard.Truncate(1 << 20); err != nil {
		_ = shard.Close()
		t.Fatal(err)
	}
	if err := shard.Close(); err != nil {
		t.Fatal(err)
	}
	descriptor := stripenbd.Descriptor{
		Version: stripenbd.DescriptorVersion, SizeBytes: 1 << 20, StripeSizeBytes: 64 << 10,
		Shards: []stripenbd.DescriptorShard{{Path: shardPath, SizeBytes: 1 << 20, StripeWeight: 1}},
	}
	if err := stripenbd.WriteDescriptor(filepath.Join(runDir, "root-overlay.shards.json"), descriptor); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(overlayDir); err != nil {
		t.Fatal(err)
	}

	result, err := GarbageCollect(root, "")
	if err != nil {
		t.Fatalf("GC dry run rejected a stale shard parent: %v", err)
	}
	if len(result.Runs) != 1 || result.Runs[0].Status != "eligible" {
		t.Fatalf("stale overlay GC status=%+v", result.Runs)
	}
	result, err = GarbageCollect(root, "run-gc-stale-overlay")
	if err != nil || result.DryRun || len(result.Deleted) != 1 {
		t.Fatalf("stale overlay delete result=%+v err=%v", result, err)
	}
}

func TestGarbageCollectPreservesOverlayShardReferencedByAnotherRun(t *testing.T) {
	root := privateRunRoot(t)
	selectedDir := writeGarbageCollectionRun(t, root, "run-gc-overlay-selected", true, nil)
	referenceDir := writeGarbageCollectionRun(t, root, "run-gc-overlay-reference", true, nil)
	shardRoot := filepath.Join(t.TempDir(), "macemu-m0-http-shard-gc")
	if err := os.Mkdir(shardRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	overlayDir := filepath.Join(shardRoot, ".macemu-overlay-gc5678")
	if err := os.Mkdir(overlayDir, 0o700); err != nil {
		t.Fatal(err)
	}
	shardPath := filepath.Join(overlayDir, "macemu-disk-00.shard")
	shard, err := os.OpenFile(shardPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := shard.Truncate(1 << 20); err != nil {
		_ = shard.Close()
		t.Fatal(err)
	}
	if err := shard.Close(); err != nil {
		t.Fatal(err)
	}
	descriptor := stripenbd.Descriptor{
		Version: stripenbd.DescriptorVersion, SizeBytes: 1 << 20, StripeSizeBytes: 64 << 10,
		Shards: []stripenbd.DescriptorShard{{Path: shardPath, SizeBytes: 1 << 20, StripeWeight: 1}},
	}
	for _, runDir := range []string{selectedDir, referenceDir} {
		if err := stripenbd.WriteDescriptor(filepath.Join(runDir, "root-overlay.shards.json"), descriptor); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := GarbageCollect(root, "run-gc-overlay-selected"); err == nil {
		t.Fatal("run deletion succeeded while another run references the same writable shard")
	}
	if _, err := os.Stat(selectedDir); err != nil {
		t.Fatalf("selected run was removed after reference refusal: %v", err)
	}
	if _, err := os.Stat(shardPath); err != nil {
		t.Fatalf("shared writable shard was removed after reference refusal: %v", err)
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

func TestGarbageCollectScansLegacyConfigReferences(t *testing.T) {
	root := privateRunRoot(t)
	targetDir := writeGarbageCollectionRun(t, root, "run-gc-legacy-target", true, nil)
	referenceDir := writeGarbageCollectionRun(t, root, "run-gc-legacy-reference", true, nil)
	legacyConfig, err := json.Marshal(map[string]any{
		"version": 12, "run_id": "run-gc-legacy-reference", "previous_run_path": targetDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(referenceDir, "daemon.json"), legacyConfig, 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := GarbageCollect(root, "")
	if err != nil {
		t.Fatal(err)
	}
	statuses := map[string]string{}
	for _, run := range result.Runs {
		statuses[run.RunID] = run.Status
	}
	if statuses["run-gc-legacy-target"] != "referenced" || statuses["run-gc-legacy-reference"] != "eligible" {
		t.Fatalf("legacy config run statuses=%v", statuses)
	}
}

func TestGarbageCollectProtectsVerifiedBootEvidence(t *testing.T) {
	root := privateRunRoot(t)
	runID := "run-gc-protected-evidence"
	runDir := filepath.Join(root, runID)
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	config, _ := testDaemonConfig(t)
	config.RunID = runID
	config.ControlSocketPath = filepath.Join(runDir, "control.sock")
	config.Storage.Directory = runDir
	config.QEMU.QMPPath = filepath.Join(runDir, "qmp.sock")
	config.QEMU.Stdout = filepath.Join(runDir, "stdout.log")
	config.QEMU.Stderr = filepath.Join(runDir, "stderr.log")
	config.QEMU.QMPLogPath = filepath.Join(runDir, "qmp.jsonl")
	if err := WriteDaemonConfig(filepath.Join(runDir, "daemon.json"), config); err != nil {
		t.Fatal(err)
	}
	journal, err := NewJournal(filepath.Join(runDir, "journal"), runID)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []LifecycleState{StatePreflight, StatePreparing, StateBooting} {
		if err := journal.Transition(state, "gc evidence fixture"); err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.TransitionWithOSReady("verified guest boot", validTestOSReadyEvidence()); err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(StateValidatingCapabilities, "begin native-readiness validation"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(StateStopping, "stop after verified guest boot"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(OutcomeBlocked, "no user job submitted"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}

	result, err := GarbageCollect(root, "")
	if err != nil {
		t.Fatal(err)
	}
	var status string
	for _, run := range result.Runs {
		if run.RunID == runID {
			status = run.Status
		}
	}
	if status != "protected_evidence" {
		t.Fatalf("evidence run status=%q, want protected_evidence", status)
	}
	if _, err := GarbageCollect(root, runID); err == nil {
		t.Fatal("GC deleted a run containing verified OS_READY evidence")
	}
	if _, err := os.Stat(runDir); err != nil {
		t.Fatalf("protected evidence run was removed: %v", err)
	}
}

func TestGarbageCollectProtectsRetainedEACSOverlay(t *testing.T) {
	root := privateRunRoot(t)
	runID := "run-gc-retained-eacs"
	qemuExited := true
	processCleanupVerified := true
	runDir := writeGarbageCollectionRunWithEvidence(t, root, runID, true, nil, RunResultEvidence{
		Cleanup: RunCleanupEvidence{
			QEMUProcessExited:      &qemuExited,
			ProcessCleanupVerified: &processCleanupVerified,
			EACSOverlayRetained:    true,
			Errors:                 []string{},
		},
	})

	result, err := GarbageCollect(root, "")
	if err != nil {
		t.Fatal(err)
	}
	var status string
	for _, run := range result.Runs {
		if run.RunID == runID {
			status = run.Status
		}
	}
	if status != "protected_eacs_retention" {
		t.Fatalf("retained EACS run status=%q, want protected_eacs_retention", status)
	}
	if _, err := GarbageCollect(root, runID); err == nil {
		t.Fatal("GC deleted a run containing a retained EACS overlay")
	}
	if _, err := os.Stat(runDir); err != nil {
		t.Fatalf("retained EACS run was removed: %v", err)
	}
}

func TestGarbageCollectFailedEACSArchivesLogsAndDeletesOnlyExplicitUnreferencedRun(t *testing.T) {
	root := privateRunRoot(t)
	runID := "run-gc-failed-eacs"
	qemuExited := true
	processCleanupVerified := true
	runDir := writeGarbageCollectionRunWithEvidence(t, root, runID, true, nil, RunResultEvidence{
		Cleanup: RunCleanupEvidence{
			QEMUProcessExited:      &qemuExited,
			ProcessCleanupVerified: &processCleanupVerified,
			EACSOverlayRetained:    true,
			Errors:                 []string{},
		},
	})
	if err := os.WriteFile(filepath.Join(runDir, "serial.log"), []byte("bounded failure log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "root-overlay.qcow2"), make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	archiveDir := filepath.Join(t.TempDir(), "evidence")
	if err := os.Mkdir(archiveDir, 0o700); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(archiveDir, runID+".tar.gz")

	inspection, err := InspectFailedEACSCollection(root)
	if err != nil {
		t.Fatalf("inspect failed-EACS candidates: %v", err)
	}
	if !inspection.DryRun {
		t.Fatal("failed-EACS inspection was not a dry run")
	}
	status := ""
	for _, run := range inspection.Runs {
		if run.RunID == runID {
			status = run.Status
		}
	}
	if status != "discardable_failed_eacs" {
		t.Fatalf("unreferenced failed-EACS inspection status=%q", status)
	}

	if _, err := GarbageCollect(root, runID); err == nil {
		t.Fatal("ordinary GC discarded a retained EACS run")
	}
	result, err := GarbageCollectFailedEACS(root, runID, archivePath)
	if err != nil {
		t.Fatalf("explicit failed-EACS discard: %v", err)
	}
	if result.DryRun || len(result.Deleted) != 1 || result.Deleted[0] != runID || result.Archive == nil {
		t.Fatalf("discard result=%+v", result)
	}
	if result.Archive.Path != archivePath || result.Archive.Bytes <= 0 || result.Archive.SHA256 == "" ||
		!containsString(result.Archive.Files, "serial.log") || !containsString(result.Archive.OmittedFiles, "root-overlay.qcow2") {
		t.Fatalf("archive report=%+v", result.Archive)
	}
	if _, err := os.Lstat(runDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed EACS run still exists: %v", err)
	}
	archiveInfo, err := os.Lstat(archivePath)
	if err != nil || archiveInfo.Mode().Perm() != 0o600 {
		t.Fatalf("private archive stat=%v err=%v", archiveInfo, err)
	}
	archiveFile, err := os.Open(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(archiveFile)
	if err != nil {
		_ = archiveFile.Close()
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	names := map[string]bool{}
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names[header.Name] = true
	}
	_ = gz.Close()
	_ = archiveFile.Close()
	if !names["serial.log"] || !names[filepath.ToSlash(filepath.Join("journal", runID, "result.json"))] || names["root-overlay.qcow2"] {
		t.Fatalf("archive entries=%v", names)
	}
}

func TestGarbageCollectFailedEACSRejectsReferencedAndBootReadyRuns(t *testing.T) {
	t.Run("referenced", func(t *testing.T) {
		root := privateRunRoot(t)
		targetID := "run-gc-eacs-target"
		qemuExited := true
		processCleanupVerified := true
		targetDir := writeGarbageCollectionRunWithEvidence(t, root, targetID, true, nil, RunResultEvidence{
			Cleanup: RunCleanupEvidence{
				QEMUProcessExited:      &qemuExited,
				ProcessCleanupVerified: &processCleanupVerified,
				EACSOverlayRetained:    true,
				Errors:                 []string{},
			},
		})
		writeGarbageCollectionRun(t, root, "run-gc-eacs-reference", false, []string{"--parent", targetDir})
		archivePath := filepath.Join(t.TempDir(), "archive.tar.gz")
		if _, err := GarbageCollectFailedEACS(root, targetID, archivePath); err == nil {
			t.Fatal("discarded EACS run referenced by another managed run")
		}
		if _, err := os.Stat(targetDir); err != nil {
			t.Fatalf("referenced EACS run was removed: %v", err)
		}
		if _, err := os.Lstat(archivePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("archive created before reference rejection: %v", err)
		}
	})
	t.Run("source resume marker points at managed target", func(t *testing.T) {
		root := privateRunRoot(t)
		targetID := "run-gc-eacs-resume-source"
		qemuExited := true
		processCleanupVerified := true
		targetDir := writeGarbageCollectionRunWithEvidence(t, root, targetID, true, nil, RunResultEvidence{
			Cleanup: RunCleanupEvidence{
				QEMUProcessExited:      &qemuExited,
				ProcessCleanupVerified: &processCleanupVerified,
				EACSOverlayRetained:    true,
				Errors:                 []string{},
			},
		})
		childID := "run-gc-eacs-resume-child"
		writeGarbageCollectionRun(t, root, childID, false, nil)
		marker, err := json.Marshal(map[string]string{
			"source_run_id": targetID,
			"target_run_id": childID,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(targetDir, "eacs-resumed-to.json"), marker, 0o600); err != nil {
			t.Fatal(err)
		}
		inspection, err := InspectFailedEACSCollection(root)
		if err != nil {
			t.Fatalf("inspect resume-linked failed-EACS candidate: %v", err)
		}
		status := ""
		for _, run := range inspection.Runs {
			if run.RunID == targetID {
				status = run.Status
			}
		}
		if status != "protected_eacs_reference" {
			t.Fatalf("resume-linked source inspection status=%q", status)
		}
		archivePath := filepath.Join(t.TempDir(), "archive.tar.gz")
		if _, err := GarbageCollectFailedEACS(root, targetID, archivePath); err == nil {
			t.Fatal("discarded EACS source while its resume target is managed")
		}
		if _, err := os.Stat(targetDir); err != nil {
			t.Fatalf("resume source run was removed: %v", err)
		}
		if _, err := os.Lstat(archivePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("archive created before resume-reference rejection: %v", err)
		}
	})

	t.Run("OS_READY evidence", func(t *testing.T) {
		root := privateRunRoot(t)
		runID := "run-gc-eacs-ready"
		runDir := filepath.Join(root, runID)
		if err := os.Mkdir(runDir, 0o700); err != nil {
			t.Fatal(err)
		}
		config, _ := testDaemonConfig(t)
		config.RunID = runID
		config.ControlSocketPath = filepath.Join(runDir, "control.sock")
		config.Storage.Directory = runDir
		config.QEMU.QMPPath = filepath.Join(runDir, "qmp.sock")
		config.QEMU.Stdout = filepath.Join(runDir, "stdout.log")
		config.QEMU.Stderr = filepath.Join(runDir, "stderr.log")
		config.QEMU.QMPLogPath = filepath.Join(runDir, "qmp.jsonl")
		if err := WriteDaemonConfig(filepath.Join(runDir, "daemon.json"), config); err != nil {
			t.Fatal(err)
		}
		journal, err := NewJournal(filepath.Join(runDir, "journal"), runID)
		if err != nil {
			t.Fatal(err)
		}
		for _, state := range []LifecycleState{StatePreflight, StatePreparing, StateBooting} {
			if err := journal.Transition(state, "failed EACS GC readiness fixture"); err != nil {
				t.Fatal(err)
			}
		}
		if err := journal.TransitionWithOSReady("guest became ready", validTestOSReadyEvidence()); err != nil {
			t.Fatal(err)
		}
		if err := journal.Transition(StateStopping, "finish readiness fixture"); err != nil {
			t.Fatal(err)
		}
		qemuExited := true
		processCleanupVerified := true
		if err := journal.FinishWithEvidence(OutcomeBlocked, "no guest job", RunResultEvidence{
			Cleanup: RunCleanupEvidence{
				QEMUProcessExited:      &qemuExited,
				ProcessCleanupVerified: &processCleanupVerified,
				EACSOverlayRetained:    true,
				Errors:                 []string{},
			},
		}); err != nil {
			t.Fatal(err)
		}
		if err := journal.Close(); err != nil {
			t.Fatal(err)
		}
		archivePath := filepath.Join(t.TempDir(), "archive.tar.gz")
		if _, err := GarbageCollectFailedEACS(root, runID, archivePath); err == nil {
			t.Fatal("discarded EACS run with OS_READY evidence")
		}
		if _, err := os.Stat(runDir); err != nil {
			t.Fatalf("OS_READY run was removed: %v", err)
		}
	})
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
	return writeGarbageCollectionRunWithEvidence(t, root, runID, finalized, args, RunResultEvidence{})
}

func writeGarbageCollectionRunWithEvidence(t *testing.T, root, runID string, finalized bool, args []string, evidence RunResultEvidence) string {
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
		if err := journal.FinishWithEvidence(OutcomeBlocked, "gc fixture finalized blocked run", evidence); err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	return runDir
}
