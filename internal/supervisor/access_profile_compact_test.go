package supervisor

import (
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompactFinalizedGuestAccessProfilesPreservesExactPayloadAndIsIdempotent(t *testing.T) {
	root := t.TempDir()
	runID := "run-access-compact-001"
	qemuExited := true
	runDir := writeGarbageCollectionRunWithEvidence(t, root, runID, true, nil, RunResultEvidence{
		Cleanup: RunCleanupEvidence{QEMUProcessExited: &qemuExited},
	})
	profile := filepath.Join(runDir, "root-guest.access.json")
	contents := `{"schema_version":2,"read_blocks_4k":"` + strings.Repeat("A", 5<<20) + `"}`
	if err := os.WriteFile(profile, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := CompactFinalizedGuestAccessProfiles(root)
	if err != nil {
		t.Fatalf("compact finalized profiles: %v", err)
	}
	if result.RunsCompacted != 1 || result.FilesCompacted != 1 || result.AllocatedBytesReclaimed == 0 || len(result.Failures) != 0 {
		t.Fatalf("compaction result = %+v", result)
	}
	if _, err := os.Lstat(profile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("original profile still exists, err=%v", err)
	}
	compressedPath := profile + ".gz"
	compressed, err := os.Open(compressedPath)
	if err != nil {
		t.Fatalf("open compressed profile: %v", err)
	}
	reader, err := gzip.NewReader(compressed)
	if err != nil {
		_ = compressed.Close()
		t.Fatalf("open gzip profile: %v", err)
	}
	decoded, readErr := io.ReadAll(reader)
	closeErr := errors.Join(reader.Close(), compressed.Close())
	if readErr != nil || closeErr != nil || string(decoded) != contents {
		t.Fatalf("decoded profile mismatch: read=%v close=%v equal=%v", readErr, closeErr, string(decoded) == contents)
	}

	second, err := CompactFinalizedGuestAccessProfiles(root)
	if err != nil || second.FilesCompacted != 0 || second.AllocatedBytesReclaimed != 0 {
		t.Fatalf("repeat compaction = %+v, err=%v", second, err)
	}
}

func TestCompactFinalizedGuestAccessProfilesSkipsIncompleteRunsAndUnrelatedFiles(t *testing.T) {
	root := t.TempDir()
	qemuExited := true
	finalDir := writeGarbageCollectionRunWithEvidence(t, root, "run-access-compact-final", true, nil, RunResultEvidence{
		Cleanup: RunCleanupEvidence{QEMUProcessExited: &qemuExited},
	})
	incompleteDir := writeGarbageCollectionRun(t, root, "run-access-compact-open", false, nil)
	for _, path := range []string{
		filepath.Join(finalDir, "root-guest.access-001.json"),
		filepath.Join(finalDir, "root-base.access.json"),
		filepath.Join(finalDir, "unrelated.json"),
		filepath.Join(incompleteDir, "root-guest.access.json"),
	} {
		if err := os.WriteFile(path, []byte(`{"read_blocks_4k":"AAAA"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	result, err := CompactFinalizedGuestAccessProfiles(root)
	if err != nil {
		t.Fatalf("compact finalized profiles: %v", err)
	}
	if result.RunsCompacted != 1 || result.FilesCompacted != 2 {
		t.Fatalf("compaction result = %+v", result)
	}
	for _, path := range []string{
		filepath.Join(finalDir, "root-guest.access-001.json.gz"),
		filepath.Join(finalDir, "root-base.access.json.gz"),
		filepath.Join(finalDir, "unrelated.json"),
		filepath.Join(incompleteDir, "root-guest.access.json"),
	} {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("expected preserved/compressed path %q: %v", path, err)
		}
	}
}

func TestCompactFinalizedGuestAccessProfilesPreservesSourceOnDestinationMismatch(t *testing.T) {
	root := t.TempDir()
	qemuExited := true
	runDir := writeGarbageCollectionRunWithEvidence(t, root, "run-access-compact-mismatch", true, nil, RunResultEvidence{
		Cleanup: RunCleanupEvidence{QEMUProcessExited: &qemuExited},
	})
	profile := filepath.Join(runDir, "root-guest.access.json")
	if err := os.WriteFile(profile, []byte(`{"source":"retained"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profile+".gz", []byte("not a gzip file"), 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := CompactFinalizedGuestAccessProfiles(root)
	if err != nil {
		t.Fatalf("partial compression must be reported, not abort the whole scan: %v", err)
	}
	if len(result.Failures) != 1 || result.FilesCompacted != 0 {
		t.Fatalf("compaction result = %+v", result)
	}
	if _, err := os.Stat(profile); err != nil {
		t.Fatalf("source was not preserved: %v", err)
	}
	if data, err := os.ReadFile(profile + ".gz"); err != nil || string(data) != "not a gzip file" {
		t.Fatalf("existing destination was modified: data=%q err=%v", data, err)
	}
}

func TestCompactFinalizedGuestAccessProfilesRefusesActiveRunRoot(t *testing.T) {
	root := t.TempDir()
	lock, err := acquireActiveRunRootLock(root)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if _, err := CompactFinalizedGuestAccessProfiles(root); err == nil {
		t.Fatal("compaction acquired a run root that was already active")
	}
}
