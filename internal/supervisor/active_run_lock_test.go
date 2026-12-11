//go:build linux || darwin

package supervisor

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestActiveRunLockSerializesDifferentRunsAndReleases(t *testing.T) {
	root := privateRunRoot(t)
	runOne := privateRunDir(t, root, "run-one")
	runTwo := privateRunDir(t, root, "run-two")

	first, err := acquireActiveRunLock(runOne)
	if err != nil {
		t.Fatal(err)
	}
	lockInfo, err := os.Stat(filepath.Join(root, "active.lock"))
	if err != nil || lockInfo.Mode().Perm() != 0o600 {
		t.Fatalf("active lock info=%v error=%v, want mode 0600", lockInfo, err)
	}
	if _, err := acquireActiveRunLock(runTwo); !errors.Is(err, ErrVMAlreadyActive) {
		t.Fatalf("second run lock error=%v, want ErrVMAlreadyActive", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := acquireActiveRunLock(runTwo)
	if err != nil {
		t.Fatalf("second run lock after release: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestActiveRunLockHasOneConcurrentWinner(t *testing.T) {
	const contenders = 12
	root := privateRunRoot(t)
	runDirs := make([]string, contenders)
	for i := range runDirs {
		runDirs[i] = privateRunDir(t, root, "run-"+string(rune('a'+i)))
	}
	start := make(chan struct{})
	type attempt struct {
		lock *activeRunLock
		err  error
	}
	results := make(chan attempt, contenders)
	var workers sync.WaitGroup
	for _, runDir := range runDirs {
		workers.Add(1)
		go func(runDir string) {
			defer workers.Done()
			<-start
			lock, err := acquireActiveRunLock(runDir)
			results <- attempt{lock: lock, err: err}
		}(runDir)
	}
	close(start)
	workers.Wait()
	close(results)

	winners := 0
	for result := range results {
		if result.err == nil {
			winners++
			if err := result.lock.Close(); err != nil {
				t.Errorf("release winning lock: %v", err)
			}
			continue
		}
		if !errors.Is(result.err, ErrVMAlreadyActive) {
			t.Errorf("lock attempt error=%v, want ErrVMAlreadyActive", result.err)
		}
	}
	if winners != 1 {
		t.Fatalf("concurrent lock winners=%d, want exactly one", winners)
	}
}

func TestActiveRunLockRejectsSharedRootAndSymlink(t *testing.T) {
	t.Run("shared root", func(t *testing.T) {
		root := privateRunRoot(t)
		runDir := privateRunDir(t, root, "run-one")
		if err := os.Chmod(root, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := acquireActiveRunLock(runDir); err == nil {
			t.Fatal("active lock accepted a shared run root")
		}
	})
	t.Run("symlink lock", func(t *testing.T) {
		root := privateRunRoot(t)
		runDir := privateRunDir(t, root, "run-one")
		target := filepath.Join(root, "target")
		if err := os.WriteFile(target, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(root, "active.lock")); err != nil {
			t.Fatal(err)
		}
		if _, err := acquireActiveRunLock(runDir); err == nil {
			t.Fatal("active lock followed a symlink")
		}
	})
}

func privateRunRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "runs")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}

func privateRunDir(t *testing.T, root, runID string) string {
	t.Helper()
	runDir := filepath.Join(root, runID)
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return runDir
}
