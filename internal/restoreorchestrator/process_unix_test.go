//go:build linux || darwin

package restoreorchestrator

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunRestoreProcessInterruptsChildGroupOnCancellation(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("/bin/sh is unavailable")
	}
	directory := t.TempDir()
	stdout, err := os.Create(filepath.Join(directory, "stdout.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close()
	stderr, err := os.Create(filepath.Join(directory, "stderr.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	command := "sleep 30 & child=$!; trap 'kill -TERM $child 2>/dev/null; wait $child 2>/dev/null; exit 0' INT TERM; wait $child"
	err = runRestoreProcess(ctx, "/bin/sh", []string{"-c", command}, 256<<20, stdout, stderr)
	if err == nil {
		t.Fatal("cancelled restore process unexpectedly succeeded")
	}
	if strings.Contains(err.Error(), "child process group remained alive") {
		t.Fatalf("restore child group was not cleaned up: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("restore child-group cancellation took %s", elapsed)
	}
}

func TestEnvironmentWithValueReplacesInheritedValue(t *testing.T) {
	got := environmentWithValue(
		[]string{"PATH=/bin", retainedFreeSpaceEnv + "=1073741824", "HOME=/tmp", retainedFreeSpaceEnv + "=2"},
		retainedFreeSpaceEnv,
		"268435456",
	)
	count := 0
	for _, entry := range got {
		if strings.HasPrefix(entry, retainedFreeSpaceEnv+"=") {
			count++
			if entry != retainedFreeSpaceEnv+"=268435456" {
				t.Fatalf("retained floor environment entry=%q", entry)
			}
		}
	}
	if count != 1 {
		t.Fatalf("retained floor environment entries=%d: %q", count, got)
	}
}

func TestRunRestoreProcessPassesRetainedFloorToChild(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("/bin/sh is unavailable")
	}
	directory := t.TempDir()
	stdout, err := os.Create(filepath.Join(directory, "stdout.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close()
	stderr, err := os.Create(filepath.Join(directory, "stderr.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	if err := runRestoreProcess(context.Background(), "/bin/sh", []string{"-c", "printf %s \"$MACEMU_RESTORE_RETAINED_FREE_BYTES\""}, 256<<20, stdout, stderr); err != nil {
		t.Fatal(err)
	}
	if err := stdout.Sync(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(directory, "stdout.log"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "268435456" {
		t.Fatalf("child retained floor=%q", got)
	}
}
