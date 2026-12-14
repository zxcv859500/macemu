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
	err = runRestoreProcess(ctx, "/bin/sh", []string{"-c", command}, stdout, stderr)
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
