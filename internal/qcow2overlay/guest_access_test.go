package qcow2overlay

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGuestAccessProfilePathSkipsCompressedProfileName(t *testing.T) {
	runDir := t.TempDir()
	archived := filepath.Join(runDir, "root-guest.access.json.gz")
	if err := os.WriteFile(archived, []byte("compressed"), 0o600); err != nil {
		t.Fatal(err)
	}
	path, err := guestAccessProfilePath(runDir)
	if err != nil {
		t.Fatalf("guest access profile path: %v", err)
	}
	want := filepath.Join(runDir, "root-guest.access-001.json")
	if path != want {
		t.Fatalf("profile path = %q, want %q", path, want)
	}
}
