package qcow2overlay

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zxcv859500/macemu/internal/storage"
)

func TestReserveCompactionScratchAllocatesRealBlocks(t *testing.T) {
	dir := t.TempDir()
	const reserveBytes = uint64(8 << 20)
	path, err := reserveCompactionScratch(dir, reserveBytes)
	if err != nil {
		t.Fatalf("reserveCompactionScratch: %v", err)
	}
	if filepath.Dir(path) != dir {
		t.Fatalf("reservation path %q is outside run directory %q", path, dir)
	}
	allocated, err := storage.AllocatedBytes(path)
	if err != nil {
		t.Fatal(err)
	}
	if allocated < reserveBytes {
		t.Fatalf("scratch reservation allocated %d bytes, want at least %d", allocated, reserveBytes)
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("release scratch reservation: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("scratch reservation still exists after release: %v", err)
	}
}
