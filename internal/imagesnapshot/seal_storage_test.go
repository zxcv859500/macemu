package imagesnapshot

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zxcv859500/macemu/internal/storage"
)

func TestSealStorageProgressTracksRootAndAuxCopies(t *testing.T) {
	rootData := bytes.Repeat([]byte{0x5a}, 2<<20)
	auxData := bytes.Repeat([]byte{0xa5}, 1<<20)
	rootSource := writeSealStorageSource(t, "root-source.raw", rootData)
	auxSource := writeSealStorageSource(t, "aux-source.img", auxData)
	imageStore := t.TempDir()
	progress, err := newSealStorageProgress(imageStore, int64(len(rootData)), int64(len(auxData)))
	if err != nil {
		t.Fatal(err)
	}
	initialRequired := progress.estimate.RequiredFreeBytes
	wantInitial := uint64(len(rootData)+len(auxData)) + sealCopyAllocationSlack + sealMinimumRetainedFreeSpaceBytes
	if initialRequired != wantInitial {
		t.Fatalf("initial storage reservation=%d, want %d", initialRequired, wantInitial)
	}
	stageDir, err := os.MkdirTemp(imageStore, ".seal-progress-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(stageDir)
	rootTarget := filepath.Join(stageDir, "disk.raw")
	auxTarget := filepath.Join(stageDir, "aux.img.trimmed")
	progress.setTargets(rootTarget, auxTarget)

	if err := progress.copyFile(context.Background(), rootSource, rootTarget, int64(len(rootData)), true); err != nil {
		t.Fatalf("copy root: %v", err)
	}
	wantRemaining := uint64(len(auxData)) + sealCopyAllocationSlack + sealMinimumRetainedFreeSpaceBytes
	if progress.estimate.RequiredFreeBytes != wantRemaining {
		t.Fatalf("remaining reservation after root copy=%d, want %d", progress.estimate.RequiredFreeBytes, wantRemaining)
	}
	if progress.highWater < uint64(len(rootData)) {
		t.Fatalf("root copy high-water=%d, want at least %d", progress.highWater, len(rootData))
	}
	if err := progress.copyFile(context.Background(), auxSource, auxTarget, int64(len(auxData)), false); err != nil {
		t.Fatalf("copy AUX: %v", err)
	}
	wantRemaining = sealCopyAllocationSlack + sealMinimumRetainedFreeSpaceBytes
	if progress.estimate.RequiredFreeBytes != wantRemaining {
		t.Fatalf("remaining reservation after AUX copy=%d, want allocation rounding slack and retained margin %d", progress.estimate.RequiredFreeBytes, wantRemaining)
	}
	if err := progress.complete(); err != nil {
		t.Fatalf("complete storage phase: %v", err)
	}
	if progress.estimate.RequiredFreeBytes != sealMinimumRetainedFreeSpaceBytes {
		t.Fatalf("remaining reservation after completion=%d, want retained margin %d", progress.estimate.RequiredFreeBytes, sealMinimumRetainedFreeSpaceBytes)
	}
	if got, err := os.ReadFile(rootTarget); err != nil || !bytes.Equal(got, rootData) {
		t.Fatalf("copied root mismatch: err=%v", err)
	}
	if got, err := os.ReadFile(auxTarget); err != nil || !bytes.Equal(got, auxData) {
		t.Fatalf("copied AUX mismatch: err=%v", err)
	}
	for _, path := range []string{rootTarget, auxTarget} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("inspect copied disk %q: %v", path, err)
		}
		if info.Mode().Perm() != 0o400 {
			t.Fatalf("copied disk %q mode=%v, want 0400", path, info.Mode().Perm())
		}
	}
}

func TestSealStorageProgressRejectsOutOfOrderAndInvalidBudgets(t *testing.T) {
	if _, err := newSealStorageProgress(t.TempDir(), 0, 1); err == nil {
		t.Fatal("zero-byte root disk was accepted")
	}
	if _, err := newSealStorageProgress(t.TempDir(), int64(^uint64(0)>>1), int64(^uint64(0)>>1)); err == nil {
		t.Fatal("overflowing base-image copy reservation was accepted")
	}
	progress, err := newSealStorageProgress(t.TempDir(), 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := progress.copyFile(context.Background(), "", "", 3, false); err == nil {
		t.Fatal("AUX copy was accepted before the root disk")
	}
	if err := progress.complete(); err == nil {
		t.Fatal("incomplete storage phase was completed")
	}
}

func TestSealStorageProgressStopsAndRemovesPartialDiskWhenBoundIsExceeded(t *testing.T) {
	rootData := bytes.Repeat([]byte{0x5a}, 2<<20)
	auxData := bytes.Repeat([]byte{0xa5}, 1<<20)
	rootSource := writeSealStorageSource(t, "root-source.raw", rootData)
	imageStore := t.TempDir()
	progress, err := newSealStorageProgress(imageStore, int64(len(rootData)), int64(len(auxData)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := progress.monitor.SetUnstartedLimit(storage.ComponentBaseImageData, 512<<10); err != nil {
		t.Fatalf("set synthetic over-bound fixture: %v", err)
	}
	stageDir, err := os.MkdirTemp(imageStore, ".seal-progress-limit-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(stageDir)
	rootTarget := filepath.Join(stageDir, "disk.raw")
	progress.setTargets(rootTarget, filepath.Join(stageDir, "aux.img.trimmed"))
	if err := progress.copyFile(context.Background(), rootSource, rootTarget, int64(len(rootData)), true); !errors.Is(err, storage.ErrComponentLimitExceeded) {
		t.Fatalf("over-bound copy error=%v, want component limit exceeded", err)
	}
	if _, err := os.Lstat(rootTarget); !os.IsNotExist(err) {
		t.Fatalf("over-bound copy left a partial root disk: %v", err)
	}
}

func writeSealStorageSource(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
