package imagesnapshot

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zxcv859500/macemu/internal/runconfig"
	"github.com/zxcv859500/macemu/internal/storage"
)

func TestSnapshotStorageProgressTracksFlattenAndAUXCopy(t *testing.T) {
	rootData := bytes.Repeat([]byte{0x5a}, 2<<20)
	auxData := bytes.Repeat([]byte{0xa5}, 1<<20)
	auxSource := filepath.Join(t.TempDir(), "aux-source.img")
	if err := os.WriteFile(auxSource, auxData, 0o600); err != nil {
		t.Fatal(err)
	}
	imageStore := t.TempDir()
	progress, err := newSnapshotStorageProgress(imageStore, int64(len(rootData)), int64(len(auxData)))
	if err != nil {
		t.Fatal(err)
	}
	wantInitial := uint64(len(rootData)+len(auxData)) + baseImageCopyAllocationSlack + baseImageMinimumRetainedFreeSpaceBytes
	if progress.estimate.RequiredFreeBytes != wantInitial {
		t.Fatalf("initial storage reservation=%d, want %d", progress.estimate.RequiredFreeBytes, wantInitial)
	}
	stageDir, err := os.MkdirTemp(imageStore, ".snapshot-progress-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(stageDir)
	rootTarget := filepath.Join(stageDir, "disk.raw")
	auxTarget := filepath.Join(stageDir, "aux.img.trimmed")
	progress.setTargets(rootTarget, auxTarget)
	if err := os.WriteFile(rootTarget, rootData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := progress.reportRootAllocation(); err != nil {
		t.Fatalf("report flattened root allocation: %v", err)
	}
	wantRemaining := uint64(len(auxData)) + baseImageCopyAllocationSlack + baseImageMinimumRetainedFreeSpaceBytes
	if progress.estimate.RequiredFreeBytes != wantRemaining {
		t.Fatalf("remaining reservation after flatten=%d, want %d", progress.estimate.RequiredFreeBytes, wantRemaining)
	}
	if progress.highWater < uint64(len(rootData)) {
		t.Fatalf("flattened root high-water=%d, want at least %d", progress.highWater, len(rootData))
	}
	if err := progress.copyAux(context.Background(), auxSource, auxTarget, int64(len(auxData))); err != nil {
		t.Fatalf("copy retained AUX: %v", err)
	}
	if progress.auxBytesWrite != uint64(len(auxData)) {
		t.Fatalf("AUX copy progress=%d, want %d", progress.auxBytesWrite, len(auxData))
	}
	wantRemaining = baseImageCopyAllocationSlack + baseImageMinimumRetainedFreeSpaceBytes
	if progress.estimate.RequiredFreeBytes != wantRemaining {
		t.Fatalf("remaining reservation after AUX copy=%d, want %d", progress.estimate.RequiredFreeBytes, wantRemaining)
	}
	if err := progress.complete(); err != nil {
		t.Fatalf("complete storage phase: %v", err)
	}
	if progress.estimate.RequiredFreeBytes != baseImageMinimumRetainedFreeSpaceBytes {
		t.Fatalf("remaining reservation after completion=%d, want retained margin %d", progress.estimate.RequiredFreeBytes, baseImageMinimumRetainedFreeSpaceBytes)
	}
	if got, err := os.ReadFile(auxTarget); err != nil || !bytes.Equal(got, auxData) {
		t.Fatalf("copied AUX mismatch: err=%v", err)
	}
}

func TestSnapshotStorageProgressRejectsInvalidAndOverBoundAllocation(t *testing.T) {
	if _, err := newSnapshotStorageProgress(t.TempDir(), 0, 1); err == nil {
		t.Fatal("zero-byte root disk was accepted")
	}
	progress, err := newSnapshotStorageProgress(t.TempDir(), 2<<20, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := progress.complete(); err == nil {
		t.Fatal("incomplete storage phase was completed")
	}
	if err := progress.reportAuxAllocation(1); err == nil {
		t.Fatal("AUX progress was accepted before the copy targets were set")
	}
	if progress.auxBytesWrite != 0 {
		t.Fatalf("failed AUX progress changed recorded bytes to %d", progress.auxBytesWrite)
	}
	if _, err := progress.monitor.SetUnstartedLimit(storage.ComponentBaseImageData, 512<<10); err != nil {
		t.Fatalf("set synthetic over-bound fixture: %v", err)
	}
	stageDir, err := os.MkdirTemp(progress.monitor.Directory(), ".snapshot-progress-limit-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(stageDir)
	rootTarget := filepath.Join(stageDir, "disk.raw")
	progress.setTargets(rootTarget, filepath.Join(stageDir, "aux.img.trimmed"))
	if err := os.WriteFile(rootTarget, bytes.Repeat([]byte{0x5a}, 2<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := progress.reportRootAllocation(); !errors.Is(err, storage.ErrComponentLimitExceeded) {
		t.Fatalf("over-bound root allocation error=%v, want component limit exceeded", err)
	}
}

func TestRunQEMUImgWithProgressStopsProcessOnProgressFailure(t *testing.T) {
	directory := t.TempDir()
	started := filepath.Join(directory, "started")
	finished := filepath.Join(directory, "finished")
	tool := filepath.Join(directory, "qemu-img-test")
	script := "#!/bin/sh\nprintf started > \"$1\"\ni=0\nwhile [ \"$i\" -lt 100000000 ]; do i=$((i + 1)); done\nprintf finished > \"$2\"\n"
	if err := os.WriteFile(tool, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	backend := runconfig.Backend{QEMUImg: tool}
	wantErr := errors.New("synthetic storage limit")
	calls := 0
	progress := func() error {
		calls++
		if calls == 2 {
			return wantErr
		}
		return nil
	}
	_, err := runQEMUImgWithProgress(context.Background(), backend, directory, progress, started, finished)
	if !errors.Is(err, wantErr) {
		t.Fatalf("runQEMUImgWithProgress error=%v, want storage callback error", err)
	}
	if calls < 2 {
		t.Fatalf("progress callback calls=%d, want at least 2", calls)
	}
	if _, err := os.Stat(started); err != nil {
		t.Fatalf("test qemu-img did not start: %v", err)
	}
	if _, err := os.Stat(finished); !os.IsNotExist(err) {
		t.Fatalf("test qemu-img continued after progress failure: %v", err)
	}
}

func TestRangeBackedSnapshotStorageReservesOnlyDeltaAUXAndMapMetadata(t *testing.T) {
	imageStore, err := os.MkdirTemp("/dev/shm", "macemu-range-snapshot-storage-test-")
	if err != nil {
		imageStore = t.TempDir()
	} else {
		t.Cleanup(func() { _ = os.RemoveAll(imageStore) })
	}
	const deltaUpper, auxBytes = uint64(4 << 20), int64(1 << 20)
	progress, err := newRangeBackedSnapshotStorageProgress(imageStore, deltaUpper, auxBytes)
	if err != nil {
		t.Fatal(err)
	}
	wantInitial := deltaUpper + uint64(auxBytes) + uint64(128<<20) + baseImageCopyAllocationSlack + baseImageMinimumRetainedFreeSpaceBytes
	if progress.estimate.RequiredFreeBytes != wantInitial {
		t.Fatalf("source-backed snapshot reservation=%d, want delta/AUX/map/margin bound %d", progress.estimate.RequiredFreeBytes, wantInitial)
	}
	stageDir, err := os.MkdirTemp(imageStore, ".range-snapshot-progress-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(stageDir)
	deltaPath := filepath.Join(stageDir, "snapshot-root.delta.raw")
	auxPath := filepath.Join(stageDir, "aux.img.trimmed")
	mapPath := filepath.Join(stageDir, "range-map.json")
	progress.setTargets(deltaPath, auxPath)
	progress.setMapTarget(mapPath)
	if err := os.WriteFile(deltaPath, bytes.Repeat([]byte{0x5a}, 1<<20), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mapPath, bytes.Repeat([]byte{'x'}, 1<<20), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := progress.reportRootAllocation(); err != nil {
		t.Fatalf("report range-backed delta and map allocation: %v", err)
	}
	if progress.highWater == 0 || progress.highWater > deltaUpper+uint64(128<<20) {
		t.Fatalf("range-backed output allocation high-water=%d", progress.highWater)
	}
	auxSource := filepath.Join(stageDir, "aux-source.img")
	if err := os.WriteFile(auxSource, bytes.Repeat([]byte{0xa5}, int(auxBytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := progress.copyAux(context.Background(), auxSource, auxPath, auxBytes); err != nil {
		t.Fatalf("copy range-backed snapshot AUX: %v", err)
	}
	if err := progress.complete(); err != nil {
		t.Fatalf("complete range-backed snapshot storage phase: %v", err)
	}
	if progress.estimate.RequiredFreeBytes != baseImageMinimumRetainedFreeSpaceBytes {
		t.Fatalf("completed range-backed snapshot retained margin=%d", progress.estimate.RequiredFreeBytes)
	}
}
