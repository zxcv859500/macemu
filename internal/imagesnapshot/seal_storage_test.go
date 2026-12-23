package imagesnapshot

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestSealStorageProgressReusesReadOnlyRootAndAux(t *testing.T) {
	rootData := bytes.Repeat([]byte{0x5a}, 2<<20)
	auxData := bytes.Repeat([]byte{0xa5}, 1<<20)
	imageStore := t.TempDir()
	rootSource := writeSealStorageSourceIn(t, imageStore, "root-source.raw", rootData)
	auxSource := writeSealStorageSourceIn(t, imageStore, "aux-source.img", auxData)
	if err := os.Chmod(rootSource, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(auxSource, 0o400); err != nil {
		t.Fatal(err)
	}
	progress, err := newSealStorageProgress(imageStore, int64(len(rootData)), int64(len(auxData)))
	if err != nil {
		t.Fatal(err)
	}
	initialRequired := progress.estimate.RequiredFreeBytes
	wantInitial := sealMinimumRetainedFreeSpaceBytes
	if initialRequired != wantInitial {
		t.Fatalf("initial storage reservation=%d, want metadata-only reserve %d", initialRequired, wantInitial)
	}
	stageDir, err := os.MkdirTemp(imageStore, ".seal-progress-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(stageDir)
	rootTarget := filepath.Join(stageDir, "disk.raw")
	auxTarget := filepath.Join(stageDir, "aux.img.trimmed")

	if err := progress.linkFile(rootSource, rootTarget, int64(len(rootData)), true); err != nil {
		t.Fatalf("link root: %v", err)
	}
	if progress.estimate.RequiredFreeBytes != wantInitial {
		t.Fatalf("remaining reservation after root link=%d, want retained margin %d", progress.estimate.RequiredFreeBytes, wantInitial)
	}
	if err := progress.linkFile(auxSource, auxTarget, int64(len(auxData)), false); err != nil {
		t.Fatalf("link AUX: %v", err)
	}
	if err := progress.complete(); err != nil {
		t.Fatalf("complete storage phase: %v", err)
	}
	if progress.estimate.RequiredFreeBytes != sealMinimumRetainedFreeSpaceBytes {
		t.Fatalf("remaining reservation after completion=%d, want retained margin %d", progress.estimate.RequiredFreeBytes, sealMinimumRetainedFreeSpaceBytes)
	}
	if got, err := os.ReadFile(rootTarget); err != nil || !bytes.Equal(got, rootData) {
		t.Fatalf("linked root mismatch: err=%v", err)
	}
	if got, err := os.ReadFile(auxTarget); err != nil || !bytes.Equal(got, auxData) {
		t.Fatalf("linked AUX mismatch: err=%v", err)
	}
	for index, path := range []string{rootTarget, auxTarget} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("inspect linked disk %q: %v", path, err)
		}
		if info.Mode().Perm() != 0o400 {
			t.Fatalf("linked disk %q mode=%v, want 0400", path, info.Mode().Perm())
		}
		source := rootSource
		if index == 1 {
			source = auxSource
		}
		sourceInfo, err := os.Stat(source)
		if err != nil || !os.SameFile(sourceInfo, info) {
			t.Fatalf("linked disk %q does not reuse the verified source inode: %v", path, err)
		}
	}
}

func TestSealStorageProgressRejectsOutOfOrderAndInvalidBudgets(t *testing.T) {
	if _, err := newSealStorageProgress(t.TempDir(), 0, 1); err == nil {
		t.Fatal("zero-byte root disk was accepted")
	}
	progress, err := newSealStorageProgress(t.TempDir(), 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := progress.linkFile("", "", 3, false); err == nil {
		t.Fatal("AUX copy was accepted before the root disk")
	}
	if err := progress.complete(); err == nil {
		t.Fatal("incomplete storage phase was completed")
	}
}

func TestSealStorageProgressRejectsWritableSource(t *testing.T) {
	imageStore := t.TempDir()
	rootSource := writeSealStorageSourceIn(t, imageStore, "root-source.raw", []byte("root"))
	progress, err := newSealStorageProgress(imageStore, 4, 3)
	if err != nil {
		t.Fatal(err)
	}
	stageDir, err := os.MkdirTemp(imageStore, ".seal-progress-limit-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(stageDir)
	rootTarget := filepath.Join(stageDir, "disk.raw")
	if err := progress.linkFile(rootSource, rootTarget, 4, true); err == nil {
		t.Fatal("read-write source was accepted for immutable reuse")
	}
	if _, err := os.Lstat(rootTarget); !os.IsNotExist(err) {
		t.Fatalf("rejected disk reuse left a destination: %v", err)
	}
}

func writeSealStorageSource(t *testing.T, name string, data []byte) string {
	return writeSealStorageSourceIn(t, t.TempDir(), name, data)
}

func writeSealStorageSourceIn(t *testing.T, directory, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
