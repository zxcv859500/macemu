package job

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStageSourceArchiveCopiesAndReusesVerifiedPrivateCopy(t *testing.T) {
	runDir := privateTempDir(t)
	sourcePath := filepath.Join(t.TempDir(), "source archive.tar")
	data := []byte("tar archive fixture")
	if err := os.WriteFile(sourcePath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	expected := hex.EncodeToString(digest[:])

	staged, err := StageSourceArchive(context.Background(), sourcePath, runDir, "request-stage-001", expected)
	if err != nil {
		t.Fatal(err)
	}
	if staged != filepath.Join(runDir, ".macemu-source-request-stage-001.archive") {
		t.Fatalf("staged path=%q", staged)
	}
	got, err := os.ReadFile(staged)
	if err != nil || string(got) != string(data) {
		t.Fatalf("staged data=%q err=%v", got, err)
	}
	info, err := os.Stat(staged)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("staged mode=%v err=%v, want 0600", info, err)
	}
	if _, err := StageSourceArchive(context.Background(), sourcePath, runDir, "request-stage-001", expected); err != nil {
		t.Fatalf("same-request verified retry: %v", err)
	}
	if _, err := StageSourceArchive(context.Background(), sourcePath, runDir, "request-stage-001", strings.Repeat("0", 64)); err == nil {
		t.Fatal("reused staged archive with a different digest")
	}
	if err := RemoveStagedSourceArchive(runDir, "request-stage-001"); err != nil {
		t.Fatalf("remove staged archive: %v", err)
	}
	if err := RemoveStagedSourceArchive(runDir, "request-stage-001"); err != nil {
		t.Fatalf("idempotent staged archive cleanup: %v", err)
	}
	assertDestinationAbsent(t, staged)
}

func TestStageSourceArchiveRejectsSymlinksDigestMismatchAndCancellation(t *testing.T) {
	runDir := privateTempDir(t)
	sourceDir := t.TempDir()
	sourcePath := filepath.Join(sourceDir, "source.tar")
	data := []byte("archive")
	if err := os.WriteFile(sourcePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	expected := hex.EncodeToString(digest[:])

	if _, err := StageSourceArchive(context.Background(), sourcePath, runDir, "request-stage-002", strings.Repeat("0", 64)); !errors.Is(err, ErrArchiveDigestMismatch) {
		t.Fatalf("digest mismatch error=%v", err)
	}
	assertDestinationAbsent(t, filepath.Join(runDir, ".macemu-source-request-stage-002.archive"))

	symlinkPath := filepath.Join(sourceDir, "source-link.tar")
	if err := os.Symlink(sourcePath, symlinkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := StageSourceArchive(context.Background(), symlinkPath, runDir, "request-stage-003", expected); err == nil {
		t.Fatal("accepted a symlink source archive")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := StageSourceArchive(ctx, sourcePath, runDir, "request-stage-004", expected); err == nil {
		t.Fatal("accepted a cancelled source-staging context")
	}
}

func TestStageSourceArchiveRejectsUnsafeRunOrRequestInputs(t *testing.T) {
	runDir := privateTempDir(t)
	sharedRunDir := t.TempDir()
	if err := os.Chmod(sharedRunDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sourcePath := filepath.Join(t.TempDir(), "source.tar")
	if err := os.WriteFile(sourcePath, []byte("archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("archive"))
	for _, test := range []struct {
		name      string
		source    string
		runDir    string
		requestID string
	}{
		{name: "relative source", source: "source.tar", runDir: runDir, requestID: "request-stage-005"},
		{name: "shared run root", source: sourcePath, runDir: sharedRunDir, requestID: "request-stage-006"},
		{name: "unsafe request ID", source: sourcePath, runDir: runDir, requestID: "../outside"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := StageSourceArchive(context.Background(), test.source, test.runDir, test.requestID, hex.EncodeToString(digest[:])); err == nil {
				t.Fatal("accepted unsafe source staging inputs")
			}
		})
	}
}
