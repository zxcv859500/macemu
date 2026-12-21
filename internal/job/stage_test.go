package job

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/storage"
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

func TestStageSourceArchiveWithMonitorAccountsAllocationAndCompletesAfterCleanup(t *testing.T) {
	runDir := privateTempDir(t)
	sourcePath := filepath.Join(t.TempDir(), "source.tar")
	data := bytes.Repeat([]byte("archive-data-"), 1<<10)
	if err := os.WriteFile(sourcePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	monitor := stageStorageMonitor(t, runDir, 1<<20)

	destination, err := StageSourceArchiveWithMonitor(context.Background(), sourcePath, runDir, "request-stage-monitored", hex.EncodeToString(digest[:]), monitor)
	if err != nil {
		t.Fatalf("stage monitored source archive: %v", err)
	}
	if destination != filepath.Join(runDir, ".macemu-source-request-stage-monitored.archive") {
		t.Fatalf("staged archive path=%q", destination)
	}
	if _, err := monitor.ReportAllocated(storage.ComponentJobSourceArchive, 0); !errors.Is(err, storage.ErrInvalidProgress) {
		t.Fatalf("source archive allocation was not recorded: %v", err)
	}
	if err := os.Remove(sourcePath); err != nil {
		t.Fatal(err)
	}
	if _, err := StageSourceArchiveWithMonitor(context.Background(), sourcePath, runDir, "request-stage-monitored", hex.EncodeToString(digest[:]), stageStorageMonitor(t, runDir, 1<<20)); err != nil {
		t.Fatalf("reuse verified staged archive without original source: %v", err)
	}
	if err := RemoveStagedSourceArchive(runDir, "request-stage-monitored"); err != nil {
		t.Fatalf("remove staged archive: %v", err)
	}
	if _, err := monitor.CompletePhase(storage.ComponentJobSourceArchive, 0); err != nil {
		t.Fatalf("complete cleaned source archive phase: %v", err)
	}
	if _, err := monitor.ReportAllocated(storage.ComponentJobSourceArchive, 0); !errors.Is(err, storage.ErrInvalidProgress) {
		t.Fatalf("completed source archive phase accepted another update: %v", err)
	}
}

func TestStageSourceArchiveWithMonitorRejectsOverBoundAllocationAndCleansPartialFile(t *testing.T) {
	runDir := privateTempDir(t)
	sourcePath := filepath.Join(t.TempDir(), "source.tar")
	data := []byte("archive exceeds zero-byte component bound")
	if err := os.WriteFile(sourcePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	monitor := stageStorageMonitor(t, runDir, 0)

	_, err := StageSourceArchiveWithMonitor(context.Background(), sourcePath, runDir, "request-stage-overbound", hex.EncodeToString(digest[:]), monitor)
	if !errors.Is(err, storage.ErrComponentLimitExceeded) {
		t.Fatalf("staging error=%v, want source archive component limit error", err)
	}
	assertDestinationAbsent(t, filepath.Join(runDir, ".macemu-source-request-stage-overbound.archive"))
	if _, err := monitor.ReportAllocated(storage.ComponentJobSourceArchive, 0); err != nil {
		t.Fatalf("source archive monitor was not reset after cleanup: %v", err)
	}
}

func TestStageSourceArchiveWithMonitorStopsOnStreamingAllocationOverrun(t *testing.T) {
	runDir := privateTempDir(t)
	sourcePath := filepath.Join(t.TempDir(), "source.tar")
	data := bytes.Repeat([]byte{0x5a}, 16<<20)
	if err := os.WriteFile(sourcePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	monitor := stageStorageMonitor(t, runDir, 1<<20)

	_, err := StageSourceArchiveWithMonitor(context.Background(), sourcePath, runDir, "request-stage-stream-overrun", hex.EncodeToString(digest[:]), monitor)
	var limitErr *storage.ComponentLimitExceededError
	if !errors.As(err, &limitErr) || limitErr.Component != storage.ComponentJobSourceArchive {
		t.Fatalf("staging error=%v, want source archive allocation limit error", err)
	}
	if limitErr.LimitBytes != 1<<20 || limitErr.AllocatedBytes >= uint64(len(data)) {
		t.Fatalf("streaming limit error=%+v; want 1 MiB limit detected before the 16 MiB source finished", limitErr)
	}
	assertDestinationAbsent(t, filepath.Join(runDir, ".macemu-source-request-stage-stream-overrun.archive"))
	if _, err := monitor.ReportAllocated(storage.ComponentJobSourceArchive, 0); err != nil {
		t.Fatalf("source archive monitor was not reset after partial-copy cleanup: %v", err)
	}
}

func TestSourceArchiveWriterSplitsOversizedWriteBeforeSampling(t *testing.T) {
	runDir := privateTempDir(t)
	outputPath := filepath.Join(runDir, "oversized-write.archive")
	destination, err := os.OpenFile(outputPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	monitor := stageStorageMonitor(t, runDir, 1<<20)
	if err := initializeSourceArchiveProgress(monitor, 0); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte{0x5a}, 16<<20)
	writer := &sourceArchiveWriter{destination: destination, digest: sha256.New(), monitor: monitor, path: outputPath}
	written, writeErr := writer.Write(data)
	if err := destination.Close(); err != nil {
		t.Fatal(err)
	}
	var limitErr *storage.ComponentLimitExceededError
	if !errors.As(writeErr, &limitErr) || limitErr.Component != storage.ComponentJobSourceArchive {
		t.Fatalf("write error=%v, want source archive allocation limit error", writeErr)
	}
	if written > 2<<20 || written >= len(data) {
		t.Fatalf("writer wrote %d bytes before observing the 1 MiB bound; want at most 2 MiB and less than the 16 MiB input", written)
	}
	if err := os.Remove(outputPath); err != nil {
		t.Fatal(err)
	}
	if _, err := monitor.ResetPhaseAfterCleanup(storage.ComponentJobSourceArchive, 0); err != nil {
		t.Fatalf("source archive monitor was not reset after cleanup: %v", err)
	}
}

func stageStorageMonitor(t *testing.T, directory string, archiveBound uint64) *storage.Monitor {
	t.Helper()
	knownZero := storage.Bound{Known: true}
	monitor, _, err := storage.NewMonitor(directory, storage.Inputs{
		BaseImageDataBytes: knownZero, DownloadExtractionPeakBytes: knownZero,
		SourcePageCacheGrowthBytes: knownZero,
		BuildToolchainBytes:        knownZero, RunRootAuxCopyBytes: knownZero,
		RunWritableGrowthBytes:  knownZero,
		JobSourceArchiveBytes:   storage.Bound{Bytes: archiveBound, Known: true},
		JobSourceExtractedBytes: knownZero, JobArtifactBytes: knownZero,
		RetainedFreeSpaceBytes: knownZero,
	})
	if err != nil {
		t.Fatalf("create stage storage monitor: %v", err)
	}
	return monitor
}
