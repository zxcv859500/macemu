package job

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/storage"
)

type testTarEntry struct {
	header tar.Header
	body   []byte
}

func TestExtractSourceArchiveVerifiesAndExtractsTarLinks(t *testing.T) {
	entries := []testTarEntry{
		{header: tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755}},
		{header: tar.Header{Name: "project/", Typeflag: tar.TypeDir, Mode: 0o755}},
		{header: tar.Header{Name: "project/run.sh", Typeflag: tar.TypeReg, Mode: 0o755}, body: []byte("#!/bin/sh\nprintf ok\n")},
		{header: tar.Header{Name: "project/data", Typeflag: tar.TypeReg, Mode: 0o644}, body: []byte("payload")},
		{header: tar.Header{Name: "project/data-copy", Typeflag: tar.TypeLink, Linkname: "project/data", Mode: 0o644}},
		{header: tar.Header{Name: "project/current", Typeflag: tar.TypeSymlink, Linkname: "run.sh"}},
	}
	archive := makeTestTar(t, entries, false)
	result, destination, err := extractTestArchive(t, archive, nil, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if result.SHA256 != digestHex(archive) || result.ArchiveBytes != int64(len(archive)) || result.Files != 2 || result.Directories != 2 || result.Symlinks != 1 || result.Hardlinks != 1 || result.FileBytes != int64(len("#!/bin/sh\nprintf ok\n")+len("payload")) {
		t.Fatalf("unexpected archive result: %+v", result)
	}
	if result.SpaceEstimate.AvailableBytes < result.SpaceEstimate.RequiredBytes || result.SpaceEstimate.FilePayloadBytes != uint64(result.FileBytes) || result.SpaceEstimate.MetadataBudgetBytes == 0 || result.SpaceEstimate.RetainedFreeSpaceBytes < 1<<30 {
		t.Fatalf("missing or invalid successful space estimate: %+v", result.SpaceEstimate)
	}
	if result.ExpandedBytes <= result.FileBytes {
		t.Fatalf("expanded byte count %d does not include tar structure", result.ExpandedBytes)
	}
	filePath := filepath.Join(destination, "project", "run.sh")
	fileInfo, err := os.Stat(filePath)
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0o700 {
		t.Fatalf("extracted executable mode=%04o", fileInfo.Mode().Perm())
	}
	data, err := os.ReadFile(filepath.Join(destination, "project", "data"))
	if err != nil || string(data) != "payload" {
		t.Fatalf("regular file data=%q err=%v", data, err)
	}
	originalInfo, err := os.Stat(filepath.Join(destination, "project", "data"))
	if err != nil {
		t.Fatal(err)
	}
	linkInfo, err := os.Stat(filepath.Join(destination, "project", "data-copy"))
	if err != nil {
		t.Fatalf("stat hardlink: %v", err)
	}
	if !os.SameFile(originalInfo, linkInfo) {
		t.Fatal("hardlink does not refer to the original file")
	}
	symlink, err := os.Readlink(filepath.Join(destination, "project", "current"))
	if err != nil || symlink != "run.sh" {
		t.Fatalf("symlink=%q err=%v", symlink, err)
	}
	dirInfo, err := os.Stat(filepath.Join(destination, "project"))
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("private extraction directory mode=%v err=%v", dirInfo.Mode(), err)
	}
}

func TestExtractSourceArchiveSupportsOneGzipMember(t *testing.T) {
	archive := makeTestTar(t, []testTarEntry{{
		header: tar.Header{Name: "message.txt", Typeflag: tar.TypeReg, Mode: 0o600}, body: []byte("hello"),
	}}, true)
	result, destination, err := extractTestArchive(t, archive, nil, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(destination, "message.txt"))
	if err != nil || string(got) != "hello" {
		t.Fatalf("extracted message=%q err=%v", got, err)
	}
	if result.SHA256 != digestHex(archive) || result.Files != 1 {
		t.Fatalf("unexpected gzip archive result: %+v", result)
	}
}

func TestExtractSourceArchiveCreatesParentsForLinks(t *testing.T) {
	archive := makeTestTar(t, []testTarEntry{
		{header: tar.Header{Name: "tree/source", Typeflag: tar.TypeReg, Mode: 0o600}, body: []byte("value")},
		{header: tar.Header{Name: "tree/nested/copy", Typeflag: tar.TypeLink, Linkname: "tree/source"}},
		{header: tar.Header{Name: "tree/nested/current", Typeflag: tar.TypeSymlink, Linkname: "../source"}},
	}, false)
	_, destination, err := extractTestArchive(t, archive, nil, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	copyData, err := os.ReadFile(filepath.Join(destination, "tree", "nested", "copy"))
	if err != nil || string(copyData) != "value" {
		t.Fatalf("hardlink with implicit parent=%q err=%v", copyData, err)
	}
	symlinkData, err := os.ReadFile(filepath.Join(destination, "tree", "nested", "current"))
	if err != nil || string(symlinkData) != "value" {
		t.Fatalf("symlink with implicit parent=%q err=%v", symlinkData, err)
	}
}

func TestExtractSourceArchiveRejectsUnsafeEntriesAndCleansPartialOutput(t *testing.T) {
	cases := []struct {
		name    string
		entries []testTarEntry
		want    error
	}{
		{name: "absolute", entries: []testTarEntry{{header: tar.Header{Name: "/outside", Typeflag: tar.TypeReg}, body: []byte("x")}}, want: ErrArchiveUnsafeEntry},
		{name: "traversal", entries: []testTarEntry{{header: tar.Header{Name: "../outside", Typeflag: tar.TypeReg}, body: []byte("x")}}, want: ErrArchiveUnsafeEntry},
		{name: "escaping symlink", entries: []testTarEntry{{header: tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "../../outside"}}}, want: ErrArchiveUnsafeEntry},
		{name: "symlink ancestor", entries: []testTarEntry{
			{header: tar.Header{Name: "alias", Typeflag: tar.TypeSymlink, Linkname: "target"}},
			{header: tar.Header{Name: "alias/file", Typeflag: tar.TypeReg}, body: []byte("x")},
		}, want: ErrArchiveUnsafeEntry},
		{name: "missing hardlink source", entries: []testTarEntry{{header: tar.Header{Name: "copy", Typeflag: tar.TypeLink, Linkname: "missing"}}}, want: ErrArchiveUnsafeEntry},
		{name: "device node", entries: []testTarEntry{{header: tar.Header{Name: "device", Typeflag: tar.TypeChar}}}, want: ErrArchiveUnsafeEntry},
		{name: "duplicate path", entries: []testTarEntry{
			{header: tar.Header{Name: "file", Typeflag: tar.TypeReg}, body: []byte("a")},
			{header: tar.Header{Name: "file", Typeflag: tar.TypeReg}, body: []byte("b")},
		}, want: ErrArchiveCollision},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			archive := makeTestTar(t, test.entries, false)
			_, destination, err := extractTestArchive(t, archive, nil, DefaultPolicy())
			if !errors.Is(err, test.want) {
				t.Fatalf("extract error=%v, want %v", err, test.want)
			}
			if _, statErr := os.Lstat(destination); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("partial destination remains: stat error=%v", statErr)
			}
		})
	}
}

func TestExtractSourceArchiveRejectsDigestLimitsAndTrailingData(t *testing.T) {
	valid := makeTestTar(t, []testTarEntry{{
		header: tar.Header{Name: "payload", Typeflag: tar.TypeReg, Mode: 0o600}, body: []byte("payload"),
	}, {
		header: tar.Header{Name: "second", Typeflag: tar.TypeReg, Mode: 0o600}, body: []byte("x"),
	}}, false)
	t.Run("digest mismatch", func(t *testing.T) {
		wrong := strings.Repeat("0", 64)
		if wrong == digestHex(valid) {
			wrong = strings.Repeat("1", 64)
		}
		_, destination, err := extractTestArchive(t, valid, &wrong, DefaultPolicy())
		if !errors.Is(err, ErrArchiveDigestMismatch) {
			t.Fatalf("error=%v, want digest mismatch", err)
		}
		assertDestinationAbsent(t, destination)
	})
	t.Run("expanded size", func(t *testing.T) {
		policy := DefaultPolicy()
		policy.MaxExpandedBytes = 512
		_, destination, err := extractTestArchive(t, valid, nil, policy)
		if !errors.Is(err, ErrArchiveSizeLimit) {
			t.Fatalf("error=%v, want expansion limit", err)
		}
		assertDestinationAbsent(t, destination)
	})
	t.Run("archive entries", func(t *testing.T) {
		policy := DefaultPolicy()
		policy.MaxArchiveEntries = 1
		_, destination, err := extractTestArchive(t, valid, nil, policy)
		if !errors.Is(err, ErrArchiveSizeLimit) {
			t.Fatalf("error=%v, want entry limit", err)
		}
		assertDestinationAbsent(t, destination)
	})
	t.Run("archive file size", func(t *testing.T) {
		policy := DefaultPolicy()
		policy.MaxArchiveBytes = int64(len(valid) - 1)
		_, destination, err := extractTestArchive(t, valid, nil, policy)
		if !errors.Is(err, ErrArchiveSizeLimit) {
			t.Fatalf("error=%v, want archive size limit", err)
		}
		assertDestinationAbsent(t, destination)
	})
	t.Run("nonzero tar trailer", func(t *testing.T) {
		bad := append(bytes.Clone(valid), []byte("hidden")...)
		_, destination, err := extractTestArchive(t, bad, nil, DefaultPolicy())
		if !errors.Is(err, ErrArchiveTrailingData) {
			t.Fatalf("error=%v, want trailing data rejection", err)
		}
		assertDestinationAbsent(t, destination)
	})
	t.Run("gzip trailer", func(t *testing.T) {
		compressed := makeTestTar(t, []testTarEntry{{header: tar.Header{Name: "f", Typeflag: tar.TypeReg}, body: []byte("x")}}, true)
		bad := append(bytes.Clone(compressed), 0)
		_, destination, err := extractTestArchive(t, bad, nil, DefaultPolicy())
		if !errors.Is(err, ErrArchiveTrailingData) {
			t.Fatalf("error=%v, want trailing compressed data rejection", err)
		}
		assertDestinationAbsent(t, destination)
	})
}

func TestExtractSourceArchiveRejectsNonPrivateRootsAndSymlinkArchive(t *testing.T) {
	t.Run("non-private source root", func(t *testing.T) {
		base := privateTempDir(t)
		if err := os.Chmod(base, 0o755); err != nil {
			t.Fatal(err)
		}
		archive := makeTestTar(t, []testTarEntry{{header: tar.Header{Name: "f", Typeflag: tar.TypeReg}, body: []byte("x")}}, false)
		if err := os.WriteFile(filepath.Join(base, "source.tar"), archive, 0o600); err != nil {
			t.Fatal(err)
		}
		spec := archiveTestSpec(t, digestHex(archive))
		_, err := ExtractSourceArchive(context.Background(), base, filepath.Join(privateTempDir(t), "out"), spec, DefaultPolicy())
		if err == nil || !strings.Contains(err.Error(), "not private") {
			t.Fatalf("error=%v, want private-root rejection", err)
		}
	})
	t.Run("source symlink", func(t *testing.T) {
		base := privateTempDir(t)
		archive := makeTestTar(t, []testTarEntry{{header: tar.Header{Name: "f", Typeflag: tar.TypeReg}, body: []byte("x")}}, false)
		outside := filepath.Join(privateTempDir(t), "outside.tar")
		if err := os.WriteFile(outside, archive, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(base, "source.tar")); err != nil {
			t.Fatal(err)
		}
		spec := archiveTestSpec(t, digestHex(archive))
		_, err := ExtractSourceArchive(context.Background(), base, filepath.Join(base, "out"), spec, DefaultPolicy())
		if err == nil || !strings.Contains(err.Error(), "regular file, not a symlink") {
			t.Fatalf("error=%v, want source-symlink rejection", err)
		}
	})
}

func TestExtractSourceArchiveRejectsExistingDestinationAndCancellation(t *testing.T) {
	archive := makeTestTar(t, []testTarEntry{{header: tar.Header{Name: "f", Typeflag: tar.TypeReg}, body: []byte("x")}}, false)
	root := privateTempDir(t)
	if err := os.WriteFile(filepath.Join(root, "source.tar"), archive, 0o600); err != nil {
		t.Fatal(err)
	}
	spec := archiveTestSpec(t, digestHex(archive))
	destination := filepath.Join(root, "out")
	if err := os.Mkdir(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(destination, "marker")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ExtractSourceArchive(context.Background(), root, destination, spec, DefaultPolicy()); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing destination error=%v", err)
	}
	if got, err := os.ReadFile(marker); err != nil || string(got) != "keep" {
		t.Fatalf("existing destination was changed: value=%q err=%v", got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	newDestination := filepath.Join(root, "cancelled")
	if _, err := ExtractSourceArchive(ctx, root, newDestination, spec, DefaultPolicy()); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled extraction error=%v", err)
	}
	assertDestinationAbsent(t, newDestination)
}

func TestExtractSourceArchiveSpacePreflightBlocksBeforeCreatingOutput(t *testing.T) {
	archive := makeTestTar(t, []testTarEntry{{
		header: tar.Header{Name: "payload", Typeflag: tar.TypeReg, Mode: 0o600}, body: []byte("payload"),
	}}, false)
	root := privateTempDir(t)
	if err := os.WriteFile(filepath.Join(root, "source.tar"), archive, 0o600); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(root, "out")
	spec := archiveTestSpec(t, digestHex(archive))
	probe := func(string) (filesystemCapacity, error) {
		return filesystemCapacity{availableBytes: 1 << 30, blockSizeBytes: 4096}, nil
	}
	_, err := extractSourceArchive(context.Background(), root, destination, spec, DefaultPolicy(), probe)
	var preflight *SpacePreflightError
	if !errors.Is(err, ErrInsufficientSpace) || !errors.As(err, &preflight) {
		t.Fatalf("error=%v, want structured insufficient-space error", err)
	}
	if preflight.Estimate.RequiredBytes <= preflight.Estimate.AvailableBytes || preflight.Estimate.MissingBytes == 0 || preflight.Estimate.FilePayloadBytes != uint64(len("payload")) {
		t.Fatalf("invalid space estimate: %+v", preflight.Estimate)
	}
	assertDestinationAbsent(t, destination)
}

func TestExtractSourceArchiveWithMonitorCompletesAllocatedStoragePhase(t *testing.T) {
	archive := makeTestTar(t, []testTarEntry{{
		header: tar.Header{Name: "payload", Typeflag: tar.TypeReg, Mode: 0o600}, body: []byte("monitored payload"),
	}}, false)
	root := privateTempDir(t)
	if err := os.WriteFile(filepath.Join(root, "source.tar"), archive, 0o600); err != nil {
		t.Fatal(err)
	}
	monitor := archiveTestStorageMonitor(t, root, 1<<20)
	destination := filepath.Join(root, "out")
	result, err := extractSourceArchiveWithMonitor(context.Background(), root, destination, archiveTestSpec(t, digestHex(archive)), DefaultPolicy(), archiveTestSpaceProbe, monitor)
	if err != nil {
		t.Fatal(err)
	}
	if result.Files != 1 {
		t.Fatalf("extracted files=%d, want 1", result.Files)
	}
	if _, err := monitor.ReportAllocated(storage.ComponentJobSourceExtracted, 0); !errors.Is(err, storage.ErrInvalidProgress) {
		t.Fatalf("storage phase remains writable after successful extraction: %v", err)
	}
}

func TestExtractSourceArchiveWithMonitorRejectsOverBoundAllocationAndResetsAfterCleanup(t *testing.T) {
	archive := makeTestTar(t, []testTarEntry{{
		header: tar.Header{Name: "payload", Typeflag: tar.TypeReg, Mode: 0o600}, body: []byte("allocation exceeds a zero-byte bound"),
	}}, false)
	root := privateTempDir(t)
	if err := os.WriteFile(filepath.Join(root, "source.tar"), archive, 0o600); err != nil {
		t.Fatal(err)
	}
	monitor := archiveTestStorageMonitor(t, root, 0)
	destination := filepath.Join(root, "out")
	_, err := extractSourceArchiveWithMonitor(context.Background(), root, destination, archiveTestSpec(t, digestHex(archive)), DefaultPolicy(), archiveTestSpaceProbe, monitor)
	if !errors.Is(err, storage.ErrResourceEstimateRequired) {
		t.Fatalf("extraction error=%v, want over-bound storage error", err)
	}
	assertDestinationAbsent(t, destination)
	if _, err := monitor.ReportAllocated(storage.ComponentJobSourceExtracted, 0); err != nil {
		t.Fatalf("storage phase was not reset after cleanup: %v", err)
	}
}

func TestExtractSourceArchiveWithMonitorRequiresMatchingDestinationParent(t *testing.T) {
	archive := makeTestTar(t, []testTarEntry{{
		header: tar.Header{Name: "payload", Typeflag: tar.TypeReg, Mode: 0o600}, body: []byte("payload"),
	}}, false)
	root := privateTempDir(t)
	if err := os.WriteFile(filepath.Join(root, "source.tar"), archive, 0o600); err != nil {
		t.Fatal(err)
	}
	other := privateTempDir(t)
	monitor := archiveTestStorageMonitor(t, other, 1<<20)
	destination := filepath.Join(root, "out")
	_, err := ExtractSourceArchiveWithMonitor(context.Background(), root, destination, archiveTestSpec(t, digestHex(archive)), DefaultPolicy(), monitor)
	if err == nil || !strings.Contains(err.Error(), "exact private destination parent") {
		t.Fatalf("mismatched monitor error=%v", err)
	}
	assertDestinationAbsent(t, destination)
}

func archiveTestStorageMonitor(t *testing.T, directory string, extractedBound uint64) *storage.Monitor {
	t.Helper()
	knownZero := storage.Bound{Known: true}
	inputs := storage.Inputs{
		BaseImageDataBytes: knownZero, DownloadExtractionPeakBytes: knownZero,
		SourcePageCacheGrowthBytes: knownZero,
		BuildToolchainBytes:        knownZero, RunRootAuxCopyBytes: knownZero,
		RunWritableGrowthBytes: knownZero, JobSourceArchiveBytes: knownZero,
		JobSourceExtractedBytes: storage.Bound{Bytes: extractedBound, Known: true},
		JobArtifactBytes:        knownZero, RetainedFreeSpaceBytes: knownZero,
	}
	monitor, _, err := storage.NewMonitor(directory, inputs)
	if err != nil {
		t.Fatalf("create storage monitor: %v", err)
	}
	return monitor
}

func TestExtractSourceArchiveRequiresKnownFilesystemCapacity(t *testing.T) {
	archive := makeTestTar(t, []testTarEntry{{header: tar.Header{Name: "payload", Typeflag: tar.TypeReg}, body: []byte("x")}}, false)
	root := privateTempDir(t)
	if err := os.WriteFile(filepath.Join(root, "source.tar"), archive, 0o600); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(root, "out")
	probe := func(string) (filesystemCapacity, error) { return filesystemCapacity{}, os.ErrPermission }
	_, err := extractSourceArchive(context.Background(), root, destination, archiveTestSpec(t, digestHex(archive)), DefaultPolicy(), probe)
	if !errors.Is(err, ErrResourceEstimateRequired) {
		t.Fatalf("error=%v, want resource estimate required", err)
	}
	assertDestinationAbsent(t, destination)
}

func TestExtractSourceArchiveRechecksSpaceAndCleansPartialOutput(t *testing.T) {
	archive := makeTestTar(t, []testTarEntry{
		{header: tar.Header{Name: "first", Typeflag: tar.TypeReg}, body: []byte("first")},
		{header: tar.Header{Name: "second", Typeflag: tar.TypeReg}, body: []byte("second")},
	}, false)
	root := privateTempDir(t)
	if err := os.WriteFile(filepath.Join(root, "source.tar"), archive, 0o600); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(root, "out")
	calls := 0
	probe := func(string) (filesystemCapacity, error) {
		calls++
		available := uint64(2 << 30)
		if calls >= 4 {
			available = 1 << 30
		}
		return filesystemCapacity{availableBytes: available, blockSizeBytes: 4096}, nil
	}
	_, err := extractSourceArchive(context.Background(), root, destination, archiveTestSpec(t, digestHex(archive)), DefaultPolicy(), probe)
	if !errors.Is(err, ErrInsufficientSpace) {
		t.Fatalf("error=%v, want runtime insufficient-space error", err)
	}
	if calls < 2 {
		t.Fatalf("filesystem capacity was checked only %d time(s)", calls)
	}
	assertDestinationAbsent(t, destination)
}

func TestEstimateArchiveSpaceRoundsFilesAndReservesMetadata(t *testing.T) {
	plan := ArchiveResult{FileBytes: 4097, Files: 2, SpaceEstimate: SpaceEstimate{MetadataEntries: 3}}
	estimate, err := estimateArchiveSpace(plan, filesystemCapacity{availableBytes: 8 << 30, blockSizeBytes: 4096}, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	if estimate.FileAllocationOverheadBytes != 2*4095 || estimate.MetadataBudgetBytes != 3*archiveMetadataAllowancePerEntry || estimate.RequiredBytes != estimate.FilePayloadBytes+estimate.FileAllocationOverheadBytes+estimate.MetadataBudgetBytes+(1<<30) {
		t.Fatalf("unexpected conservative estimate: %+v", estimate)
	}
}

func TestEstimateArchiveSpaceRejectsUnknownAndOverflowingBounds(t *testing.T) {
	tests := []struct {
		name     string
		plan     ArchiveResult
		capacity filesystemCapacity
	}{
		{name: "unknown block size", plan: ArchiveResult{SpaceEstimate: SpaceEstimate{MetadataEntries: 1}}},
		{name: "allocation overflow", plan: ArchiveResult{Files: 2, SpaceEstimate: SpaceEstimate{MetadataEntries: 1}}, capacity: filesystemCapacity{blockSizeBytes: ^uint64(0)}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := estimateArchiveSpace(test.plan, test.capacity, 1<<30); !errors.Is(err, ErrResourceEstimateRequired) {
				t.Fatalf("error=%v, want resource estimate required", err)
			}
		})
	}
}

func extractTestArchive(t *testing.T, archive []byte, expected *string, policy Policy) (ArchiveResult, string, error) {
	t.Helper()
	root := privateTempDir(t)
	if err := os.WriteFile(filepath.Join(root, "source.tar"), archive, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := digestHex(archive)
	if expected != nil {
		digest = *expected
	}
	destination := filepath.Join(root, "extracted")
	result, err := extractSourceArchive(context.Background(), root, destination, archiveTestSpec(t, digest), policy, archiveTestSpaceProbe)
	return result, destination, err
}

func archiveTestSpaceProbe(string) (filesystemCapacity, error) {
	return filesystemCapacity{availableBytes: 4 << 30, blockSizeBytes: 4096}, nil
}

func archiveTestSpec(t *testing.T, digest string) Spec {
	t.Helper()
	spec, err := Decode([]byte(validJobJSON))
	if err != nil {
		t.Fatal(err)
	}
	spec.Source.Archive = "source.tar"
	spec.Source.SHA256 = digest
	return spec
}

func makeTestTar(t *testing.T, entries []testTarEntry, compressed bool) []byte {
	t.Helper()
	var output bytes.Buffer
	var gzipWriter *gzip.Writer
	var writer io.Writer = &output
	if compressed {
		gzipWriter = gzip.NewWriter(&output)
		writer = gzipWriter
	}
	tarWriter := tar.NewWriter(writer)
	for _, entry := range entries {
		header := entry.header
		if header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA {
			header.Size = int64(len(entry.body))
		}
		if err := tarWriter.WriteHeader(&header); err != nil {
			t.Fatal(err)
		}
		if len(entry.body) != 0 {
			if _, err := tarWriter.Write(entry.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if gzipWriter != nil {
		if err := gzipWriter.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return output.Bytes()
}

func digestHex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func privateTempDir(t *testing.T) string {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func assertDestinationAbsent(t *testing.T, destination string) {
	t.Helper()
	if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("destination exists after failed extraction: %s (err=%v)", destination, err)
	}
}
