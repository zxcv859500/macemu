package rangebacked

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReadAtUsesVerifiedRangeAndCachesExtent(t *testing.T) {
	const sourceSize = 8192
	source := patternedBytes(sourceSize, 37)
	reads := atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		reads.Add(1)
		if request.Method != http.MethodGet || request.Header.Get("Range") != "bytes=1024-5119" || request.Header.Get("If-Match") != `"fixture-v1"` {
			http.Error(writer, "unexpected range request", http.StatusBadRequest)
			return
		}
		writer.Header().Set("ETag", `"fixture-v1"`)
		writer.Header().Set("Content-Range", "bytes 1024-5119/8192")
		writer.Header().Set("Content-Length", "4096")
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(source[1024:5120])
	}))
	defer server.Close()
	extentBytes := source[1024:5120]
	manifest := fixtureManifest(server.URL, sourceSize, []Extent{
		{LogicalOffset: 0, Length: 4096, SourceID: "ipsw", SourceOffset: 1024, SHA256: digest(extentBytes)},
		{LogicalOffset: 4096, Length: 4096, Zero: true},
	})
	device, err := New(manifest, Options{CacheBytes: 4096, RequestTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	buffer := bytesOf(1024, 0xa5)
	if n, err := device.ReadAt(buffer, 512); err != nil || n != len(buffer) {
		t.Fatalf("first read=(%d,%v)", n, err)
	}
	if string(buffer) != string(extentBytes[512:1536]) {
		t.Fatal("range-backed read did not return the mapped bytes")
	}
	if n, err := device.ReadAt(buffer, 1024); err != nil || n != len(buffer) {
		t.Fatalf("cached read=(%d,%v)", n, err)
	}
	if reads.Load() != 1 {
		t.Fatalf("HTTP range requests=%d, want one cached extent fetch", reads.Load())
	}
	zeroes := bytesOf(4096, 0xa5)
	if n, err := device.ReadAt(zeroes, 4096); err != nil || n != len(zeroes) {
		t.Fatalf("explicit zero read=(%d,%v)", n, err)
	}
	for i, value := range zeroes {
		if value != 0 {
			t.Fatalf("explicit zero extent byte %d=%#x", i, value)
		}
	}
	stats := device.SnapshotStats()
	if stats.CacheMisses != 1 || stats.CacheHits != 1 || stats.RangeRequests != 1 || stats.RangeBytes != 4096 ||
		stats.CacheBytes != 4096 || stats.ExtentBytesLoaded != 4096 || stats.ExtentBytesVerified != 4096 {
		t.Fatalf("range cache stats=%+v", stats)
	}
	if !device.ReadOnly() || device.Size() != 8192 {
		t.Fatalf("device read-only=%v size=%d", device.ReadOnly(), device.Size())
	}
	if got := device.SnapshotStats(); got.ActiveFetches != 0 || got.ActiveReads != 0 {
		t.Fatalf("completed reads left active work: %+v", got)
	}
	if _, err := device.WriteAt([]byte{1}, 0); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("write error=%v, want read-only", err)
	}
}

func TestReadAtSharesCacheForRepeatedVerifiedBackingRange(t *testing.T) {
	localDir := t.TempDir()
	if err := os.Chmod(localDir, 0o700); err != nil {
		t.Fatal(err)
	}
	data := patternedBytes(4096, 73)
	if err := os.WriteFile(filepath.Join(localDir, "shared.raw"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	digestValue := digest(data)
	device, err := New(Manifest{
		SchemaVersion: 1,
		SizeBytes:     2 * 4096,
		BlockBytes:    4096,
		LocalRoots:    []LocalRoot{{ID: "restore", Path: localDir}},
		Extents: []Extent{
			{LogicalOffset: 0, Length: 4096, LocalPath: "shared.raw", LocalRootID: "restore", SHA256: digestValue},
			{LogicalOffset: 4096, Length: 4096, LocalPath: "shared.raw", LocalRootID: "restore", SHA256: digestValue},
		},
	}, Options{CacheBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	first := make([]byte, 4096)
	second := make([]byte, 4096)
	if n, err := device.ReadAt(first, 0); err != nil || n != len(first) {
		t.Fatalf("first duplicate read=(%d,%v)", n, err)
	}
	if n, err := device.ReadAt(second, 4096); err != nil || n != len(second) {
		t.Fatalf("second duplicate read=(%d,%v)", n, err)
	}
	if !bytes.Equal(first, data) || !bytes.Equal(second, data) {
		t.Fatal("shared cache returned bytes that differ from the digest-pinned payload")
	}
	stats := device.SnapshotStats()
	if stats.CacheMisses != 1 || stats.CacheHits != 1 || stats.CacheBytes != 4096 ||
		stats.ExtentBytesLoaded != 4096 || stats.ExtentBytesVerified != 4096 {
		t.Fatalf("duplicate payload cache stats=%+v", stats)
	}
}

func TestConcurrentLogicalAliasesShareOneVerifiedFetch(t *testing.T) {
	data := patternedBytes(4096, 17)
	var requests atomic.Int32
	var startedOnce sync.Once
	var releaseOnce sync.Once
	started := make(chan struct{})
	release := make(chan struct{})
	releaseRequests := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseRequests()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		startedOnce.Do(func() { close(started) })
		<-release
		if request.Header.Get("Range") != "bytes=0-4095" || request.Header.Get("If-Match") != `"fixture-v1"` {
			http.Error(writer, "unexpected range request", http.StatusBadRequest)
			return
		}
		writer.Header().Set("ETag", `"fixture-v1"`)
		writer.Header().Set("Content-Range", "bytes 0-4095/4096")
		writer.Header().Set("Content-Length", "4096")
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(data)
	}))
	defer server.Close()
	extentDigest := digest(data)
	device, err := New(fixtureManifest(server.URL, uint64(len(data)), []Extent{
		{LogicalOffset: 0, Length: 4096, SourceID: "ipsw", SourceOffset: 0, SHA256: extentDigest},
		{LogicalOffset: 4096, Length: 4096, SourceID: "ipsw", SourceOffset: 0, SHA256: extentDigest},
	}), Options{CacheBytes: 4096, RequestTimeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	type readResult struct {
		data []byte
		err  error
	}
	results := make(chan readResult, 2)
	for _, offset := range []int64{0, 4096} {
		go func(offset int64) {
			buffer := make([]byte, 4096)
			_, err := device.ReadAt(buffer, offset)
			results <- readResult{data: buffer, err: err}
		}(offset)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("aliased source range request did not start")
	}
	deadline := time.Now().Add(time.Second)
	for device.SnapshotStats().ReadRequests < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	releaseRequests()
	for range 2 {
		result := <-results
		if result.err != nil || !bytes.Equal(result.data, data) {
			t.Fatalf("aliased logical read error=%v bytes_match=%v", result.err, bytes.Equal(result.data, data))
		}
	}
	if requests.Load() != 1 {
		t.Fatalf("identical source aliases sent %d range requests, want one", requests.Load())
	}
	stats := device.SnapshotStats()
	if stats.CacheMisses != 1 || stats.RangeRequests != 1 || stats.ExtentBytesLoaded != 4096 || stats.CacheBytes != 4096 {
		t.Fatalf("aliased source cache stats=%+v", stats)
	}
	if _, err := device.ReadAt(make([]byte, 4096), 4096); err != nil {
		t.Fatal(err)
	}
	if stats := device.SnapshotStats(); stats.CacheHits == 0 || stats.CacheBytes != 4096 {
		t.Fatalf("cached alias reread stats=%+v", stats)
	}
}

func TestInspectManifestValidatesPrivateLocalMapAndReturnsLineage(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	data := patternedBytes(4096, 91)
	if err := os.WriteFile(filepath.Join(dir, "root.data"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := Manifest{
		SchemaVersion:    1,
		SizeBytes:        4096,
		BlockBytes:       4096,
		SourceRootSHA256: digest([]byte("pinned QCOW2 root")),
		Extents: []Extent{{
			LogicalOffset: 0, Length: 4096, LocalPath: "root.data", SHA256: digest(data),
		}},
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "root.map.json")
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	inspected, err := InspectManifest(path, Options{CacheBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	if inspected.SizeBytes != 4096 || inspected.SourceRootSHA256 != manifest.SourceRootSHA256 || len(inspected.Extents) != 1 {
		t.Fatalf("inspected map=%+v", inspected)
	}

	manifest.Extents[0].LocalPath = "../outside"
	encoded, err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectManifest(path, Options{CacheBytes: 4096}); err == nil {
		t.Fatal("InspectManifest accepted a local extent escaping its private directory")
	}
}

func TestPackLocalExtentsPreservesVerifiedReadsAndWritesPrivateFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte{0x4d, 0x41, 0x43, 0x45}, 2048)
	if len(data)%4096 != 0 {
		t.Fatal("fixture does not align to map block size")
	}
	if err := os.WriteFile(filepath.Join(dir, "restore.raw"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := Manifest{
		SchemaVersion: 1,
		SizeBytes:     uint64(len(data)),
		BlockBytes:    4096,
		Extents: []Extent{
			{LogicalOffset: 0, Length: 4096, LocalPath: "restore.raw", SHA256: digest(data[:4096])},
			{LogicalOffset: 4096, Length: uint64(len(data) - 4096), LocalPath: "restore.raw", LocalOffset: 4096, SHA256: digest(data[4096:])},
		},
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	inputPath := filepath.Join(dir, "input.map.json")
	if err := os.WriteFile(inputPath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	outputPath := filepath.Join(dir, "packed.map.json")
	packPath := filepath.Join(dir, "restore.local.zst")
	stats, err := PackLocalExtents(context.Background(), inputPath, outputPath, packPath, 1)
	if err != nil {
		t.Fatal(err)
	}
	if stats.InputExtents != 2 || stats.PackedExtents != 2 || stats.InputBytes != uint64(len(data)) || stats.CompressedBytes == 0 || stats.CompressedBytes >= stats.InputBytes || stats.BytesSaved != stats.InputBytes-stats.CompressedBytes {
		t.Fatalf("pack stats=%+v", stats)
	}
	packed, err := InspectManifest(outputPath, Options{CacheBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	for _, extent := range packed.Extents {
		if extent.LocalCompressionFormat != "zstd" || extent.LocalPath != filepath.Base(packPath) || extent.LocalRootID == "" || extent.LocalOffset != 0 || extent.LocalCompressedLength == 0 {
			t.Fatalf("packed extent metadata=%+v", extent)
		}
	}
	device, err := LoadManifest(outputPath, Options{CacheBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	actual := make([]byte, len(data))
	if n, err := device.ReadAt(actual, 0); err != nil || n != len(actual) || !bytes.Equal(actual, data) {
		t.Fatalf("packed local read=(%d,%v), bytes_match=%v", n, err, bytes.Equal(actual, data))
	}
	verifyStats, err := device.VerifyLocalExtents(context.Background())
	if err != nil || verifyStats.LocalExtents != 2 || verifyStats.LocalBytesVerified != uint64(len(data)) {
		t.Fatalf("verified local extents=%+v, err=%v", verifyStats, err)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	readStats := device.SnapshotStats()
	if readStats.LocalCompressionFrames != 2 || readStats.LocalCompressedBytesRead != stats.CompressedBytes || readStats.ExtentBytesVerified != uint64(len(data)) {
		t.Fatalf("compressed local read stats=%+v", readStats)
	}
	if _, err := PackLocalExtents(context.Background(), inputPath, outputPath, packPath, 1); err == nil {
		t.Fatal("pack operation overwrote existing private outputs")
	}
}

func TestReusePackedLocalExtentsHardlinksVerifiedFrames(t *testing.T) {
	base := t.TempDir()
	inputDir := filepath.Join(base, "input")
	reusableDir := filepath.Join(base, "reusable")
	for _, dir := range []string{inputDir, reusableDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	data := bytes.Repeat([]byte{0x4d, 0x41, 0x43, 0x45}, 4096)
	if len(data)%4096 != 0 {
		t.Fatal("fixture does not align to map block size")
	}
	if err := os.WriteFile(filepath.Join(inputDir, "disk.img"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(reusableDir, "disk.img"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	makeManifest := func(dir string) string {
		manifest := Manifest{
			SchemaVersion: 1, SizeBytes: uint64(len(data)), BlockBytes: 4096,
			LocalRoots: []LocalRoot{{ID: "restore-source", Path: dir}},
			Extents: []Extent{
				{LogicalOffset: 0, Length: 4096, LocalPath: "disk.img", LocalRootID: "restore-source", SHA256: digest(data[:4096])},
				{LogicalOffset: 4096, Length: uint64(len(data) - 4096), LocalPath: "disk.img", LocalRootID: "restore-source", LocalOffset: 4096, SHA256: digest(data[4096:])},
			},
		}
		encoded, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "input.map.json")
		if err := os.WriteFile(path, encoded, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	inputPath := makeManifest(inputDir)
	reusableInputPath := makeManifest(reusableDir)
	reusableMapPath := filepath.Join(reusableDir, "packed.map.json")
	reusablePackPath := filepath.Join(reusableDir, "disk.local.zst")
	if _, err := PackLocalExtents(context.Background(), reusableInputPath, reusableMapPath, reusablePackPath, 6); err != nil {
		t.Fatal(err)
	}
	inputBytes, err := os.ReadFile(inputPath)
	if err != nil {
		t.Fatal(err)
	}
	var mismatch Manifest
	if err := json.Unmarshal(inputBytes, &mismatch); err != nil {
		t.Fatal(err)
	}
	mismatch.Extents[0].SHA256 = strings.Repeat("0", sha256.Size*2)
	mismatchBytes, err := json.Marshal(mismatch)
	if err != nil {
		t.Fatal(err)
	}
	mismatchPath := filepath.Join(inputDir, "mismatch.map.json")
	if err := os.WriteFile(mismatchPath, mismatchBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReusePackedLocalExtents(context.Background(), mismatchPath, reusableMapPath,
		filepath.Join(inputDir, "mismatch.packed.json"), filepath.Join(inputDir, "mismatch.zst")); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("mismatched extent reuse error=%v, want source-data integrity rejection", err)
	}
	if _, err := os.Lstat(filepath.Join(inputDir, "mismatch.zst")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mismatch rejection retained a packed link: %v", err)
	}
	outputMapPath := filepath.Join(inputDir, "range-map.packed.json")
	outputPackPath := filepath.Join(inputDir, "disk.local.zst")
	stats, err := ReusePackedLocalExtents(context.Background(), inputPath, reusableMapPath, outputMapPath, outputPackPath)
	if err != nil {
		t.Fatal(err)
	}
	if stats.InputExtents != 2 || stats.PackedExtents != 2 || stats.InputBytes != uint64(len(data)) ||
		stats.CompressedBytes == 0 || stats.BytesSaved != stats.InputBytes-stats.CompressedBytes || !stats.PackReused {
		t.Fatalf("reused pack stats=%+v", stats)
	}
	sourceInfo, err := os.Stat(reusablePackPath)
	if err != nil {
		t.Fatal(err)
	}
	linkedInfo, err := os.Stat(outputPackPath)
	if err != nil || !os.SameFile(sourceInfo, linkedInfo) {
		t.Fatalf("output pack is not a shared hard link: source=%v output=%v err=%v", sourceInfo, linkedInfo, err)
	}
	device, err := LoadManifest(outputMapPath, Options{CacheBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	actual := make([]byte, len(data))
	if n, readErr := device.ReadAt(actual, 0); readErr != nil || n != len(actual) || !bytes.Equal(actual, data) {
		t.Fatalf("reused packed read=(%d,%v), bytes_match=%v", n, readErr, bytes.Equal(actual, data))
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ReusePackedLocalExtents(context.Background(), inputPath, reusableMapPath, outputMapPath, outputPackPath); err == nil {
		t.Fatal("reuse operation overwrote existing map and pack")
	}
}

func TestUnmappedRangeReturnsErrorWithoutSynthesizingZeroes(t *testing.T) {
	manifest := Manifest{
		SchemaVersion: manifestVersion,
		SizeBytes:     12 << 10,
		BlockBytes:    4096,
		AllowedHosts:  []string{"example.com"},
		Extents: []Extent{
			{LogicalOffset: 0, Length: 4096, Zero: true},
			{LogicalOffset: 8192, Length: 4096, Zero: true},
		},
	}
	device, err := New(manifest, Options{CacheBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	buffer := bytesOf(512, 0xa5)
	if n, err := device.ReadAt(buffer, 4096); n != 0 || !errors.Is(err, ErrUnmapped) {
		t.Fatalf("unmapped read=(%d,%v), want ErrUnmapped", n, err)
	}
	for i, value := range buffer {
		if value != 0xa5 {
			t.Fatalf("unmapped read modified byte %d to %#x", i, value)
		}
	}
}

func TestUnmappedRangeDiagnosticRecordsExactGuestLBA(t *testing.T) {
	localDir := t.TempDir()
	if err := os.Chmod(localDir, 0o700); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(localDir, "unmapped.jsonl")
	device, err := New(Manifest{
		SchemaVersion: manifestVersion, SizeBytes: 8192, BlockBytes: 4096,
		Extents: []Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}, Options{CacheBytes: 4096, UnmappedLogPath: logPath})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := device.ReadAt(make([]byte, 512), 4096); n != 0 || !errors.Is(err, ErrUnmapped) {
		t.Fatalf("unmapped read=(%d,%v)", n, err)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"offset_bytes":4096`) || !strings.Contains(string(data), `"length_bytes":512`) {
		t.Fatalf("unmapped diagnostic lacks requested guest LBA and length: %s", data)
	}
}

func TestRejectsInvalidRangeMetadataAndIntegrityMismatch(t *testing.T) {
	data := patternedBytes(4096, 1)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("ETag", `"fixture-v1"`)
		writer.Header().Set("Content-Range", "bytes 0-4095/4096")
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(data)
	}))
	defer server.Close()
	manifest := fixtureManifest(server.URL, 4096, []Extent{
		{LogicalOffset: 0, Length: 4096, SourceID: "ipsw", SHA256: strings.Repeat("0", 64)},
	})
	device, err := New(manifest, Options{CacheBytes: 4096, RequestTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 512)
	for attempt := 0; attempt < 2; attempt++ {
		if n, err := device.ReadAt(buffer, 0); n != 0 || err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
			t.Fatalf("integrity-mismatched read=(%d,%v)", n, err)
		}
	}
	if stats := device.SnapshotStats(); stats.CacheBytes != 0 || stats.CacheMisses != 2 {
		t.Fatalf("digest mismatch entered cache: %+v", stats)
	}
	invalid := fixtureManifest(server.URL, 4096, []Extent{
		{LogicalOffset: 0, Length: 4096, SourceID: "ipsw", SHA256: digest(data)},
		{LogicalOffset: 0, Length: 4096, Zero: true},
	})
	if _, err := New(invalid, Options{CacheBytes: 4096}); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("overlapping extents error=%v", err)
	}
}

func TestConcurrentReadsShareOneRangeFetchAndLRUEvicts(t *testing.T) {
	data := patternedBytes(8192, 99)
	for index := 4096; index < len(data); index++ {
		data[index] ^= 0xff
	}
	var reads atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		reads.Add(1)
		select {
		case <-started:
		default:
			close(started)
		}
		<-release
		var start, end int
		if _, err := fmt.Sscanf(request.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil || start < 0 || end < start || end >= len(data) {
			http.Error(writer, "bad range", http.StatusBadRequest)
			return
		}
		writer.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
		writer.Header().Set("ETag", `"fixture-v1"`)
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(data[start : end+1])
	}))
	defer server.Close()
	manifest := fixtureManifest(server.URL, uint64(len(data)), []Extent{
		{LogicalOffset: 0, Length: 4096, SourceID: "ipsw", SHA256: digest(data[:4096])},
		{LogicalOffset: 4096, Length: 4096, SourceID: "ipsw", SourceOffset: 4096, SHA256: digest(data[4096:])},
	})
	device, err := New(manifest, Options{CacheBytes: 4096, RequestTimeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	const readers = 8
	var wait sync.WaitGroup
	errorsByReader := make(chan error, readers)
	for range readers {
		wait.Add(1)
		go func() {
			defer wait.Done()
			buffer := make([]byte, 512)
			_, err := device.ReadAt(buffer, 0)
			errorsByReader <- err
		}()
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("range request did not start")
	}
	deadline := time.Now().Add(time.Second)
	for device.SnapshotStats().ReadRequests < readers && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	close(release)
	wait.Wait()
	close(errorsByReader)
	for err := range errorsByReader {
		if err != nil {
			t.Fatalf("concurrent read: %v", err)
		}
	}
	if reads.Load() != 1 {
		t.Fatalf("concurrent HTTP requests=%d, want one", reads.Load())
	}
	buffer := make([]byte, 512)
	if _, err := device.ReadAt(buffer, 4096); err != nil {
		t.Fatal(err)
	}
	if _, err := device.ReadAt(buffer, 0); err != nil {
		t.Fatal(err)
	}
	if reads.Load() != 3 || device.SnapshotStats().CacheBytes != 4096 {
		t.Fatalf("LRU misses=%d cache bytes=%d", reads.Load(), device.SnapshotStats().CacheBytes)
	}
}

func TestLocalExtentVerifiesPrivateFileBeforeCaching(t *testing.T) {
	localDir := t.TempDir()
	if err := os.Chmod(localDir, 0o700); err != nil {
		t.Fatal(err)
	}
	localPath := filepath.Join(localDir, "generated", "metadata.bin")
	if err := os.MkdirAll(filepath.Dir(localPath), 0o700); err != nil {
		t.Fatal(err)
	}
	data := patternedBytes(4096, 4)
	if err := os.WriteFile(localPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := Manifest{
		SchemaVersion: manifestVersion,
		SizeBytes:     4096,
		BlockBytes:    4096,
		AllowedHosts:  []string{"127.0.0.1"},
		Extents: []Extent{{
			LogicalOffset: 0,
			Length:        4096,
			LocalPath:     "generated/metadata.bin",
			SHA256:        digest(data),
		}},
	}
	device, err := New(manifest, Options{LocalDir: localDir, CacheBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	read := make([]byte, 512)
	if n, err := device.ReadAt(read, 1024); err != nil || n != len(read) || string(read) != string(data[1024:1536]) {
		t.Fatalf("local extent read=(%d,%v)", n, err)
	}
	if _, err := New(manifest, Options{LocalDir: t.TempDir(), CacheBytes: 4096}); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("local path escape error=%v", err)
	}
}

func TestLocalExtentsCanUseMultiplePrivateRoots(t *testing.T) {
	baseDir := t.TempDir()
	deltaDir := t.TempDir()
	for _, dir := range []string{baseDir, deltaDir} {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	baseBytes := patternedBytes(4096, 21)
	deltaBytes := patternedBytes(4096, 22)
	if err := os.WriteFile(filepath.Join(baseDir, "base.data"), baseBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deltaDir, "delta.data"), deltaBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := Manifest{
		SchemaVersion: manifestVersion,
		SizeBytes:     8192,
		BlockBytes:    4096,
		AllowedHosts:  []string{"127.0.0.1"},
		LocalRoots:    []LocalRoot{{ID: "base-map", Path: baseDir}},
		Extents: []Extent{
			{LogicalOffset: 0, Length: 4096, LocalRootID: "base-map", LocalPath: "base.data", SHA256: digest(baseBytes)},
			{LogicalOffset: 4096, Length: 4096, LocalPath: "delta.data", SHA256: digest(deltaBytes)},
		},
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(deltaDir, "merged.map.json")
	if err := os.WriteFile(manifestPath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectManifest(manifestPath, Options{CacheBytes: 4096}); err != nil {
		t.Fatalf("inspect multi-root map: %v", err)
	}
	device, err := New(manifest, Options{LocalDir: deltaDir, CacheBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	read := make([]byte, 8192)
	if n, err := device.ReadAt(read, 0); err != nil || n != len(read) {
		t.Fatalf("multi-root extent read=(%d,%v)", n, err)
	}
	if string(read[:4096]) != string(baseBytes) || string(read[4096:]) != string(deltaBytes) {
		t.Fatal("multi-root map returned bytes from the wrong local directories")
	}
}

func TestRejectsSymlinkedLocalExtentParent(t *testing.T) {
	localDir := t.TempDir()
	if err := os.Chmod(localDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Chmod(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	data := patternedBytes(4096, 7)
	if err := os.WriteFile(filepath.Join(outside, "metadata.bin"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(localDir, "escape")); err != nil {
		t.Fatal(err)
	}
	manifest := Manifest{
		SchemaVersion: manifestVersion,
		SizeBytes:     4096,
		BlockBytes:    4096,
		AllowedHosts:  []string{"127.0.0.1"},
		Extents: []Extent{{
			LogicalOffset: 0,
			Length:        4096,
			LocalPath:     "escape/metadata.bin",
			SHA256:        digest(data),
		}},
	}
	if _, err := New(manifest, Options{LocalDir: localDir, CacheBytes: 4096}); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("symlinked local extent parent error=%v", err)
	}
}

func TestRetriesTransientHTTPRangeFailure(t *testing.T) {
	data := patternedBytes(4096, 33)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if requests.Add(1) == 1 {
			http.Error(writer, "temporary origin error", http.StatusServiceUnavailable)
			return
		}
		writer.Header().Set("ETag", `"fixture-v1"`)
		writer.Header().Set("Content-Range", "bytes 0-4095/4096")
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(data)
	}))
	defer server.Close()
	manifest := fixtureManifest(server.URL, uint64(len(data)), []Extent{
		{LogicalOffset: 0, Length: 4096, SourceID: "ipsw", SHA256: digest(data)},
	})
	device, err := New(manifest, Options{CacheBytes: 4096, RequestTimeout: time.Second, Retries: 1})
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 512)
	if n, err := device.ReadAt(buffer, 0); err != nil || n != len(buffer) || string(buffer) != string(data[:len(buffer)]) {
		t.Fatalf("retried range read=(%d,%v)", n, err)
	}
	if requests.Load() != 2 {
		t.Fatalf("HTTP range attempts=%d, want one retry after 503", requests.Load())
	}
}

func TestRetriesHTTPRangeAfterAttemptDeadline(t *testing.T) {
	data := patternedBytes(4096, 72)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if requests.Add(1) == 1 {
			<-request.Context().Done()
			return
		}
		writer.Header().Set("ETag", `"fixture-v1"`)
		writer.Header().Set("Content-Range", "bytes 0-4095/4096")
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(data)
	}))
	defer server.Close()
	manifest := fixtureManifest(server.URL, uint64(len(data)), []Extent{
		{LogicalOffset: 0, Length: 4096, SourceID: "ipsw", SHA256: digest(data)},
	})
	device, err := New(manifest, Options{
		CacheBytes: 4096, RequestTimeout: time.Second, RangeAttemptTimeout: 50 * time.Millisecond, Retries: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 512)
	if n, err := device.ReadAt(buffer, 0); err != nil || n != len(buffer) || !bytes.Equal(buffer, data[:len(buffer)]) {
		t.Fatalf("retried timed-out range read=(%d,%v)", n, err)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("HTTP range attempts=%d, want one timeout and one successful retry", got)
	}
}

func TestReadAtContextHonorsCancelAndEOF(t *testing.T) {
	manifest := Manifest{
		SchemaVersion: manifestVersion,
		SizeBytes:     4096,
		BlockBytes:    4096,
		AllowedHosts:  []string{"example.com"},
		Extents:       []Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}
	device, err := New(manifest, Options{CacheBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	buffer := make([]byte, 512)
	if n, err := device.ReadAtContext(ctx, buffer, 0); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled read=(%d,%v), want cancellation", n, err)
	}
	if n, err := device.ReadAt(buffer, 4096); n != 0 || !errors.Is(err, ErrOutOfBounds) {
		t.Fatalf("out-of-range read=(%d,%v)", n, err)
	}
	if _, err := device.ReadAt(make([]byte, 1024), 3584); !errors.Is(err, io.EOF) {
		t.Fatalf("partial final read error=%v, want EOF", err)
	}
}

func TestRejectsUnboundedExtentAndConcurrencyConfigurations(t *testing.T) {
	manifest := Manifest{
		SchemaVersion: manifestVersion,
		SizeBytes:     128 << 20,
		BlockBytes:    4096,
		AllowedHosts:  []string{"example.com"},
		Sources:       []Source{{ID: "ipsw", URL: "https://example.com/image.ipsw", SizeBytes: 128 << 20}},
		Extents:       []Extent{{LogicalOffset: 0, Length: 128 << 20, SourceID: "ipsw", SHA256: strings.Repeat("a", 64)}},
	}
	if _, err := New(manifest, Options{CacheBytes: 128 << 20}); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("oversized authenticated extent error=%v", err)
	}
	manifest.SizeBytes = 4096
	manifest.Extents = []Extent{{LogicalOffset: 0, Length: 4096, Zero: true}}
	manifest.Sources = nil
	if _, err := New(manifest, Options{CacheBytes: 4096, MaxConcurrentReads: maxConcurrentReads + 1}); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("excessive read concurrency error=%v", err)
	}
	if _, err := New(manifest, Options{CacheBytes: 4096, MaxConcurrentFetches: maxConcurrentFetches + 1}); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("excessive fetch concurrency error=%v", err)
	}
	manifest.SizeBytes = 4097
	if _, err := New(manifest, Options{CacheBytes: 4096}); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("unaligned disk capacity error=%v", err)
	}
}

func fixtureManifest(sourceURL string, sourceSize uint64, extents []Extent) Manifest {
	parsedHost := strings.TrimPrefix(sourceURL, "http://")
	return Manifest{
		SchemaVersion: manifestVersion,
		SizeBytes:     8192,
		BlockBytes:    4096,
		AllowedHosts:  []string{strings.ToLower(parsedHost)},
		Sources:       []Source{{ID: "ipsw", URL: sourceURL, SizeBytes: sourceSize, ETag: `"fixture-v1"`}},
		Extents:       extents,
	}
}

func digest(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func patternedBytes(size int, seed byte) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = seed + byte(i*31)
	}
	return data
}

func bytesOf(size int, value byte) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = value
	}
	return data
}
