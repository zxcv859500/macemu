package rangebacked

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/indexeddeflate"
)

func TestHTTPSourceReaderAtUsesAlignedPinnedPagesAndCache(t *testing.T) {
	const sourceSize = 12 << 10
	source := patternedBytes(sourceSize, 41)
	requests := atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		if request.Method != http.MethodGet || request.Header.Get("If-Match") != `"fixture-v1"` {
			http.Error(writer, "unexpected source request", http.StatusBadRequest)
			return
		}
		var start, end uint64
		if _, err := fmt.Sscanf(request.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil || start > end || end >= sourceSize {
			http.Error(writer, "invalid range", http.StatusBadRequest)
			return
		}
		writer.Header().Set("ETag", `"fixture-v1"`)
		writer.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, sourceSize))
		writer.Header().Set("Content-Length", strconv.FormatUint(end-start+1, 10))
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(source[start : end+1])
	}))
	defer server.Close()

	manifest := fixtureManifest(server.URL, sourceSize, []Extent{
		{LogicalOffset: 0, Length: 4096, SourceID: "ipsw", SourceOffset: 0, SHA256: digest(source[:4096])},
		{LogicalOffset: 4096, Length: 4096, Zero: true},
	})
	device, err := New(manifest, Options{CacheBytes: 4096, RequestTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	reader, err := device.OpenHTTPSourceReaderAt("ipsw", 4096, 8192)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 300)
	if n, err := reader.ReadAt(got, 4000); err != nil || n != len(got) {
		t.Fatalf("cross-page read=(%d,%v)", n, err)
	}
	if string(got) != string(source[4000:4300]) {
		t.Fatal("source reader returned bytes from the wrong HTTP ranges")
	}
	if n, err := reader.ReadAt(got, 4000); err != nil || n != len(got) {
		t.Fatalf("cached cross-page read=(%d,%v)", n, err)
	}
	if requests.Load() != 2 {
		t.Fatalf("HTTP page requests=%d, want two cached aligned ranges", requests.Load())
	}
	if n, err := reader.ReadAt(make([]byte, 8), sourceSize-5); n != 5 || err != io.EOF {
		t.Fatalf("short EOF read=(%d,%v), want (5,EOF)", n, err)
	}
	if stats := device.SnapshotStats(); stats.RangeRequests != 3 || stats.RangeBytes != 3*4096 {
		t.Fatalf("source range stats=%+v", stats)
	}
	if stats := reader.SnapshotStats(); stats.CacheHits != 2 || stats.CacheMisses != 3 || stats.CacheBytes != 8192 {
		t.Fatalf("compressed source page-cache stats=%+v", stats)
	}
}

func TestHTTPSourceReaderAtReusesPersistentPagesAcrossDevices(t *testing.T) {
	const sourceSize = 8192
	source := patternedBytes(sourceSize, 73)
	requests := atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		if request.Header.Get("If-Match") != `"fixture-v1"` {
			http.Error(writer, "missing pinned ETag", http.StatusPreconditionFailed)
			return
		}
		var start, end uint64
		if _, err := fmt.Sscanf(request.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil || start > end || end >= sourceSize {
			http.Error(writer, "invalid range", http.StatusBadRequest)
			return
		}
		writer.Header().Set("ETag", `"fixture-v1"`)
		writer.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, sourceSize))
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(source[start : end+1])
	}))
	defer server.Close()

	cacheDir := filepath.Join(t.TempDir(), "source-pages")
	manifest := fixtureManifest(server.URL, sourceSize, []Extent{{
		LogicalOffset: 0, Length: 4096, SourceID: "ipsw", SourceOffset: 0, SHA256: digest(source[:4096]),
	}})
	openReader := func() (*Device, *HTTPSourceReaderAt) {
		device, err := New(manifest, Options{
			CacheBytes: 4096, RequestTimeout: time.Second,
			SourcePageCacheDir: cacheDir, SourcePageCacheBytes: 8192,
		})
		if err != nil {
			t.Fatal(err)
		}
		reader, err := device.OpenHTTPSourceReaderAt("ipsw", 4096, 4096)
		if err != nil {
			t.Fatal(err)
		}
		return device, reader
	}
	read := func(reader *HTTPSourceReaderAt) {
		t.Helper()
		got := make([]byte, 64)
		if n, err := reader.ReadAt(got, 128); err != nil || n != len(got) {
			t.Fatalf("persistent page read=(%d,%v)", n, err)
		}
		if !bytes.Equal(got, source[128:192]) {
			t.Fatal("persistent page returned different source bytes")
		}
	}

	first, firstReader := openReader()
	read(firstReader)
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, secondReader := openReader()
	read(secondReader)
	defer second.Close()
	if first.sourcePageCache != second.sourcePageCache {
		t.Fatal("devices did not share the bounded page-cache instance")
	}
	if requests.Load() != 1 {
		t.Fatalf("HTTP requests=%d, want one request across two devices", requests.Load())
	}
	stats := second.SnapshotStats()
	if stats.PersistentPageCacheHits != 1 || stats.PersistentPageCacheMisses != 0 || stats.PersistentPageCacheBytes != sourcePageCacheHeaderBytes+4096 {
		t.Fatalf("persistent page-cache stats=%+v", stats)
	}
}

func TestHTTPSourceReaderAtRejectsCorruptPersistentPageAndRefetches(t *testing.T) {
	const sourceSize = 8192
	source := patternedBytes(sourceSize, 91)
	requests := atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		var start, end uint64
		if _, err := fmt.Sscanf(request.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil || start > end || end >= sourceSize {
			http.Error(writer, "invalid range", http.StatusBadRequest)
			return
		}
		writer.Header().Set("ETag", `"fixture-v1"`)
		writer.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, sourceSize))
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(source[start : end+1])
	}))
	defer server.Close()
	cacheDir := filepath.Join(t.TempDir(), "source-pages")
	manifest := fixtureManifest(server.URL, sourceSize, []Extent{{
		LogicalOffset: 0, Length: 4096, SourceID: "ipsw", SourceOffset: 0, SHA256: digest(source[:4096]),
	}})
	openReader := func() (*Device, *HTTPSourceReaderAt) {
		device, err := New(manifest, Options{
			CacheBytes: 4096, RequestTimeout: time.Second,
			SourcePageCacheDir: cacheDir, SourcePageCacheBytes: 8192,
		})
		if err != nil {
			t.Fatal(err)
		}
		reader, err := device.OpenHTTPSourceReaderAt("ipsw", 4096, 4096)
		if err != nil {
			t.Fatal(err)
		}
		return device, reader
	}
	first, firstReader := openReader()
	if _, err := firstReader.ReadAt(make([]byte, 8), 0); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(cacheDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("cache files=%v, error=%v", entries, err)
	}
	cacheFile := filepath.Join(cacheDir, entries[0].Name())
	file, err := os.OpenFile(cacheFile, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte("corrupt"), sourcePageCacheHeaderBytes+12); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	second, secondReader := openReader()
	defer second.Close()
	got := make([]byte, 16)
	if n, err := secondReader.ReadAt(got, 0); err != nil || n != len(got) || !bytes.Equal(got, source[:len(got)]) {
		t.Fatalf("refetched page=(%d,%v), bytes match=%t", n, err, bytes.Equal(got, source[:len(got)]))
	}
	if requests.Load() != 2 {
		t.Fatalf("HTTP requests=%d, want refetch after corruption", requests.Load())
	}
	stats := second.SnapshotStats()
	if stats.PersistentPageCacheCorruptions != 1 || stats.PersistentPageCacheWrites != 1 {
		t.Fatalf("corrupt-page recovery stats=%+v", stats)
	}
}

func TestPersistentSourcePageCacheEvictsToConfiguredBound(t *testing.T) {
	cache, err := openPersistentSourcePageCache(filepath.Join(t.TempDir(), "source-pages"), 180)
	if err != nil {
		t.Fatal(err)
	}
	for index := byte('a'); index <= 'c'; index++ {
		key := strings.Repeat(string(index), 64)
		if err := cache.write(key, uint64(index), bytes.Repeat([]byte{index}, 32)); err != nil {
			t.Fatal(err)
		}
	}
	stats := cache.snapshot()
	if stats.Bytes > stats.MaxBytes || stats.Bytes != 2*(sourcePageCacheHeaderBytes+32) || stats.Evictions != 1 {
		t.Fatalf("bounded cache stats=%+v", stats)
	}
	entries, err := os.ReadDir(cache.dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("bounded cache files=%d, error=%v", len(entries), err)
	}
}

func TestReclaimPersistentSourcePageCacheRemovesOldestValidatedEntriesOnly(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(root, "source-pages")
	cache, err := openPersistentSourcePageCache(cacheDir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)}
	data := [][]byte{bytes.Repeat([]byte("a"), 32), bytes.Repeat([]byte("b"), 48), bytes.Repeat([]byte("c"), 64)}
	for index := range keys {
		if err := cache.write(keys[index], uint64(index+1), data[index]); err != nil {
			t.Fatal(err)
		}
	}
	oldest := time.Unix(1_700_000_000, 0)
	for index, key := range keys {
		path := filepath.Join(cacheDir, key+".mcrange")
		stamp := oldest.Add(time.Duration(index) * time.Minute)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}

	// A plausible cache filename is not sufficient: the payload digest must
	// verify before its bytes may be reclaimed.
	invalidKey := strings.Repeat("d", 64)
	if err := cache.write(invalidKey, 4, bytes.Repeat([]byte("d"), 40)); err != nil {
		t.Fatal(err)
	}
	invalidPath := filepath.Join(cacheDir, invalidKey+".mcrange")
	invalid, err := os.OpenFile(invalidPath, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := invalid.WriteAt([]byte("bad"), sourcePageCacheHeaderBytes+3); err != nil {
		_ = invalid.Close()
		t.Fatal(err)
	}
	if err := invalid.Close(); err != nil {
		t.Fatal(err)
	}
	invalidStamp := oldest.Add(-time.Hour)
	if err := os.Chtimes(invalidPath, invalidStamp, invalidStamp); err != nil {
		t.Fatal(err)
	}
	unknownPath := filepath.Join(cacheDir, "keep-me.txt")
	if err := os.WriteFile(unknownPath, []byte("unrelated"), 0o600); err != nil {
		t.Fatal(err)
	}
	siblingDir := filepath.Join(root, "other")
	if err := os.Mkdir(siblingDir, 0o700); err != nil {
		t.Fatal(err)
	}
	siblingPath := filepath.Join(siblingDir, keys[0]+".mcrange")
	if err := os.WriteFile(siblingPath, []byte("unrelated cache-shaped file"), 0o600); err != nil {
		t.Fatal(err)
	}

	// A new supervisor process starts with no in-memory cache registry, so
	// exercise the on-disk scan path used at preflight.
	persistentSourcePageCacheRegistry.Lock()
	delete(persistentSourcePageCacheRegistry.caches, cacheDir)
	persistentSourcePageCacheRegistry.Unlock()

	wantBytes := uint64(sourcePageCacheHeaderBytes + len(data[0]) + sourcePageCacheHeaderBytes + len(data[1]))
	result, err := ReclaimPersistentSourcePageCache(cacheDir, wantBytes)
	if err != nil {
		t.Fatal(err)
	}
	if result.FilesRemoved != 2 || result.BytesRemoved != wantBytes {
		t.Fatalf("reclamation=%+v, want two oldest pages and %d logical bytes", result, wantBytes)
	}
	for _, key := range keys[:2] {
		if _, err := os.Lstat(filepath.Join(cacheDir, key+".mcrange")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("oldest cache page %q still exists: %v", key[:4], err)
		}
	}
	for _, path := range []string{
		filepath.Join(cacheDir, keys[2]+".mcrange"), invalidPath, unknownPath, siblingPath,
	} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("reclamation touched a file outside the validated oldest-page set %q: %v", path, err)
		}
	}
}

func TestReclaimedPersistentPageMissRefetchesPinnedBytes(t *testing.T) {
	const sourceSize = 8192
	source := patternedBytes(sourceSize, 92)
	requests := atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		if request.Header.Get("If-Match") != `"fixture-v1"` {
			http.Error(writer, "missing pinned ETag", http.StatusPreconditionFailed)
			return
		}
		var start, end uint64
		if _, err := fmt.Sscanf(request.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil || start > end || end >= sourceSize {
			http.Error(writer, "invalid range", http.StatusBadRequest)
			return
		}
		writer.Header().Set("ETag", `"fixture-v1"`)
		writer.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, sourceSize))
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(source[start : end+1])
	}))
	defer server.Close()

	cacheRoot := t.TempDir()
	if err := os.Chmod(cacheRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(cacheRoot, "source-pages")
	manifest := fixtureManifest(server.URL, sourceSize, []Extent{{
		LogicalOffset: 0, Length: 4096, SourceID: "ipsw", SourceOffset: 0, SHA256: digest(source[:4096]),
	}})
	openReader := func() (*Device, *HTTPSourceReaderAt) {
		t.Helper()
		device, err := New(manifest, Options{
			CacheBytes: 4096, RequestTimeout: time.Second,
			SourcePageCacheDir: cacheDir, SourcePageCacheBytes: 8192,
		})
		if err != nil {
			t.Fatal(err)
		}
		reader, err := device.OpenHTTPSourceReaderAt("ipsw", 4096, 4096)
		if err != nil {
			_ = device.Close()
			t.Fatal(err)
		}
		return device, reader
	}
	read := func(reader *HTTPSourceReaderAt) {
		t.Helper()
		got := make([]byte, 64)
		if n, err := reader.ReadAt(got, 128); err != nil || n != len(got) || !bytes.Equal(got, source[128:192]) {
			t.Fatalf("range read=(%d,%v), bytes match=%t", n, err, bytes.Equal(got, source[128:192]))
		}
	}
	first, firstReader := openReader()
	read(firstReader)
	if requests.Load() != 1 {
		t.Fatalf("initial HTTP requests=%d, want 1", requests.Load())
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	result, err := ReclaimPersistentSourcePageCache(cacheDir, 1)
	if err != nil {
		t.Fatal(err)
	}
	if result.FilesRemoved != 1 || result.BytesRemoved != sourcePageCacheHeaderBytes+4096 {
		t.Fatalf("reclamation=%+v, want one validated 4 KiB source page", result)
	}
	second, secondReader := openReader()
	defer second.Close()
	read(secondReader)
	if requests.Load() != 2 {
		t.Fatalf("HTTP requests after evicted-page read=%d, want safe pinned-range refetch", requests.Load())
	}
	stats := second.SnapshotStats()
	if stats.PersistentPageCacheMisses != 1 || stats.PersistentPageCacheWrites != 1 ||
		stats.PersistentPageCacheBytes != sourcePageCacheHeaderBytes+4096 {
		t.Fatalf("post-reclamation cache stats=%+v", stats)
	}
}

func TestHTTPSourceReaderAtRejectsMissingStrongETag(t *testing.T) {
	manifest := Manifest{
		SchemaVersion: manifestVersion,
		SizeBytes:     4096,
		BlockBytes:    4096,
		AllowedHosts:  []string{"example.com"},
		Sources:       []Source{{ID: "ipsw", URL: "https://example.com/ipsw", SizeBytes: 8192}},
		Extents:       []Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}
	device, err := New(manifest, Options{CacheBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := device.OpenHTTPSourceReaderAt("ipsw", 4096, 4096); err == nil {
		t.Fatal("source reader accepted a source without a strong ETag")
	}
	if _, err := device.OpenHTTPSourceReaderAt("missing", 4096, 4096); err == nil {
		t.Fatal("source reader accepted an unknown source")
	}
}

func TestHTTPSourceReaderAtPropagatesCancellation(t *testing.T) {
	started := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		close(started)
		<-request.Context().Done()
	}))
	defer server.Close()
	manifest := fixtureManifest(server.URL, 8192, []Extent{
		{LogicalOffset: 0, Length: 4096, Zero: true},
		{LogicalOffset: 4096, Length: 4096, Zero: true},
	})
	device, err := New(manifest, Options{CacheBytes: 4096, RequestTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	reader, err := device.OpenHTTPSourceReaderAt("ipsw", 4096, 4096)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := reader.ReadAtContext(ctx, make([]byte, 1), 0)
		result <- err
	}()
	<-started
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) && !strings.Contains(fmt.Sprint(err), "context canceled") {
		t.Fatalf("cancelled source read error=%v", err)
	}
}

func TestHTTPSourceReaderAtDeduplicatesConcurrentPageReads(t *testing.T) {
	const sourceSize = 4096
	want := patternedBytes(sourceSize, 29)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		var start, end uint64
		if _, err := fmt.Sscanf(request.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil || start != 0 || end != sourceSize-1 {
			http.Error(writer, "unexpected source range", http.StatusBadRequest)
			return
		}
		writer.Header().Set("ETag", `"fixture-v1"`)
		writer.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", sourceSize-1, sourceSize))
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(want)
	}))
	defer server.Close()
	device, err := New(fixtureManifest(server.URL, sourceSize, []Extent{{LogicalOffset: 0, Length: sourceSize, Zero: true}}), Options{CacheBytes: sourceSize})
	if err != nil {
		t.Fatal(err)
	}
	reader, err := device.OpenHTTPSourceReaderAt("ipsw", sourceSize, sourceSize)
	if err != nil {
		t.Fatal(err)
	}
	const concurrentReaders = 16
	start := make(chan struct{})
	errs := make(chan error, concurrentReaders)
	var wait sync.WaitGroup
	for n := 0; n < concurrentReaders; n++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			got := make([]byte, sourceSize)
			if count, err := reader.ReadAt(got, 0); err != nil || count != len(got) {
				errs <- fmt.Errorf("concurrent read=(%d,%v)", count, err)
				return
			}
			if !bytes.Equal(got, want) {
				errs <- errors.New("concurrent source read returned incorrect bytes")
			}
		}()
	}
	close(start)
	wait.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if requests.Load() != 1 {
		t.Fatalf("concurrent source page requests=%d, want one coalesced fetch", requests.Load())
	}
	if stats := reader.SnapshotStats(); stats.CacheMisses != 1 || stats.CacheHits+stats.CoalescedReads != concurrentReaders-1 {
		t.Fatalf("concurrent page-cache stats=%+v", stats)
	}
}

func TestDeviceReadsOnlyIndexedDeflateRangesFromPinnedHTTPSource(t *testing.T) {
	plain := bytes.Repeat([]byte("macemu-range-backed-indexed-deflate/"), 20000)
	var compressed bytes.Buffer
	compressor, err := flate.NewWriter(&compressed, flate.NoCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compressor.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := compressor.Close(); err != nil {
		t.Fatal(err)
	}
	index, err := indexeddeflate.BuildIndex(bytes.NewReader(compressed.Bytes()), uint64(compressed.Len()), uint64(len(plain)), 128<<10)
	if err != nil {
		t.Fatal(err)
	}

	indexDir := t.TempDir()
	if err := os.Chmod(indexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(indexDir, "cryptex.dmg.deflate.index")
	indexFile, err := os.OpenFile(indexPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := index.WriteTo(indexFile); err != nil {
		t.Fatal(err)
	}
	if err := indexFile.Close(); err != nil {
		t.Fatal(err)
	}
	indexBytes, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	const (
		dataOffset = uint64(1 << 20)
		sourceSize = 2 << 20
	)
	if uint64(compressed.Len()) > sourceSize-dataOffset {
		t.Fatalf("compressed fixture %d bytes exceeds source tail", compressed.Len())
	}
	source := bytes.Repeat([]byte{0x5a}, sourceSize)
	copy(source[dataOffset:], compressed.Bytes())
	ranges := make([][2]uint64, 0, 8)
	var rangesMu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("If-Match") != `"fixture-v1"` {
			http.Error(writer, "missing conditional source pin", http.StatusPreconditionFailed)
			return
		}
		var start, end uint64
		if _, err := fmt.Sscanf(request.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil || start > end || end >= uint64(len(source)) {
			http.Error(writer, "invalid range", http.StatusBadRequest)
			return
		}
		rangesMu.Lock()
		ranges = append(ranges, [2]uint64{start, end})
		rangesMu.Unlock()
		writer.Header().Set("ETag", `"fixture-v1"`)
		writer.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(source)))
		writer.Header().Set("Content-Length", strconv.FormatUint(end-start+1, 10))
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(source[start : end+1])
	}))
	defer server.Close()

	wantOffset := uint64(512 << 10)
	want := plain[wantOffset : wantOffset+4096]
	manifest := Manifest{
		SchemaVersion: manifestVersion,
		SizeBytes:     8192,
		BlockBytes:    4096,
		AllowedHosts:  []string{strings.ToLower(strings.TrimPrefix(server.URL, "http://"))},
		Sources: []Source{{
			ID: "ipsw", URL: server.URL, SizeBytes: uint64(len(source)), ETag: `"fixture-v1"`,
			Deflate: &DeflateMember{
				Name: "cryptex.dmg", DataOffset: dataOffset, CompressedSize: uint64(compressed.Len()),
				UncompressedSize: uint64(len(plain)), CRC32: crc32.ChecksumIEEE(plain),
				IndexPath: filepath.Base(indexPath), IndexSHA256: digest(indexBytes),
				RangePageBytes: 4096, RangeCacheBytes: 16 << 10, DecodedCacheBytes: 1 << 20,
			},
		}},
		Extents: []Extent{
			{LogicalOffset: 0, Length: 4096, SourceID: "ipsw", SourceOffset: wantOffset, SHA256: digest(want)},
			{LogicalOffset: 4096, Length: 4096, Zero: true},
		},
	}
	if _, err := json.Marshal(manifest); err != nil {
		t.Fatal(err)
	}
	device, err := New(manifest, Options{CacheBytes: 4096, RequestTimeout: time.Second, LocalDir: indexDir})
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	got := make([]byte, 4096)
	if n, err := device.ReadAt(got, 0); err != nil || n != len(got) {
		t.Fatalf("indexed source read=(%d,%v)", n, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("range-backed device returned incorrect indexed Deflate bytes")
	}
	probe := make([]byte, 32)
	if n, err := device.deflated["ipsw"].ReadAt(probe, int64(wantOffset+1)); err != nil || n != len(probe) ||
		!bytes.Equal(probe, plain[wantOffset+1:wantOffset+1+uint64(len(probe))]) {
		t.Fatalf("cached indexed member read=(%d,%v)", n, err)
	}
	rangesMu.Lock()
	observedRanges := append([][2]uint64(nil), ranges...)
	rangesMu.Unlock()
	if len(observedRanges) == 0 {
		t.Fatal("indexed Deflate read made no source Range requests")
	}
	var fetched uint64
	for _, sourceRange := range observedRanges {
		if sourceRange[0] < dataOffset || sourceRange[0] >= dataOffset+uint64(compressed.Len()) {
			t.Fatalf("read unrelated IPSW range %d-%d", sourceRange[0], sourceRange[1])
		}
		fetched += sourceRange[1] - sourceRange[0] + 1
	}
	if fetched >= uint64(len(source))/4 {
		t.Fatalf("indexed read fetched %d bytes from %d-byte source", fetched, len(source))
	}
	stats := device.SnapshotStats()
	if stats.DeflateCacheMisses == 0 || stats.DeflateCacheHits == 0 || stats.DeflateDecodedRegions == 0 ||
		stats.SourcePageCacheMisses == 0 || stats.DeflateDecodedBytes == 0 {
		t.Fatalf("indexed source cache counters were not exposed: %+v", stats)
	}
	budgetManifest := manifest
	secondSource := manifest.Sources[0]
	secondSource.ID = "ipsw-copy"
	secondMember := *secondSource.Deflate
	secondSource.Deflate = &secondMember
	budgetManifest.Sources = append(append([]Source(nil), manifest.Sources...), secondSource)
	budgetManifest.Extents = []Extent{
		{LogicalOffset: 0, Length: 4096, SourceID: "ipsw", SourceOffset: wantOffset, SHA256: digest(want)},
		{LogicalOffset: 4096, Length: 4096, SourceID: "ipsw-copy", SourceOffset: wantOffset, SHA256: digest(want)},
	}
	const deflateBudget = uint64(1 << 20)
	budgeted, err := New(budgetManifest, Options{
		CacheBytes: 4096, RequestTimeout: time.Second, LocalDir: indexDir, DeflateCacheBudgetBytes: deflateBudget,
	})
	if err != nil {
		t.Fatalf("open two indexed sources under one decoded-cache budget: %v", err)
	}
	defer budgeted.Close()
	if budgeted.deflateCacheBytesPerSource != deflateBudget/2 {
		t.Fatalf("per-source cache limit=%d, want %d", budgeted.deflateCacheBytesPerSource, deflateBudget/2)
	}
	for _, sourceID := range []string{"ipsw", "ipsw-copy"} {
		decoded := make([]byte, len(plain))
		if n, err := budgeted.deflated[sourceID].ReadAt(decoded, 0); err != nil || n != len(decoded) || !bytes.Equal(decoded, plain) {
			t.Fatalf("budgeted %s full-member read=(%d,%v)", sourceID, n, err)
		}
	}
	budgetStats := budgeted.SnapshotStats()
	if budgetStats.DeflateCacheBudgetBytes != deflateBudget || budgetStats.DeflateCacheBytes > deflateBudget {
		t.Fatalf("aggregate decoded-cache occupancy exceeds the configured budget: %+v", budgetStats)
	}
	if _, err := New(budgetManifest, Options{CacheBytes: 4096, LocalDir: indexDir, DeflateCacheBudgetBytes: 1}); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("sub-byte-per-source decoded-cache budget error=%v, want ErrInvalidManifest", err)
	}
	other, err := New(manifest, Options{CacheBytes: 4096, RequestTimeout: time.Second, LocalDir: indexDir, UnmappedLogPath: filepath.Join(indexDir, "unmapped.jsonl")})
	if err != nil {
		t.Fatalf("second source reader did not reopen pinned transform: %v", err)
	}
	defer other.Close()
	badCRCManifest := manifest
	badCRCManifest.Sources = append([]Source(nil), manifest.Sources...)
	badCRC := *badCRCManifest.Sources[0].Deflate
	badCRC.CRC32++
	badCRCManifest.Sources[0].Deflate = &badCRC
	if _, err := New(badCRCManifest, Options{CacheBytes: 4096, RequestTimeout: time.Second, LocalDir: indexDir}); err == nil {
		t.Fatal("source map accepted an indexed CRC that disagrees with the ZIP member metadata")
	}
}
