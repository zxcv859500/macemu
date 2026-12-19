package rangebacked

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/indexeddeflate"
)

func TestDeviceReadsUDIFPartitionThroughIndexedDeflateHTTPSource(t *testing.T) {
	want := patternedBytes(4096, 91)
	dmg := deflatedUDIFFixture(t, want)
	var compressed bytes.Buffer
	compressor, err := flate.NewWriter(&compressed, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compressor.Write(dmg); err != nil {
		t.Fatal(err)
	}
	if err := compressor.Close(); err != nil {
		t.Fatal(err)
	}
	index, err := indexeddeflate.BuildIndex(bytes.NewReader(compressed.Bytes()), uint64(compressed.Len()), uint64(len(dmg)), 128<<10)
	if err != nil {
		t.Fatal(err)
	}
	indexDir := t.TempDir()
	if err := os.Chmod(indexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(indexDir, "cryptex.dmg.index")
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
	sourceBytes := bytes.Repeat([]byte{0x5a}, sourceSize)
	copy(sourceBytes[dataOffset:], compressed.Bytes())
	ranges := make([][2]uint64, 0, 8)
	var rangesMu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("If-Match") != `"fixture-v1"` {
			http.Error(writer, "missing conditional source pin", http.StatusPreconditionFailed)
			return
		}
		var start, end uint64
		if _, err := fmt.Sscanf(request.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil || start > end || end >= uint64(len(sourceBytes)) {
			http.Error(writer, "invalid range", http.StatusBadRequest)
			return
		}
		rangesMu.Lock()
		ranges = append(ranges, [2]uint64{start, end})
		rangesMu.Unlock()
		writer.Header().Set("ETag", `"fixture-v1"`)
		writer.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(sourceBytes)))
		writer.Header().Set("Content-Length", strconv.FormatUint(end-start+1, 10))
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(sourceBytes[start : end+1])
	}))
	defer server.Close()

	manifest := Manifest{
		SchemaVersion: manifestVersion,
		SizeBytes:     4096,
		BlockBytes:    4096,
		AllowedHosts:  []string{strings.ToLower(strings.TrimPrefix(server.URL, "http://"))},
		Sources: []Source{{
			ID: "ipsw", URL: server.URL, SizeBytes: uint64(len(sourceBytes)), ETag: `"fixture-v1"`,
			Deflate: &DeflateMember{
				Name: "cryptex.dmg", DataOffset: dataOffset, CompressedSize: uint64(compressed.Len()),
				UncompressedSize: uint64(len(dmg)), CRC32: crc32.ChecksumIEEE(dmg),
				IndexPath: filepath.Base(indexPath), IndexSHA256: digest(indexBytes),
				RangePageBytes: 4096, RangeCacheBytes: 16 << 10, DecodedCacheBytes: 1 << 20,
			},
			UDIF: &UDIFView{Partition: "Apple_APFS", SizeBytes: uint64(len(want)), CacheBytes: 1 << 20},
		}},
		Extents: []Extent{{LogicalOffset: 0, Length: 4096, SourceID: "ipsw", SourceOffset: 0, SHA256: digest(want)}},
	}
	device, err := New(manifest, Options{CacheBytes: 4096, RequestTimeout: time.Second, LocalDir: indexDir})
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	got := make([]byte, 4096)
	if n, err := device.ReadAt(got, 0); err != nil || n != len(got) {
		t.Fatalf("composed Deflate/UDIF source read=(%d,%v)", n, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("composed source returned bytes from the wrong UDIF partition")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := device.transformed["ipsw"].ReadAtContext(ctx, make([]byte, 1), 0); err == nil {
		t.Fatal("composed reader ignored cancellation")
	}
	rangesMu.Lock()
	observed := append([][2]uint64(nil), ranges...)
	rangesMu.Unlock()
	var fetched uint64
	for _, sourceRange := range observed {
		if sourceRange[0] < dataOffset || sourceRange[0] >= dataOffset+uint64(compressed.Len()) {
			t.Fatalf("read unrelated archive range %d-%d", sourceRange[0], sourceRange[1])
		}
		fetched += sourceRange[1] - sourceRange[0] + 1
	}
	if fetched == 0 || fetched >= uint64(len(sourceBytes))/4 {
		t.Fatalf("composed random read fetched %d bytes from %d-byte source", fetched, len(sourceBytes))
	}
	stats := device.SnapshotStats()
	if stats.DeflateDecodedRegions == 0 || stats.UDIFDecodedChunks == 0 || stats.SourcePageCacheMisses == 0 {
		t.Fatalf("composed transform statistics were not recorded: %+v", stats)
	}
}

func TestDeviceReadsUDIFPartitionFromStoredPinnedMember(t *testing.T) {
	want := patternedBytes(4096, 73)
	dmg := deflatedUDIFFixture(t, want)
	const (
		dataOffset = uint64(1 << 20)
		sourceSize = 2 << 20
	)
	if uint64(len(dmg)) > sourceSize-dataOffset {
		t.Fatalf("stored member fixture %d bytes exceeds source tail", len(dmg))
	}
	sourceBytes := bytes.Repeat([]byte{0x3c}, sourceSize)
	copy(sourceBytes[dataOffset:], dmg)
	ranges := make([][2]uint64, 0, 8)
	var rangesMu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("If-Match") != `"fixture-v1"` {
			http.Error(writer, "missing conditional source pin", http.StatusPreconditionFailed)
			return
		}
		var start, end uint64
		if _, err := fmt.Sscanf(request.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil || start > end || end >= uint64(len(sourceBytes)) {
			http.Error(writer, "invalid range", http.StatusBadRequest)
			return
		}
		rangesMu.Lock()
		ranges = append(ranges, [2]uint64{start, end})
		rangesMu.Unlock()
		writer.Header().Set("ETag", `"fixture-v1"`)
		writer.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(sourceBytes)))
		writer.Header().Set("Content-Length", strconv.FormatUint(end-start+1, 10))
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(sourceBytes[start : end+1])
	}))
	defer server.Close()
	manifest := Manifest{
		SchemaVersion: manifestVersion,
		SizeBytes:     4096,
		BlockBytes:    4096,
		AllowedHosts:  []string{strings.ToLower(strings.TrimPrefix(server.URL, "http://"))},
		Sources: []Source{{
			ID: "ipsw", URL: server.URL, SizeBytes: sourceSize, ETag: `"fixture-v1"`,
			Stored: &StoredMember{Name: "System.dmg", DataOffset: dataOffset, SizeBytes: uint64(len(dmg)), CRC32: crc32.ChecksumIEEE(dmg), RangePageBytes: 4096, RangeCacheBytes: 16 << 10},
			UDIF:   &UDIFView{Partition: "Apple_APFS", SizeBytes: uint64(len(want)), CacheBytes: 1 << 20},
		}},
		Extents: []Extent{{LogicalOffset: 0, Length: 4096, SourceID: "ipsw", SourceOffset: 0, SHA256: digest(want)}},
	}
	device, err := New(manifest, Options{CacheBytes: 4096, RequestTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	got := make([]byte, 4096)
	if n, err := device.ReadAt(got, 0); err != nil || n != len(got) {
		t.Fatalf("stored UDIF source read=(%d,%v)", n, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("stored UDIF source returned incorrect partition bytes")
	}
	stats := device.SnapshotStats()
	if stats.UDIFDecodedChunks == 0 || stats.SourcePageCacheMisses == 0 {
		t.Fatalf("stored UDIF transform statistics were not recorded: %+v", stats)
	}
	rangesMu.Lock()
	observed := append([][2]uint64(nil), ranges...)
	rangesMu.Unlock()
	if len(observed) == 0 {
		t.Fatal("stored UDIF read made no source range request")
	}
	for _, sourceRange := range observed {
		if sourceRange[0] < dataOffset || sourceRange[0] >= dataOffset+uint64(len(dmg)) {
			t.Fatalf("stored UDIF read fetched unrelated archive range %d-%d", sourceRange[0], sourceRange[1])
		}
	}
	wrongView := manifest
	wrongView.Sources = append([]Source(nil), manifest.Sources...)
	badUDIF := *wrongView.Sources[0].UDIF
	badUDIF.SizeBytes += 512
	wrongView.Sources[0].UDIF = &badUDIF
	if _, err := New(wrongView, Options{CacheBytes: 4096, RequestTimeout: time.Second}); err == nil {
		t.Fatal("source map accepted a UDIF view length that disagrees with its image")
	}
}

func deflatedUDIFFixture(t *testing.T, partition []byte) []byte {
	t.Helper()
	if len(partition)%512 != 0 {
		t.Fatal("UDIF fixture partition must be sector aligned")
	}
	var compressed bytes.Buffer
	encoder := zlib.NewWriter(&compressed)
	if _, err := encoder.Write(partition); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	sectors := uint64(len(partition) / 512)
	table := make([]byte, 204+40)
	copy(table[:4], "mish")
	binary.BigEndian.PutUint64(table[16:24], sectors)
	binary.BigEndian.PutUint32(table[200:204], 1)
	binary.BigEndian.PutUint32(table[204:208], 0x80000005)
	binary.BigEndian.PutUint64(table[220:228], sectors)
	binary.BigEndian.PutUint64(table[236:244], uint64(compressed.Len()))
	plist := fmt.Sprintf("<plist><dict><key>resource-fork</key><dict><key>blkx</key><array><dict><key>Name</key><string>Apple_APFS : 1</string><key>Data</key><data>%s</data></dict></array></dict></dict></plist>", base64.StdEncoding.EncodeToString(table))
	image := append([]byte(nil), compressed.Bytes()...)
	xmlOffset := uint64(len(image))
	image = append(image, []byte(plist)...)
	koly := make([]byte, 512)
	copy(koly[:4], "koly")
	binary.BigEndian.PutUint64(koly[216:224], xmlOffset)
	binary.BigEndian.PutUint64(koly[224:232], uint64(len(plist)))
	return append(image, koly...)
}
