package rangebacked

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestRestoreManifestExtentBudgetCoversUnmappedGaps(t *testing.T) {
	// A provenance map can contribute 125k source extents and up to one local
	// gap between each pair. Splitting 256 GiB of gaps into 8 MiB extents stays
	// within this bounded converted-manifest allowance.
	maxGapCount := uint64(restoreSourceMapMaxExtents + 1)
	maxGapChunks := (restoreSourceMapMaxDiskBytes+restoreLocalExtentBytes-1)/restoreLocalExtentBytes + maxGapCount
	worstCase := uint64(restoreSourceMapMaxExtents) + maxGapChunks
	if uint64(restoreManifestMaxExtents) < worstCase {
		t.Fatalf("converted extent limit=%d, need at least %d for bounded local gaps", restoreManifestMaxExtents, worstCase)
	}
}

func TestAppendLocalRestoreExtentsPreservesSparseHolesAsZero(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "disk.raw")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	const diskBytes = uint64(64 << 20)
	if err := file.Truncate(int64(diskBytes)); err != nil {
		t.Fatal(err)
	}
	pattern := bytes.Repeat([]byte{0xa7}, int(restoreSourceMapBlockBytes))
	for _, offset := range []int64{16 << 20, 48 << 20} {
		if n, err := file.WriteAt(pattern, offset); err != nil || n != len(pattern) {
			t.Fatalf("seed sparse data at %d=(%d,%v)", offset, n, err)
		}
	}
	ranges, supported, err := sparseDataRanges(file, 0, diskBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !supported {
		t.Skip("filesystem does not report sparse file extents")
	}
	if len(ranges) == 0 {
		t.Fatal("filesystem reported no allocated data for seeded blocks")
	}
	extents, err := appendLocalRestoreExtents(context.Background(), file, "disk.raw", 0, diskBytes)
	if err != nil {
		t.Fatal(err)
	}
	var localBytes, zeroBytes, cursor uint64
	for index, extent := range extents {
		if extent.LogicalOffset != cursor || extent.Length == 0 {
			t.Fatalf("extent %d does not continue the disk map: %+v after %d", index, extent, cursor)
		}
		if extent.Zero {
			if extent.Length > restoreZeroExtentBytes || extent.Length%restoreSourceMapBlockBytes != 0 {
				t.Fatalf("zero extent has invalid size/alignment: %+v", extent)
			}
			zeroBytes += extent.Length
		} else {
			if extent.LocalPath != "disk.raw" || extent.LocalRootID != restoreSourceMapLocalRootID || extent.LocalOffset != extent.LogicalOffset || extent.SHA256 == "" {
				t.Fatalf("local extent is not pinned to raw bytes: %+v", extent)
			}
			actual, err := digestLocalRange(context.Background(), file, extent.LocalOffset, extent.Length, false)
			if err != nil || actual != extent.SHA256 {
				t.Fatalf("local extent digest %q, actual %q, err=%v", extent.SHA256, actual, err)
			}
			localBytes += extent.Length
		}
		cursor += extent.Length
	}
	if cursor != diskBytes || zeroBytes <= diskBytes/2 || localBytes >= diskBytes || localBytes+zeroBytes != diskBytes {
		t.Fatalf("sparse extent accounting: local=%d zero=%d total=%d extents=%d", localBytes, zeroBytes, cursor, len(extents))
	}
}

func TestVerifyLocalZeroRangeChecksAllocatedSparseRuns(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "disk.raw")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	const diskBytes = uint64(32 << 20)
	if err := file.Truncate(int64(diskBytes)); err != nil {
		t.Fatal(err)
	}
	if err := verifyLocalZeroRange(context.Background(), file, 0, diskBytes); err != nil {
		t.Fatalf("all-hole file did not verify as zero: %v", err)
	}
	if n, err := file.WriteAt([]byte{0x5a}, 12<<20); err != nil || n != 1 {
		t.Fatalf("seed nonzero byte=(%d,%v)", n, err)
	}
	if err := verifyLocalZeroRange(context.Background(), file, 0, diskBytes); err == nil {
		t.Fatal("sparse zero verification accepted an allocated nonzero byte")
	}
}

func TestImportSparseDeflateRestoreSourceMapBuildsPrivateIndex(t *testing.T) {
	localDir := t.TempDir()
	if err := os.Chmod(localDir, 0o700); err != nil {
		t.Fatal(err)
	}
	memberBytes := patternedBytes(8192, 91)
	archiveBuffer := &bytes.Buffer{}
	zipWriter := zip.NewWriter(archiveBuffer)
	memberWriter, err := zipWriter.CreateHeader(&zip.FileHeader{Name: "BaseSystem.dmg", Method: zip.Deflate})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := memberWriter.Write(memberBytes); err != nil {
		t.Fatal(err)
	}
	if err := zipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	archiveBytes := append([]byte(nil), archiveBuffer.Bytes()...)
	zipReader, err := zip.NewReader(bytes.NewReader(archiveBytes), int64(len(archiveBytes)))
	if err != nil {
		t.Fatal(err)
	}
	zipMember := zipReader.File[0]
	dataOffset, err := zipMember.DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	var rangeRequests atomic.Uint64
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		rangeRequests.Add(1)
		if request.Method != http.MethodGet || request.Header.Get("If-Match") != `"deflate-map-v1"` {
			http.Error(writer, "unexpected source request", http.StatusBadRequest)
			return
		}
		start, end, ok := parseRangeHeader(request.Header.Get("Range"), uint64(len(archiveBytes)))
		if !ok {
			http.Error(writer, "invalid source range", http.StatusRequestedRangeNotSatisfiable)
			return
		}
		writer.Header().Set("ETag", `"deflate-map-v1"`)
		writer.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(archiveBytes)))
		writer.Header().Set("Content-Length", fmt.Sprint(end-start+1))
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(archiveBytes[start : end+1])
	}))
	defer server.Close()

	diskSize := uint64(2 * 4096)
	diskPath := filepath.Join(localDir, "disk.raw")
	if err := os.WriteFile(diskPath, make([]byte, diskSize), 0o600); err != nil {
		t.Fatal(err)
	}
	provenance := restoreSourceProvenance{
		SchemaVersion: 1, MapType: restoreSourceMapType, UnmappedDataRemainsLocal: true,
		SourceDataMaterializedLocally: false, DiskSizeBytes: diskSize, BlockBytes: 4096,
		Archive: restoreArchiveProvenance{URL: server.URL, SizeBytes: uint64(len(archiveBytes)), ETag: `"deflate-map-v1"`},
		Sources: []restoreImageProvenance{{
			ID: "base-system", ZIPMethod: "deflated", URL: server.URL, SizeBytes: uint64(len(archiveBytes)), ETag: `"deflate-map-v1"`,
			Stored: restoreStoredProvenance{Name: zipMember.Name, DataOffset: uint64(dataOffset), CompressedSizeBytes: zipMember.CompressedSize64,
				SizeBytes: zipMember.UncompressedSize64, CRC32: zipMember.CRC32},
			ViewSize: uint64(len(memberBytes)),
		}},
		Extents: []restoreExtentProvenance{{
			LogicalOffset: 0, LogicalLength: 4096, SourceID: stringPointer("base-system"),
			SourceMember: stringPointer(zipMember.Name), SourceOffset: uint64Pointer(0),
			CompressionFormat: "zip-deflate", DecompressionCheckpoint: json.RawMessage("null"), SHA256: stringPointer(digest(memberBytes[:4096])),
		}},
	}
	mapPath := filepath.Join(localDir, "restore-source-map.json")
	writeRestoreSourceMapFixture(t, mapPath, provenance)
	manifestPath := filepath.Join(localDir, "range-backed.manifest.json")
	stats, err := importRestoreSourceMap(context.Background(), mapPath, diskPath, manifestPath, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if stats.DeflateIndexFiles != 1 || stats.DeflateIndexBytes == 0 || stats.IndexRangeRequests == 0 || stats.IndexRangeBytes == 0 {
		t.Fatalf("Deflate index stats=%+v", stats)
	}
	manifest, err := InspectManifest(manifestPath, Options{CacheBytes: maxExtentBytes})
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Sources) != 1 || manifest.Sources[0].Deflate == nil || manifest.Sources[0].Stored != nil {
		t.Fatalf("converted Deflate source=%+v", manifest.Sources)
	}
	indexPath := filepath.Join(localDir, filepath.FromSlash(manifest.Sources[0].Deflate.IndexPath))
	indexInfo, err := os.Stat(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	if indexInfo.Mode().Perm() != 0o600 {
		t.Fatalf("index permissions=%#o", indexInfo.Mode().Perm())
	}
	requestsBeforeReuse := rangeRequests.Load()
	reuseDir := t.TempDir()
	if err := os.Chmod(reuseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	reuseDiskPath := filepath.Join(reuseDir, "disk.raw")
	if err := os.WriteFile(reuseDiskPath, make([]byte, diskSize), 0o600); err != nil {
		t.Fatal(err)
	}
	reuseMapPath := filepath.Join(reuseDir, "restore-source-map.json")
	writeRestoreSourceMapFixture(t, reuseMapPath, provenance)
	reusedManifestPath := filepath.Join(reuseDir, "range-backed.manifest.json")
	reusedStats, err := importRestoreSourceMapWithIndexManifest(context.Background(), reuseMapPath, reuseDiskPath, reusedManifestPath, manifestPath, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if reusedStats.ReusedIndexFiles != 1 || reusedStats.ReusedIndexBytes != uint64(indexInfo.Size()) ||
		reusedStats.DeflateIndexBytes != 0 || reusedStats.IndexRangeRequests != 0 || reusedStats.IndexRangeBytes != 0 ||
		rangeRequests.Load() != requestsBeforeReuse {
		t.Fatalf("reused Deflate index stats=%+v requests=%d→%d", reusedStats, requestsBeforeReuse, rangeRequests.Load())
	}
	reusedIndexPath := filepath.Join(reuseDir, filepath.FromSlash(reusedStatsPath(t, reusedManifestPath)))
	reusedIndexInfo, err := os.Stat(reusedIndexPath)
	if err != nil || !os.SameFile(indexInfo, reusedIndexInfo) {
		t.Fatalf("reused index is not a hard link to its verified source: candidate=%v reused=%v err=%v", indexInfo, reusedIndexInfo, err)
	}
	compressedManifestPath := filepath.Join(localDir, "compressed-range-backed.manifest.json")
	compressedStats, err := CompressDeflateIndexes(context.Background(), manifestPath, compressedManifestPath, 3)
	if err != nil {
		t.Fatal(err)
	}
	if compressedStats.IndexFiles != 1 || compressedStats.CompressedFiles != 1 {
		t.Fatalf("compressed reusable Deflate index stats=%+v", compressedStats)
	}
	compressedManifest, err := readManifest(compressedManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	compressedIndexPath := filepath.Join(localDir, filepath.FromSlash(compressedManifest.Sources[0].Deflate.IndexPath))
	compressedIndexInfo, err := os.Stat(compressedIndexPath)
	if err != nil {
		t.Fatal(err)
	}
	compressedReuseDir := t.TempDir()
	if err := os.Chmod(compressedReuseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	compressedReuseDiskPath := filepath.Join(compressedReuseDir, "disk.raw")
	if err := os.WriteFile(compressedReuseDiskPath, make([]byte, diskSize), 0o600); err != nil {
		t.Fatal(err)
	}
	compressedReuseMapPath := filepath.Join(compressedReuseDir, "restore-source-map.json")
	writeRestoreSourceMapFixture(t, compressedReuseMapPath, provenance)
	compressedReuseManifestPath := filepath.Join(compressedReuseDir, "range-backed.manifest.json")
	compressedReusedStats, err := importRestoreSourceMapWithIndexManifest(context.Background(), compressedReuseMapPath,
		compressedReuseDiskPath, compressedReuseManifestPath, compressedManifestPath, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if compressedReusedStats.ReusedIndexFiles != 1 || compressedReusedStats.ReusedIndexBytes != uint64(compressedIndexInfo.Size()) ||
		compressedReusedStats.DeflateIndexBytes != 0 || compressedReusedStats.IndexRangeRequests != 0 ||
		compressedReusedStats.IndexRangeBytes != 0 || rangeRequests.Load() != requestsBeforeReuse {
		t.Fatalf("reused compressed Deflate index stats=%+v requests=%d→%d", compressedReusedStats, requestsBeforeReuse, rangeRequests.Load())
	}
	compressedReusedIndexPath := filepath.Join(compressedReuseDir, filepath.FromSlash(reusedStatsPath(t, compressedReuseManifestPath)))
	compressedReusedIndexInfo, err := os.Stat(compressedReusedIndexPath)
	if err != nil || filepath.Ext(compressedReusedIndexPath) != ".zst" || !os.SameFile(compressedIndexInfo, compressedReusedIndexInfo) {
		t.Fatalf("reused compressed index is not a .zst hard link to its verified source: candidate=%v reused=%v err=%v",
			compressedIndexInfo, compressedReusedIndexInfo, err)
	}
	mismatchedCache, err := readManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	mismatchedCache.Sources[0].ETag = `"different-source-version"`
	mismatchedCachePath := filepath.Join(localDir, "mismatched-range-backed.manifest.json")
	if err := writeRestoreManifest(mismatchedCachePath, mismatchedCache, restoreManifestMaxBytes); err != nil {
		t.Fatal(err)
	}
	mismatchDir := t.TempDir()
	if err := os.Chmod(mismatchDir, 0o700); err != nil {
		t.Fatal(err)
	}
	mismatchDiskPath := filepath.Join(mismatchDir, "disk.raw")
	if err := os.WriteFile(mismatchDiskPath, make([]byte, diskSize), 0o600); err != nil {
		t.Fatal(err)
	}
	mismatchMapPath := filepath.Join(mismatchDir, "restore-source-map.json")
	writeRestoreSourceMapFixture(t, mismatchMapPath, provenance)
	mismatchStats, err := importRestoreSourceMapWithIndexManifest(context.Background(), mismatchMapPath, mismatchDiskPath,
		filepath.Join(mismatchDir, "range-backed.manifest.json"), mismatchedCachePath, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if mismatchStats.ReusedIndexFiles != 0 || mismatchStats.DeflateIndexFiles != 1 || mismatchStats.IndexRangeRequests == 0 {
		t.Fatalf("source-pin-mismatched cache was reused: %+v", mismatchStats)
	}
	device, err := LoadManifest(manifestPath, Options{CacheBytes: maxExtentBytes, Client: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	readback := make([]byte, 4096)
	if n, err := device.ReadAt(readback, 0); err != nil || n != len(readback) {
		t.Fatalf("sparse Deflate read=(%d,%v)", n, err)
	}
	if !bytes.Equal(readback, memberBytes[:4096]) {
		t.Fatal("sparse Deflate source returned incorrect bytes")
	}
}

func reusedStatsPath(t *testing.T, manifestPath string) string {
	t.Helper()
	manifest, err := readManifest(manifestPath)
	if err != nil || len(manifest.Sources) != 1 || manifest.Sources[0].Deflate == nil {
		t.Fatalf("read imported Deflate manifest: sources=%+v err=%v", manifest.Sources, err)
	}
	return manifest.Sources[0].Deflate.IndexPath
}

func TestImportSparseRestoreSourceMapRejectsMaterializedSourceBytes(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	disk := patternedBytes(4096, 33)
	diskPath := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(diskPath, disk, 0o600); err != nil {
		t.Fatal(err)
	}
	provenance := fixtureRestoreSourceMap("https://cdn.example.test/os.ipsw", disk)
	provenance.SourceDataMaterializedLocally = false
	mapPath := filepath.Join(dir, "restore-source-map.json")
	writeRestoreSourceMapFixture(t, mapPath, provenance)
	manifestPath := filepath.Join(dir, "range-backed.manifest.json")
	if _, err := ImportRestoreSourceMap(context.Background(), mapPath, diskPath, manifestPath); err == nil {
		t.Fatal("import accepted nonzero bytes in an omitted source extent")
	}
}

func TestImportRestoreSourceMapBuildsReadableLocalAndRemoteManifest(t *testing.T) {
	localDir := t.TempDir()
	if err := os.Chmod(localDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const diskSize = uint64(24 * 4096)
	diskBytes := patternedBytes(int(diskSize), 31)
	remoteBytes := append([]byte(nil), diskBytes[4096:8192]...)
	for i := 3 * 4096; i < 4*4096; i++ {
		diskBytes[i] = 0
	}
	diskPath := filepath.Join(localDir, "disk.raw")
	if err := os.WriteFile(diskPath, diskBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	archive := make([]byte, 8192)
	copy(archive, remoteBytes)
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.Header.Get("If-Match") != `"restore-map-v1"` {
			http.Error(writer, "unexpected source request", http.StatusBadRequest)
			return
		}
		start, end, ok := parseRangeHeader(request.Header.Get("Range"), uint64(len(archive)))
		if !ok {
			http.Error(writer, "invalid range", http.StatusRequestedRangeNotSatisfiable)
			return
		}
		writer.Header().Set("ETag", `"restore-map-v1"`)
		writer.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(archive)))
		writer.Header().Set("Content-Length", fmt.Sprint(end-start+1))
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(archive[start : end+1])
	}))
	defer server.Close()

	provenance := restoreSourceProvenance{
		SchemaVersion: 1, MapType: restoreSourceMapType, Complete: false, UnmappedDataRemainsLocal: true,
		SourceDataMaterializedLocally: true,
		DiskSizeBytes:                 diskSize, BlockBytes: 4096,
		Archive: restoreArchiveProvenance{URL: server.URL, SizeBytes: uint64(len(archive)), ETag: `"restore-map-v1"`},
		Sources: []restoreImageProvenance{{
			ID: "system", ZIPMethod: "stored", URL: server.URL, SizeBytes: uint64(len(archive)), ETag: `"restore-map-v1"`,
			Stored:   restoreStoredProvenance{Name: "OS.dmg", DataOffset: 0, CompressedSizeBytes: uint64(len(archive)), SizeBytes: uint64(len(archive)), CRC32: 0x12345678},
			ViewSize: uint64(len(archive)),
		}},
		Extents: []restoreExtentProvenance{
			{
				LogicalOffset: 4096, LogicalLength: 4096, SourceID: stringPointer("system"),
				SourceMember: stringPointer("OS.dmg"), SourceOffset: uint64Pointer(0),
				CompressionFormat: "zip-stored", DecompressionCheckpoint: json.RawMessage("null"),
				SHA256: stringPointer(digest(remoteBytes)),
			},
			{
				LogicalOffset: 3 * 4096, LogicalLength: 4096, CompressionFormat: "none",
				DecompressionCheckpoint: json.RawMessage("null"), ZeroExtent: true,
				Integrity: stringPointer("implicit-zero"),
			},
		},
	}
	mapPath := filepath.Join(localDir, "restore-source-map.json")
	encoded, err := json.Marshal(provenance)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mapPath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(localDir, "range-backed.manifest.json")
	stats, err := ImportRestoreSourceMap(context.Background(), mapPath, diskPath, manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if stats.DiskBytes != diskSize || stats.SourceBytes != 4096 || stats.ZeroBytes != 4096 || stats.LocalBytes != diskSize-8192 ||
		stats.SourceExtents != 1 || stats.ZeroExtents != 1 || stats.LocalExtents == 0 || stats.ManifestBytes == 0 {
		t.Fatalf("import statistics=%+v", stats)
	}
	manifest, err := InspectManifest(manifestPath, Options{CacheBytes: maxExtentBytes})
	if err != nil {
		t.Fatal(err)
	}
	if manifest.SizeBytes != diskSize || len(manifest.Sources) != 1 || len(manifest.Extents) < 4 {
		t.Fatalf("converted manifest size=%d sources=%d extents=%d", manifest.SizeBytes, len(manifest.Sources), len(manifest.Extents))
	}
	info, err := os.Stat(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("manifest permissions=%#o", info.Mode().Perm())
	}

	device, err := LoadManifest(manifestPath, Options{CacheBytes: maxExtentBytes, Client: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	readback := make([]byte, 4096)
	if n, err := device.ReadAt(readback, 4096); err != nil || n != len(readback) {
		t.Fatalf("remote read=(%d,%v)", n, err)
	}
	if string(readback) != string(remoteBytes) {
		t.Fatal("range-backed manifest returned the wrong source bytes")
	}
	if n, err := device.ReadAt(readback, 0); err != nil || n != len(readback) {
		t.Fatalf("local read=(%d,%v)", n, err)
	}
	if string(readback) != string(diskBytes[:4096]) {
		t.Fatal("range-backed manifest returned the wrong retained local bytes")
	}
	for i := range readback {
		readback[i] = 0xff
	}
	if n, err := device.ReadAt(readback, 3*4096); err != nil || n != len(readback) {
		t.Fatalf("zero read=(%d,%v)", n, err)
	}
	for i, value := range readback {
		if value != 0 {
			t.Fatalf("zero extent byte %d=%#x", i, value)
		}
	}
	unchanged, err := os.ReadFile(diskPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(unchanged) != string(diskBytes) {
		t.Fatal("read-only source-map import changed the retained raw disk")
	}
}

func TestImportRestoreSourceMapRejectsRetainedHashMismatch(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	diskBytes := patternedBytes(8192, 7)
	diskPath := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(diskPath, diskBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	provenance := fixtureRestoreSourceMap("https://cdn.example.test/os.ipsw", diskBytes)
	provenance.Extents[0].SHA256 = stringPointer(hex.EncodeToString(make([]byte, sha256.Size)))
	mapPath := filepath.Join(dir, "source-map.json")
	writeRestoreSourceMapFixture(t, mapPath, provenance)
	manifestPath := filepath.Join(dir, "manifest.json")
	if _, err := ImportRestoreSourceMap(context.Background(), mapPath, diskPath, manifestPath); err == nil {
		t.Fatal("import accepted local bytes that do not match the sidecar hash")
	}
	if _, err := os.Lstat(manifestPath); !os.IsNotExist(err) {
		t.Fatalf("manifest path exists after rejected import: %v", err)
	}
}

func TestImportRestoreSourceMapRejectsMissingRequiredExtentFields(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	diskBytes := patternedBytes(8192, 7)
	diskPath := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(diskPath, diskBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	provenance := fixtureRestoreSourceMap("https://cdn.example.test/os.ipsw", diskBytes)
	encoded, err := json.Marshal(provenance)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &document); err != nil {
		t.Fatal(err)
	}
	var extents []map[string]json.RawMessage
	if err := json.Unmarshal(document["extents"], &extents); err != nil {
		t.Fatal(err)
	}
	delete(extents[0], "logical_offset")
	document["extents"], err = json.Marshal(extents)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	mapPath := filepath.Join(dir, "source-map.json")
	if err := os.WriteFile(mapPath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportRestoreSourceMap(context.Background(), mapPath, diskPath, filepath.Join(dir, "manifest.json")); err == nil {
		t.Fatal("import accepted an extent with no logical_offset field")
	}
}

func TestImportRestoreSourceMapHonorsCancellationBeforeManifestWrite(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	diskBytes := patternedBytes(8192, 7)
	diskPath := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(diskPath, diskBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	provenance := fixtureRestoreSourceMap("https://cdn.example.test/os.ipsw", diskBytes)
	mapPath := filepath.Join(dir, "source-map.json")
	writeRestoreSourceMapFixture(t, mapPath, provenance)
	manifestPath := filepath.Join(dir, "manifest.json")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ImportRestoreSourceMap(ctx, mapPath, diskPath, manifestPath); err == nil {
		t.Fatal("import ignored cancellation")
	}
	if _, err := os.Lstat(manifestPath); !os.IsNotExist(err) {
		t.Fatalf("manifest path exists after cancelled import: %v", err)
	}
}

func TestImportRestoreSourceMapPreservesUDIFViewMetadata(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	diskBytes := patternedBytes(8192, 19)
	diskPath := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(diskPath, diskBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	provenance := fixtureRestoreSourceMap("https://cdn.example.test/os.ipsw", diskBytes)
	provenance.Sources[0].UDIF = &restoreUDIFProvenance{Partition: "Apple_APFS", SizeBytes: 12 << 10}
	provenance.Sources[0].ViewSize = 12 << 10
	provenance.Extents[0].CompressionFormat = "zip-stored+udif"
	mapPath := filepath.Join(dir, "source-map.json")
	writeRestoreSourceMapFixture(t, mapPath, provenance)
	manifestPath := filepath.Join(dir, "manifest.json")
	if _, err := ImportRestoreSourceMap(context.Background(), mapPath, diskPath, manifestPath); err != nil {
		t.Fatal(err)
	}
	encoded, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifest Manifest
	if err := json.Unmarshal(encoded, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Sources) != 1 || manifest.Sources[0].Stored == nil || manifest.Sources[0].UDIF == nil ||
		manifest.Sources[0].UDIF.Partition != "Apple_APFS" || manifest.Sources[0].UDIF.SizeBytes != 12<<10 {
		t.Fatalf("converted source transform metadata=%+v", manifest.Sources)
	}
}

func TestImportRestoreSourceMapRejectsQcow2AndCompleteMap(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	diskPath := filepath.Join(dir, "disk.qcow2")
	qcowHeader := append([]byte{'Q', 'F', 'I', 0xfb}, make([]byte, 4096-4)...)
	if err := os.WriteFile(diskPath, qcowHeader, 0o600); err != nil {
		t.Fatal(err)
	}
	provenance := fixtureRestoreSourceMap("https://cdn.example.test/os.ipsw", qcowHeader)
	mapPath := filepath.Join(dir, "source-map.json")
	writeRestoreSourceMapFixture(t, mapPath, provenance)
	manifestPath := filepath.Join(dir, "manifest.json")
	if _, err := ImportRestoreSourceMap(context.Background(), mapPath, diskPath, manifestPath); err == nil {
		t.Fatal("import accepted a QCOW2 container as a flat raw disk")
	}
	if _, err := os.Lstat(manifestPath); !os.IsNotExist(err) {
		t.Fatalf("manifest path exists after QCOW2 rejection: %v", err)
	}

	diskPath = filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(diskPath, make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	provenance = fixtureRestoreSourceMap("https://cdn.example.test/os.ipsw", make([]byte, 4096))
	provenance.Complete = true
	writeRestoreSourceMapFixture(t, mapPath, provenance)
	if _, err := ImportRestoreSourceMap(context.Background(), mapPath, diskPath, manifestPath); err == nil {
		t.Fatal("import accepted a complete map as a partial restore provenance map")
	}
}

func fixtureRestoreSourceMap(sourceURL string, disk []byte) restoreSourceProvenance {
	data := disk[:4096]
	return restoreSourceProvenance{
		SchemaVersion: 1, MapType: restoreSourceMapType, UnmappedDataRemainsLocal: true,
		SourceDataMaterializedLocally: true,
		DiskSizeBytes:                 uint64(len(disk)), BlockBytes: 4096,
		Archive: restoreArchiveProvenance{URL: sourceURL, SizeBytes: 8192, ETag: `"fixture-v1"`},
		Sources: []restoreImageProvenance{{
			ID: "system", ZIPMethod: "stored", URL: sourceURL, SizeBytes: 8192, ETag: `"fixture-v1"`,
			Stored: restoreStoredProvenance{Name: "OS.dmg", DataOffset: 0, CompressedSizeBytes: 8192, SizeBytes: 8192, CRC32: 1}, ViewSize: 8192,
		}},
		Extents: []restoreExtentProvenance{{
			LogicalOffset: 0, LogicalLength: 4096, SourceID: stringPointer("system"),
			SourceMember: stringPointer("OS.dmg"), SourceOffset: uint64Pointer(0),
			CompressionFormat: "zip-stored", DecompressionCheckpoint: json.RawMessage("null"), SHA256: stringPointer(digest(data)),
		}},
	}
}

func writeRestoreSourceMapFixture(t *testing.T, path string, provenance restoreSourceProvenance) {
	t.Helper()
	data, err := json.Marshal(provenance)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func stringPointer(value string) *string { return &value }

func uint64Pointer(value uint64) *uint64 { return &value }

func parseRangeHeader(value string, size uint64) (uint64, uint64, bool) {
	var start, end uint64
	if _, err := fmt.Sscanf(value, "bytes=%d-%d", &start, &end); err != nil || start > end || end >= size {
		return 0, 0, false
	}
	return start, end, true
}
