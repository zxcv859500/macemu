package rangebacked

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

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
		DiskSizeBytes: diskSize, BlockBytes: 4096,
		Archive: restoreArchiveProvenance{URL: server.URL, SizeBytes: uint64(len(archive)), ETag: `"restore-map-v1"`},
		Sources: []restoreImageProvenance{{
			ID: "system", URL: server.URL, SizeBytes: uint64(len(archive)), ETag: `"restore-map-v1"`,
			Stored:   restoreStoredProvenance{Name: "OS.dmg", DataOffset: 0, SizeBytes: uint64(len(archive)), CRC32: 0x12345678},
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
		DiskSizeBytes: uint64(len(disk)), BlockBytes: 4096,
		Archive: restoreArchiveProvenance{URL: sourceURL, SizeBytes: 8192, ETag: `"fixture-v1"`},
		Sources: []restoreImageProvenance{{
			ID: "system", URL: sourceURL, SizeBytes: 8192, ETag: `"fixture-v1"`,
			Stored: restoreStoredProvenance{Name: "OS.dmg", DataOffset: 0, SizeBytes: 8192, CRC32: 1}, ViewSize: 8192,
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
