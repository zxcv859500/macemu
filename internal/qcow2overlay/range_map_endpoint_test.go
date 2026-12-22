package qcow2overlay

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/rangebacked"
)

func TestOpenRangeBackedBaseEndpointAcceptsCompressedManifest(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	const diskBytes = uint64(4096)
	rootSHA256 := digest([]byte("compressed range map source root"))
	manifestBytes, err := json.Marshal(rangebacked.Manifest{
		SchemaVersion:    1,
		SizeBytes:        diskBytes,
		BlockBytes:       4096,
		SourceRootSHA256: rootSHA256,
		Extents:          []rangebacked.Extent{{LogicalOffset: 0, Length: diskBytes, Zero: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	encoder, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	compressed := encoder.EncodeAll(manifestBytes, nil)
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, "range-map.json.zst")
	if err := os.WriteFile(manifestPath, compressed, 0o600); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(dir, "source-cache")
	endpoint, err := openRangeBackedBaseEndpoint(
		manifestPath, int64(diskBytes), rootSHA256, "", dir, cacheDir,
		1<<20, 1<<20, "/bin/false", "", "", true,
	)
	if err != nil {
		t.Fatalf("open compressed range-backed base endpoint: %v", err)
	}
	if err := endpoint.close(); err != nil {
		t.Fatalf("close compressed range-backed base endpoint: %v", err)
	}
}

func TestReclaimRangeBackedSourcePageCacheUsesPrivateSharedCacheRoot(t *testing.T) {
	storeDir := t.TempDir()
	if err := os.Chmod(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	imageID := "cache-reclaim-fixture"
	imageDir := filepath.Join(storeDir, imageID)
	if err := os.Mkdir(imageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	manifest := imagemanifest.Manifest{
		SchemaVersion: imagemanifest.SchemaVersion,
		ImageID:       imageID,
		Status:        "unverified",
		Guest:         imagemanifest.Guest{OS: "macos", Version: "14.6.1", Arch: "arm64"},
		Root:          imagemanifest.Root{Path: "disk.raw", Format: "raw"},
		Aux:           imagemanifest.Aux{Path: "aux.img.trimmed", Format: "normalized-chrp-nvram"},
		Machine:       imagemanifest.Machine{CompatibleBackendIDs: []string{}},
		Capabilities:  imagemanifest.Capabilities{NativeToolchain: "unknown", GUISession: "unknown"},
	}
	encoded, err := manifest.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imageDir, "manifest.json"), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(storeDir, ".macemu-source-pages")
	if err := os.Mkdir(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cacheSentinel := filepath.Join(cacheDir, "leave-unknown-file-alone")
	if err := os.WriteFile(cacheSentinel, []byte("not a validated source page"), 0o600); err != nil {
		t.Fatal(err)
	}
	imageSentinel := filepath.Join(imageDir, "index.idx")
	if err := os.WriteFile(imageSentinel, []byte("private index"), 0o600); err != nil {
		t.Fatal(err)
	}
	otherImageDir := filepath.Join(storeDir, "other-image")
	if err := os.Mkdir(otherImageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	otherSentinel := filepath.Join(otherImageDir, ".macemu-source-pages")
	if err := os.WriteFile(otherSentinel, []byte("other tuple"), 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := ReclaimRangeBackedSourcePageCache(storeDir, imageID, 1)
	if err != nil || result.FilesRemoved != 0 || result.BytesRemoved != 0 {
		t.Fatalf("empty shared cache reclamation=%+v, %v", result, err)
	}
	for _, path := range []string{cacheSentinel, imageSentinel, otherSentinel} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("shared cache reclamation touched unrelated %q: %v", path, err)
		}
	}
	if _, err := ReclaimRangeBackedSourcePageCache(storeDir, "../outside", 1); err == nil {
		t.Fatal("cache reclamation accepted a path-escaping image ID")
	}
}

func TestRangeMapEndpointClosePersistsPrivateReadStatistics(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	device, err := rangebacked.New(rangebacked.Manifest{
		SchemaVersion: 1,
		SizeBytes:     4096,
		BlockBytes:    4096,
		Extents:       []rangebacked.Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}, rangebacked.Options{CacheBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := device.ReadAt(make([]byte, 512), 0); err != nil || n != 512 {
		t.Fatalf("read=(%d,%v), want (512,nil)", n, err)
	}
	statsPath := filepath.Join(dir, "range-backed-stats.json")
	endpoint := &rangeMapEndpoint{device: device, statsPath: statsPath}
	if err := endpoint.close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(statsPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("statistics permissions=%#o", info.Mode().Perm())
	}
	data, err := os.ReadFile(statsPath)
	if err != nil {
		t.Fatal(err)
	}
	var stats rangebacked.Stats
	if err := json.Unmarshal(data, &stats); err != nil {
		t.Fatal(err)
	}
	if stats.ReadRequests != 1 || stats.ReadBytes != 512 {
		t.Fatalf("persisted range-backed statistics=%+v", stats)
	}
}

func TestSelectRangeMapBackingDeviceStrictAndReadThrough(t *testing.T) {
	mapped, err := rangebacked.New(rangebacked.Manifest{
		SchemaVersion: 1,
		SizeBytes:     8 << 10,
		BlockBytes:    4096,
		AllowedHosts:  []string{"example.com"},
		Extents:       []rangebacked.Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}, rangebacked.Options{CacheBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	defer mapped.Close()

	strict, err := selectRangeMapBackingDevice(mapped, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	buffer := bytes.Repeat([]byte{0xa5}, 512)
	if n, err := strict.ReadAt(buffer, 0); err != nil || n != len(buffer) || !bytes.Equal(buffer, make([]byte, len(buffer))) {
		t.Fatalf("strict mapped read=(%d,%v), bytes=%x", n, err, buffer[:8])
	}
	if n, err := strict.ReadAt(buffer, 4096); n != 0 || !errors.Is(err, rangebacked.ErrUnmapped) {
		t.Fatalf("strict unmapped read=(%d,%v), want ErrUnmapped", n, err)
	}

	fallbackData := bytes.Repeat([]byte{0x5a}, 8<<10)
	readThrough, err := selectRangeMapBackingDevice(mapped, bytes.NewReader(fallbackData), false)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := readThrough.ReadAt(buffer, 4096); err != nil || n != len(buffer) || !bytes.Equal(buffer, fallbackData[4096:4096+len(buffer)]) {
		t.Fatalf("read-through unmapped read=(%d,%v), bytes=%x", n, err, buffer[:8])
	}
	if _, err := selectRangeMapBackingDevice(mapped, nil, false); err == nil {
		t.Fatal("read-through mode accepted a missing source")
	}
}
