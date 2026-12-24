package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/rangebacked"
)

func TestRunImageDeriveRangeMapCLIRebindsAndHardLinksPayload(t *testing.T) {
	base := t.TempDir()
	store := filepath.Join(base, "images")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	parentDir := createDeriveRangeMapParent(t, store)
	inputMapPath := createDeriveRangeMapFixture(t, base)
	args := []string{"image", "derive-range-map", "--image-store", store,
		"--parent-image-id", "parent", "--new-image-id", "derived", "--range-map", inputMapPath, "--json"}
	var stdout bytes.Buffer
	if code := runImageCLI(context.Background(), args, &stdout); code != 0 {
		t.Fatalf("exit=%d response=%s", code, stdout.String())
	}
	var response imageDeriveRangeMapResponse
	if err := json.Unmarshal(stdout.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Status != "succeeded" || response.ImageID != "derived" || response.ParentImageID != "parent" || response.LinkedFiles != 4 || response.MapBytes <= 0 {
		t.Fatalf("unexpected response: %+v", response)
	}
	derived, err := imagemanifest.LoadPrivate(store, "derived")
	if err != nil {
		t.Fatal(err)
	}
	if derived.Status != "unverified" || derived.Qualification != nil || derived.Root.RangeBackedManifestPath == nil || *derived.Root.RangeBackedManifestPath != "range-map.json.zst" {
		t.Fatalf("derived tuple did not remain unverified and pin its new map: %+v", derived)
	}
	derivedDir := filepath.Join(store, "derived")
	for _, name := range []string{"disk.raw", "aux.img", "config.cpio", "local/source/payload.bin"} {
		parentPath := filepath.Join(parentDir, name)
		if name == "local/source/payload.bin" {
			parentPath = filepath.Join(filepath.Dir(inputMapPath), "payload.bin")
		}
		parentInfo, err := os.Stat(parentPath)
		if err != nil {
			t.Fatal(err)
		}
		derivedInfo, err := os.Stat(filepath.Join(derivedDir, name))
		if err != nil || !os.SameFile(parentInfo, derivedInfo) {
			t.Fatalf("%s was copied rather than hard-linked: %v", name, err)
		}
	}
	mapPath := filepath.Join(derivedDir, *derived.Root.RangeBackedManifestPath)
	mapBytes, err := os.ReadFile(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	mapHash := sha256.Sum256(mapBytes)
	if hex.EncodeToString(mapHash[:]) != *derived.Root.RangeBackedManifestSHA256 {
		t.Fatal("derived tuple does not pin the compressed map bytes")
	}
	decoded, err := rangebacked.InspectManifest(mapPath, rangebacked.Options{CacheBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if decoded.LocalRoots[0].Path != filepath.Join(derivedDir, "local", "source") {
		t.Fatalf("local root was not rebound: %+v", decoded.LocalRoots)
	}
	if _, err := imagemanifest.VerifyFiles(context.Background(), derivedDir, derived); err != nil {
		t.Fatalf("verify derived files and range map: %v", err)
	}
}

func TestRunImageDeriveRangeMapCLIRejectsDifferentSource(t *testing.T) {
	base := t.TempDir()
	store := filepath.Join(base, "images")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	createDeriveRangeMapParent(t, store)
	mapPath := createDeriveRangeMapFixture(t, base)
	data, err := os.ReadFile(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifest rangebacked.Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest.SourceRootSHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	data, err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mapPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	code := runImageCLI(context.Background(), []string{"image", "derive-range-map", "--image-store", store,
		"--parent-image-id", "parent", "--new-image-id", "wrong-source", "--range-map", mapPath, "--json"}, &stdout)
	if code == 0 || !bytes.Contains(stdout.Bytes(), []byte("different root source")) {
		t.Fatalf("exit=%d response=%s", code, stdout.String())
	}
	if _, err := os.Lstat(filepath.Join(store, "wrong-source")); !os.IsNotExist(err) {
		t.Fatalf("failed derivation left a published image tuple: %v", err)
	}
}

func createDeriveRangeMapParent(t *testing.T, store string) string {
	t.Helper()
	rootDigest := "53501653124768844af0012d67b28682f9d0d53c63f496673430f62b3497d7d4"
	aux := []byte("normalized aux fixture")
	auxHash := sha256.Sum256(aux)
	config := []byte("restore configuration")
	configHash := sha256.Sum256(config)
	parentMap := rangebacked.Manifest{SchemaVersion: 1, SizeBytes: 4096, BlockBytes: 4096,
		SourceRootSHA256: rootDigest,
		Extents:          []rangebacked.Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}
	parentMapData, err := json.Marshal(parentMap)
	if err != nil {
		t.Fatal(err)
	}
	parentMapHashValue := sha256.Sum256(parentMapData)
	mapHash := hex.EncodeToString(parentMapHashValue[:])
	manifest := imagemanifest.Manifest{
		SchemaVersion: imagemanifest.SchemaVersion,
		ImageID:       "parent",
		Status:        "unverified",
		Guest:         imagemanifest.Guest{OS: "macos", Version: "14.6.1", Arch: "arm64"},
		Root:          imagemanifest.Root{Path: "disk.raw", Format: "raw", SHA256: &rootDigest, RangeBackedManifestPath: strPtr("range-map.json"), RangeBackedManifestSHA256: &mapHash},
		Aux:           imagemanifest.Aux{Path: "aux.img", Format: "normalized-chrp-nvram", SHA256: strPtr(hex.EncodeToString(auxHash[:])), SourceSHA256: strPtr(hex.EncodeToString(auxHash[:])), HeaderRemovedBytes: uint64Ptr(0), NormalizerVersion: strPtr("test-v1")},
		RestoreConfig: &imagemanifest.Artifact{Path: "config.cpio", Format: "cpio", SHA256: strPtr(hex.EncodeToString(configHash[:]))},
		Machine:       imagemanifest.Machine{ECIDDecimal: strPtr("123456789"), CompatibleBackendIDs: []string{}},
		Capabilities:  imagemanifest.Capabilities{NativeToolchain: "unknown", GUISession: "unknown"},
	}
	path, err := imagemanifest.SavePrivate(store, manifest)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Dir(path)
	rootFile, err := os.OpenFile(filepath.Join(directory, "disk.raw"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := rootFile.Truncate(4096); err != nil {
		t.Fatal(err)
	}
	if err := rootFile.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "aux.img"), aux, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "config.cpio"), config, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "range-map.json"), parentMapData, 0o600); err != nil {
		t.Fatal(err)
	}
	return directory
}

func createDeriveRangeMapFixture(t *testing.T, base string) string {
	t.Helper()
	dataDir := filepath.Join(base, "map-source")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 4096)
	copy(payload, []byte("root"))
	if err := os.WriteFile(filepath.Join(dataDir, "payload.bin"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	payloadHash := sha256.Sum256(payload)
	manifest := rangebacked.Manifest{SchemaVersion: 1, SizeBytes: 4096, BlockBytes: 4096,
		SourceRootSHA256: "53501653124768844af0012d67b28682f9d0d53c63f496673430f62b3497d7d4",
		LocalRoots:       []rangebacked.LocalRoot{{ID: "source", Path: dataDir}},
		Extents:          []rangebacked.Extent{{LogicalOffset: 0, Length: uint64(len(payload)), LocalPath: "payload.bin", LocalRootID: "source", SHA256: hex.EncodeToString(payloadHash[:])}},
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dataDir, "range-map.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func strPtr(value string) *string { return &value }

func uint64Ptr(value uint64) *uint64 { return &value }
