package imagemanifest

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/adler32"
	"hash/crc32"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/zxcv859500/macemu/internal/auxnormalize"
	"github.com/zxcv859500/macemu/internal/indexeddeflate"
	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/storage"
	"github.com/zxcv859500/macemu/internal/stripenbd"
)

func TestImportRestoreOutputCreatesUnverifiedSparseTuple(t *testing.T) {
	base := t.TempDir()
	restoreDir := filepath.Join(base, "restore")
	storeDir := filepath.Join(base, "store")
	if err := os.Mkdir(restoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(restoreDir, "disk.img")
	root, err := os.OpenFile(rootPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	const rootSize = int64(12 << 20)
	if err := root.Truncate(rootSize); err != nil {
		t.Fatal(err)
	}
	if _, err := root.WriteAt([]byte("root-start"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := root.WriteAt([]byte("root-end"), rootSize-8); err != nil {
		t.Fatal(err)
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}

	aux := importerAuxFixture(true)
	if err := os.WriteFile(filepath.Join(restoreDir, "aux.img"), aux, 0o600); err != nil {
		t.Fatal(err)
	}
	identifier := machineIdentifierPlist(0xfedcba9876543210, 16)
	if err := os.WriteFile(filepath.Join(restoreDir, "machine-identifier.bin"), identifier, 0o600); err != nil {
		t.Fatal(err)
	}
	restoreConfig := []byte("personalized restore kernel patches")
	if err := os.WriteFile(filepath.Join(restoreDir, "config.cpio"), restoreConfig, 0o600); err != nil {
		t.Fatal(err)
	}
	sourceURI := "file:///restore/14.6.1"
	usageRef := "research-review-2026-01"
	build := "23G93"
	result, err := ImportRestoreOutput(context.Background(), ImportRequest{
		RestoreOutputDir: restoreDir, ImageStoreDir: storeDir, ImageID: "restore-candidate",
		SourceURI: &sourceURI, UsageReviewRef: &usageRef, GuestVersion: "14.6.1", GuestBuild: &build,
	})
	if err != nil {
		t.Fatal(err)
	}
	manifest := result.Manifest
	if manifest.Status != "unverified" || manifest.Source.Digest != nil || manifest.Guest.Build == nil || *manifest.Guest.Build != build {
		t.Fatalf("importer overstated source or guest evidence: %+v", manifest)
	}
	if manifest.Machine.ECIDDecimal == nil || *manifest.Machine.ECIDDecimal != "18364758544493064720" || len(manifest.Machine.CompatibleBackendIDs) != 0 {
		t.Fatalf("machine tuple=%+v", manifest.Machine)
	}
	if manifest.Aux.HeaderRemovedBytes == nil || *manifest.Aux.HeaderRemovedBytes != 16<<10 ||
		manifest.Aux.NormalizerVersion == nil || *manifest.Aux.NormalizerVersion != auxnormalize.Version {
		t.Fatalf("aux normalization provenance=%+v", manifest.Aux)
	}
	if manifest.RestoreConfig == nil || manifest.RestoreConfig.Path != "config.cpio" ||
		manifest.RestoreConfig.Format != "cpio" || manifest.RestoreConfig.SHA256 == nil {
		t.Fatalf("restore config manifest=%+v", manifest.RestoreConfig)
	}
	verified, err := VerifyFiles(context.Background(), result.Directory, manifest)
	if err != nil {
		t.Fatal(err)
	}
	if verified.RootBytes != rootSize || verified.AuxBytes != 32<<20 || verified.RootSHA256 != *manifest.Root.SHA256 || verified.AuxSHA256 != *manifest.Aux.SHA256 {
		t.Fatalf("verified files=%+v", verified)
	}
	outRoot, err := os.ReadFile(filepath.Join(result.Directory, "disk.raw"))
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(outRoot)) != rootSize || string(outRoot[:10]) != "root-start" || string(outRoot[rootSize-8:]) != "root-end" || !allZeroBytes(outRoot[10:rootSize-8]) {
		t.Fatal("sparse root copy does not preserve the logical disk bytes")
	}
	rootInfo, err := os.Stat(filepath.Join(result.Directory, "disk.raw"))
	if err != nil {
		t.Fatal(err)
	}
	if allocated, ok := allocatedDiskBytes(rootInfo); ok && allocated >= rootSize {
		t.Fatalf("root output allocated %d bytes for a sparse %d-byte fixture", allocated, rootSize)
	}
	originalAux, err := os.ReadFile(filepath.Join(result.Directory, "aux.img"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(originalAux, aux) {
		t.Fatal("original aux image was not preserved unchanged")
	}
	identifierOut, err := os.ReadFile(filepath.Join(result.Directory, "machine-identifier.bin"))
	if err != nil || !bytes.Equal(identifierOut, identifier) {
		t.Fatalf("machine identifier was not preserved: err=%v", err)
	}
	configOut, err := os.ReadFile(filepath.Join(result.Directory, "config.cpio"))
	if err != nil || !bytes.Equal(configOut, restoreConfig) {
		t.Fatalf("restore config bundle was not preserved: err=%v", err)
	}
	for _, name := range []string{"disk.raw", "aux.img", "aux.img.trimmed", "machine-identifier.bin", "config.cpio"} {
		info, err := os.Stat(filepath.Join(result.Directory, name))
		if err != nil || info.Mode().Perm() != 0o400 {
			t.Errorf("%s mode=%v err=%v, want 0400", name, info, err)
		}
	}
	manifestInfo, err := os.Stat(result.ManifestPath)
	if err != nil || manifestInfo.Mode().Perm() != 0o600 {
		t.Fatalf("manifest mode=%v err=%v, want 0600", manifestInfo, err)
	}
	directoryInfo, err := os.Stat(result.Directory)
	if err != nil || directoryInfo.Mode().Perm() != 0o700 {
		t.Fatalf("tuple directory mode=%v err=%v, want 0700", directoryInfo, err)
	}
	loaded, err := LoadPrivate(storeDir, manifest.ImageID)
	if err != nil || loaded.ImageID != manifest.ImageID {
		t.Fatalf("LoadPrivate result=%+v err=%v", loaded, err)
	}
}

func TestImportRestoreOutputConsumesSparseRootAndPinsRangeMap(t *testing.T) {
	base := t.TempDir()
	restoreDir := filepath.Join(base, "restore")
	storeDir := filepath.Join(base, "store")
	if err := os.Mkdir(restoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rootBytes := make([]byte, 48<<20)
	state := uint32(0x5eed)
	for index := range rootBytes {
		state ^= state << 13
		state ^= state >> 17
		state ^= state << 5
		rootBytes[index] = byte(state)
	}
	rootPath := filepath.Join(restoreDir, "disk.img")
	if err := os.WriteFile(rootPath, rootBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "aux.img"), importerAuxFixture(true), 0o600); err != nil {
		t.Fatal(err)
	}
	// This valid private index is larger than the import's storage bound. Since
	// consuming it only renames an existing file on the same filesystem, the
	// importer must account only for allocation growth after the move.
	const checkpointCount = 1300
	index := indexeddeflate.Index{
		CRC32: 0x12345678, CompressedSize: checkpointCount*100 + 1,
		UncompressedSize: checkpointCount * indexeddeflate.DefaultStride,
		Stride:           indexeddeflate.DefaultStride,
		Checkpoints:      make([]indexeddeflate.Checkpoint, checkpointCount),
	}
	dictionary := bytes.Repeat([]byte{'d'}, 32<<10)
	for i := 1; i < checkpointCount; i++ {
		index.Checkpoints[i] = indexeddeflate.Checkpoint{
			UncompressedOffset: uint64(i) * indexeddeflate.DefaultStride,
			CompressedOffset:   uint64(i) * 100,
			Dictionary:         dictionary,
		}
	}
	var encodedIndex bytes.Buffer
	if _, err := index.WriteTo(&encodedIndex); err != nil {
		t.Fatal(err)
	}
	indexName := "restore-deflate-storage-bound.idx"
	if err := os.WriteFile(filepath.Join(restoreDir, indexName), encodedIndex.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	indexDigest := sha256Hex(encodedIndex.Bytes())
	identifier := machineIdentifierPlist(0xfedcba9876543210, 16)
	if err := os.WriteFile(filepath.Join(restoreDir, "machine-identifier.bin"), identifier, 0o600); err != nil {
		t.Fatal(err)
	}
	provenance := rangebacked.Manifest{
		SchemaVersion: 1, SizeBytes: uint64(len(rootBytes)), BlockBytes: 4096,
		AllowedHosts: []string{"example.invalid"},
		Sources: []rangebacked.Source{{
			ID: "unused-deflate-source", URL: "https://example.invalid/restore.ipsw", SizeBytes: index.CompressedSize,
			ETag: `"fixture-etag"`,
			Deflate: &rangebacked.DeflateMember{
				Name: "unused-member", CompressedSize: index.CompressedSize,
				UncompressedSize: index.UncompressedSize, CRC32: index.CRC32,
				IndexRootID: "restore-source", IndexPath: indexName, IndexSHA256: indexDigest,
			},
		}},
		LocalRoots: []rangebacked.LocalRoot{{ID: "restore-source", Path: restoreDir}},
		Extents: []rangebacked.Extent{{
			LogicalOffset: 0, Length: uint64(len(rootBytes)), LocalPath: "disk.img",
			LocalRootID: "restore-source", SHA256: sha256Hex(rootBytes),
		}},
	}
	mapBytes, err := json.Marshal(provenance)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "restore-source-map.json"), mapBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	reusableDir := filepath.Join(base, "reusable")
	if err := os.Mkdir(reusableDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(reusableDir, "disk.img"), rootBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	reusableInput := rangebacked.Manifest{
		SchemaVersion: 1, SizeBytes: uint64(len(rootBytes)), BlockBytes: 4096,
		LocalRoots: []rangebacked.LocalRoot{{ID: "reuse-source", Path: reusableDir}},
		Extents: []rangebacked.Extent{{
			LogicalOffset: 0, Length: uint64(len(rootBytes)), LocalPath: "disk.img",
			LocalRootID: "reuse-source", SHA256: sha256Hex(rootBytes),
		}},
	}
	reusableInputBytes, err := json.Marshal(reusableInput)
	if err != nil {
		t.Fatal(err)
	}
	reusableInputPath := filepath.Join(reusableDir, "input-map.json")
	if err := os.WriteFile(reusableInputPath, reusableInputBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	reusableManifestPath := filepath.Join(reusableDir, "range-map.json")
	reusablePackPath := filepath.Join(reusableDir, "disk.local.zst")
	if _, err := rangebacked.PackLocalExtents(context.Background(), reusableInputPath, reusableManifestPath, reusablePackPath, 6); err != nil {
		t.Fatal(err)
	}
	build := "23G93"
	monitor := newImporterStorageMonitor(t, storeDir, 40<<20)
	result, err := ImportRestoreOutput(context.Background(), ImportRequest{
		RestoreOutputDir: restoreDir, ImageStoreDir: storeDir, ImageID: "range-backed-candidate",
		GuestVersion: "14.6.1", GuestBuild: &build,
		ConsumeRestoreOutput: true, RangeBackedManifestPath: "restore-source-map.json",
		ReusablePackedManifestPath: reusableManifestPath, StorageMonitor: monitor,
	})
	if err != nil {
		t.Fatal(err)
	}
	manifest := result.Manifest
	if manifest.Root.Path != "disk.raw" || manifest.Root.RangeBackedManifestPath == nil || *manifest.Root.RangeBackedManifestPath != "range-map.json" ||
		manifest.Root.RangeBackedManifestSHA256 == nil || manifest.Root.SHA256 == nil || *manifest.Root.SHA256 != sha256Hex(rootBytes) {
		t.Fatalf("range-backed root metadata=%+v", manifest.Root)
	}
	if _, err := os.Stat(rootPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restore root was not consumed: %v", err)
	}
	rootAnchor, err := os.Stat(filepath.Join(result.Directory, "disk.raw"))
	if err != nil || rootAnchor.Size() != int64(len(rootBytes)) {
		t.Fatalf("sparse root identity anchor=%v err=%v", rootAnchor, err)
	}
	if allocated, ok := allocatedDiskBytes(rootAnchor); !ok || allocated != 0 {
		t.Fatalf("range-backed root anchor allocated %d bytes (known=%v), want 0", allocated, ok)
	}
	if result.LocalPack == nil || result.LocalPack.InputBytes != uint64(len(rootBytes)) || result.LocalPack.CompressedBytes < 40<<20 || !result.LocalPack.PackReused {
		t.Fatalf("local pack stats=%+v, want a reused pack larger than the import allocation bound", result.LocalPack)
	}
	sharedPackInfo, err := os.Stat(filepath.Join(result.Directory, "disk.local.zst"))
	if err != nil {
		t.Fatal(err)
	}
	reusablePackInfo, err := os.Stat(reusablePackPath)
	if err != nil || !os.SameFile(sharedPackInfo, reusablePackInfo) {
		t.Fatalf("imported local pack does not share the reusable inode: imported=%v reusable=%v err=%v", sharedPackInfo, reusablePackInfo, err)
	}
	converted, err := rangebacked.InspectManifest(filepath.Join(result.Directory, "range-map.json"), rangebacked.Options{CacheBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if converted.SourceRootSHA256 != *manifest.Root.SHA256 || len(converted.LocalRoots) != 1 || converted.LocalRoots[0].Path != result.Directory ||
		converted.Extents[0].LocalPath != "disk.local.zst" || converted.Extents[0].LocalCompressionFormat != "zstd" {
		t.Fatalf("tuple source map=%+v", converted)
	}
	localDevice, err := rangebacked.New(converted, rangebacked.Options{LocalDir: result.Directory, CacheBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	localStats, verifyLocalErr := localDevice.VerifyLocalExtents(context.Background())
	closeLocalErr := localDevice.Close()
	if verifyLocalErr != nil || closeLocalErr != nil || localStats.LocalExtents != 1 || localStats.LocalBytesVerified != uint64(len(rootBytes)) {
		t.Fatalf("verify compressed local extent stats=%+v verifyErr=%v closeErr=%v", localStats, verifyLocalErr, closeLocalErr)
	}
	if _, err := VerifyFiles(context.Background(), result.Directory, manifest); err != nil {
		t.Fatalf("verify imported range-backed tuple: %v", err)
	}
	if _, err := monitor.ReportAllocated(storage.ComponentBaseImageData, 0); !errors.Is(err, storage.ErrInvalidProgress) {
		t.Fatalf("monitor accepted writes after successful range-backed import completion: %v", err)
	}
}

func TestImportRangeBackedConsumesTemporaryOutputAcrossFilesystems(t *testing.T) {
	tmpfs := "/dev/shm"
	if info, err := os.Stat(tmpfs); err != nil || !info.IsDir() {
		t.Skip("/dev/shm is unavailable")
	}
	restoreDir, err := os.MkdirTemp(tmpfs, "macemu-range-import-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(restoreDir)
	storeDir := t.TempDir()
	restoreInfo, err := os.Stat(restoreDir)
	if err != nil {
		t.Fatal(err)
	}
	storeInfoStat, err := os.Stat(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	restoreStat, restoreOK := restoreInfo.Sys().(*syscall.Stat_t)
	storeStat, storeOK := storeInfoStat.Sys().(*syscall.Stat_t)
	if !restoreOK || !storeOK || restoreStat.Dev == storeStat.Dev {
		t.Skip("/dev/shm and the test directory do not use different filesystems")
	}

	rootBytes := bytes.Repeat([]byte("range-backed temporary root"), 4096)
	rootPath := filepath.Join(restoreDir, "disk.img")
	if err := os.WriteFile(rootPath, rootBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "aux.img"), importerAuxFixture(true), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "machine-identifier.bin"), machineIdentifierPlist(77, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	mapBytes, err := json.Marshal(rangebacked.Manifest{
		SchemaVersion: 1, SizeBytes: uint64(len(rootBytes)), BlockBytes: 4096,
		AllowedHosts: []string{"example.invalid"},
		LocalRoots:   []rangebacked.LocalRoot{{ID: "restore-source", Path: restoreDir}},
		Extents: []rangebacked.Extent{{
			LogicalOffset: 0, Length: uint64(len(rootBytes)), LocalPath: "disk.img",
			LocalRootID: "restore-source", SHA256: sha256Hex(rootBytes),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "range-map.json"), mapBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	reusableDir := filepath.Join(storeDir, "reusable")
	if err := os.Mkdir(reusableDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(reusableDir, "disk.img"), rootBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	reusableInputBytes, err := json.Marshal(rangebacked.Manifest{
		SchemaVersion: 1, SizeBytes: uint64(len(rootBytes)), BlockBytes: 4096,
		LocalRoots: []rangebacked.LocalRoot{{ID: "reusable-source", Path: reusableDir}},
		Extents: []rangebacked.Extent{{
			LogicalOffset: 0, Length: uint64(len(rootBytes)), LocalPath: "disk.img",
			LocalRootID: "reusable-source", SHA256: sha256Hex(rootBytes),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	reusableInputPath := filepath.Join(reusableDir, "input-map.json")
	if err := os.WriteFile(reusableInputPath, reusableInputBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	reusableManifestPath := filepath.Join(reusableDir, "range-map.json")
	reusablePackPath := filepath.Join(reusableDir, "disk.local.zst")
	if _, err := rangebacked.PackLocalExtents(context.Background(), reusableInputPath, reusableManifestPath, reusablePackPath, 6); err != nil {
		t.Fatal(err)
	}

	result, err := ImportRestoreOutput(context.Background(), ImportRequest{
		RestoreOutputDir: restoreDir, ImageStoreDir: storeDir, ImageID: "cross-filesystem-range-image",
		GuestVersion: "14.6.1", ConsumeRestoreOutput: true, RangeBackedManifestPath: "range-map.json",
		ReusablePackedManifestPath: reusableManifestPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.LocalPack == nil || !result.LocalPack.PackReused {
		t.Fatalf("cross-filesystem local pack stats=%+v, want a reused pack", result.LocalPack)
	}
	importedPackPath := filepath.Join(result.Directory, "disk.local.zst")
	importedPack, err := os.Stat(importedPackPath)
	if err != nil {
		t.Fatal(err)
	}
	reusablePack, err := os.Stat(reusablePackPath)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(importedPack, reusablePack) {
		t.Fatal("cross-filesystem reused pack unexpectedly shares the source inode")
	}
	importedPackBytes, err := os.ReadFile(importedPackPath)
	if err != nil {
		t.Fatal(err)
	}
	reusablePackBytes, err := os.ReadFile(reusablePackPath)
	if err != nil || !bytes.Equal(importedPackBytes, reusablePackBytes) {
		t.Fatalf("cross-filesystem reused pack copy differs from source: err=%v", err)
	}
	if _, err := os.Stat(rootPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary raw root was not reclaimed: %v", err)
	}
	if _, err := VerifyFiles(context.Background(), result.Directory, result.Manifest); err != nil {
		t.Fatalf("verify cross-filesystem imported tuple: %v", err)
	}
	for _, name := range []string{"aux.img", "machine-identifier.bin", "range-map.json", "disk.local.zst"} {
		if _, err := os.Stat(filepath.Join(restoreDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("temporary restore output %q was not reclaimed: %v", name, err)
		}
	}
}

func TestImportRangeBackedDerivesBudgetFromMeasuredPack(t *testing.T) {
	base := t.TempDir()
	restoreDir := filepath.Join(base, "restore")
	storeDir := filepath.Join(base, "store")
	if err := os.Mkdir(restoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rootBytes := make([]byte, 130<<20)
	state := uint32(0x5eed)
	for index := range rootBytes {
		state ^= state << 13
		state ^= state >> 17
		state ^= state << 5
		rootBytes[index] = byte(state)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "disk.img"), rootBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "aux.img"), importerAuxFixture(true), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "machine-identifier.bin"), machineIdentifierPlist(77, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	inputMap := rangebacked.Manifest{
		SchemaVersion: 1, SizeBytes: uint64(len(rootBytes)), BlockBytes: 4096,
		LocalRoots: []rangebacked.LocalRoot{{ID: "restore-source", Path: restoreDir}},
	}
	for offset := 0; offset < len(rootBytes); {
		length := len(rootBytes) - offset
		if length > 64<<20 {
			length = 64 << 20
		}
		inputMap.Extents = append(inputMap.Extents, rangebacked.Extent{
			LogicalOffset: uint64(offset), Length: uint64(length), LocalPath: "disk.img",
			LocalRootID: "restore-source", LocalOffset: uint64(offset),
			SHA256: sha256Hex(rootBytes[offset : offset+length]),
		})
		offset += length
	}
	mapBytes, err := json.Marshal(inputMap)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "range-map.json"), mapBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	monitor := newImporterStorageMonitor(t, storeDir, 128<<20)
	result, err := ImportRestoreOutput(context.Background(), ImportRequest{
		RestoreOutputDir: restoreDir, ImageStoreDir: storeDir, ImageID: "measured-range-backed-budget",
		GuestVersion: "14.6.1", ConsumeRestoreOutput: true, RangeBackedManifestPath: "range-map.json",
		StorageMonitor: monitor, DeriveRangeBackedBaseImageBudget: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.LocalPack == nil || result.LocalPack.CompressedBytes <= 128<<20 {
		t.Fatalf("local pack stats=%+v, want a pack larger than the monitor's initial 128 MiB budget", result.LocalPack)
	}
	if _, err := VerifyFiles(context.Background(), result.Directory, result.Manifest); err != nil {
		t.Fatalf("verify image after derived storage budget: %v", err)
	}
}

func TestImportRangeBackedFailurePreservesPreexistingPackOutput(t *testing.T) {
	base := t.TempDir()
	restoreDir := filepath.Join(base, "restore")
	storeDir := filepath.Join(base, "store")
	if err := os.Mkdir(restoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rootBytes := bytes.Repeat([]byte("r"), 4096)
	rootPath := filepath.Join(restoreDir, "disk.img")
	if err := os.WriteFile(rootPath, rootBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "aux.img"), importerAuxFixture(true), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "machine-identifier.bin"), machineIdentifierPlist(7, 16), 0o600); err != nil {
		t.Fatal(err)
	}
	mapBytes, err := json.Marshal(rangebacked.Manifest{
		SchemaVersion: 1, SizeBytes: uint64(len(rootBytes)), BlockBytes: 4096,
		AllowedHosts: []string{"example.invalid"},
		LocalRoots:   []rangebacked.LocalRoot{{ID: "restore-source", Path: restoreDir}},
		Extents: []rangebacked.Extent{{
			LogicalOffset: 0, Length: uint64(len(rootBytes)), LocalPath: "disk.img",
			LocalRootID: "restore-source", SHA256: sha256Hex(rootBytes),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	mapPath := filepath.Join(restoreDir, "restore-source-map.json")
	if err := os.WriteFile(mapPath, mapBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	packPath := filepath.Join(restoreDir, "disk.local.zst")
	preexisting := []byte("preserve-existing-private-output")
	if err := os.WriteFile(packPath, preexisting, 0o600); err != nil {
		t.Fatal(err)
	}
	build := "23G93"
	if _, err := ImportRestoreOutput(context.Background(), ImportRequest{
		RestoreOutputDir: restoreDir, ImageStoreDir: storeDir, ImageID: "range-backed-collision",
		GuestVersion: "14.6.1", GuestBuild: &build,
		ConsumeRestoreOutput: true, RangeBackedManifestPath: filepath.Base(mapPath),
	}); err == nil {
		t.Fatal("range-backed import unexpectedly replaced a preexisting packed output")
	}
	for path, want := range map[string][]byte{rootPath: rootBytes, mapPath: mapBytes, packPath: preexisting} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("input %s changed after failed import: err=%v", filepath.Base(path), err)
		}
	}
	if _, err := os.Stat(filepath.Join(storeDir, "range-backed-collision")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed import retained a partial tuple: %v", err)
	}
}

func TestImportStripedRestoreOutputPreservesDescriptorAndVerifiesNBDContent(t *testing.T) {
	base := t.TempDir()
	restoreDir := filepath.Join(base, "restore")
	storeDir := filepath.Join(base, "images")
	if err := os.Mkdir(restoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	shardRootA, shardRootB := t.TempDir(), t.TempDir()
	const shardBytes = uint64(2 << 20)
	striped, err := stripenbd.CreateShards([]stripenbd.Shard{
		{Path: filepath.Join(shardRootA, "root-a.shard"), SizeBytes: shardBytes},
		{Path: filepath.Join(shardRootB, "root-b.shard"), SizeBytes: shardBytes},
	}, 4096)
	if err != nil {
		t.Fatal(err)
	}
	header := make([]byte, 32)
	copy(header[:4], []byte{'Q', 'F', 'I', 0xfb})
	binary.BigEndian.PutUint32(header[4:8], 3)
	binary.BigEndian.PutUint32(header[20:24], 12)
	binary.BigEndian.PutUint64(header[24:32], 64<<20)
	if _, err := striped.WriteAt(header, 0); err != nil {
		t.Fatal(err)
	}
	if err := stripenbd.WriteDescriptor(filepath.Join(restoreDir, "disk.stripes.json"), striped.Descriptor()); err != nil {
		t.Fatal(err)
	}
	if err := striped.Close(); err != nil {
		t.Fatal(err)
	}
	marker := []byte("MACEMU-STRIPED-QCOW2\n67108864\n")
	if err := os.WriteFile(filepath.Join(restoreDir, "disk.img"), marker, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "aux.img"), importerAuxFixture(true), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "machine-identifier.bin"), machineIdentifierPlist(78, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := ImportRestoreOutput(context.Background(), ImportRequest{
		RestoreOutputDir: restoreDir, ImageStoreDir: storeDir, ImageID: "striped-restore-root",
		GuestVersion: "14.6.1", ConsumeRestoreOutput: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Manifest.SchemaVersion != StripedSchemaVersion || result.Manifest.Root.Format != "qcow2" ||
		result.Manifest.Root.Path != "disk.img" || result.Manifest.Root.StorageDescriptorPath == nil ||
		*result.Manifest.Root.StorageDescriptorPath != "disk.stripes.json" {
		t.Fatalf("striped root manifest=%+v", result.Manifest.Root)
	}
	verified, err := VerifyFiles(context.Background(), result.Directory, result.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	if verified.RootFormat != "qcow2" || verified.RootBytes != int64(2*shardBytes) || verified.RootVirtualBytes != 64<<20 {
		t.Fatalf("verified striped root=%+v", verified)
	}
	if _, err := os.Stat(filepath.Join(result.Directory, "disk.stripes.json")); err != nil {
		t.Fatalf("imported descriptor: %v", err)
	}
}

func TestImportRestoreOutputPreservesQCOW2RootFormat(t *testing.T) {
	for _, consume := range []bool{false, true} {
		name := "copy"
		if consume {
			name = "consume"
		}
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			restoreDir := filepath.Join(base, "restore")
			storeDir := filepath.Join(base, "store")
			if err := os.Mkdir(restoreDir, 0o700); err != nil {
				t.Fatal(err)
			}
			rootBytes := qcow2RootFixture(64 << 20)
			if err := os.WriteFile(filepath.Join(restoreDir, "disk.img"), rootBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(restoreDir, "aux.img"), importerAuxFixture(true), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(restoreDir, "machine-identifier.bin"), machineIdentifierPlist(77, 1), 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := ImportRestoreOutput(context.Background(), ImportRequest{
				RestoreOutputDir: restoreDir, ImageStoreDir: storeDir, ImageID: "qcow2-" + name,
				GuestVersion: "14.6.1", ConsumeRestoreOutput: consume,
			})
			if err != nil {
				t.Fatal(err)
			}
			if result.Manifest.Root.Format != "qcow2" || result.Manifest.Root.Path != "disk.qcow2" {
				t.Fatalf("root manifest=%+v, want QCOW2 disk path and format", result.Manifest.Root)
			}
			storedRoot, err := os.ReadFile(filepath.Join(result.Directory, result.Manifest.Root.Path))
			if err != nil || !bytes.Equal(storedRoot, rootBytes) {
				t.Fatalf("stored QCOW2 root changed: err=%v", err)
			}
			verified, err := VerifyFiles(context.Background(), result.Directory, result.Manifest)
			if err != nil {
				t.Fatal(err)
			}
			if verified.RootFormat != "qcow2" || verified.RootBytes != int64(len(rootBytes)) ||
				verified.RootVirtualBytes != 64<<20 || verified.RootSHA256 != *result.Manifest.Root.SHA256 {
				t.Fatalf("QCOW2 verification=%+v", verified)
			}
			wrongFormat := result.Manifest
			wrongFormat.Root.Format = "raw"
			if _, err := VerifyFiles(context.Background(), result.Directory, wrongFormat); err == nil || !strings.Contains(err.Error(), "does not match file format") {
				t.Fatalf("mismatched raw manifest verification error=%v", err)
			}
			_, sourceErr := os.Lstat(filepath.Join(restoreDir, "disk.img"))
			if consume && !errors.Is(sourceErr, os.ErrNotExist) {
				t.Fatalf("consumed source QCOW2 remains: %v", sourceErr)
			}
			if !consume && sourceErr != nil {
				t.Fatalf("copy import removed source QCOW2: %v", sourceErr)
			}
		})
	}
}

func TestImportRestoreOutputIsIdempotentForNormalizedAux(t *testing.T) {
	base := t.TempDir()
	restoreDir := filepath.Join(base, "restore")
	if err := os.Mkdir(restoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "disk.img"), []byte("root"), 0o600); err != nil {
		t.Fatal(err)
	}
	wrapped := importerAuxFixture(true)
	if err := os.WriteFile(filepath.Join(restoreDir, "aux.img"), wrapped[16<<10:], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "machine-identifier.bin"), machineIdentifierPlist(12, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := ImportRestoreOutput(context.Background(), ImportRequest{
		RestoreOutputDir: restoreDir, ImageStoreDir: filepath.Join(base, "store"), ImageID: "normalized-candidate", GuestVersion: "14.6.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Manifest.Aux.HeaderRemovedBytes == nil || *result.Manifest.Aux.HeaderRemovedBytes != 0 {
		t.Fatalf("already-normalized aux provenance=%+v", result.Manifest.Aux)
	}
	original, err := os.ReadFile(filepath.Join(result.Directory, "aux.img"))
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := os.ReadFile(filepath.Join(result.Directory, "aux.img.trimmed"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, normalized) {
		t.Fatal("importing an already-normalized aux image changed its bytes")
	}
	if *result.Manifest.Aux.SHA256 != *result.Manifest.Aux.SourceSHA256 {
		t.Fatal("already-normalized source and output digest differ")
	}
}

func TestImportRestoreOutputConsumesFilesOnSameFilesystem(t *testing.T) {
	base := t.TempDir()
	restoreDir := filepath.Join(base, "restore")
	storeDir := filepath.Join(base, "store")
	if err := os.Mkdir(restoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	root := []byte("root disk bytes")
	if err := os.WriteFile(filepath.Join(restoreDir, "disk.img"), root, 0o600); err != nil {
		t.Fatal(err)
	}
	originalAux := importerAuxFixture(true)
	if err := os.WriteFile(filepath.Join(restoreDir, "aux.img"), originalAux, 0o600); err != nil {
		t.Fatal(err)
	}
	rootInfoBefore, err := os.Stat(filepath.Join(restoreDir, "disk.img"))
	if err != nil {
		t.Fatal(err)
	}
	auxInfoBefore, err := os.Stat(filepath.Join(restoreDir, "aux.img"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "machine-identifier.bin"), machineIdentifierPlist(55, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	// The root and original aux are moved without allocating duplicate disk data;
	// the bound covers the new normalized aux output and manifest.
	monitor := newImporterStorageMonitor(t, storeDir, 40<<20)
	result, err := ImportRestoreOutput(context.Background(), ImportRequest{
		RestoreOutputDir: restoreDir, ImageStoreDir: storeDir, ImageID: "consumed-candidate",
		GuestVersion: "14.6.1", ConsumeRestoreOutput: true, StorageMonitor: monitor,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"disk.img", "aux.img"} {
		if _, err := os.Lstat(filepath.Join(restoreDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("consumed restore output %q still exists: %v", name, err)
		}
	}
	importedRoot, err := os.ReadFile(filepath.Join(result.Directory, "disk.raw"))
	if err != nil || !bytes.Equal(importedRoot, root) {
		t.Fatalf("moved root content=%q error=%v", importedRoot, err)
	}
	rootInfoAfter, err := os.Stat(filepath.Join(result.Directory, "disk.raw"))
	if err != nil || !os.SameFile(rootInfoBefore, rootInfoAfter) {
		t.Fatalf("root output was copied instead of moved: before=%v after=%v error=%v", rootInfoBefore, rootInfoAfter, err)
	}
	importedAux, err := os.ReadFile(filepath.Join(result.Directory, "aux.img"))
	if err != nil || !bytes.Equal(importedAux, originalAux) {
		t.Fatalf("preserved aux bytes differ after move: error=%v", err)
	}
	auxInfoAfter, err := os.Stat(filepath.Join(result.Directory, "aux.img"))
	if err != nil || !os.SameFile(auxInfoBefore, auxInfoAfter) {
		t.Fatalf("original aux output was copied instead of moved: before=%v after=%v error=%v", auxInfoBefore, auxInfoAfter, err)
	}
	if _, err := monitor.ReportAllocated(storage.ComponentBaseImageData, 0); !errors.Is(err, storage.ErrInvalidProgress) {
		t.Fatalf("monitor accepted writes after successful import completion: %v", err)
	}
}

func TestImportRestoreOutputReportsAndResetsStorageProgress(t *testing.T) {
	base := t.TempDir()
	restoreDir := filepath.Join(base, "restore")
	storeDir := filepath.Join(base, "store")
	if err := os.Mkdir(restoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "disk.img"), []byte("allocated root bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "aux.img"), importerAuxFixture(true), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "machine-identifier.bin"), machineIdentifierPlist(56, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	monitor := newImporterStorageMonitor(t, storeDir, 1)
	_, err := ImportRestoreOutput(context.Background(), ImportRequest{
		RestoreOutputDir: restoreDir, ImageStoreDir: storeDir, ImageID: "over-bound-candidate",
		GuestVersion: "14.6.1", StorageMonitor: monitor,
	})
	if !errors.Is(err, storage.ErrResourceEstimateRequired) {
		t.Fatalf("over-bound import error=%v, want resource estimate required", err)
	}
	if _, err := os.Stat(filepath.Join(storeDir, "over-bound-candidate")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial tuple remains after storage bound failure: %v", err)
	}
	if _, err := monitor.ReportAllocated(storage.ComponentBaseImageData, 0); err != nil {
		t.Fatalf("monitor was not reset after importer cleanup: %v", err)
	}
}

func newImporterStorageMonitor(t *testing.T, storeDir string, baseImageLimit uint64) *storage.Monitor {
	t.Helper()
	knownZero := storage.Bound{Known: true}
	monitor, _, err := storage.NewMonitor(storeDir, storage.Inputs{
		BaseImageDataBytes:          storage.Bound{Bytes: baseImageLimit, Known: true},
		SourcePageCacheGrowthBytes:  storage.Bound{Known: true},
		DownloadExtractionPeakBytes: knownZero,
		BuildToolchainBytes:         knownZero,
		RunRootAuxCopyBytes:         knownZero,
		RunWritableGrowthBytes:      knownZero,
		JobSourceArchiveBytes:       knownZero,
		JobSourceExtractedBytes:     knownZero,
		JobArtifactBytes:            knownZero,
		RetainedFreeSpaceBytes:      knownZero,
	})
	if err != nil {
		t.Fatalf("storage.NewMonitor: %v", err)
	}
	return monitor
}

func TestImportRestoreOutputRejectsBadInputAndCleansPartialTuple(t *testing.T) {
	for _, test := range []struct {
		name       string
		identifier []byte
		aux        []byte
		consume    bool
		want       string
	}{
		{name: "invalid machine identifier", identifier: []byte("not a plist"), aux: importerAuxFixture(true), consume: true, want: "binary plist"},
		{name: "ambiguous aux data", identifier: machineIdentifierPlist(1, 1), aux: []byte("unknown aux"), want: "source size"},
	} {
		t.Run(test.name, func(t *testing.T) {
			base := t.TempDir()
			restoreDir := filepath.Join(base, "restore")
			storeDir := filepath.Join(base, "store")
			if err := os.Mkdir(restoreDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(restoreDir, "disk.img"), []byte("root"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(restoreDir, "aux.img"), test.aux, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(restoreDir, "machine-identifier.bin"), test.identifier, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := ImportRestoreOutput(context.Background(), ImportRequest{
				RestoreOutputDir: restoreDir, ImageStoreDir: storeDir, ImageID: "failed-candidate", GuestVersion: "14.6.1", ConsumeRestoreOutput: test.consume,
			})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("import error=%v, want substring %q", err, test.want)
			}
			if test.name == "ambiguous aux data" && !errors.Is(err, ErrImageFormatAmbiguous) {
				t.Fatalf("ambiguous aux error=%v does not expose IMAGE_FORMAT_AMBIGUOUS", err)
			}
			if _, statErr := os.Stat(filepath.Join(storeDir, "failed-candidate")); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("partial image tuple remains after failure: %v", statErr)
			}
			if test.consume {
				for _, name := range []string{"disk.img", "aux.img"} {
					info, statErr := os.Stat(filepath.Join(restoreDir, name))
					if statErr != nil || info.Mode().Perm() != 0o600 {
						t.Fatalf("failed import did not restore source %q and mode 0600: info=%v error=%v", name, info, statErr)
					}
				}
			}
		})
	}
}

func TestImportRestoreOutputDoesNotReplaceExistingImageID(t *testing.T) {
	base := t.TempDir()
	restoreDir := filepath.Join(base, "restore")
	storeDir := filepath.Join(base, "store")
	if err := os.Mkdir(restoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(storeDir, "immutable-candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := ImportRestoreOutput(context.Background(), ImportRequest{
		RestoreOutputDir: restoreDir, ImageStoreDir: storeDir, ImageID: "immutable-candidate", GuestVersion: "14.6.1",
	})
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing ID error=%v, want os.ErrExist", err)
	}
}

func importerAuxFixture(wrapped bool) []byte {
	const (
		headerBytes = 16 << 10
		payloadSize = 32 << 20
		bankSize    = 512 << 10
		nvramOffset = 0x00a00000
		eanOffset   = 0x01a00000
		eanBytes    = 0x00600000
		eanPage     = 0x1000
		eanCRCAt    = 0x0ffc
	)
	base := make([]byte, payloadSize)
	writeBank := func(bank []byte, generation uint32) {
		writeImporterCHRPHeader(bank[:16], 0x5a, 0x20, "nvram")
		writeImporterCHRPPartition(bank[0x20:0x60000], 0x71, "common", "restore-perform-shutdown=SHUTDOWN", "restore-outcome=initial_engine_success")
		writeImporterCHRPPartition(bank[0x60000:], 0x70, "system", "auto-boot=true", "boop-storage-nonces=12345678901234567890123456789012", "boop-storage-misc=111", "boot-volume=type:container:group", "boot-args=", "bootdelay=0")
		binary.LittleEndian.PutUint32(bank[0x14:0x18], generation)
		binary.LittleEndian.PutUint32(bank[0x10:0x14], adler32.Checksum(bank[0x14:]))
	}
	writeBank(base[nvramOffset:nvramOffset+bankSize], 2)
	writeBank(base[nvramOffset+bankSize:nvramOffset+2*bankSize], 1)
	ean := base[eanOffset : eanOffset+eanBytes]
	manifest := []byte("synthetic-localpolicy-manifest")
	slotBytes := eanPage
	copy(ean[eanPage:eanPage+len(manifest)], manifest)
	binary.LittleEndian.PutUint32(ean[0:4], 1)
	binary.LittleEndian.PutUint32(ean[4:8], 0xeaea_eaea)
	binary.LittleEndian.PutUint32(ean[8:12], 1)
	binary.LittleEndian.PutUint32(ean[0x0c:0x10], eanBytes)
	binary.LittleEndian.PutUint32(ean[0x10:0x14], uint32(eanPage+slotBytes))
	copy(ean[0x1ec:0x1f0], "ktpa")
	binary.LittleEndian.PutUint32(ean[0x1f0:0x1f4], eanPage)
	binary.LittleEndian.PutUint32(ean[0x1f4:0x1f8], uint32(slotBytes))
	binary.LittleEndian.PutUint32(ean[0x1f8:0x1fc], 1)
	binary.LittleEndian.PutUint32(ean[0x1fc:0x200], crc32.ChecksumIEEE(ean[eanPage:eanPage+slotBytes]))
	binary.LittleEndian.PutUint32(ean[eanCRCAt:eanCRCAt+4], crc32.ChecksumIEEE(ean[:eanCRCAt]))
	if !wrapped {
		return base
	}
	result := make([]byte, headerBytes+payloadSize)
	copy(result[:8], []byte{0xa5, 0xd5, 0xb3, 0xfe, 0x97, 0xad, 0x1d, 0x27})
	binary.LittleEndian.PutUint32(result[8:12], 2)
	binary.LittleEndian.PutUint32(result[0x10:0x14], 1)
	copy(result[headerBytes:], base)
	return result
}

func writeImporterCHRPPartition(partition []byte, signature byte, name string, entries ...string) {
	writeImporterCHRPHeader(partition[:16], signature, len(partition), name)
	position := 16
	for _, entry := range entries {
		copy(partition[position:], entry)
		position += len(entry)
		partition[position] = 0
		position++
	}
}

func writeImporterCHRPHeader(header []byte, signature byte, length int, name string) {
	clear(header)
	header[0] = signature
	binary.LittleEndian.PutUint16(header[2:4], uint16(length/16))
	copy(header[4:16], name)
	sum := uint32(header[0])
	for _, value := range header[2:16] {
		sum += uint32(value)
		sum = (sum & 0xff) + (sum >> 8)
	}
	header[1] = byte(sum)
}

func allocatedDiskBytes(info os.FileInfo) (int64, bool) {
	value := reflect.ValueOf(info.Sys())
	if value.Kind() == reflect.Pointer {
		value = value.Elem()
	}
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return 0, false
	}
	blocks := value.FieldByName("Blocks")
	if !blocks.IsValid() {
		return 0, false
	}
	switch blocks.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return blocks.Int() * 512, true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return int64(blocks.Uint() * 512), true
	default:
		return 0, false
	}
}
