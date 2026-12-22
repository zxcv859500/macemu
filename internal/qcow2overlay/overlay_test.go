package qcow2overlay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/auxnormalize"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/storage"
	"github.com/zxcv859500/macemu/internal/stripenbd"
)

func TestRangeMapReadThroughFallsBackOnlyForUnmappedGuestLBAs(t *testing.T) {
	const diskBytes = 8192
	mapped, err := rangebacked.New(rangebacked.Manifest{
		SchemaVersion: 1,
		SizeBytes:     diskBytes,
		BlockBytes:    512,
		Extents:       []rangebacked.Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}, rangebacked.Options{CacheBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	sourceBytes := make([]byte, diskBytes)
	for index := range sourceBytes {
		sourceBytes[index] = byte(index%251 + 1)
	}
	device := &rangeMapReadThroughDevice{mapped: mapped, fallback: bytes.NewReader(sourceBytes)}
	buffer := make([]byte, 1024)
	if read, err := device.ReadAt(buffer, 3584); read != len(buffer) || err != nil {
		t.Fatalf("cross-boundary read=(%d,%v), want (%d,nil)", read, err, len(buffer))
	}
	for index, value := range buffer[:512] {
		if value != 0 {
			t.Fatalf("mapped zero byte %d=%#x, want zero", index, value)
		}
	}
	if !bytes.Equal(buffer[512:], sourceBytes[4096:4608]) {
		t.Fatal("unmapped suffix was not read from the original source")
	}
	if !device.ReadOnly() {
		t.Fatal("range-map read-through device must stay read-only")
	}
}

func TestVerifyRangeBackedBaseIdentityBindsMapToImageRoot(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	rootSHA256 := digest([]byte("source QCOW2 bytes"))
	manifest := rangebacked.Manifest{
		SchemaVersion:    1,
		SizeBytes:        4096,
		BlockBytes:       4096,
		SourceRootSHA256: rootSHA256,
		Extents:          []rangebacked.Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "root.map.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := InspectRangeBackedBaseIdentity(path, rootSHA256); err != nil || got != 4096 {
		t.Fatalf("mapped root size=%d err=%v, want 4096", got, err)
	}
	if err := VerifyRangeBackedBaseIdentity(path, rootSHA256, 4096); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRangeBackedBaseIdentity(path, digest([]byte("other root")), 4096); err == nil {
		t.Fatal("range map with a different root digest was accepted")
	}
	if err := VerifyRangeBackedBaseIdentity(path, rootSHA256, 8192); err == nil {
		t.Fatal("range map with a different virtual size was accepted")
	}
}

func TestWritableOverlayDescriptorFiltersShardAtRetainedFloor(t *testing.T) {
	lowRoot := filepath.Join(t.TempDir(), "low-root")
	if err := os.Mkdir(lowRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	healthyRoot := filepath.Join(t.TempDir(), "healthy-root")
	if err := os.Mkdir(healthyRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	lowFree, err := storage.AvailableBytes(lowRoot)
	if err != nil {
		t.Fatal(err)
	}
	healthyFree, err := storage.AvailableBytes(healthyRoot)
	if err != nil {
		t.Fatal(err)
	}
	if lowFree <= 32<<20 || healthyFree <= 128<<20 {
		t.Skip("test filesystems need headroom to model low and healthy shards")
	}

	descriptor, err := writableOverlayDescriptor(stripenbd.Descriptor{Shards: []stripenbd.DescriptorShard{
		{Path: filepath.Join(lowRoot, "base.shard"), SizeBytes: 1 << 20, MinFreeBytes: lowFree - (32 << 20)},
		{Path: filepath.Join(healthyRoot, "base.shard"), SizeBytes: 1 << 20, MinFreeBytes: healthyFree - (128 << 20)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(descriptor.Shards) != 1 || descriptor.Shards[0].Path != filepath.Join(healthyRoot, "base.shard") {
		t.Fatalf("writable overlay shards=%+v, want only the filesystem with more than 64 MiB of headroom", descriptor.Shards)
	}
}

func TestWritableOverlayLayoutUsesRunDirectoryWhenBudgetFits(t *testing.T) {
	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	baseRoot := filepath.Join(t.TempDir(), "base")
	if err := os.Mkdir(baseRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	available, err := storage.AvailableBytes(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if available <= 70<<20 {
		t.Skip("test filesystem needs more than 70 MiB for bounded overlay placement")
	}
	base := stripenbd.Descriptor{Shards: []stripenbd.DescriptorShard{{
		Path: filepath.Join(baseRoot, "base.shard"), SizeBytes: 1 << 20, MinFreeBytes: 4 << 20,
	}}}

	layout, retained, err := writableOverlayLayout(base, runDir, 1<<20, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(layout.Shards) != 1 || filepath.Dir(layout.Shards[0].Path) != runDir {
		t.Fatalf("overlay layout=%+v, want one shard under the durable run directory", layout.Shards)
	}
	if retained != 4<<20 {
		t.Fatalf("retained floor=%d, want the larger base filesystem floor of %d", retained, 4<<20)
	}
}

func TestWritableOverlayLayoutFallsBackWhenRunDirectoryCannotHoldBudget(t *testing.T) {
	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	baseRoot := filepath.Join(t.TempDir(), "base")
	if err := os.Mkdir(baseRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	available, err := storage.AvailableBytes(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if available <= 70<<20 {
		t.Skip("test filesystem needs more than 70 MiB for base-overlay fallback")
	}
	basePath := filepath.Join(baseRoot, "base.shard")
	base := stripenbd.Descriptor{Shards: []stripenbd.DescriptorShard{{
		Path: basePath, SizeBytes: 1 << 20,
	}}}

	layout, retained, err := writableOverlayLayout(base, runDir, available, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(layout.Shards) != 1 || layout.Shards[0].Path != basePath {
		t.Fatalf("overlay layout=%+v, want fallback to the base shard filesystem", layout.Shards)
	}
	if retained != 1<<20 {
		t.Fatalf("retained floor=%d, want requested fallback floor %d", retained, 1<<20)
	}
}

func TestWritableOverlayLayoutCombinesRunAndBaseFilesystems(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("independent workspace and tmpfs filesystems are exercised on Linux")
	}
	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	baseRoot, err := os.MkdirTemp("/dev/shm", "macemu-overlay-layout-")
	if err != nil {
		t.Skipf("independent tmpfs is unavailable: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(baseRoot) })
	filesystems, err := stripenbd.UniqueFilesystemPaths([]string{runDir, baseRoot})
	if err != nil {
		t.Fatal(err)
	}
	if len(filesystems) != 2 {
		t.Skip("workspace and tmpfs share one filesystem")
	}

	const growthBudget = uint64(2 << 30)
	const requestedFloor = uint64(64 << 20)
	const baseFloor = uint64(32 << 20)
	runAvailable, err := storage.AvailableBytes(runDir)
	if err != nil {
		t.Fatal(err)
	}
	baseAvailable, err := storage.AvailableBytes(baseRoot)
	if err != nil {
		t.Fatal(err)
	}
	if runAvailable >= growthBudget+requestedFloor+(64<<20) || baseAvailable >= growthBudget+baseFloor+(64<<20) {
		t.Skip("one filesystem alone can hold the requested bounded growth")
	}
	if runAvailable+baseAvailable < growthBudget+requestedFloor+(128<<20) {
		t.Skip("aggregate filesystem capacity is below the bounded growth plus reserves")
	}

	base := stripenbd.Descriptor{Shards: []stripenbd.DescriptorShard{{
		Path: filepath.Join(baseRoot, "base.shard"), SizeBytes: 1 << 20, MinFreeBytes: baseFloor,
	}}}
	layout, retained, err := writableOverlayLayout(base, runDir, growthBudget, requestedFloor)
	if err != nil {
		t.Fatal(err)
	}
	if len(layout.Shards) != 2 {
		t.Fatalf("overlay layout has %d shards, want one on each filesystem: %+v", len(layout.Shards), layout.Shards)
	}
	roots := make([]string, 0, len(layout.Shards))
	var retainedByShards uint64
	for _, shard := range layout.Shards {
		roots = append(roots, filepath.Dir(shard.Path))
		if shard.MinFreeBytes == 0 {
			t.Fatalf("overlay shard %q has no per-filesystem retained floor", shard.Path)
		}
		retainedByShards += shard.MinFreeBytes
	}
	uniqueRoots, err := stripenbd.UniqueFilesystemPaths(roots)
	if err != nil {
		t.Fatal(err)
	}
	if len(uniqueRoots) != 2 {
		t.Fatalf("overlay roots=%v, want two distinct filesystems", roots)
	}
	if retained < requestedFloor || retainedByShards != retained {
		t.Fatalf("retained floor=%d, shard reserves=%d, requested=%d", retained, retainedByShards, requestedFloor)
	}
}

func TestCreateStripedOverlayKeepsPerFilesystemReserves(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("independent workspace and tmpfs filesystems are exercised on Linux")
	}
	runDir := t.TempDir()
	workspaceRoot := filepath.Join(runDir, "workspace-root")
	if err := os.Mkdir(workspaceRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	tmpfsRoot, err := os.MkdirTemp("/dev/shm", "macemu-overlay-shard-")
	if err != nil {
		t.Skipf("independent tmpfs is unavailable: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpfsRoot) })
	roots, err := stripenbd.UniqueFilesystemPaths([]string{workspaceRoot, tmpfsRoot})
	if err != nil {
		t.Fatal(err)
	}
	if len(roots) != 2 {
		t.Skip("workspace and tmpfs share one filesystem")
	}

	const logicalCapacity = uint64(64 << 20)
	const perFilesystemFloor = uint64(1 << 20)
	base := stripenbd.Descriptor{Shards: []stripenbd.DescriptorShard{
		{Path: filepath.Join(workspaceRoot, "base-workspace.shard"), SizeBytes: logicalCapacity, MinFreeBytes: perFilesystemFloor},
		{Path: filepath.Join(tmpfsRoot, "base-tmpfs.shard"), SizeBytes: logicalCapacity, MinFreeBytes: perFilesystemFloor},
	}}
	endpoint, err := createStripedOverlay(context.Background(), runDir, filepath.Join(runDir, "overlay.shards.json"), base, logicalCapacity, 2*perFilesystemFloor)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := errors.Join(endpoint.close(), endpoint.removeFiles()); err != nil {
			t.Errorf("clean up striped overlay: %v", err)
		}
	})

	descriptor := endpoint.store.Descriptor()
	if len(descriptor.Shards) != 2 {
		t.Fatalf("overlay descriptor has %d shards, want two: %+v", len(descriptor.Shards), descriptor.Shards)
	}
	shardRoots := make([]string, 0, len(descriptor.Shards))
	for _, shard := range descriptor.Shards {
		shardRoots = append(shardRoots, filepath.Dir(shard.Path))
		if shard.MinFreeBytes != perFilesystemFloor {
			t.Errorf("shard %q retained floor=%d, want %d", shard.Path, shard.MinFreeBytes, perFilesystemFloor)
		}
	}
	uniqueShardRoots, err := stripenbd.UniqueFilesystemPaths(shardRoots)
	if err != nil {
		t.Fatal(err)
	}
	if len(uniqueShardRoots) != 2 {
		t.Fatalf("overlay shard roots=%v, want two distinct filesystems", shardRoots)
	}
}

func TestWritableOverlayRetainedFloorCreditsUnselectedFilesystem(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("independent tmpfs verification is exercised on Linux")
	}
	if _, err := os.Stat("/dev/shm"); err != nil {
		t.Skip("/dev/shm is unavailable")
	}
	selectedRoot, err := os.MkdirTemp(".", "macemu-selected-root-")
	if err != nil {
		t.Skipf("create selected overlay filesystem root: %v", err)
	}
	selectedRoot, err = filepath.Abs(selectedRoot)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(selectedRoot) })
	unselectedRoot, err := os.MkdirTemp("/dev/shm", "macemu-excluded-root-")
	if err != nil {
		t.Skipf("create independent tmpfs root: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(unselectedRoot) })
	selectedFree, err := storage.AvailableBytes(selectedRoot)
	if err != nil {
		t.Fatal(err)
	}
	unselectedFree, err := storage.AvailableBytes(unselectedRoot)
	if err != nil {
		t.Fatal(err)
	}
	if selectedFree <= 128<<20 || unselectedFree <= 32<<20 {
		t.Skip("test filesystems need headroom to model writable and excluded shards")
	}

	base := stripenbd.Descriptor{Shards: []stripenbd.DescriptorShard{
		{Path: filepath.Join(selectedRoot, "base.shard"), SizeBytes: 1 << 20, MinFreeBytes: selectedFree - (128 << 20)},
		{Path: filepath.Join(unselectedRoot, "base.shard"), SizeBytes: 1 << 20, MinFreeBytes: unselectedFree - (32 << 20)},
	}}
	writable, err := writableOverlayDescriptor(base)
	if err != nil {
		t.Fatal(err)
	}
	if len(writable.Shards) != 1 || filepath.Dir(writable.Shards[0].Path) != selectedRoot {
		t.Fatalf("writable overlay shards=%+v, want only the selected root filesystem", writable.Shards)
	}
	const requestedFloor = uint64(1 << 30)
	got, err := writableOverlayRetainedFloor(base, writable, selectedRoot, requestedFloor)
	if err != nil {
		t.Fatal(err)
	}
	want := uint64(0)
	if unselectedFree < requestedFloor {
		want = requestedFloor - unselectedFree
	}
	tolerance := uint64(1 << 20)
	if got > want+tolerance || got+tolerance < want {
		t.Fatalf("overlay retained floor=%d, want approximately %d after crediting untouched filesystem free space %d", got, want, unselectedFree)
	}
}

func TestPrepareCreatesPrivateQualifiedOverlay(t *testing.T) {
	request, rootPath, qemuImg := overlayFixture(t, "raw", true)
	before := fileDigest(t, rootPath)
	overlay, err := Prepare(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(overlay.Path)
	if err != nil || info.Mode().Perm() != 0o600 || !info.Mode().IsRegular() {
		t.Fatalf("overlay info=%v error=%v, want private regular file", info, err)
	}
	if overlay.ECIDDecimal != "1" || overlay.BasePath != rootPath || overlay.BaseFormat != "raw" || overlay.VirtualBytes != 64<<10 || overlay.BaseSHA256 != before {
		t.Fatalf("overlay metadata=%+v", overlay)
	}
	auxInfo, err := os.Stat(overlay.AuxPath)
	if err != nil || auxInfo.Size() != auxBytes || auxInfo.Mode().Perm() != 0o600 {
		t.Fatalf("writable AUX info=%v error=%v, want mode 600 and %d bytes", auxInfo, err, auxBytes)
	}
	auxAllocated, err := storage.AllocatedBytes(overlay.AuxPath)
	if err != nil || auxAllocated >= 1<<20 {
		t.Fatalf("zero-filled writable AUX allocation=%d error=%v, want under 1 MiB", auxAllocated, err)
	}
	if after := fileDigest(t, rootPath); after != before {
		t.Fatalf("immutable base digest changed: before=%s after=%s", before, after)
	}
	if _, err := os.Stat(qemuImg); err != nil {
		t.Fatal(err)
	}
	if err := overlay.RemoveAfterQEMUExit(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(overlay.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("overlay remains after cleanup: %v", err)
	}
	if _, err := os.Stat(overlay.AuxPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("writable AUX remains after cleanup: %v", err)
	}
}

func TestPrepareUsesTuplePinnedRangeMapForFirstBoot(t *testing.T) {
	request, rootPath, _ := overlayFixture(t, "raw", false)
	request.Qualification = true
	request.ProfileGuestDiskAccess = true
	imageDir := filepath.Join(request.ImageStoreDir, request.ImageID)
	manifest, err := imagemanifest.LoadPrivate(request.ImageStoreDir, request.ImageID)
	if err != nil {
		t.Fatal(err)
	}
	rootBytes, err := os.ReadFile(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	mapManifest := rangebacked.Manifest{
		SchemaVersion: 1, SizeBytes: uint64(len(rootBytes)), BlockBytes: 4096,
		LocalRoots: []rangebacked.LocalRoot{{ID: "base", Path: imageDir}}, SourceRootSHA256: *manifest.Root.SHA256,
		Extents: []rangebacked.Extent{{
			LogicalOffset: 0, Length: uint64(len(rootBytes)), LocalPath: filepath.Base(rootPath),
			LocalRootID: "base", SHA256: digest(rootBytes),
		}},
	}
	mapBytes, err := json.Marshal(mapManifest)
	if err != nil {
		t.Fatal(err)
	}
	mapName := "range-map.json"
	mapPath := filepath.Join(imageDir, mapName)
	if err := os.WriteFile(mapPath, mapBytes, 0o400); err != nil {
		t.Fatal(err)
	}
	mapHash := digest(mapBytes)
	manifest.Root.RangeBackedManifestPath = &mapName
	manifest.Root.RangeBackedManifestSHA256 = &mapHash
	encodedManifest, err := manifest.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imageDir, "manifest.json"), encodedManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	shim := `#!/bin/sh
set -eu
if [ "$1" = snapshot ]; then exit 0; fi
if [ "$1" = create ]; then
  shift
  previous=""
  target=""
  backing=""
  for argument in "$@"; do
    if [ "$previous" = "-b" ]; then backing="$argument"; fi
    target="$previous"
    previous="$argument"
  done
  printf '%s' 'synthetic qcow2' > "$target"
  printf '%s' "$backing" > "$0.backing"
  exit 0
fi
if [ "$1" = info ]; then
  backing="$(cat "$0.backing")"
  printf '{"filename":"%s","format":"qcow2","virtual-size":65536,"cluster-size":4096,"backing-filename":"%s","full-backing-filename":"%s","backing-filename-format":"raw","format-specific":{"type":"qcow2","data":{"compression-type":"zstd","corrupt":false}}}\n' "$3" "$backing" "$backing"
  exit 0
fi
exit 2
`
	shimPath := filepath.Join(t.TempDir(), "qemu-img")
	if err := os.WriteFile(shimPath, []byte(shim), 0o700); err != nil {
		t.Fatal(err)
	}
	request.QEMUImg = shimPath
	overlay, err := Prepare(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if overlay.BasePath != "" || overlay.BaseNBDURI == "" || overlay.BaseFormat != "raw" || overlay.VirtualBytes != int64(len(rootBytes)) || overlay.Path == "" {
		_ = overlay.RemoveAfterQEMUExit()
		t.Fatalf("first-boot sparse source fields=%+v", overlay)
	}
	if err := overlay.RemoveAfterQEMUExit(); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareSeedsRetainedAUXIntoFreshSparseRunCopy(t *testing.T) {
	request, _, _ := overlayFixture(t, "raw", true)
	seedDir := filepath.Join(filepath.Dir(request.RunDir), "retained-eacs")
	if err := os.Mkdir(seedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	seedPath := filepath.Join(seedDir, "aux.img.trimmed")
	seed, err := os.OpenFile(seedPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.Truncate(auxBytes); err != nil {
		_ = seed.Close()
		t.Fatal(err)
	}
	for _, marker := range []struct {
		offset int64
		data   []byte
	}{{offset: 0x60000, data: []byte("retained-boot-policy")}, {offset: 11 << 20, data: []byte("retained-nonce")}} {
		if _, err := seed.WriteAt(marker.data, marker.offset); err != nil {
			_ = seed.Close()
			t.Fatal(err)
		}
	}
	if err := seed.Sync(); err != nil {
		_ = seed.Close()
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}
	seedDigest := fileDigest(t, seedPath)
	request.RetainedAUXPath = seedPath
	overlay, err := Prepare(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	defer overlay.RemoveAfterQEMUExit()
	if got := fileDigest(t, overlay.AuxPath); got != seedDigest {
		t.Fatalf("seeded AUX digest=%s, want retained source digest %s", got, seedDigest)
	}
	allocated, err := storage.AllocatedBytes(overlay.AuxPath)
	if err != nil || allocated >= 4<<20 {
		t.Fatalf("retained AUX physical allocation=%d error=%v, want sparse allocation under 4 MiB", allocated, err)
	}
	if got := fileDigest(t, seedPath); got != seedDigest {
		t.Fatalf("retained EACS source changed: digest=%s, want %s", got, seedDigest)
	}
}

func TestPrepareRestoresMissingBootPolicyValuesFromMatchingImageAUX(t *testing.T) {
	request, _, _ := overlayFixture(t, "raw", false)
	manifest, err := imagemanifest.LoadPrivate(request.ImageStoreDir, request.ImageID)
	if err != nil {
		t.Fatal(err)
	}
	imageDir := filepath.Join(request.ImageStoreDir, request.ImageID)
	sourceAux := makeBootPolicyTestAUX(2, 1, true)
	sourcePath := filepath.Join(imageDir, manifest.Aux.Path)
	if err := os.Chmod(sourcePath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sourcePath, sourceAux, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sourcePath, 0o400); err != nil {
		t.Fatal(err)
	}
	sourceDigest := digest(sourceAux)
	manifest.Aux.SHA256 = &sourceDigest
	manifest.Aux.SourceSHA256 = &sourceDigest
	headerRemoved := uint64(0)
	manifest.Aux.HeaderRemovedBytes = &headerRemoved
	normalizerVersion := auxnormalize.Version
	manifest.Aux.NormalizerVersion = &normalizerVersion
	encodedManifest, err := manifest.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imageDir, "manifest.json"), encodedManifest, 0o600); err != nil {
		t.Fatal(err)
	}

	seedDir := filepath.Join(filepath.Dir(request.RunDir), "retained-eacs-policy")
	if err := os.Mkdir(seedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	seedPath := filepath.Join(seedDir, "aux.img.trimmed")
	seedAux := makeBootPolicyTestAUX(69, 68, false)
	if err := os.WriteFile(seedPath, seedAux, 0o600); err != nil {
		t.Fatal(err)
	}
	expected, changed, err := auxnormalize.PreserveBootPolicy(seedAux, sourceAux)
	if err != nil || !changed {
		t.Fatalf("build expected repaired AUX: changed=%t err=%v", changed, err)
	}
	request.Qualification = true
	request.RetainedAUXPath = seedPath
	overlay, err := Prepare(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	defer overlay.RemoveAfterQEMUExit()
	actual, err := os.ReadFile(overlay.AuxPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(actual, expected) {
		t.Fatal("retained EACS AUX did not receive the matching image's BootPolicy values")
	}
	if got := fileDigest(t, seedPath); got != digest(seedAux) {
		t.Fatalf("retained EACS AUX was modified: digest=%s", got)
	}

	forkSeedPath := filepath.Join(seedDir, "aux-fork.img.trimmed")
	if err := os.WriteFile(forkSeedPath, seedAux, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := preserveRetainedBootPolicyFromImage(context.Background(), forkSeedPath, request, request.ImageID); err != nil {
		t.Fatalf("automatically repair retained AUX against its verified image tuple: %v", err)
	}
	forkSeed, err := os.ReadFile(forkSeedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(forkSeed, expected) {
		t.Fatal("retained AUX repair did not use BootPolicy values from the verified image tuple")
	}
}

func makeBootPolicyTestAUX(activeGeneration, inactiveGeneration uint32, includePolicy bool) []byte {
	aux := make([]byte, auxBytes)
	for index, generation := range []uint32{activeGeneration, inactiveGeneration} {
		start := 0x00a00000 + index*0x00080000
		bank := aux[start : start+0x00080000]
		writeOverlayCHRPHeader(bank[:16], 0x5a, 0x20, "nvram")
		writeOverlayCHRPPartition(bank[0x20:0x60000], 0x71, "common", "restore-outcome=initial_engine_success")
		entries := []string{"auto-boot=true", "boot-volume=type:container:test", "boot-args=", "bootdelay=0"}
		if includePolicy {
			entries = append(entries, "boop-storage-nonces=12345678901234567890123456789012", "boop-storage-misc=111")
		}
		writeOverlayCHRPPartition(bank[0x60000:], 0x70, "system", entries...)
		binary.LittleEndian.PutUint32(bank[0x14:0x18], generation)
		binary.LittleEndian.PutUint32(bank[0x10:0x14], adler32.Checksum(bank[0x14:]))
	}
	return aux
}

func writeOverlayCHRPPartition(partition []byte, signature byte, name string, entries ...string) {
	writeOverlayCHRPHeader(partition[:16], signature, len(partition), name)
	offset := 16
	for _, entry := range entries {
		copy(partition[offset:], entry)
		offset += len(entry)
		partition[offset] = 0
		offset++
	}
}

func writeOverlayCHRPHeader(header []byte, signature byte, length int, name string) {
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

func TestPreparePreservesQCOW2BackingFormat(t *testing.T) {
	request, rootPath, _ := overlayFixture(t, "qcow2", true)
	overlay, err := Prepare(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	defer overlay.RemoveAfterQEMUExit()
	if overlay.BasePath != rootPath || overlay.BaseFormat != "qcow2" || overlay.VirtualBytes != 64<<10 {
		t.Fatalf("overlay metadata=%+v", overlay)
	}
}

func TestPrepareCreatesPreEACSSnapshotForQualificationRuns(t *testing.T) {
	request, _, qemuImg := overlayFixture(t, "raw", false)
	request.Qualification = true
	overlay, err := Prepare(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	defer overlay.RemoveAfterQEMUExit()

	calls, err := os.ReadFile(qemuImg + ".calls")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(calls), "snapshot -c macemu-pre-eacs -f qcow2 ") {
		t.Fatalf("qualification overlay did not create its pre-EACS recovery point; qemu-img calls:\n%s", calls)
	}
}

func TestRetainAfterQEMUExitKeepsRunDisks(t *testing.T) {
	request, _, _ := overlayFixture(t, "raw", true)
	overlay, err := Prepare(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if err := overlay.RetainAfterQEMUExit(); err != nil {
		t.Fatalf("RetainAfterQEMUExit: %v", err)
	}
	for _, path := range []string{overlay.Path, overlay.AuxPath} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("retained run disk %s: %v", filepath.Base(path), err)
		}
	}
	if err := overlay.RemoveAfterQEMUExit(); err != nil {
		t.Fatalf("RemoveAfterQEMUExit after explicit retention: %v", err)
	}
}

func TestPrepareBuildsWritableOverlayOnStripedNBD(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("striped QCOW2 overlay integration is exercised on Linux")
	}
	qemuImg := os.Getenv("MACEMU_QEMU_IMG")
	qemuIO := os.Getenv("MACEMU_QEMU_IO")
	if qemuImg == "" || qemuIO == "" {
		t.Skip("set MACEMU_QEMU_IMG and MACEMU_QEMU_IO to run the QEMU overlay integration")
	}
	for _, path := range []string{qemuImg, qemuIO} {
		if !filepath.IsAbs(path) {
			t.Fatalf("QEMU tool path must be absolute: %q", path)
		}
	}
	libraryPath := os.Getenv("MACEMU_QEMU_LIBRARY_PATH")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	storeDir := filepath.Join(t.TempDir(), "images")
	imageID := "striped-fixture"
	imageDir := filepath.Join(storeDir, imageID)
	if err := os.MkdirAll(imageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	shardDir := filepath.Join(imageDir, "root-store")
	if err := os.Mkdir(shardDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const rootVirtualBytes = uint64(64 << 20)
	const overlayCapacityBytes = uint64(16 << 20)
	baseStore, err := stripenbd.CreateShards([]stripenbd.Shard{{
		Path: filepath.Join(shardDir, "root.shard"), SizeBytes: rootVirtualBytes,
	}}, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	baseSocketDir, err := stripenbd.CreatePrivateSocketDir()
	if err != nil {
		_ = baseStore.Close()
		t.Fatal(err)
	}
	baseSocket := filepath.Join(baseSocketDir, "b.sock")
	baseServer, err := stripenbd.Start(baseSocket, baseStore)
	if err != nil {
		_ = baseStore.Close()
		_ = os.Remove(baseSocketDir)
		t.Fatal(err)
	}
	baseURI, err := stripenbd.UnixSocketURI(baseSocket)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runQEMUImg(ctx, qemuImg, imageDir, libraryPath, "create", "-f", "qcow2", "-o", "cluster_size=4096,compression_type=zstd", baseURI, fmt.Sprint(rootVirtualBytes)); err != nil {
		t.Fatalf("create striped QCOW2 base: %v", err)
	}
	baseDescriptorPath := filepath.Join(imageDir, "disk.stripes.json")
	baseDescriptor := baseStore.Descriptor()
	if err := stripenbd.WriteDescriptor(baseDescriptorPath, baseDescriptor); err != nil {
		t.Fatal(err)
	}
	if err := baseServer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := baseStore.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(baseSocketDir); err != nil {
		t.Fatal(err)
	}
	rootStore, err := stripenbd.OpenDescriptor(baseDescriptorPath)
	if err != nil {
		t.Fatal(err)
	}
	rootHashState := sha256.New()
	if _, err := io.Copy(rootHashState, io.NewSectionReader(rootStore, 0, int64(rootVirtualBytes))); err != nil {
		_ = rootStore.Close()
		t.Fatal(err)
	}
	rootHash := hex.EncodeToString(rootHashState.Sum(nil))
	if err := rootStore.Close(); err != nil {
		t.Fatal(err)
	}
	marker := []byte("MACEMU-STRIPED-QCOW2\n" + fmt.Sprint(rootVirtualBytes) + "\n")
	rootMarkerPath := filepath.Join(imageDir, "disk.img")
	if err := os.WriteFile(rootMarkerPath, marker, 0o400); err != nil {
		t.Fatal(err)
	}
	auxPath := filepath.Join(imageDir, "aux.img.trimmed")
	auxFile, err := os.OpenFile(auxPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := auxFile.Truncate(auxBytes); err != nil {
		_ = auxFile.Close()
		t.Fatal(err)
	}
	if err := auxFile.Chmod(0o400); err != nil {
		_ = auxFile.Close()
		t.Fatal(err)
	}
	if err := auxFile.Close(); err != nil {
		t.Fatal(err)
	}
	auxData := make([]byte, auxBytes)
	auxHash := digest(auxData)
	sourceHash := digest([]byte("synthetic striped fixture"))
	manifest := imagemanifest.Manifest{
		SchemaVersion: imagemanifest.StripedSchemaVersion, ImageID: imageID, Status: "unverified",
		Source: imagemanifest.Source{Digest: stringPtr("sha256:" + sourceHash)},
		Guest:  imagemanifest.Guest{OS: "macos", Version: "14.6.1", Build: stringPtr("fixture-build"), Arch: "arm64"},
		Root:   imagemanifest.Root{Path: "disk.img", Format: "qcow2", SHA256: &rootHash, StorageDescriptorPath: stringPtr("disk.stripes.json")},
		Aux: imagemanifest.Aux{Path: "aux.img.trimmed", Format: "normalized-chrp-nvram", SHA256: &auxHash,
			SourceSHA256: &auxHash, HeaderRemovedBytes: uint64Ptr(0), NormalizerVersion: stringPtr("fixture")},
		Machine:      imagemanifest.Machine{ECIDDecimal: stringPtr("1"), CompatibleBackendIDs: []string{"ambrosia-vmapple-tcg"}},
		Capabilities: imagemanifest.Capabilities{NativeToolchain: "unknown", GUISession: "unknown"},
	}
	manifestBytes, err := manifest.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imageDir, "manifest.json"), manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	request := Request{
		ImageStoreDir: storeDir, ImageID: imageID, BackendID: "ambrosia-vmapple-tcg", Qualification: true,
		ProfileGuestDiskAccess: true,
		RunDir:                 runDir, QEMUImg: qemuImg, LibraryPath: libraryPath,
		RootGrowthLimitBytes: overlayCapacityBytes,
	}
	overlay, err := Prepare(ctx, request)
	if err != nil {
		t.Fatalf("prepare writable striped QCOW2 overlay: %v", err)
	}
	createdOverlay := overlay
	var reopenedOverlay *Overlay
	defer func() {
		if reopenedOverlay != nil {
			if err := reopenedOverlay.RetainAfterQEMUExit(); err != nil {
				t.Errorf("close reopened writable striped overlay: %v", err)
			}
		}
		if err := createdOverlay.RemoveAfterQEMUExit(); err != nil {
			t.Errorf("remove writable striped overlay: %v", err)
		}
	}()
	if overlay.Path != "" || !strings.HasPrefix(overlay.NBDURI, "nbd+unix://") {
		t.Fatalf("striped overlay transport path=%q URI=%q", overlay.Path, overlay.NBDURI)
	}
	overlayDescriptor, err := stripenbd.ReadDescriptor(filepath.Join(runDir, "root-overlay.shards.json"))
	if err != nil || overlayDescriptor.SizeBytes != rootVirtualBytes {
		t.Fatalf("writable root export size=%d err=%v, want the full %d-byte guest disk", overlayDescriptor.SizeBytes, err, rootVirtualBytes)
	}
	snapshotList, err := runQEMUImg(ctx, qemuImg, runDir, libraryPath, "snapshot", "-l", "-f", "qcow2", overlay.NBDURI)
	if err != nil || !strings.Contains(string(snapshotList), eacsSnapshotName) {
		t.Fatalf("pre-EACS snapshot list=%q err=%v, want %q", snapshotList, err, eacsSnapshotName)
	}
	lastBlock := int64(rootVirtualBytes - 4096)
	command := exec.Command(qemuIO, "-f", "qcow2", "-c", "read -P 0x00 0 512", "-c", "write -P 0xa5 4096 4096", "-c", "read -P 0xa5 4096 4096",
		"-c", fmt.Sprintf("write -P 0x5a %d 4096", lastBlock), "-c", fmt.Sprintf("read -P 0x5a %d 4096", lastBlock), overlay.NBDURI)
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + runDir, "TMPDIR=" + runDir, "LC_ALL=C"}
	if libraryPath != "" {
		command.Env = append(command.Env, "LD_LIBRARY_PATH="+libraryPath)
	}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("write/read writable striped overlay: %v: %s", err, output)
	}
	allocated, err := overlay.WritableAllocatedBytes()
	if err != nil || allocated == 0 || allocated > overlayCapacityBytes {
		t.Fatalf("striped overlay allocation=%d err=%v, want (0,%d]", allocated, err, overlayCapacityBytes)
	}
	if err := overlay.RetainAfterQEMUExit(); err != nil {
		t.Fatalf("retain writable striped QCOW2 overlay: %v", err)
	}
	guestProfileData, err := os.ReadFile(filepath.Join(runDir, "root-guest.access.json"))
	if err != nil {
		t.Fatal(err)
	}
	var guestProfile stripenbd.AccessProfileSnapshot
	if err := json.Unmarshal(guestProfileData, &guestProfile); err != nil {
		t.Fatal(err)
	}
	if guestProfile.AddressSpace != "guest_disk_bytes" || guestProfile.ReadBytes == 0 || !accessProfileHas(guestProfile.ReadBlocks4K, 0) {
		t.Fatalf("decoded guest access profile=%+v", guestProfile)
	}
	if err := VerifyRetainedRun(runDir); err != nil {
		t.Fatalf("verify retained striped EACS root/AUX pair: %v", err)
	}
	for _, path := range append([]string{createdOverlay.stripedOverlay.descriptor}, createdOverlay.stripedOverlay.shardPaths...) {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("retained striped overlay file %s: %v", filepath.Base(path), err)
		}
	}
	reopened, err := ReopenRetained(ctx, Request{
		ImageStoreDir: storeDir, ImageID: imageID, BackendID: "ambrosia-vmapple-tcg", Qualification: true,
		RunDir: runDir, QEMUImg: qemuImg, LibraryPath: libraryPath,
	})
	if err != nil {
		t.Fatalf("reopen retained EACS overlay on striped NBD: %v", err)
	}
	reopenedOverlay = &reopened
	if reopened.NBDURI == "" || reopened.BaseNBDURI == "" || reopened.AuxPath != filepath.Join(runDir, "aux.img.trimmed") {
		t.Fatalf("reopened EACS overlay metadata=%+v", reopened)
	}
	command = exec.Command(qemuIO, "-f", "qcow2", "-c", "read -P 0xa5 4096 4096", reopened.NBDURI)
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + runDir, "TMPDIR=" + runDir, "LC_ALL=C"}
	if libraryPath != "" {
		command.Env = append(command.Env, "LD_LIBRARY_PATH="+libraryPath)
	}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("read retained overlay after NBD reopen: %v: %s", err, output)
	}
	snapshotList, err = runQEMUImg(ctx, qemuImg, runDir, libraryPath, "snapshot", "-l", "-f", "qcow2", reopened.NBDURI)
	if err != nil || !strings.Contains(string(snapshotList), eacsSnapshotName) {
		t.Fatalf("reopened pre-EACS snapshot list=%q err=%v, want %q", snapshotList, err, eacsSnapshotName)
	}
	if err := reopened.RetainAfterQEMUExit(); err != nil {
		t.Fatalf("retain reopened EACS overlay: %v", err)
	}
	reopenedOverlay = nil
	mapDir := filepath.Join(t.TempDir(), "strict-map")
	if err := os.Mkdir(mapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	mapManifest := rangebacked.Manifest{
		SchemaVersion:    1,
		SizeBytes:        rootVirtualBytes,
		BlockBytes:       4096,
		SourceRootSHA256: rootHash,
		Extents:          []rangebacked.Extent{{LogicalOffset: 0, Length: rootVirtualBytes, Zero: true}},
	}
	mapData, err := json.Marshal(mapManifest)
	if err != nil {
		t.Fatal(err)
	}
	mapPath := filepath.Join(mapDir, "root.map.json")
	if err := os.WriteFile(mapPath, mapData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(rootMarkerPath); err != nil {
		t.Fatal(err)
	}
	strictReopened, err := ReopenRetained(ctx, Request{
		ImageStoreDir: storeDir, ImageID: imageID, BackendID: "ambrosia-vmapple-tcg", Qualification: true,
		RunDir: runDir, QEMUImg: qemuImg, LibraryPath: libraryPath,
		RangeBackedBaseManifestPath: mapPath, RangeBackedBaseStrict: true,
	})
	if err != nil {
		_ = os.WriteFile(rootMarkerPath, marker, 0o400)
		t.Fatalf("reopen retained EACS overlay through source-independent strict map: %v", err)
	}
	if strictReopened.BasePath != "" || strictReopened.BaseNBDURI == "" || strictReopened.BaseFormat != "raw" {
		_ = strictReopened.RetainAfterQEMUExit()
		_ = os.WriteFile(rootMarkerPath, marker, 0o400)
		t.Fatalf("strict range-backed source fields=%+v, want raw map with no source path", strictReopened)
	}
	command = exec.Command(qemuIO, "-f", "qcow2", "-c", "read -P 0x00 0 4096", strictReopened.NBDURI)
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + runDir, "TMPDIR=" + runDir, "LC_ALL=C"}
	if libraryPath != "" {
		command.Env = append(command.Env, "LD_LIBRARY_PATH="+libraryPath)
	}
	if output, err := command.CombinedOutput(); err != nil {
		_ = strictReopened.RetainAfterQEMUExit()
		_ = os.WriteFile(rootMarkerPath, marker, 0o400)
		t.Fatalf("read retained overlay through source-independent strict map: %v: %s", err, output)
	}
	if err := strictReopened.RetainAfterQEMUExit(); err != nil {
		_ = os.WriteFile(rootMarkerPath, marker, 0o400)
		t.Fatalf("retain source-independent strict map overlay: %v", err)
	}
	if err := os.WriteFile(rootMarkerPath, marker, 0o400); err != nil {
		t.Fatalf("restore fixture root marker for remaining fork checks: %v", err)
	}
	parentAllocatedBefore, err := RetainedRootAllocatedBytes(runDir)
	if err != nil {
		t.Fatalf("measure retained parent before fork: %v", err)
	}
	parentAuxDigest := fileDigest(t, filepath.Join(runDir, "aux.img.trimmed"))
	forkRunDir := filepath.Join(filepath.Dir(runDir), "run-fork")
	if err := os.Mkdir(forkRunDir, 0o700); err != nil {
		t.Fatal(err)
	}
	seedRunDir := filepath.Join(filepath.Dir(runDir), "run-aux-seed")
	if err := os.Mkdir(seedRunDir, 0o700); err != nil {
		t.Fatal(err)
	}
	seedAuxPath := filepath.Join(seedRunDir, "aux.img.trimmed")
	if err := copyRetainedAux(ctx, filepath.Join(runDir, "aux.img.trimmed"), seedAuxPath, nil); err != nil {
		t.Fatalf("prepare independent retained AUX seed: %v", err)
	}
	seedAux, err := os.OpenFile(seedAuxPath, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := seedAux.WriteAt([]byte("seeded-nvram"), 1<<20); err != nil {
		_ = seedAux.Close()
		t.Fatal(err)
	}
	if err := seedAux.Sync(); err != nil {
		_ = seedAux.Close()
		t.Fatal(err)
	}
	if err := seedAux.Close(); err != nil {
		t.Fatal(err)
	}
	seedAuxDigest := fileDigest(t, seedAuxPath)
	forked, err := ForkRetained(ctx, Request{
		ImageStoreDir: storeDir, ImageID: imageID, BackendID: "ambrosia-vmapple-tcg", Qualification: true,
		ProfileGuestDiskAccess: true, RunDir: forkRunDir, ForkRetainedRunDir: runDir,
		ForkAUXPath: seedAuxPath, QEMUImg: qemuImg, LibraryPath: libraryPath, RootGrowthLimitBytes: overlayCapacityBytes,
	})
	if err != nil {
		t.Fatalf("fork retained EACS root: %v", err)
	}
	forkCleanup := true
	defer func() {
		if forkCleanup {
			if err := forked.RemoveAfterQEMUExit(); err != nil {
				t.Errorf("remove forked EACS root after failed test: %v", err)
			}
		}
	}()
	if forked.Path != "" || forked.NBDURI == "" || forked.stripedParent == nil || forked.stripedOverlay == nil || forked.TransferredEACS {
		t.Fatalf("fork result=%+v; want an independent writable striped child and live retained parent", forked)
	}
	if digest := fileDigest(t, forked.AuxPath); digest != seedAuxDigest {
		t.Fatalf("forked AUX digest=%s, want selected retained seed %s", digest, seedAuxDigest)
	}
	if err := forked.RetainAfterQEMUExit(); err == nil || !strings.Contains(err.Error(), "live parent backing") {
		t.Fatalf("fork child retention error=%v; want fail-closed ephemeral-parent rejection", err)
	}
	command = exec.Command(qemuIO, "-f", "qcow2", "-c", "read -P 0xa5 4096 4096", "-c", "write -P 0x5a 4096 4096", "-c", "read -P 0x5a 4096 4096", forked.NBDURI)
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + forkRunDir, "TMPDIR=" + forkRunDir, "LC_ALL=C"}
	if libraryPath != "" {
		command.Env = append(command.Env, "LD_LIBRARY_PATH="+libraryPath)
	}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("read parent and write disposable QCOW2 child: %v: %s", err, output)
	}
	parentRead := exec.Command(qemuIO, "-f", "qcow2", "-c", "read -P 0xa5 4096 4096", forked.stripedParent.uri)
	parentRead.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + forkRunDir, "TMPDIR=" + forkRunDir, "LC_ALL=C"}
	if libraryPath != "" {
		parentRead.Env = append(parentRead.Env, "LD_LIBRARY_PATH="+libraryPath)
	}
	if output, err := parentRead.CombinedOutput(); err != nil {
		t.Fatalf("verify disposable write did not reach retained parent: %v: %s", err, output)
	}
	childAllocated, err := forked.WritableAllocatedBytes()
	if err != nil || childAllocated == 0 || childAllocated > overlayCapacityBytes {
		t.Fatalf("fork child allocation=%d err=%v, want (0,%d]", childAllocated, err, overlayCapacityBytes)
	}
	parentAllocatedAfter, err := RetainedRootAllocatedBytes(runDir)
	if err != nil || parentAllocatedAfter != parentAllocatedBefore {
		t.Fatalf("retained parent allocation before=%d after=%d err=%v; child writes must not grow it", parentAllocatedBefore, parentAllocatedAfter, err)
	}
	if digest := fileDigest(t, filepath.Join(runDir, "aux.img.trimmed")); digest != parentAuxDigest {
		t.Fatalf("retained parent AUX digest changed: %s != %s", digest, parentAuxDigest)
	}
	if err := forked.RemoveAfterQEMUExit(); err != nil {
		t.Fatalf("remove disposable EACS child: %v", err)
	}
	forkCleanup = false
	if err := VerifyRetainedRun(runDir); err != nil {
		t.Fatalf("verify retained parent after child cleanup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(runDir, "root-overlay.shards.json")); err != nil {
		t.Fatalf("retained parent descriptor was removed with child: %v", err)
	}
	// Older runs incorrectly made the writable NBD export only as large as the
	// physical write budget. Recreate that retained descriptor so expansion
	// proves it restores the full logical guest-disk capacity.
	legacyDescriptorPath := filepath.Join(runDir, "root-overlay.shards.json")
	legacyDescriptor, err := stripenbd.ReadDescriptor(legacyDescriptorPath)
	if err != nil || len(legacyDescriptor.Shards) != 1 || legacyDescriptor.SizeBytes != rootVirtualBytes {
		t.Fatalf("legacy descriptor fixture size=%d shards=%d err=%v", legacyDescriptor.SizeBytes, len(legacyDescriptor.Shards), err)
	}
	const legacyExportBytes = uint64(16 << 20)
	if err := os.Truncate(legacyDescriptor.Shards[0].Path, int64(legacyExportBytes)); err != nil {
		t.Fatalf("shrink retained descriptor fixture: %v", err)
	}
	legacyDescriptor.SizeBytes = legacyExportBytes
	legacyDescriptor.Shards[0].SizeBytes = legacyExportBytes
	legacyData, err := json.MarshalIndent(legacyDescriptor, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyDescriptorPath, append(legacyData, '\n'), 0o600); err != nil {
		t.Fatalf("write legacy descriptor fixture: %v", err)
	}
	expandedRunDir := filepath.Join(filepath.Dir(runDir), "run-expanded")
	if err := os.Mkdir(expandedRunDir, 0o700); err != nil {
		t.Fatal(err)
	}
	request.RunDir = runDir
	request.RootGrowthLimitBytes = 32 << 20
	expanded, err := ExpandRetained(ctx, request, expandedRunDir)
	if err != nil {
		t.Fatalf("expand retained QCOW2 container: %v", err)
	}
	defer func() {
		if err := expanded.RemoveAfterQEMUExit(); err != nil {
			t.Errorf("remove expanded test overlay: %v", err)
		}
	}()
	snapshotList, err = runQEMUImg(ctx, qemuImg, expandedRunDir, libraryPath, "snapshot", "-l", "-f", "qcow2", expanded.NBDURI)
	if err != nil || !strings.Contains(string(snapshotList), eacsSnapshotName) {
		t.Fatalf("expanded pre-EACS snapshot list=%q err=%v, want %q", snapshotList, err, eacsSnapshotName)
	}
	expandedDescriptor, err := stripenbd.ReadDescriptor(filepath.Join(expandedRunDir, "root-overlay.shards.json"))
	if err != nil || expandedDescriptor.SizeBytes != rootVirtualBytes {
		t.Fatalf("expanded root descriptor size=%d err=%v, want full guest disk size %d", expandedDescriptor.SizeBytes, err, rootVirtualBytes)
	}
	command = exec.Command(qemuIO, "-f", "qcow2", "-c", "write -P 0xa5 40M 20M", "-c", "read -P 0xa5 40M 20M", expanded.NBDURI)
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + expandedRunDir, "TMPDIR=" + expandedRunDir, "LC_ALL=C"}
	if libraryPath != "" {
		command.Env = append(command.Env, "LD_LIBRARY_PATH="+libraryPath)
	}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("write/read beyond old retained container capacity: %v: %s", err, output)
	}
	allocated, err = expanded.WritableAllocatedBytes()
	if err != nil || allocated <= overlayCapacityBytes || allocated > 32<<20 {
		t.Fatalf("expanded root allocation=%d err=%v, want >%d and <=%d", allocated, err, overlayCapacityBytes, 32<<20)
	}
	fileParentRunDir := filepath.Join(filepath.Dir(runDir), "run-file-parent")
	if err := os.Mkdir(fileParentRunDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fileParentRoot := filepath.Join(fileParentRunDir, "root-overlay.qcow2")
	if _, err := runQEMUImg(ctx, qemuImg, fileParentRunDir, libraryPath,
		"create", "-f", "qcow2", "-F", "qcow2", "-b", expanded.BaseNBDURI,
		"-o", "cluster_size=4096,compression_type=zstd", fileParentRoot, fmt.Sprint(rootVirtualBytes)); err != nil {
		t.Fatalf("create retained single-file parent over verified base: %v", err)
	}
	if err := os.Chmod(fileParentRoot, 0o600); err != nil {
		t.Fatal(err)
	}
	command = exec.Command(qemuIO, "-f", "qcow2", "-c", "write -P 0xa5 4096 4096", fileParentRoot)
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + fileParentRunDir, "TMPDIR=" + fileParentRunDir, "LC_ALL=C"}
	if libraryPath != "" {
		command.Env = append(command.Env, "LD_LIBRARY_PATH="+libraryPath)
	}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("write retained single-file parent: %v: %s", err, output)
	}
	if _, err := runQEMUImg(ctx, qemuImg, fileParentRunDir, libraryPath,
		"snapshot", "-c", eacsSnapshotName, "-f", "qcow2", fileParentRoot); err != nil {
		t.Fatalf("preserve single-file parent's pre-EACS snapshot: %v", err)
	}
	fileParentAux := filepath.Join(fileParentRunDir, "aux.img.trimmed")
	if err := copyRetainedAux(ctx, filepath.Join(imageDir, "aux.img.trimmed"), fileParentAux, nil); err != nil {
		t.Fatalf("copy retained single-file AUX: %v", err)
	}
	if err := VerifyRetainedRun(fileParentRunDir); err != nil {
		t.Fatalf("verify retained single-file parent: %v", err)
	}
	fileParentAuxDigest := fileDigest(t, fileParentAux)
	fileParentAllocatedBefore, err := RetainedRootAllocatedBytes(fileParentRunDir)
	if err != nil {
		t.Fatalf("measure retained single-file parent: %v", err)
	}
	fileChildRunDir := filepath.Join(filepath.Dir(runDir), "run-file-child")
	if err := os.Mkdir(fileChildRunDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fileForked, err := ForkRetained(ctx, Request{
		ImageStoreDir: storeDir, ImageID: imageID, BackendID: "ambrosia-vmapple-tcg", Qualification: true,
		ProfileGuestDiskAccess: true, RunDir: fileChildRunDir, ForkRetainedRunDir: fileParentRunDir,
		QEMUImg: qemuImg, LibraryPath: libraryPath, RootGrowthLimitBytes: overlayCapacityBytes,
	})
	if err != nil {
		t.Fatalf("fork retained single-file EACS root: %v", err)
	}
	fileForkCleanup := true
	defer func() {
		if fileForkCleanup {
			if err := fileForked.RemoveAfterQEMUExit(); err != nil {
				t.Errorf("remove forked single-file EACS child: %v", err)
			}
		}
	}()
	if fileForked.Path != "" || fileForked.NBDURI == "" || fileForked.stripedParent != nil || !fileForked.forkedChild {
		t.Fatalf("single-file fork result=%+v; want an independent striped child backed by the retained file", fileForked)
	}
	if err := fileForked.RetainAfterQEMUExit(); err == nil || !strings.Contains(err.Error(), "live parent backing") {
		t.Fatalf("single-file fork retention error=%v, want fail-closed disposable-child rejection", err)
	}
	command = exec.Command(qemuIO, "-f", "qcow2", "-c", "read -P 0xa5 4096 4096", "-c", "write -P 0x5a 8192 4096", "-c", "read -P 0x5a 8192 4096", fileForked.NBDURI)
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + fileChildRunDir, "TMPDIR=" + fileChildRunDir, "LC_ALL=C"}
	if libraryPath != "" {
		command.Env = append(command.Env, "LD_LIBRARY_PATH="+libraryPath)
	}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("read retained file parent and write disposable striped child: %v: %s", err, output)
	}
	command = exec.Command(qemuIO, "-f", "qcow2", "-c", "read -P 0xa5 4096 4096", fileParentRoot)
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + fileParentRunDir, "TMPDIR=" + fileParentRunDir, "LC_ALL=C"}
	if libraryPath != "" {
		command.Env = append(command.Env, "LD_LIBRARY_PATH="+libraryPath)
	}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("verify disposable child write did not reach retained file parent: %v: %s", err, output)
	}
	fileParentAllocatedAfter, err := RetainedRootAllocatedBytes(fileParentRunDir)
	if err != nil || fileParentAllocatedAfter != fileParentAllocatedBefore {
		t.Fatalf("single-file parent allocation before=%d after=%d err=%v; child writes must not grow it", fileParentAllocatedBefore, fileParentAllocatedAfter, err)
	}
	if digest := fileDigest(t, fileParentAux); digest != fileParentAuxDigest {
		t.Fatalf("single-file parent AUX digest changed: %s != %s", digest, fileParentAuxDigest)
	}
	if err := fileForked.RemoveAfterQEMUExit(); err != nil {
		t.Fatalf("remove disposable single-file EACS child: %v", err)
	}
	fileForkCleanup = false
	if err := VerifyRetainedRun(fileParentRunDir); err != nil {
		t.Fatalf("verify single-file parent after child cleanup: %v", err)
	}
	if err := createdOverlay.RemoveAfterQEMUExit(); err != nil {
		t.Fatalf("remove test EACS overlay: %v", err)
	}
	for _, directory := range createdOverlay.stripedOverlay.shardDirs {
		if _, err := os.Stat(directory); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("overlay shard directory remains after cleanup: %s (%v)", directory, err)
		}
	}
}

func TestPrepareBuildsRangeBackedOverlayAcrossRunAndImageFilesystems(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("multi-filesystem range-backed overlay integration is exercised on Linux")
	}
	qemuImg := os.Getenv("MACEMU_QEMU_IMG")
	qemuIO := os.Getenv("MACEMU_QEMU_IO")
	if qemuImg == "" || qemuIO == "" {
		t.Skip("set MACEMU_QEMU_IMG and MACEMU_QEMU_IO to run the QEMU overlay integration")
	}
	for _, path := range []string{qemuImg, qemuIO} {
		if !filepath.IsAbs(path) {
			t.Fatalf("QEMU tool path must be absolute: %q", path)
		}
	}
	if _, err := os.Stat("/dev/shm"); err != nil {
		t.Skip("/dev/shm is unavailable for the second overlay filesystem")
	}
	libraryPath := os.Getenv("MACEMU_QEMU_LIBRARY_PATH")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	storeDir, err := os.MkdirTemp("/tmp", "macemu-range-overlay-images-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(storeDir) })
	const imageID = "range-backed-raw-fixture"
	imageDir := filepath.Join(storeDir, imageID)
	if err := os.Mkdir(imageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runDir, err := os.MkdirTemp("/dev/shm", "macemu-range-overlay-run-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })

	rootBytes := bytes.Repeat([]byte{0x37}, 1<<20)
	rootHash := digest(rootBytes)
	if err := os.WriteFile(filepath.Join(imageDir, "disk.raw"), rootBytes, 0o400); err != nil {
		t.Fatal(err)
	}
	auxPath := filepath.Join(imageDir, "aux.img.trimmed")
	auxFile, err := os.OpenFile(auxPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := auxFile.Truncate(auxBytes); err != nil {
		_ = auxFile.Close()
		t.Fatal(err)
	}
	if err := auxFile.Chmod(0o400); err != nil {
		_ = auxFile.Close()
		t.Fatal(err)
	}
	if err := auxFile.Close(); err != nil {
		t.Fatal(err)
	}
	auxHash := zeroDigest(auxBytes)
	rangeMap := rangebacked.Manifest{
		SchemaVersion: 1, SizeBytes: uint64(len(rootBytes)), BlockBytes: 4096,
		SourceRootSHA256: rootHash,
		LocalRoots:       []rangebacked.LocalRoot{{ID: "image", Path: imageDir}},
		Extents: []rangebacked.Extent{{
			LogicalOffset: 0, Length: uint64(len(rootBytes)), LocalPath: "disk.raw",
			LocalRootID: "image", SHA256: rootHash,
		}},
	}
	rangeMapBytes, err := json.Marshal(rangeMap)
	if err != nil {
		t.Fatal(err)
	}
	mapPath := filepath.Join(imageDir, "range-map.json")
	if err := os.WriteFile(mapPath, rangeMapBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	mapHash := digest(rangeMapBytes)
	sourceHash := digest([]byte("multi-filesystem range-map fixture"))
	manifest := imagemanifest.Manifest{
		SchemaVersion: imagemanifest.SchemaVersion, ImageID: imageID, Status: "unverified",
		Source: imagemanifest.Source{Digest: stringPtr("sha256:" + sourceHash)},
		Guest:  imagemanifest.Guest{OS: "macos", Version: "14.6.1", Build: stringPtr("fixture-build"), Arch: "arm64"},
		Root: imagemanifest.Root{
			Path: "disk.raw", Format: "raw", SHA256: &rootHash,
			RangeBackedManifestPath: stringPtr("range-map.json"), RangeBackedManifestSHA256: &mapHash,
		},
		Aux: imagemanifest.Aux{
			Path: "aux.img.trimmed", Format: "normalized-chrp-nvram", SHA256: &auxHash,
			SourceSHA256: &auxHash, HeaderRemovedBytes: uint64Ptr(0), NormalizerVersion: stringPtr("fixture"),
		},
		Machine:      imagemanifest.Machine{ECIDDecimal: stringPtr("1"), CompatibleBackendIDs: []string{"ambrosia-vmapple-tcg"}},
		Capabilities: imagemanifest.Capabilities{NativeToolchain: "unknown", GUISession: "unknown"},
	}
	manifestBytes, err := manifest.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imageDir, "manifest.json"), manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	storageRoots, err := StorageDirectoriesWithRangeMap(storeDir, imageID, runDir, mapPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(storageRoots) != 2 {
		t.Skipf("test needs distinct /tmp and /dev/shm filesystems, got %d", len(storageRoots))
	}
	request := Request{
		ImageStoreDir: storeDir, ImageID: imageID, BackendID: "ambrosia-vmapple-tcg",
		Qualification: true, ProfileGuestDiskAccess: true,
		RunDir: runDir, QEMUImg: qemuImg, LibraryPath: libraryPath,
		RootGrowthLimitBytes: 16 << 20, RetainedFreeBytes: 16 << 20,
		RangeBackedBaseManifestPath: mapPath, RangeBackedBaseStrict: true,
	}
	overlay, err := Prepare(ctx, request)
	if err != nil {
		t.Fatalf("prepare multi-filesystem strict range-backed overlay: %v", err)
	}
	defer overlay.RemoveAfterQEMUExit()
	if overlay.Path != "" || overlay.NBDURI == "" || overlay.BasePath != "" || overlay.BaseNBDURI == "" {
		t.Fatalf("range-backed overlay metadata=%+v, want striped writable and mapped read-only NBD endpoints", overlay)
	}
	descriptor, err := stripenbd.ReadDescriptor(filepath.Join(runDir, "root-overlay.shards.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(descriptor.Shards) != 2 {
		t.Fatalf("overlay has %d shards, want run and image-store filesystems", len(descriptor.Shards))
	}
	var inRun, inStore bool
	for _, shard := range descriptor.Shards {
		inRun = inRun || strings.HasPrefix(shard.Path, runDir+string(filepath.Separator))
		inStore = inStore || strings.HasPrefix(shard.Path, storeDir+string(filepath.Separator))
	}
	if !inRun || !inStore {
		t.Fatalf("overlay shards do not span the run and image-store filesystems: %+v", descriptor.Shards)
	}
	command := exec.Command(qemuIO, "-f", "qcow2", "-c", "write -P 0xa5 4096 4096", "-c", "read -P 0xa5 4096 4096", overlay.NBDURI)
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + runDir, "TMPDIR=" + runDir, "LC_ALL=C"}
	if libraryPath != "" {
		command.Env = append(command.Env, "LD_LIBRARY_PATH="+libraryPath)
	}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("write/read multi-filesystem overlay: %v: %s", err, output)
	}
	allocated, err := overlay.WritableAllocatedBytes()
	if err != nil || allocated == 0 || allocated > request.RootGrowthLimitBytes {
		t.Fatalf("multi-filesystem overlay allocation=%d err=%v, want (0,%d]", allocated, err, request.RootGrowthLimitBytes)
	}

	parentRunDir, err := os.MkdirTemp(filepath.Dir(runDir), "macemu-range-backed-parent-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(parentRunDir)
	parentRoot := filepath.Join(parentRunDir, "root-overlay.qcow2")
	if _, err := runQEMUImg(ctx, qemuImg, parentRunDir, libraryPath,
		"create", "-f", "qcow2", "-F", "raw", "-b", overlay.BaseNBDURI,
		"-o", "cluster_size=4096,compression_type=zstd", parentRoot, fmt.Sprint(len(rootBytes))); err != nil {
		t.Fatalf("create retained single-file parent over strict range-backed root: %v", err)
	}
	if err := makePrivateRegularFile(parentRoot); err != nil {
		t.Fatal(err)
	}
	command = exec.Command(qemuIO, "-f", "qcow2", "-c", "write -P 0x5a 8192 4096", parentRoot)
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + parentRunDir, "TMPDIR=" + parentRunDir, "LC_ALL=C"}
	if libraryPath != "" {
		command.Env = append(command.Env, "LD_LIBRARY_PATH="+libraryPath)
	}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("write retained range-backed parent: %v: %s", err, output)
	}
	if _, err := runQEMUImg(ctx, qemuImg, parentRunDir, libraryPath,
		"snapshot", "-c", eacsSnapshotName, "-f", "qcow2", parentRoot); err != nil {
		t.Fatalf("preserve range-backed parent's pre-EACS snapshot: %v", err)
	}
	parentAux := filepath.Join(parentRunDir, "aux.img.trimmed")
	if err := copyRetainedAux(ctx, auxPath, parentAux, nil); err != nil {
		t.Fatalf("copy retained range-backed AUX: %v", err)
	}
	if err := VerifyRetainedRun(parentRunDir); err != nil {
		t.Fatalf("verify retained range-backed single-file parent: %v", err)
	}
	parentAuxDigest := fileDigest(t, parentAux)
	parentAllocatedBefore, err := RetainedRootAllocatedBytes(parentRunDir)
	if err != nil {
		t.Fatalf("measure retained range-backed parent allocation: %v", err)
	}
	childRunDir, err := os.MkdirTemp(filepath.Dir(runDir), "macemu-range-backed-child-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(childRunDir)
	child, err := ForkRetained(ctx, Request{
		ImageStoreDir: storeDir, ImageID: imageID, BackendID: "ambrosia-vmapple-tcg", Qualification: true,
		RunDir: childRunDir, ForkRetainedRunDir: parentRunDir, QEMUImg: qemuImg, LibraryPath: libraryPath,
		RootGrowthLimitBytes: request.RootGrowthLimitBytes, RangeBackedBaseManifestPath: mapPath, RangeBackedBaseStrict: true,
	})
	if err != nil {
		t.Fatalf("fork retained single-file EACS root over strict range-backed base: %v", err)
	}
	childCleanup := true
	defer func() {
		if childCleanup {
			if err := child.RemoveAfterQEMUExit(); err != nil {
				t.Errorf("remove strict range-backed EACS child after failed test: %v", err)
			}
		}
	}()
	if child.Path != filepath.Join(childRunDir, "root-overlay.qcow2") || child.NBDURI != "" || child.stripedOverlay != nil || !child.forkedChild {
		t.Fatalf("strict range-backed child=%+v; want a bounded single-file writable QCOW2 child", child)
	}
	command = exec.Command(qemuIO, "-f", "qcow2", "-c", "read -P 0x5a 8192 4096",
		"-c", "write -P 0x66 12288 4096", "-c", "read -P 0x66 12288 4096", child.Path)
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + childRunDir, "TMPDIR=" + childRunDir, "LC_ALL=C"}
	if libraryPath != "" {
		command.Env = append(command.Env, "LD_LIBRARY_PATH="+libraryPath)
	}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("read retained parent and write strict range-backed child: %v: %s", err, output)
	}
	childAllocated, err := child.WritableAllocatedBytes()
	if err != nil || childAllocated == 0 || childAllocated > request.RootGrowthLimitBytes {
		t.Fatalf("strict range-backed child allocation=%d err=%v, want (0,%d]", childAllocated, err, request.RootGrowthLimitBytes)
	}
	command = exec.Command(qemuIO, "-f", "qcow2", "-c", "read -P 0x5a 8192 4096", "-c", "read -P 0x37 12288 4096", parentRoot)
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + parentRunDir, "TMPDIR=" + parentRunDir, "LC_ALL=C"}
	if libraryPath != "" {
		command.Env = append(command.Env, "LD_LIBRARY_PATH="+libraryPath)
	}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("verify range-backed child writes did not reach retained parent: %v: %s", err, output)
	}
	parentAllocatedAfter, err := RetainedRootAllocatedBytes(parentRunDir)
	if err != nil || parentAllocatedAfter != parentAllocatedBefore {
		t.Fatalf("range-backed parent allocation before=%d after=%d err=%v; child writes must not grow it", parentAllocatedBefore, parentAllocatedAfter, err)
	}
	if digest := fileDigest(t, parentAux); digest != parentAuxDigest {
		t.Fatalf("strict range-backed child changed retained AUX: %s != %s", digest, parentAuxDigest)
	}
	if err := child.RemoveAfterQEMUExit(); err != nil {
		t.Fatalf("remove strict range-backed EACS child: %v", err)
	}
	childCleanup = false
	if err := VerifyRetainedRun(parentRunDir); err != nil {
		t.Fatalf("verify strict range-backed parent after child cleanup: %v", err)
	}
}

func TestTransferRetainedEACSReusesRootAndMovesState(t *testing.T) {
	root := t.TempDir()
	sourceDir := filepath.Join(root, "run-source")
	targetDir := filepath.Join(root, "run-target")
	shardDir := filepath.Join(root, "root-shard")
	for _, directory := range []string{sourceDir, targetDir, shardDir} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	shardPath := filepath.Join(shardDir, "root.shard")
	store, err := stripenbd.CreateShards([]stripenbd.Shard{{
		Path: shardPath, SizeBytes: 16 << 20, MinFreeBytes: 1 << 20, StripeWeight: 1,
	}}, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.WriteAt([]byte("retained guest state"), 4096); err != nil {
		t.Fatal(err)
	}
	if err := store.Sync(); err != nil {
		t.Fatal(err)
	}
	descriptor := store.Descriptor()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	sourceDescriptor := filepath.Join(sourceDir, "root-overlay.shards.json")
	if err := stripenbd.WriteDescriptor(sourceDescriptor, descriptor); err != nil {
		t.Fatal(err)
	}
	sourceAux := filepath.Join(sourceDir, "aux.img.trimmed")
	aux, err := os.OpenFile(sourceAux, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := aux.Truncate(auxBytes); err != nil {
		auxCloseErr := aux.Close()
		t.Fatal(errors.Join(err, auxCloseErr))
	}
	if _, err := aux.WriteAt([]byte("updated EACS AUX"), 128); err != nil {
		auxCloseErr := aux.Close()
		t.Fatal(errors.Join(err, auxCloseErr))
	}
	if err := errors.Join(aux.Sync(), aux.Close()); err != nil {
		t.Fatal(err)
	}
	endpoint, err := openStripedOverlayEndpoint(sourceDescriptor)
	if err != nil {
		t.Fatal(err)
	}
	source := Overlay{
		ImageID: "macos-test", ECIDDecimal: "1", NBDURI: endpoint.uri,
		AuxPath: sourceAux, VirtualBytes: 32 << 30, runDir: sourceDir, stripedOverlay: endpoint,
	}
	resumed, err := transferRetainedEACS(source, targetDir, Request{}, context.Background())
	if err != nil {
		t.Fatalf("transfer retained EACS state without copying the root: %v", err)
	}
	if resumed.runDir != targetDir || resumed.AuxPath != filepath.Join(targetDir, "aux.img.trimmed") || resumed.NBDURI == "" {
		t.Fatalf("transferred overlay=%+v, want new run paths and a striped NBD endpoint", resumed)
	}
	if !resumed.TransferredEACS {
		t.Fatal("transferred EACS overlay is not marked for pre-launch preservation")
	}
	if _, err := os.Lstat(sourceDescriptor); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("source descriptor remains after ownership transfer: %v", err)
	}
	if _, err := os.Lstat(sourceAux); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("source AUX remains after ownership transfer: %v", err)
	}
	targetDescriptor := filepath.Join(targetDir, "root-overlay.shards.json")
	if _, err := os.Stat(targetDescriptor); err != nil {
		t.Fatalf("transferred descriptor: %v", err)
	}
	if got := resumed.stripedOverlay.store.Paths(); len(got) != 1 || got[0] != shardPath {
		t.Fatalf("transferred shard paths=%v, want the existing root shard %q", got, shardPath)
	}
	var readback [20]byte
	if _, err := resumed.stripedOverlay.store.ReadAt(readback[:], 4096); err != nil || string(readback[:]) != "retained guest state" {
		t.Fatalf("transferred root data=%q err=%v", readback, err)
	}
	auxData, err := os.ReadFile(resumed.AuxPath)
	if err != nil || string(auxData[128:144]) != "updated EACS AUX" {
		t.Fatalf("transferred AUX state=%q err=%v", auxData[128:144], err)
	}
	receiptData, err := os.ReadFile(filepath.Join(sourceDir, "eacs-resumed-to.json"))
	if err != nil {
		t.Fatalf("source transfer receipt: %v", err)
	}
	var receipt struct {
		Version     int    `json:"version"`
		SourceRunID string `json:"source_run_id"`
		TargetRunID string `json:"target_run_id"`
	}
	if err := json.Unmarshal(receiptData, &receipt); err != nil || receipt.Version != 1 || receipt.SourceRunID != "run-source" || receipt.TargetRunID != "run-target" {
		t.Fatalf("transfer receipt=%+v err=%v", receipt, err)
	}
	if err := resumed.RetainAfterQEMUExit(); err != nil {
		t.Fatalf("retain transferred EACS state: %v", err)
	}
	if err := VerifyRetainedRun(targetDir); err != nil {
		t.Fatalf("verify transferred EACS state: %v", err)
	}
	if err := resumed.RemoveAfterQEMUExit(); err != nil {
		t.Fatalf("remove transferred test state: %v", err)
	}
	if _, err := os.Lstat(shardPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("transferred root shard remains after cleanup: %v", err)
	}
}

func TestTransferRetainedEACSFileMovesRootAndAUX(t *testing.T) {
	root := t.TempDir()
	sourceDir := filepath.Join(root, "run-source")
	targetDir := filepath.Join(root, "run-target")
	for _, directory := range []string{sourceDir, targetDir} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	sourceRoot := filepath.Join(sourceDir, "root-overlay.qcow2")
	rootBytes := []byte("retained single-file guest state")
	if err := os.WriteFile(sourceRoot, rootBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	sourceAux := filepath.Join(sourceDir, "aux.img.trimmed")
	aux, err := os.OpenFile(sourceAux, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := aux.Truncate(auxBytes); err != nil {
		_ = aux.Close()
		t.Fatal(err)
	}
	if _, err := aux.WriteAt([]byte("updated EACS AUX"), 128); err != nil {
		_ = aux.Close()
		t.Fatal(err)
	}
	if err := errors.Join(aux.Sync(), aux.Close()); err != nil {
		t.Fatal(err)
	}

	allocatedBefore, err := RetainedRootAllocatedBytes(sourceDir)
	if err != nil || allocatedBefore == 0 {
		t.Fatalf("measure retained single-file root allocation=%d err=%v", allocatedBefore, err)
	}
	source := Overlay{
		ImageID: "macos-test", ECIDDecimal: "1", Path: sourceRoot,
		AuxPath: sourceAux, BaseFormat: "raw", VirtualBytes: 64 << 30, runDir: sourceDir,
	}
	resumed, err := transferRetainedEACSFile(source, targetDir, Request{}, context.Background())
	if err != nil {
		t.Fatalf("transfer retained single-file EACS state: %v", err)
	}
	if resumed.runDir != targetDir || resumed.Path != filepath.Join(targetDir, "root-overlay.qcow2") ||
		resumed.NBDURI != "" || resumed.AuxPath != filepath.Join(targetDir, "aux.img.trimmed") || !resumed.TransferredEACS {
		t.Fatalf("transferred overlay=%+v, want moved private root/AUX files", resumed)
	}
	for _, sourcePath := range []string{sourceRoot, sourceAux} {
		if _, err := os.Lstat(sourcePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("source file %s remains after transfer: %v", filepath.Base(sourcePath), err)
		}
	}
	gotRoot, err := os.ReadFile(resumed.Path)
	if err != nil || !bytes.Equal(gotRoot, rootBytes) {
		t.Fatalf("transferred root bytes=%q err=%v", gotRoot, err)
	}
	var auxReadback [16]byte
	auxFile, err := os.Open(resumed.AuxPath)
	if err != nil {
		t.Fatal(err)
	}
	_, readErr := auxFile.ReadAt(auxReadback[:], 128)
	closeErr := auxFile.Close()
	if err := errors.Join(readErr, closeErr); err != nil || string(auxReadback[:]) != "updated EACS AUX" {
		t.Fatalf("transferred AUX bytes=%q err=%v", auxReadback[:], err)
	}
	allocatedAfter, err := RetainedRootAllocatedBytes(targetDir)
	if err != nil || allocatedAfter != allocatedBefore {
		t.Fatalf("retained root allocation before=%d after=%d err=%v", allocatedBefore, allocatedAfter, err)
	}
	if err := VerifyRetainedRun(targetDir); err != nil {
		t.Fatalf("verify transferred single-file EACS state: %v", err)
	}
	if err := resumed.RetainAfterQEMUExit(); err != nil {
		t.Fatalf("retain transferred single-file EACS state: %v", err)
	}
	if err := resumed.VerifyRetainedAfterQEMUExit(); err != nil {
		t.Fatalf("verify retained single-file EACS state after endpoint close: %v", err)
	}
	if err := resumed.RemoveAfterQEMUExit(); err != nil {
		t.Fatalf("remove transferred single-file EACS state: %v", err)
	}
}

func TestRetainedRootAllocationFallsBackWhenDescriptorDisappears(t *testing.T) {
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(runDir, "root-overlay.qcow2")
	if err := os.WriteFile(rootPath, []byte("retained QCOW2 root"), 0o600); err != nil {
		t.Fatal(err)
	}

	allocated, err := retainedRootAllocationAfterDescriptorReadFailure(
		runDir, fmt.Errorf("striped NBD: inspect descriptor: %w", os.ErrNotExist),
	)
	if err != nil || allocated == 0 {
		t.Fatalf("single-file retained root allocation=%d err=%v, want allocated file without descriptor", allocated, err)
	}
}

func TestPrepareReportsAUXAllocationAtBoundedIntervals(t *testing.T) {
	request, _, _ := overlayFixture(t, "raw", true)
	var reports []uint64
	request.Progress = func(allocated uint64) error {
		reports = append(reports, allocated)
		return nil
	}
	overlay, err := Prepare(context.Background(), request)
	if err != nil {
		t.Fatalf("Prepare with progress: %v", err)
	}
	defer overlay.RemoveAfterQEMUExit()
	if len(reports) != int(auxBytes/auxProgressBytes) {
		t.Fatalf("AUX progress reports=%d, want one report per MiB for %d-byte copy", len(reports), auxBytes)
	}
	for index, allocated := range reports {
		if allocated < uint64(index+1)*auxProgressBytes {
			t.Fatalf("AUX allocation report %d=%d, want at least %d bytes written", index, allocated, uint64(index+1)*auxProgressBytes)
		}
		if index != 0 && allocated < reports[index-1] {
			t.Fatalf("AUX allocation regressed: %v", reports)
		}
	}
}

func TestRunQEMUImgPassesOnlyTheExplicitRuntimeLibraryPath(t *testing.T) {
	directory := t.TempDir()
	program := filepath.Join(directory, "qemu-img-probe")
	variable := "LD_LIBRARY_PATH"
	if runtime.GOOS == "darwin" {
		variable = "DYLD_LIBRARY_PATH"
	}
	script := "#!/bin/sh\n[ -n \"$" + variable + "\" ] || exit 41\n[ -z \"${MACEMU_TEST_INHERITED+x}\" ] || exit 42\nprintf 'ok\\n'\n"
	if err := os.WriteFile(program, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MACEMU_TEST_INHERITED", "must-not-be-forwarded")
	output, err := runQEMUImg(context.Background(), program, directory, "/reviewed/runtime/lib:/another/runtime/lib", "probe")
	if err != nil {
		t.Fatalf("runQEMUImg: %v", err)
	}
	if string(output) != "ok\n" {
		t.Fatalf("qemu-img output=%q, want ok", output)
	}
}

func TestValidateRuntimeLibraryPathRequiresCleanAbsoluteDirectories(t *testing.T) {
	for _, test := range []struct {
		value string
		valid bool
	}{
		{value: "", valid: true},
		{value: "/usr/lib", valid: true},
		{value: "/opt/qemu/lib:/opt/ambrosia/lib", valid: true},
		{value: "relative/lib"},
		{value: "/usr/lib:"},
		{value: "/usr/../lib"},
	} {
		err := validateLibraryPath(test.value)
		if test.valid && err != nil {
			t.Errorf("validateLibraryPath(%q): %v, want valid", test.value, err)
		} else if !test.valid && err == nil {
			t.Errorf("validateLibraryPath(%q) succeeded, want invalid", test.value)
		}
	}
}

func TestPrepareStopsAndCleansAUXCopyWhenProgressIsRejected(t *testing.T) {
	request, _, _ := overlayFixture(t, "raw", true)
	monitorErr := errors.New("storage monitor rejected AUX allocation")
	request.Progress = func(allocated uint64) error {
		if allocated >= 2*auxProgressBytes {
			return monitorErr
		}
		return nil
	}
	if _, err := Prepare(context.Background(), request); !errors.Is(err, monitorErr) {
		t.Fatalf("Prepare progress rejection error=%v, want %v", err, monitorErr)
	}
	for _, name := range []string{"aux.img.trimmed", "root-overlay.qcow2"} {
		if _, err := os.Lstat(filepath.Join(request.RunDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("partial output %q remains after progress rejection: %v", name, err)
		}
	}
}

func TestPrepareRequiresQualifiedMatchingImmutableTuple(t *testing.T) {
	t.Run("unqualified", func(t *testing.T) {
		request, _, _ := overlayFixture(t, "raw", false)
		if _, err := Prepare(context.Background(), request); err == nil || !strings.Contains(err.Error(), "not qualified") {
			t.Fatalf("Prepare error=%v, want qualification error", err)
		}
	})
	t.Run("writable base", func(t *testing.T) {
		request, rootPath, _ := overlayFixture(t, "raw", true)
		if err := os.Chmod(rootPath, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Prepare(context.Background(), request); err == nil || !strings.Contains(err.Error(), "non-writable regular") {
			t.Fatalf("Prepare error=%v, want immutable-root error", err)
		}
	})
	t.Run("wrong backend", func(t *testing.T) {
		request, _, _ := overlayFixture(t, "raw", true)
		request.BackendID = "other-backend"
		if _, err := Prepare(context.Background(), request); err == nil || !strings.Contains(err.Error(), "not qualified for backend") {
			t.Fatalf("Prepare error=%v, want backend qualification error", err)
		}
	})
}

func TestPrepareRejectsUnsafePathsExistingOverlayAndTimeout(t *testing.T) {
	request, _, _ := overlayFixture(t, "raw", true)
	request.RunDir = request.ImageStoreDir
	if _, err := Prepare(context.Background(), request); err == nil || !strings.Contains(err.Error(), "must not overlap") {
		t.Fatalf("overlapping directory error=%v", err)
	}
	request, _, _ = overlayFixture(t, "raw", true)
	request.Timeout = MaxTimeout + time.Nanosecond
	if _, err := Prepare(context.Background(), request); err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("oversized timeout error=%v", err)
	}
	request, _, _ = overlayFixture(t, "raw", true)
	path := filepath.Join(request.RunDir, "root-overlay.qcow2")
	if err := os.WriteFile(path, []byte("preserve me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(context.Background(), request); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("existing overlay error=%v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "preserve me" {
		t.Fatalf("existing file changed: %q, %v", got, err)
	}
}

func TestPrepareRemovesMalformedPartialOverlay(t *testing.T) {
	request, rootPath, qemuImg := overlayFixture(t, "raw", true)
	overlayPath := filepath.Join(request.RunDir, "root-overlay.qcow2")
	if err := os.WriteFile(qemuImg, []byte(fakeQEMUImgScript(32<<10, rootPath, "raw", overlayPath, "")), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(context.Background(), request); err == nil || !strings.Contains(err.Error(), "unexpected overlay metadata") {
		t.Fatalf("Prepare error=%v, want qemu-img metadata rejection", err)
	}
	if _, err := os.Lstat(filepath.Join(request.RunDir, "root-overlay.qcow2")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("malformed partial overlay was not removed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(request.RunDir, "aux.img.trimmed")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged AUX was not removed after failure: %v", err)
	}
}

func TestPrepareRejectsQCOW2BaseWithExternalBacking(t *testing.T) {
	request, rootPath, qemuImg := overlayFixture(t, "qcow2", true)
	overlayPath := filepath.Join(request.RunDir, "root-overlay.qcow2")
	if err := os.WriteFile(qemuImg, []byte(fakeQEMUImgScript(64<<10, rootPath, "qcow2", overlayPath, "/external/backing.qcow2")), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(context.Background(), request); err == nil || !strings.Contains(err.Error(), "external backing image") {
		t.Fatalf("Prepare error=%v, want external-backing rejection", err)
	}
	for _, path := range []string{overlayPath, filepath.Join(request.RunDir, "aux.img.trimmed")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("run file %s was created before rejecting base chain: %v", filepath.Base(path), err)
		}
	}
}

func TestValidateOverlayInfoRequiresZstandardAndCleanQCOW2(t *testing.T) {
	valid := `{"filename":"/run/root-overlay.qcow2","format":"qcow2","virtual-size":65536,"cluster-size":4096,"backing-filename":"/images/disk.raw","full-backing-filename":"/images/disk.raw","backing-filename-format":"raw","format-specific":{"type":"qcow2","data":{"compression-type":"zstd","corrupt":false}}}`
	if err := validateOverlayInfo([]byte(valid), "/run/root-overlay.qcow2", "/images/disk.raw", "raw", 64<<10); err != nil {
		t.Fatalf("valid qemu-img info rejected: %v", err)
	}
	for _, test := range []struct {
		name string
		from string
		to   string
	}{
		{name: "wrong compression", from: `"compression-type":"zstd"`, to: `"compression-type":"none"`},
		{name: "corrupt image", from: `"corrupt":false`, to: `"corrupt":true`},
		{name: "wrong qcow2 format type", from: `"type":"qcow2"`, to: `"type":"raw"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := strings.Replace(valid, test.from, test.to, 1)
			if err := validateOverlayInfo([]byte(invalid), "/run/root-overlay.qcow2", "/images/disk.raw", "raw", 64<<10); err == nil {
				t.Fatal("validateOverlayInfo accepted unexpected qemu-img metadata")
			}
		})
	}
}

func overlayFixture(t *testing.T, rootFormat string, qualified bool) (Request, string, string) {
	t.Helper()
	storeDir := filepath.Join(t.TempDir(), "images")
	imageDir := filepath.Join(storeDir, "fixture-image")
	runDir := filepath.Join(t.TempDir(), "run")
	for _, directory := range []string{storeDir, imageDir, runDir} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rootName := "disk.raw"
	if rootFormat == "qcow2" {
		rootName = "disk.qcow2"
	}
	rootPath := filepath.Join(imageDir, rootName)
	rootBytes := make([]byte, 64<<10)
	if rootFormat == "qcow2" {
		copy(rootBytes, []byte("QFI\xfb"))
		rootBytes[4] = 0
		rootBytes[5] = 0
		rootBytes[6] = 0
		rootBytes[7] = 3
		rootBytes[20] = 0
		rootBytes[21] = 0
		rootBytes[22] = 0
		rootBytes[23] = 12
		rootBytes[29] = 1
	}
	if err := os.WriteFile(rootPath, rootBytes, 0o400); err != nil {
		t.Fatal(err)
	}
	auxPath := filepath.Join(imageDir, "aux.img.trimmed")
	auxFile, err := os.OpenFile(auxPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := auxFile.Truncate(auxBytes); err != nil {
		_ = auxFile.Close()
		t.Fatal(err)
	}
	if err := auxFile.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(auxPath, 0o400); err != nil {
		t.Fatal(err)
	}
	rootHash := digest(rootBytes)
	auxHash := zeroDigest(auxBytes)
	sourceHash := digest([]byte("synthetic IPSW fixture"))
	backend := "ambrosia-vmapple-tcg"
	manifest := imagemanifest.Manifest{
		SchemaVersion: imagemanifest.SchemaVersion,
		ImageID:       "fixture-image",
		Status:        "unverified",
		Source:        imagemanifest.Source{Digest: stringPtr("sha256:" + sourceHash)},
		Guest:         imagemanifest.Guest{OS: "macos", Version: "14.6.1", Build: stringPtr("fixture-build"), Arch: "arm64"},
		Root:          imagemanifest.Root{Path: rootName, Format: rootFormat, SHA256: &rootHash},
		Aux: imagemanifest.Aux{
			Path: "aux.img.trimmed", Format: "normalized-chrp-nvram", SHA256: &auxHash,
			SourceSHA256: &auxHash, HeaderRemovedBytes: uint64Ptr(0), NormalizerVersion: stringPtr("fixture"),
		},
		Machine: imagemanifest.Machine{ECIDDecimal: stringPtr("1"), CompatibleBackendIDs: []string{backend}},
		Bootstrap: imagemanifest.Bootstrap{
			SSHEnabled: boolPtr(true), CredentialRef: stringPtr("secret://fixture/bootstrap"),
			HostKeyEnrollment: stringPtr("hostkey://fixture/baseline"),
		},
		Capabilities: imagemanifest.Capabilities{NativeToolchain: "unknown", GUISession: "unknown"},
	}
	if !qualified {
		manifest.Status = "unverified"
	} else {
		manifest.Status = "qualified"
		fixtureQualification(&manifest, backend)
	}
	encoded, err := manifest.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imageDir, "manifest.json"), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	qemuImg := filepath.Join(t.TempDir(), "qemu-img")
	if err := os.WriteFile(qemuImg, []byte(fakeQEMUImgScript(64<<10, rootPath, rootFormat, filepath.Join(runDir, "root-overlay.qcow2"), "")), 0o700); err != nil {
		t.Fatal(err)
	}
	return Request{
		ImageStoreDir: storeDir, ImageID: manifest.ImageID, BackendID: backend,
		RunDir: runDir, QEMUImg: qemuImg,
	}, rootPath, qemuImg
}

func fakeQEMUImgScript(virtualBytes int64, basePath, baseFormat, overlayPath, baseBacking string) string {
	baseInfoFields := map[string]any{"filename": basePath, "format": baseFormat, "virtual-size": virtualBytes}
	if baseFormat == "qcow2" {
		baseInfoFields["format-specific"] = map[string]any{"type": "qcow2", "data": map[string]any{"corrupt": false}}
	}
	if baseBacking != "" {
		baseInfoFields["backing-filename"] = baseBacking
		baseInfoFields["full-backing-filename"] = baseBacking
	}
	baseInfo, _ := json.Marshal(baseInfoFields)
	overlayInfo, _ := json.Marshal(map[string]any{
		"filename": overlayPath, "format": "qcow2", "virtual-size": virtualBytes, "cluster-size": clusterBytes,
		"backing-filename": basePath, "full-backing-filename": basePath,
		"backing-filename-format": baseFormat,
		"format-specific":         map[string]any{"type": "qcow2", "data": map[string]any{"compression-type": "zstd", "corrupt": false}},
	})
	return "#!/bin/sh\nset -eu\n" +
		"printf '%s\\n' \"$*\" >> \"$0.calls\"\n" +
		"if [ \"$1\" = snapshot ]; then exit 0; fi\n" +
		"if [ \"$1\" = create ]; then shift 9; printf '%s' 'synthetic qcow2' > \"$1\"; exit 0; fi\n" +
		"if [ \"$1\" = info ]; then if [ \"$3\" = " + shellQuote(basePath) + " ]; then printf '%s\\n' " + shellQuote(string(baseInfo)) +
		"; else printf '%s\\n' " + shellQuote(string(overlayInfo)) + "; fi; exit 0; fi\nexit 2\n"
}

func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }

func fileDigest(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return digest(data)
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func zeroDigest(size int64) string {
	hasher := sha256.New()
	zeroes := make([]byte, 1<<20)
	for remaining := size; remaining > 0; remaining -= int64(len(zeroes)) {
		chunk := zeroes
		if remaining < int64(len(chunk)) {
			chunk = chunk[:remaining]
		}
		_, _ = hasher.Write(chunk)
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

func stringPtr(value string) *string { return &value }

func uint64Ptr(value uint64) *uint64 { return &value }

func boolPtr(value bool) *bool { return &value }

func fixtureQualification(manifest *imagemanifest.Manifest, backendID string) {
	const evidenceDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	manifest.Qualification = &imagemanifest.Qualification{
		Kind: "baseline-seal-v1", ParentImageID: "fixture-parent-image", ParentManifestSHA256: evidenceDigest,
		RunID: "fixture-seal-run-001", RunResultSHA256: evidenceDigest, BackendID: backendID,
		BackendProfileSHA256: evidenceDigest, BackendFlushReportSHA256: evidenceDigest, GuestValidationSHA256: evidenceDigest,
		SupplierAuthenticationAuditSHA256: evidenceDigest, BootstrapIdentitySHA256: evidenceDigest,
		RootSHA256: *manifest.Root.SHA256, AuxSHA256: *manifest.Aux.SHA256,
		GuestOSVersion: manifest.Guest.Version, GuestOSBuild: *manifest.Guest.Build,
		GuestArchitecture: manifest.Guest.Arch, SupplierAuthenticationRemoved: true,
		BootstrapIdentityRotated: true, RootAuxFlushConfirmed: true, GuestInitiatedShutdown: true, QEMUExitCode: 0,
	}
}
