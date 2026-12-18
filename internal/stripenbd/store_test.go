package stripenbd

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/zxcv859500/macemu/internal/storage"
)

func TestAccessProfileTracksLogicalReadWriteAndTrim(t *testing.T) {
	root := filepath.Join(t.TempDir(), "private-run")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	shardDir := filepath.Join(root, "shards")
	if err := os.Mkdir(shardDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := Create([]string{filepath.Join(shardDir, "disk.shard")}, 1<<20, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(root, "access.json")
	if err := store.EnableAccessProfile(profilePath); err != nil {
		t.Fatal(err)
	}
	if n, err := store.WriteAt(bytes.Repeat([]byte{0xa5}, 2048), 4095); err != nil || n != 2048 {
		t.Fatalf("WriteAt = %d, %v", n, err)
	}
	if n, err := store.WriteAt(bytes.Repeat([]byte{0x5a}, 4096), 63*4096+2048); err != nil || n != 4096 {
		t.Fatalf("WriteAt across bitmap word boundary = %d, %v", n, err)
	}
	if n, err := store.ReadAt(make([]byte, 4096), 8192); err != nil || n != 4096 {
		t.Fatalf("ReadAt = %d, %v", n, err)
	}
	if err := store.TrimAt(16<<10, 4096); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("profile mode=%#o, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	var profile AccessProfileSnapshot
	if err := json.Unmarshal(data, &profile); err != nil {
		t.Fatal(err)
	}
	if profile.SchemaVersion != accessProfileSchemaVersion || profile.AddressSpace != "striped_file_export_bytes" ||
		profile.LogicalSizeBytes != 1<<20 || profile.BlockSizeBytes != 4096 {
		t.Fatalf("profile identity=%+v", profile)
	}
	if profile.ReadRequests != 1 || profile.ReadBytes != 4096 || profile.WriteRequests != 2 || profile.WriteBytes != 6144 ||
		profile.TrimRequests != 1 || profile.TrimBytes != 4096 {
		t.Fatalf("profile counters=%+v", profile)
	}
	for _, block := range []uint64{0, 1} {
		if !accessProfileHasBlock(profile.WriteBlocks4K, block) {
			t.Errorf("write map is missing block %d", block)
		}
	}
	if !accessProfileHasBlock(profile.WriteBlocks4K, 4) || !accessProfileHasBlock(profile.WriteBlocks4K, 63) ||
		!accessProfileHasBlock(profile.WriteBlocks4K, 64) || !accessProfileHasBlock(profile.ReadBlocks4K, 2) ||
		accessProfileHasBlock(profile.ReadBlocks4K, 1) {
		t.Fatalf("profile read/write maps are incorrect: reads=%x writes=%x", profile.ReadBlocks4K, profile.WriteBlocks4K)
	}
}

func accessProfileHasBlock(bitmap []byte, block uint64) bool {
	byteIndex := block / 8
	return byteIndex < uint64(len(bitmap)) && bitmap[byteIndex]&(1<<uint(block%8)) != 0
}

func TestDiscardReadCachePreservesShardData(t *testing.T) {
	root := filepath.Join(t.TempDir(), "shards")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := Create([]string{filepath.Join(root, "disk.shard")}, 64<<10, 4<<10)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte{0xa5}, 8<<10)
	if n, err := store.WriteAt(want, 4<<10); err != nil || n != len(want) {
		t.Fatalf("WriteAt = %d, %v", n, err)
	}
	if err := store.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := store.DiscardReadCache(); err != nil {
		t.Fatalf("DiscardReadCache: %v", err)
	}
	got := make([]byte, len(want))
	if n, err := store.ReadAt(got, 4<<10); err != nil || n != len(got) {
		t.Fatalf("ReadAt after cache drop = %d, %v", n, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("cache drop changed shard contents")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestStripedStoreMapsAcrossShardsAndReopens(t *testing.T) {
	root := t.TempDir()
	left := filepath.Join(root, "left")
	right := filepath.Join(root, "right")
	if err := os.Mkdir(left, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(right, 0o700); err != nil {
		t.Fatal(err)
	}
	paths := []string{filepath.Join(left, "disk.0"), filepath.Join(right, "disk.1")}
	store, err := Create(paths, 64<<10, 4<<10)
	if err != nil {
		t.Fatal(err)
	}

	want := make([]byte, 17<<10)
	for i := range want {
		want[i] = byte(i*31 + 7)
	}
	if n, err := store.WriteAt(want, 3<<10); err != nil || n != len(want) {
		t.Fatalf("WriteAt = %d, %v", n, err)
	}
	got := make([]byte, len(want))
	if n, err := store.ReadAt(got, 3<<10); err != nil || n != len(got) {
		t.Fatalf("ReadAt = %d, %v", n, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("striped read differs from the written bytes")
	}
	if err := store.TrimAt(5<<10, 3<<10); err != nil {
		t.Fatal(err)
	}
	zero := make([]byte, 3<<10)
	if n, err := store.ReadAt(zero, 5<<10); err != nil || n != len(zero) {
		t.Fatalf("ReadAt trimmed range = %d, %v", n, err)
	}
	if !bytes.Equal(zero, make([]byte, len(zero))) {
		t.Fatal("trimmed range was not zeroed")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = Open(paths, 64<<10, 4<<10)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	got = make([]byte, len(want))
	if _, err := store.ReadAt(got, 3<<10); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2<<10; i++ {
		if got[i] != want[i] {
			t.Fatalf("reopened byte %d = %#x, want %#x", i, got[i], want[i])
		}
	}
	for i := 2 << 10; i < 5<<10; i++ {
		if got[i] != 0 {
			t.Fatalf("reopened trimmed byte %d = %#x, want zero", i, got[i])
		}
	}
	for i := 5 << 10; i < len(want); i++ {
		if got[i] != want[i] {
			t.Fatalf("reopened byte %d = %#x, want %#x", i, got[i], want[i])
		}
	}
	if _, err := store.ReadAt(make([]byte, 2), 64<<10); !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt at end = %v, want EOF", err)
	}
}

func TestStripedStoreRejectsUnsafePathsAndExistingFiles(t *testing.T) {
	root := t.TempDir()
	private := filepath.Join(root, "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Create([]string{filepath.Join(private, "0"), filepath.Join(private, "1")}, 16<<10, 4<<10); err != nil {
		t.Fatal(err)
	}
	if _, err := Create([]string{filepath.Join(private, "0"), filepath.Join(private, "1")}, 16<<10, 4<<10); err == nil {
		t.Fatal("Create accepted existing shard paths")
	}
	public := filepath.Join(root, "public")
	if err := os.Mkdir(public, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(public, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Create([]string{filepath.Join(public, "0"), filepath.Join(public, "1")}, 16<<10, 4<<10); err == nil {
		t.Fatal("Create accepted a non-private shard directory")
	}
}

func TestStripedStoreMapsUnevenShardTailsAndReopens(t *testing.T) {
	root := t.TempDir()
	left := filepath.Join(root, "left")
	right := filepath.Join(root, "right")
	for _, dir := range []string{left, right} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	shards := []Shard{
		{Path: filepath.Join(left, "disk.0"), SizeBytes: 20 << 10},
		{Path: filepath.Join(right, "disk.1"), SizeBytes: 13 << 10},
	}
	store, err := CreateShards(shards, 4<<10)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := store.Size(), uint64(33<<10); got != want {
		t.Fatalf("logical size = %d, want %d", got, want)
	}
	want := make([]byte, store.Size())
	for i := range want {
		want[i] = byte(i*19 + 3)
	}
	if n, err := store.WriteAt(want, 0); err != nil || n != len(want) {
		t.Fatalf("WriteAt across uneven tails = %d, %v", n, err)
	}
	got := make([]byte, len(want))
	if n, err := store.ReadAt(got, 0); err != nil || n != len(got) {
		t.Fatalf("ReadAt across uneven tails = %d, %v", n, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("uneven striped read differs from written bytes")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenShards(shards, 4<<10)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	got = make([]byte, len(want))
	if n, err := store.ReadAt(got, 0); err != nil || n != len(got) {
		t.Fatalf("reopened ReadAt across uneven tails = %d, %v", n, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("reopened uneven striped data differs")
	}
}

func TestStripedStoreMapsWeightedCyclesAndReopensDescriptor(t *testing.T) {
	root := t.TempDir()
	left := filepath.Join(root, "left")
	right := filepath.Join(root, "right")
	for _, dir := range []string{left, right} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const stripe = uint64(4 << 10)
	shards := []Shard{
		{Path: filepath.Join(left, "disk.0"), SizeBytes: 24 << 10, StripeWeight: 3},
		{Path: filepath.Join(right, "disk.1"), SizeBytes: 16 << 10, StripeWeight: 2},
	}
	store, err := CreateShards(shards, stripe)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, store.Size())
	for i := range data {
		data[i] = byte(i*17 + 9)
	}
	if n, err := store.WriteAt(data, 0); err != nil || n != len(data) {
		t.Fatalf("weighted WriteAt = %d, %v", n, err)
	}
	gotLeft, err := os.ReadFile(shards[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	wantLeft := append(append([]byte{}, data[:12<<10]...), data[20<<10:32<<10]...)
	if !bytes.Equal(gotLeft, wantLeft) {
		for i := range wantLeft {
			if gotLeft[i] != wantLeft[i] {
				t.Fatalf("left weighted mapping differs at byte %d: got %#x want %#x", i, gotLeft[i], wantLeft[i])
			}
		}
		t.Fatalf("left weighted shard size=%d, want %d", len(gotLeft), len(wantLeft))
	}
	gotRight, err := os.ReadFile(shards[1].Path)
	if err != nil {
		t.Fatal(err)
	}
	wantRight := append(append([]byte{}, data[12<<10:20<<10]...), data[32<<10:]...)
	if !bytes.Equal(gotRight, wantRight) {
		for i := range wantRight {
			if gotRight[i] != wantRight[i] {
				t.Fatalf("right weighted mapping differs at byte %d: got %#x want %#x", i, gotRight[i], wantRight[i])
			}
		}
		t.Fatalf("right weighted shard size=%d, want %d", len(gotRight), len(wantRight))
	}
	descriptorPath := filepath.Join(root, "disk.layout.json")
	if err := WriteDescriptor(descriptorPath, store.Descriptor()); err != nil {
		t.Fatal(err)
	}
	if got := store.Descriptor(); got.Version != DescriptorVersion || got.Shards[0].StripeWeight != 3 || got.Shards[1].StripeWeight != 2 {
		t.Fatalf("weighted descriptor = %+v", got)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenDescriptor(descriptorPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	got := make([]byte, len(data))
	if n, err := store.ReadAt(got, 0); err != nil || n != len(got) || !bytes.Equal(got, data) {
		t.Fatalf("weighted descriptor reopen = %d, %v, equal=%v", n, err, bytes.Equal(got, data))
	}
}

func TestStripedStoreRetainsConfiguredFilesystemFloor(t *testing.T) {
	root := t.TempDir()
	private := filepath.Join(root, "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := CreateShards([]Shard{
		{Path: filepath.Join(private, "0"), SizeBytes: 8 << 10, MinFreeBytes: ^uint64(0)},
		{Path: filepath.Join(private, "1"), SizeBytes: 8 << 10, MinFreeBytes: ^uint64(0)},
	}, 4<<10)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if n, err := store.WriteAt(make([]byte, 512), 0); n != 0 || !errors.Is(err, ErrCapacityReserve) {
		t.Fatalf("WriteAt with impossible reserve = %d, %v", n, err)
	}
}

func TestAllocateFairlyUsesUnevenCapacitiesWithoutLosingTarget(t *testing.T) {
	got, err := allocateFairly([]uint64{1 << 30, 4 << 30}, 3<<30)
	if err != nil {
		t.Fatal(err)
	}
	if got[0] != 1<<30 || got[1] != 2<<30 {
		t.Fatalf("fair allocations = %v, want [1 GiB 2 GiB]", got)
	}
	got, err = allocateFairly([]uint64{2 << 30, 3 << 30}, 4<<30)
	if err != nil {
		t.Fatal(err)
	}
	if got[0] != 2<<30 || got[1] != 2<<30 {
		t.Fatalf("balanced allocations = %v, want [2 GiB 2 GiB]", got)
	}
}

func TestStripeWeightsFollowUsableFilesystemCapacity(t *testing.T) {
	weights, err := stripeWeights([]uint64{1 << 30, 3 << 30}, 256)
	if err != nil {
		t.Fatal(err)
	}
	if weights[0] >= weights[1] || uint64(weights[1])*4 < uint64(weights[0])*7 {
		t.Fatalf("capacity weighted stripes = %v, expected roughly a 1:3 ratio", weights)
	}
	var total uint32
	for _, weight := range weights {
		total += weight
	}
	if total != 256 {
		t.Fatalf("stripe weight total = %d, want 256", total)
	}
}

func TestStripeWeightsUseFullCapacityProportions(t *testing.T) {
	capacities := []uint64{2_088_710_144, 6_128_306_688, 178_867_200}
	weights, err := stripeWeights(capacities, 256)
	if err != nil {
		t.Fatal(err)
	}
	want := []uint32{64, 187, 5}
	for i := range want {
		if weights[i] != want[i] {
			t.Fatalf("stripe weights = %v, want %v", weights, want)
		}
	}
	var sustainable uint64 = ^uint64(0)
	for i, weight := range weights {
		limit := capacities[i] * 256 / uint64(weight)
		if limit < sustainable {
			sustainable = limit
		}
	}
	if sustainable < 8_350_000_000 {
		t.Fatalf("capacity-proportional weights use only %d of the available logical bytes", sustainable)
	}
}

func TestStripeWeightsMaximizeCapacityAfterWorkspaceChanges(t *testing.T) {
	capacities := []uint64{2_063_945_728, 6_128_306_688, 178_867_200}
	weights, err := stripeWeights(capacities, 256)
	if err != nil {
		t.Fatal(err)
	}
	want := []uint32{63, 188, 5}
	for i := range want {
		if weights[i] != want[i] {
			t.Fatalf("stripe weights = %v, want %v", weights, want)
		}
	}
	var sustainable uint64 = ^uint64(0)
	for i, weight := range weights {
		limit := capacities[i] * 256 / uint64(weight)
		if limit < sustainable {
			sustainable = limit
		}
	}
	if sustainable != 8_344_928_256 {
		t.Fatalf("maximum sustainable logical bytes = %d, want 8344928256", sustainable)
	}
}

func TestStripeWeightsCompareLargeCapacitiesWithoutOverflow(t *testing.T) {
	capacity := ^uint64(0) / 2
	weights, err := stripeWeights([]uint64{capacity, capacity}, 256)
	if err != nil {
		t.Fatal(err)
	}
	if weights[0] != 128 || weights[1] != 128 {
		t.Fatalf("stripe weights for equal large roots = %v, want [128 128]", weights)
	}
}

func TestStripeWeightsKeepTinyRootsPositiveWithoutOverweightingThem(t *testing.T) {
	weights, err := stripeWeights([]uint64{255, 1, 1}, 256)
	if err != nil {
		t.Fatal(err)
	}
	if weights[0] != 254 || weights[1] != 1 || weights[2] != 1 {
		t.Fatalf("stripe weights with minimum positive roots = %v, want [254 1 1]", weights)
	}
}

func TestPlanSparseCapacitySeparatesLogicalSizeFromFreeBytes(t *testing.T) {
	left, err := os.MkdirTemp("/tmp", "macemu-sparse-left-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(left) })
	right, err := os.MkdirTemp("/dev/shm", "macemu-sparse-right-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(right) })
	const diskBytes uint64 = 64 << 30
	plan, err := PlanSparseCapacity([]string{left, right}, 64<<10, diskBytes, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	available := plan.AvailableBytes[0] + plan.AvailableBytes[1]
	if plan.CapacityBytes != diskBytes || plan.CapacityBytes <= available || plan.RetainedBytes < 1<<20 {
		t.Fatalf("sparse plan = %+v, available total %d", plan, available)
	}
	if plan.Shards[0].StripeWeight == 0 || plan.Shards[1].StripeWeight == 0 ||
		plan.Shards[0].StripeWeight+plan.Shards[1].StripeWeight != 256 {
		t.Fatalf("multi-filesystem sparse plan lacks weighted stripes: %+v", plan.Shards)
	}
	t.Logf("sparse plan: logical=%d available=%d retained=%d shards=%+v", plan.CapacityBytes, available, plan.RetainedBytes, plan.Shards)
	store, err := CreateShards(plan.Shards, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if store.Size() != diskBytes {
		t.Fatalf("logical NBD size = %d, want %d", store.Size(), diskBytes)
	}
	for _, path := range store.Paths() {
		allocated, err := storage.AllocatedBytes(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() == 0 || allocated > 4096 {
			t.Fatalf("sparse shard %s has logical size %d and allocated bytes %d", path, info.Size(), allocated)
		}
		t.Logf("sparse shard: logical=%d allocated=%d", info.Size(), allocated)
	}
	if n, err := store.WriteAt(make([]byte, 64<<10), 0); err != nil || n != 64<<10 {
		t.Fatalf("first sparse write = %d, %v", n, err)
	}
}

func TestPlanSparseCapacityKeepsDiskOnOneDurableFilesystem(t *testing.T) {
	root := t.TempDir()
	const diskBytes = uint64(64 << 30)
	const stripeBytes = uint64(64 << 10)
	plan, err := PlanSparseCapacity([]string{root}, stripeBytes, diskBytes, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Shards) != 1 || plan.Shards[0].SizeBytes != diskBytes || plan.RetainedBytes != 1<<20 {
		t.Fatalf("single-root sparse plan=%+v", plan)
	}
	store, err := CreateShards(plan.Shards, stripeBytes)
	if err != nil {
		t.Fatal(err)
	}
	descriptorPath := filepath.Join(root, "disk.stripes.json")
	if err := WriteDescriptor(descriptorPath, store.Descriptor()); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenDescriptor(descriptorPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if store.Size() != diskBytes {
		t.Fatalf("reopened single-shard logical size=%d, want %d", store.Size(), diskBytes)
	}
	want := bytes.Repeat([]byte{0xa5}, 512)
	if n, err := store.WriteAt(want, 0); err != nil || n != len(want) {
		t.Fatalf("write to reopened durable shard=%d, %v", n, err)
	}
	got := make([]byte, len(want))
	if n, err := store.ReadAt(got, 0); err != nil || n != len(got) || !bytes.Equal(got, want) {
		t.Fatalf("read from reopened durable shard=%d, %v, equal=%v", n, err, bytes.Equal(got, want))
	}
}

func TestPlanSparseCapacityPreservesImageFloorOnSharedFilesystem(t *testing.T) {
	left, err := os.MkdirTemp("/tmp", "macemu-image-reserve-left-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(left) })
	right, err := os.MkdirTemp("/dev/shm", "macemu-image-reserve-right-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(right) })
	plan, err := PlanSparseCapacity(
		[]string{left, right}, 64<<10, 1<<30, 1<<20,
		FilesystemReserve{Path: left, Bytes: 3 << 20},
	)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Shards[0].MinFreeBytes < 3<<20 || plan.RetainedBytes < 1<<20 {
		t.Fatalf("shared image-store reserve was not retained: %+v", plan)
	}
}

func TestPlanSparseCapacityHonorsDifferentPerRootFloors(t *testing.T) {
	left, err := os.MkdirTemp("/tmp", "macemu-shard-floor-left-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(left) })
	right, err := os.MkdirTemp("/dev/shm", "macemu-shard-floor-right-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(right) })

	plan, err := PlanSparseCapacityWithShardReserves(
		[]string{left, right}, 64<<10, 1<<30, 3<<20,
		[]ShardReserve{{Path: left, Bytes: 1 << 20}, {Path: right, Bytes: 2 << 20}},
		FilesystemReserve{Path: left, Bytes: 3 << 20},
	)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Shards[0].MinFreeBytes != 3<<20 || plan.Shards[1].MinFreeBytes != 2<<20 || plan.RetainedBytes != 5<<20 {
		t.Fatalf("per-root reserves = %+v, retained=%d; want 3 MiB + 2 MiB", plan.Shards, plan.RetainedBytes)
	}
	if plan.Shards[0].StripeWeight == 0 || plan.Shards[1].StripeWeight == 0 ||
		plan.Shards[0].StripeWeight+plan.Shards[1].StripeWeight != 256 {
		t.Fatalf("per-root floor plan has invalid stripe weights: %+v", plan.Shards)
	}
}

func TestReplanSparseDescriptorPreservesStripeMapAndAppliesCurrentFloors(t *testing.T) {
	left, err := os.MkdirTemp("/tmp", "macemu-replan-left-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(left) })
	right, err := os.MkdirTemp("/dev/shm", "macemu-replan-right-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(right) })

	initial, err := PlanSparseCapacity(
		[]string{left, right}, 64<<10, 1<<30, 1<<20,
		FilesystemReserve{Path: left, Bytes: 4 << 20},
	)
	if err != nil {
		t.Fatal(err)
	}
	store, err := CreateShards(initial.Shards, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := store.Descriptor()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	const requestedFloor uint64 = 2 << 20
	replanned, err := ReplanSparseDescriptor(
		descriptor, requestedFloor,
		FilesystemReserve{Path: left, Bytes: 1 << 20},
	)
	if err != nil {
		t.Fatal(err)
	}
	if replanned.CapacityBytes != descriptor.SizeBytes || replanned.RetainedBytes < requestedFloor {
		t.Fatalf("replanned capacity=%d retained=%d, descriptor size=%d requested floor=%d", replanned.CapacityBytes, replanned.RetainedBytes, descriptor.SizeBytes, requestedFloor)
	}
	for i, shard := range replanned.Shards {
		original := descriptor.Shards[i]
		if shard.Path != original.Path || shard.SizeBytes != original.SizeBytes || shard.StripeWeight != original.StripeWeight {
			t.Fatalf("replan changed shard mapping at index %d: got %+v, want %+v", i, shard, original)
		}
	}
	if replanned.Shards[0].MinFreeBytes < 1<<20 {
		t.Fatalf("shared image-store floor not retained: %+v", replanned.Shards)
	}

	reopened, err := OpenShards(replanned.Shards, descriptor.StripeSizeBytes)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if got := reopened.Descriptor(); got.Shards[0].MinFreeBytes != replanned.Shards[0].MinFreeBytes ||
		got.Shards[1].StripeWeight != descriptor.Shards[1].StripeWeight {
		t.Fatalf("reopened descriptor=%+v, replanned=%+v", got, replanned)
	}
}
