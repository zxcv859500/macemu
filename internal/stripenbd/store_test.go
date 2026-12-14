package stripenbd

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/zxcv859500/macemu/internal/storage"
)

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
