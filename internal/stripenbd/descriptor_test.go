package stripenbd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDescriptorReopensUnevenStore(t *testing.T) {
	root := t.TempDir()
	left := filepath.Join(root, "left")
	right := filepath.Join(root, "right")
	for _, dir := range []string{left, right} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	store, err := CreateShards([]Shard{
		{Path: filepath.Join(left, "root.0"), SizeBytes: 20 << 10},
		{Path: filepath.Join(right, "root.1"), SizeBytes: 13 << 10},
	}, 4<<10)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, store.Size())
	for i := range data {
		data[i] = byte(i*23 + 11)
	}
	if n, err := store.WriteAt(data, 0); err != nil || n != len(data) {
		t.Fatalf("WriteAt = %d, %v", n, err)
	}
	descriptorPath := filepath.Join(root, "disk.layout.json")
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
	t.Cleanup(func() { _ = store.Close() })
	got := make([]byte, len(data))
	if n, err := store.ReadAt(got, 0); err != nil || n != len(got) {
		t.Fatalf("ReadAt after descriptor reopen = %d, %v", n, err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("descriptor reopen changed the logical disk contents")
	}
	decoded, err := ReadDescriptor(descriptorPath)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Version != legacyDescriptorVersion || decoded.SizeBytes != uint64(len(data)) || len(decoded.Shards) != 2 {
		t.Fatalf("decoded descriptor = %+v", decoded)
	}
	if err := WriteDescriptor(descriptorPath, decoded); err == nil {
		t.Fatal("WriteDescriptor overwrote an existing descriptor")
	}
}

func TestExtendLastShardPreservesPrefixAndRepairsInterruptedDescriptorUpdate(t *testing.T) {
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
		{Path: filepath.Join(left, "root.0"), SizeBytes: 24 << 10, StripeWeight: 3},
		{Path: filepath.Join(right, "root.1"), SizeBytes: 16 << 10, StripeWeight: 2},
	}
	store, err := CreateShards(shards, stripe)
	if err != nil {
		t.Fatal(err)
	}
	wantPrefix := make([]byte, store.Size())
	for index := range wantPrefix {
		wantPrefix[index] = byte(index*31 + 17)
	}
	if count, err := store.WriteAt(wantPrefix, 0); err != nil || count != len(wantPrefix) {
		t.Fatalf("write original logical disk = %d, %v", count, err)
	}
	descriptorPath := filepath.Join(root, "root.layout.json")
	if err := WriteDescriptor(descriptorPath, store.Descriptor()); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate a crash after the shard was extended but before the descriptor
	// rename. Reopening with the old descriptor must retain the old disk prefix.
	if err := os.Truncate(shards[1].Path, int64(shards[1].SizeBytes+(8<<10))); err != nil {
		t.Fatal(err)
	}
	store, err = OpenDescriptor(descriptorPath)
	if err != nil {
		t.Fatalf("open old descriptor with an uncommitted shard tail: %v", err)
	}
	if got, want := store.Size(), uint64(40<<10); got != want {
		t.Fatalf("old descriptor logical size=%d, want %d", got, want)
	}
	gotPrefix := make([]byte, len(wantPrefix))
	if count, err := store.ReadAt(gotPrefix, 0); err != nil || count != len(gotPrefix) {
		t.Fatalf("read original prefix before descriptor repair = %d, %v", count, err)
	}
	if !bytes.Equal(gotPrefix, wantPrefix) {
		t.Fatal("opening an oversized final shard changed the original logical prefix")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	if err := ExtendLastShard(descriptorPath, 48<<10); err != nil {
		t.Fatalf("adopt interrupted tail and extend descriptor: %v", err)
	}
	store, err = OpenDescriptor(descriptorPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if got, want := store.Size(), uint64(48<<10); got != want {
		t.Fatalf("extended logical size=%d, want %d", got, want)
	}
	got := make([]byte, len(wantPrefix))
	if count, err := store.ReadAt(got, 0); err != nil || count != len(got) {
		t.Fatalf("read preserved prefix after extension = %d, %v", count, err)
	}
	if !bytes.Equal(got, wantPrefix) {
		t.Fatal("append-only extension changed existing logical disk bytes")
	}
	tail := make([]byte, 8<<10)
	if count, err := store.ReadAt(tail, int64(len(wantPrefix))); err != nil || count != len(tail) {
		t.Fatalf("read extended tail = %d, %v", count, err)
	}
	if !bytes.Equal(tail, make([]byte, len(tail))) {
		t.Fatal("new logical tail was not zero-filled")
	}
	newData := bytes.Repeat([]byte{0xa5}, len(tail))
	if count, err := store.WriteAt(newData, int64(len(wantPrefix))); err != nil || count != len(newData) {
		t.Fatalf("write appended tail = %d, %v", count, err)
	}
	readback := make([]byte, len(newData))
	if count, err := store.ReadAt(readback, int64(len(wantPrefix))); err != nil || count != len(readback) {
		t.Fatalf("read appended tail = %d, %v", count, err)
	}
	if !bytes.Equal(readback, newData) {
		t.Fatal("extended tail readback differs from written data")
	}
}

func TestDescriptorPersistsPerFilesystemReserve(t *testing.T) {
	root := t.TempDir()
	left := filepath.Join(root, "left")
	right := filepath.Join(root, "right")
	for _, dir := range []string{left, right} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	store, err := CreateShards([]Shard{
		{Path: filepath.Join(left, "root.0"), SizeBytes: 8 << 10, MinFreeBytes: ^uint64(0)},
		{Path: filepath.Join(right, "root.1"), SizeBytes: 8 << 10, MinFreeBytes: ^uint64(0)},
	}, 4<<10)
	if err != nil {
		t.Fatal(err)
	}
	descriptorPath := filepath.Join(root, "disk.layout.json")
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
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.WriteAt(make([]byte, 512), 0); !errors.Is(err, ErrCapacityReserve) {
		t.Fatalf("WriteAt after descriptor reopen = %v, want retained-space rejection", err)
	}
}

func TestDescriptorRejectsDuplicateKeysAndUnsafePaths(t *testing.T) {
	root := t.TempDir()
	private := filepath.Join(root, "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(private, "bad.json")
	data := []byte(`{"version":1,"version":1,"size_bytes":8192,"stripe_size_bytes":4096,"shards":[{"path":"/tmp/a","size_bytes":4096},{"path":"/tmp/b","size_bytes":4096}]}`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDescriptor(path); err == nil {
		t.Fatal("ReadDescriptor accepted a duplicate JSON key")
	}
	if _, err := ReadDescriptor(filepath.Join(root, "missing.json")); err == nil {
		t.Fatal("ReadDescriptor accepted a descriptor outside a private directory")
	}
	link := filepath.Join(private, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDescriptor(link); err == nil {
		t.Fatal("ReadDescriptor accepted a symlink")
	}
	if _, err := ReadDescriptor(path); errors.Is(err, os.ErrNotExist) {
		t.Fatalf("duplicate-key descriptor unexpectedly reported missing: %v", err)
	}
}

func TestGarbageCollectionDescriptorAllowsMissingShardParentOnly(t *testing.T) {
	root := t.TempDir()
	shardDir := filepath.Join(root, "shards")
	if err := os.Mkdir(shardDir, 0o700); err != nil {
		t.Fatal(err)
	}
	shardPath := filepath.Join(shardDir, "root.shard")
	store, err := CreateShards([]Shard{{Path: shardPath, SizeBytes: 16 << 10}}, 4<<10)
	if err != nil {
		t.Fatal(err)
	}
	descriptorPath := filepath.Join(root, "root.layout.json")
	if err := WriteDescriptor(descriptorPath, store.Descriptor()); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(shardDir); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDescriptor(descriptorPath); err == nil {
		t.Fatal("runtime ReadDescriptor accepted a missing shard parent")
	}
	decoded, err := ReadDescriptorForGarbageCollection(descriptorPath)
	if err != nil {
		t.Fatalf("GC descriptor reader rejected a missing shard parent: %v", err)
	}
	if decoded.SizeBytes != 16<<10 || len(decoded.Shards) != 1 || decoded.Shards[0].Path != shardPath {
		t.Fatalf("GC descriptor = %+v", decoded)
	}
	if err := os.Mkdir(shardDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shardDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDescriptorForGarbageCollection(descriptorPath); err == nil {
		t.Fatal("GC descriptor reader accepted an existing non-private shard parent")
	}
}

func TestDescriptorRejectsInvalidLayout(t *testing.T) {
	root := t.TempDir()
	private := filepath.Join(root, "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	shards := []Shard{
		{Path: filepath.Join(private, "0"), SizeBytes: 8 << 10},
		{Path: filepath.Join(private, "1"), SizeBytes: 8 << 10},
	}
	store, err := CreateShards(shards, 4<<10)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	descriptor := store.Descriptor()
	descriptor.Version++
	if err := WriteDescriptor(filepath.Join(root, "bad-layout.json"), descriptor); !errors.Is(err, ErrInvalidStore) {
		t.Fatalf("WriteDescriptor with an unknown version = %v", err)
	}
	descriptor = store.Descriptor()
	descriptor.Shards[1].Path = descriptor.Shards[0].Path
	if err := WriteDescriptor(filepath.Join(root, "duplicate-shard.json"), descriptor); !errors.Is(err, ErrInvalidStore) {
		t.Fatalf("WriteDescriptor with duplicate shard path = %v", err)
	}
}
