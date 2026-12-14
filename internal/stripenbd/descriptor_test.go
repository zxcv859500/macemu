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
