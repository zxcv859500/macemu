package stripenbd

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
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
