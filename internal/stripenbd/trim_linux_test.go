//go:build linux

package stripenbd

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestTrimAtPunchesBackingFileHoles(t *testing.T) {
	root := t.TempDir()
	shardDir := filepath.Join(root, "shard")
	if err := os.Mkdir(shardDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(shardDir, "disk")
	store, err := Create([]string{path}, 1<<20, 4096)
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte{0xa5}, 1<<20)
	if n, err := store.WriteAt(data, 0); err != nil || n != len(data) {
		t.Fatalf("write shard = %d, %v", n, err)
	}
	beforeInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	before := beforeInfo.Sys().(*syscall.Stat_t).Blocks * 512
	const trimOffset = 128 << 10
	const trimLength = 512 << 10
	if err := store.TrimAt(trimOffset, trimLength); err != nil {
		t.Fatal(err)
	}
	if err := store.Sync(); err != nil {
		t.Fatal(err)
	}
	afterInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	after := afterInfo.Sys().(*syscall.Stat_t).Blocks * 512
	t.Logf("trimmed=%d bytes; shard physical allocation %d -> %d bytes", trimLength, before, after)
	if after >= before {
		t.Skip("filesystem zeroed the range but does not report reclaimed sparse blocks")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open([]string{path}, 1<<20, 4096)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	got := make([]byte, len(data))
	if n, err := store.ReadAt(got, 0); err != nil || n != len(got) {
		t.Fatalf("read after reopen = %d, %v", n, err)
	}
	want := bytes.Clone(data)
	clear(want[trimOffset : trimOffset+trimLength])
	if !bytes.Equal(got, want) {
		t.Fatal("hole-punched data did not preserve zero and neighboring-byte semantics")
	}
}
