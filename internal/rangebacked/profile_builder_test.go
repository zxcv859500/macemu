package rangebacked

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zxcv859500/macemu/internal/stripenbd"
)

func TestBuildFromAccessProfilePacksObservedGuestBlocks(t *testing.T) {
	localDir := t.TempDir()
	if err := os.Chmod(localDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const blockBytes = 4096
	source := make([]byte, 16*blockBytes)
	for i := 1 * blockBytes; i < 3*blockBytes; i++ {
		source[i] = byte(i*17 + 1)
	}
	for i := 15 * blockBytes; i < len(source); i++ {
		source[i] = byte(i*31 + 7)
	}
	profile := stripenbd.AccessProfileSnapshot{
		SchemaVersion: 2, AddressSpace: "guest_disk_bytes", LogicalSizeBytes: uint64(len(source)),
		BlockSizeBytes: blockBytes, ReadBlocks4K: make([]byte, 2),
	}
	for _, block := range []uint64{0, 1, 2, 4, 5, 15} {
		profile.ReadBlocks4K[block/8] |= 1 << (block % 8)
	}
	manifest, stats, err := BuildFromAccessProfile(context.Background(), profile, bytes.NewReader(source), ProfileBuildOptions{
		LocalDir: localDir, BlobName: "root-data.bin", MaxExtentBytes: 2 * blockBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.LogicalBytes != uint64(len(source)) || stats.MappedBytes != 6*blockBytes ||
		stats.MaterializedBytes != 4*blockBytes || stats.ZeroBytes != 2*blockBytes || stats.ReadBlocks != 6 || stats.ExtentCount != 4 {
		t.Fatalf("unexpected materialization stats: %+v", stats)
	}
	if len(manifest.Sources) != 0 || len(manifest.AllowedHosts) != 0 || manifest.SizeBytes != uint64(len(source)) {
		t.Fatalf("unexpected local-only manifest header: %+v", manifest)
	}
	device, err := New(manifest, Options{LocalDir: localDir, CacheBytes: 2 * blockBytes})
	if err != nil {
		t.Fatalf("open generated local-only map: %v", err)
	}
	read := make([]byte, blockBytes)
	if n, err := device.ReadAt(read, blockBytes); err != nil || n != len(read) || !bytes.Equal(read, source[blockBytes:2*blockBytes]) {
		t.Fatalf("read materialized guest block=(%d,%v)", n, err)
	}
	clear(read)
	if n, err := device.ReadAt(read, 4*blockBytes); err != nil || n != len(read) || !bytes.Equal(read, source[4*blockBytes:5*blockBytes]) {
		t.Fatalf("read verified zero guest block=(%d,%v)", n, err)
	}
	for i, value := range read {
		if value != 0 {
			t.Fatalf("zero guest block byte %d=%#x", i, value)
		}
	}
	clear(read)
	if n, err := device.ReadAt(read, 3*blockBytes); n != 0 || !errors.Is(err, ErrUnmapped) {
		t.Fatalf("unobserved guest block read=(%d,%v), want fail-closed ErrUnmapped", n, err)
	}
	if _, err := os.Stat(filepath.Join(localDir, "root-data.bin")); err != nil {
		t.Fatalf("packed source blob missing: %v", err)
	}
}

func TestBuildFromAccessProfileRejectsInvalidProfileAndDoesNotOverwrite(t *testing.T) {
	localDir := t.TempDir()
	if err := os.Chmod(localDir, 0o700); err != nil {
		t.Fatal(err)
	}
	profile := stripenbd.AccessProfileSnapshot{
		SchemaVersion: 2, AddressSpace: "guest_disk_bytes", LogicalSizeBytes: 4096,
		BlockSizeBytes: 4096, ReadBlocks4K: []byte{1},
	}
	options := ProfileBuildOptions{LocalDir: localDir, BlobName: "root-data.bin"}
	if _, _, err := BuildFromAccessProfile(context.Background(), profile, bytes.NewReader(make([]byte, 4096)), options); err != nil {
		t.Fatal(err)
	}
	if _, _, err := BuildFromAccessProfile(context.Background(), profile, bytes.NewReader(make([]byte, 4096)), options); err == nil {
		t.Fatal("builder overwrote an existing packed source")
	}
	profile.ReadBlocks4K[0] = 0x80
	if _, _, err := BuildFromAccessProfile(context.Background(), profile, bytes.NewReader(make([]byte, 4096)), ProfileBuildOptions{
		LocalDir: t.TempDir(), BlobName: "invalid.bin",
	}); err == nil {
		t.Fatal("builder accepted bitmap bits beyond logical size")
	}
}
