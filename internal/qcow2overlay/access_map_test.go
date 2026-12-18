package qcow2overlay

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/zxcv859500/macemu/internal/stripenbd"
)

func TestReadAndMergeAccessProfilesUnionsGuestLBAsDeterministically(t *testing.T) {
	profileDir := t.TempDir()
	firstPath := writeGuestAccessProfile(t, profileDir, "boot.json", []byte{0b00000001}, 8192)
	secondPath := writeGuestAccessProfile(t, profileDir, "native.json", []byte{0b00000010}, 8192)

	forward, forwardSHA256, err := readAndMergeAccessProfiles(firstPath, []string{secondPath})
	if err != nil {
		t.Fatal(err)
	}
	reverse, reverseSHA256, err := readAndMergeAccessProfiles(secondPath, []string{firstPath})
	if err != nil {
		t.Fatal(err)
	}
	if len(forward.ReadBlocks4K) != 1 || forward.ReadBlocks4K[0] != 0b00000011 {
		t.Fatalf("merged read bitmap=%08b, want first two blocks set", forward.ReadBlocks4K)
	}
	if string(forward.ReadBlocks4K) != string(reverse.ReadBlocks4K) || forwardSHA256 != reverseSHA256 {
		t.Fatal("profile union or digest depends on profile argument order")
	}
	if _, _, err := readAndMergeAccessProfiles(firstPath, []string{firstPath}); err == nil {
		t.Fatal("duplicate access profile was accepted")
	}
}

func TestReadAndMergeAccessProfilesRejectsDifferentGuestDisks(t *testing.T) {
	profileDir := t.TempDir()
	firstPath := writeGuestAccessProfile(t, profileDir, "first.json", []byte{1}, 8192)
	secondPath := writeGuestAccessProfile(t, profileDir, "second.json", []byte{1}, 12288)
	if _, _, err := readAndMergeAccessProfiles(firstPath, []string{secondPath}); err == nil {
		t.Fatal("profiles for different logical disks were merged")
	}
}

func TestMergeUnmappedRangeLogsAddsIntersectingGuestBlocks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "range-map-unmapped.jsonl")
	if err := os.WriteFile(path, []byte("{\"offset_bytes\":4094,\"length_bytes\":4}\n{\"offset_bytes\":4096,\"length_bytes\":1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	profile := stripenbd.AccessProfileSnapshot{
		SchemaVersion: 2, AddressSpace: "guest_disk_bytes", LogicalSizeBytes: 8192,
		BlockSizeBytes: 4096, ReadRequests: 3, ReadBytes: 123,
		ReadBlocks4K: make([]byte, 1),
	}
	digests, err := mergeUnmappedRangeLogs(&profile, []string{path})
	if err != nil {
		t.Fatal(err)
	}
	if len(profile.ReadBlocks4K) != 1 || profile.ReadBlocks4K[0] != 0b00000011 {
		t.Fatalf("merged bitmap=%08b, want both intersecting blocks", profile.ReadBlocks4K)
	}
	if profile.ReadRequests != 5 || profile.ReadBytes != 128 {
		t.Fatalf("merged counters requests=%d bytes=%d, want 5 requests and 128 bytes", profile.ReadRequests, profile.ReadBytes)
	}
	if len(digests) != 1 || len(digests[0]) != 64 {
		t.Fatalf("unmapped-range digests=%v", digests)
	}
}

func TestMergeUnmappedRangeLogsRejectsOutOfBoundsRange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "range-map-unmapped.jsonl")
	if err := os.WriteFile(path, []byte("{\"offset_bytes\":8190,\"length_bytes\":3}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	profile := stripenbd.AccessProfileSnapshot{
		SchemaVersion: 2, AddressSpace: "guest_disk_bytes", LogicalSizeBytes: 8192,
		BlockSizeBytes: 4096, ReadBlocks4K: make([]byte, 1),
	}
	if _, err := mergeUnmappedRangeLogs(&profile, []string{path}); err == nil {
		t.Fatal("out-of-bounds unmapped range was accepted")
	}
}

func writeGuestAccessProfile(t *testing.T, directory, name string, readBlocks []byte, sizeBytes uint64) string {
	t.Helper()
	profile := stripenbd.AccessProfileSnapshot{
		SchemaVersion: 2, AddressSpace: "guest_disk_bytes", LogicalSizeBytes: sizeBytes,
		BlockSizeBytes: 4096, ReadBlocks4K: readBlocks,
	}
	data, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
