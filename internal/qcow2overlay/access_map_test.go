package qcow2overlay

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/rangebacked"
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
	digests, err := mergeUnmappedRangeLogs(&profile, []string{path}, 0)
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

func TestMergeUnmappedRangeLogsAddsBoundedReadAheadWithoutInflatingObservedCounters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "range-map-unmapped.jsonl")
	if err := os.WriteFile(path, []byte("{\"offset_bytes\":4096,\"length_bytes\":4096}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	profile := stripenbd.AccessProfileSnapshot{
		SchemaVersion: 2, AddressSpace: "guest_disk_bytes", LogicalSizeBytes: 8192,
		BlockSizeBytes: 4096, ReadBlocks4K: make([]byte, 1),
	}
	if _, err := mergeUnmappedRangeLogs(&profile, []string{path}, 4096); err != nil {
		t.Fatal(err)
	}
	if profile.ReadBlocks4K[0] != 0b00000011 {
		t.Fatalf("read-ahead bitmap=%08b, want current and adjacent blocks", profile.ReadBlocks4K[0])
	}
	if profile.ReadRequests != 1 || profile.ReadBytes != 4096 {
		t.Fatalf("read-ahead changed observed counters: requests=%d bytes=%d", profile.ReadRequests, profile.ReadBytes)
	}
}

func TestMergeUnmappedRangeLogsCapsReadAhead(t *testing.T) {
	profile := stripenbd.AccessProfileSnapshot{
		SchemaVersion: 2, AddressSpace: "guest_disk_bytes", LogicalSizeBytes: 8192,
		BlockSizeBytes: 4096, ReadBlocks4K: make([]byte, 1),
	}
	if _, err := mergeUnmappedRangeLogs(&profile, nil, maxUnmappedRangeReadAheadBytes+1); err == nil {
		t.Fatal("read-ahead above the configured maximum was accepted")
	}
}

func TestAccessProfileDigestIncludesReadAheadWithoutMissRecords(t *testing.T) {
	baseDigest := "source-profile-digest"
	withoutReadAhead := digestAccessProfileWithUnmappedRanges(baseDigest, nil, 0)
	withReadAhead := digestAccessProfileWithUnmappedRanges(baseDigest, nil, 1<<20)
	if withoutReadAhead == withReadAhead {
		t.Fatal("read-ahead policy did not change the access-profile digest")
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
	if _, err := mergeUnmappedRangeLogs(&profile, []string{path}, 0); err == nil {
		t.Fatal("out-of-bounds unmapped range was accepted")
	}
}

func TestSubtractMappedBlocksKeepsOnlyUnmappedProfileRanges(t *testing.T) {
	profile := stripenbd.AccessProfileSnapshot{
		SchemaVersion: 2, AddressSpace: "guest_disk_bytes", LogicalSizeBytes: 16384,
		BlockSizeBytes: 4096, ReadBlocks4K: []byte{0b00001111},
	}
	base := rangebacked.Manifest{
		SizeBytes: 16384, BlockBytes: 4096,
		Extents: []rangebacked.Extent{{LogicalOffset: 0, Length: 4096}, {LogicalOffset: 8192, Length: 4096}},
	}
	if err := subtractMappedBlocks(&profile, base); err != nil {
		t.Fatal(err)
	}
	if profile.ReadBlocks4K[0] != 0b00001010 {
		t.Fatalf("remaining profile bitmap=%08b, want only blocks 1 and 3", profile.ReadBlocks4K[0])
	}
}

func TestMergeAccessMapManifestsReferencesExistingAndDeltaData(t *testing.T) {
	rootSHA := strings.Repeat("a", 64)
	baseDir := t.TempDir()
	base := rangebacked.Manifest{
		SchemaVersion: 1, SizeBytes: 16384, BlockBytes: 4096, SourceRootSHA256: rootSHA,
		AccessProfileSHA256: strings.Repeat("b", 64),
		Extents:             []rangebacked.Extent{{LogicalOffset: 0, Length: 4096, LocalPath: "root-access.data", SHA256: strings.Repeat("c", 64)}},
	}
	delta := rangebacked.Manifest{
		SchemaVersion: 1, SizeBytes: 16384, BlockBytes: 4096, SourceRootSHA256: rootSHA,
		Extents: []rangebacked.Extent{{LogicalOffset: 8192, Length: 4096, LocalPath: "root-access-delta.data", SHA256: strings.Repeat("d", 64)}},
	}
	merged, err := mergeAccessMapManifests(base, delta, rootSHA, strings.Repeat("e", 64), baseDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.Extents) != 2 || merged.Extents[0].LocalPath != "root-access.data" || merged.Extents[1].LocalPath != "root-access-delta.data" {
		t.Fatalf("merged extents did not retain both data files: %+v", merged.Extents)
	}
	if merged.Extents[0].LocalRootID != "base-map" || merged.Extents[1].LocalRootID != "" ||
		len(merged.LocalRoots) != 1 || merged.LocalRoots[0] != (rangebacked.LocalRoot{ID: "base-map", Path: baseDir}) {
		t.Fatalf("merged local roots do not preserve the base-map directory: roots=%+v extents=%+v", merged.LocalRoots, merged.Extents)
	}
	if merged.AccessProfileSHA256 == base.AccessProfileSHA256 || len(merged.AccessProfileSHA256) != 64 {
		t.Fatalf("merged access profile identity=%q", merged.AccessProfileSHA256)
	}
	delta.Extents[0].LogicalOffset = 0
	if _, err := mergeAccessMapManifests(base, delta, rootSHA, strings.Repeat("e", 64), baseDir); err == nil {
		t.Fatal("overlapping map extents were accepted")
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
