package rangebacked

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComposeLocalOverlayPreservesUnchangedSourceRangesAndMapsOnlyChangedExtents(t *testing.T) {
	const block = 4096
	baseBytes := make([]byte, 4*block)
	for i := range baseBytes {
		baseBytes[i] = byte(i*17 + 9)
	}
	baseDir := t.TempDir()
	if err := os.Chmod(baseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	basePath := filepath.Join(baseDir, "base.raw")
	if err := os.WriteFile(basePath, baseBytes[block:2*block], 0o400); err != nil {
		t.Fatal(err)
	}
	remoteSource := Source{ID: "source", URL: "https://example.com/source", SizeBytes: 2 * block, ETag: `"stable"`}
	base := Manifest{
		SchemaVersion: manifestVersion, SizeBytes: 4 * block, BlockBytes: block, AllowedHosts: []string{"example.com"},
		Sources: []Source{remoteSource}, LocalRoots: []LocalRoot{{ID: "parent", Path: baseDir}},
		Extents: []Extent{
			{LogicalOffset: 0, Length: block, SourceID: "source", SourceOffset: 0, SHA256: digestHex(baseBytes[:block])},
			{LogicalOffset: block, Length: block, LocalRootID: "parent", LocalPath: "base.raw", SHA256: digestHex(baseBytes[block : 2*block])},
			// The range 2*block..3*block is intentionally unmapped.
			{LogicalOffset: 3 * block, Length: block, SourceID: "source", SourceOffset: block, SHA256: digestHex(baseBytes[3*block:])},
		},
		SourceRootSHA256: strings.Repeat("a", 64),
	}
	mergedRoot := append([]byte(nil), baseBytes...)
	for i := 1000; i < 1020; i++ {
		mergedRoot[i] ^= 0x7f
	}
	for i := block + 80; i < block+88; i++ {
		mergedRoot[i] ^= 0x3c
	}
	for i := 2*block + 31; i < 2*block+63; i++ {
		mergedRoot[i] = byte(0xa0 + i%31)
	}

	localPath := filepath.Join(baseDir, "snapshot-root.delta.raw")
	composed, stats, err := ComposeLocalOverlay(context.Background(), base, bytes.NewReader(mergedRoot), []LogicalRange{
		{Offset: 0, Length: block},
		{Offset: block, Length: block},
		{Offset: 2 * block, Length: block},
	}, localPath, Options{LocalDir: baseDir, CacheBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if stats.ChangedBytes != 3*block || stats.MaterializedBytes != 3*block || stats.MaterializedExtentCount != 3 ||
		stats.ParentRootIdentitySHA256 != base.SourceRootSHA256 || stats.NewRootIdentitySHA256 == base.SourceRootSHA256 {
		t.Fatalf("composition stats=%+v", stats)
	}
	if st, err := os.Stat(localPath); err != nil || st.Size() != int64(base.SizeBytes) {
		t.Fatalf("sparse local overlay size err=%v", err)
	}
	if composed.SourceRootSHA256 != stats.NewRootIdentitySHA256 || len(composed.Extents) != 4 {
		t.Fatalf("composed identity=%q extents=%d", composed.SourceRootSHA256, len(composed.Extents))
	}
	for _, extent := range composed.Extents {
		if extent.LogicalOffset == 3*block && (extent.SourceID != "source" || extent.SourceOffset != block) {
			t.Fatalf("untouched source extent changed: %+v", extent)
		}
		if extent.LogicalOffset == 0 || extent.LogicalOffset == block || extent.LogicalOffset == 2*block {
			if extent.LocalPath != filepath.Base(localPath) || extent.SourceID != "" || extent.SHA256 == "" {
				t.Fatalf("overridden extent is not local and authenticated: %+v", extent)
			}
		}
	}
	device, err := New(composed, Options{LocalDir: baseDir, CacheBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	localStats, verifyErr := device.VerifyLocalExtents(context.Background())
	closeErr := device.Close()
	if verifyErr != nil || closeErr != nil || localStats.LocalExtents != 3 || localStats.LocalBytesVerified != 3*block {
		t.Fatalf("local verification stats=%+v verify=%v close=%v", localStats, verifyErr, closeErr)
	}
	if got, err := os.ReadFile(localPath); err != nil || !bytes.Equal(got[:block], mergedRoot[:block]) ||
		!bytes.Equal(got[block:2*block], mergedRoot[block:2*block]) || !bytes.Equal(got[2*block:3*block], mergedRoot[2*block:3*block]) {
		t.Fatalf("materialized local bytes do not match merged overlay: err=%v", err)
	}
}

func TestComposeLocalOverlayRejectsInvalidRangesWithoutKeepingOutput(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	base := Manifest{SchemaVersion: manifestVersion, SizeBytes: 4096, BlockBytes: 4096,
		Sources:          []Source{{ID: "source", URL: "https://example.com/source", SizeBytes: 4096}},
		AllowedHosts:     []string{"example.com"},
		Extents:          []Extent{{LogicalOffset: 0, Length: 4096, SourceID: "source", SHA256: strings.Repeat("b", 64)}},
		SourceRootSHA256: strings.Repeat("a", 64)}
	for _, owned := range [][]LogicalRange{{{Offset: 0, Length: 8192}}, {{Offset: 0, Length: 0}}} {
		path := filepath.Join(dir, "rejected.raw")
		if _, _, err := ComposeLocalOverlay(context.Background(), base, bytes.NewReader(make([]byte, 4096)), owned, path,
			Options{LocalDir: dir, CacheBytes: 64 << 20}); err == nil {
			t.Fatalf("accepted invalid overlay ranges: %+v", owned)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("failed composition left output file: %v", err)
		}
	}
}

func TestEstimateOverlayCompositionRejectsMalformedExtentOverflow(t *testing.T) {
	base := Manifest{
		SchemaVersion: manifestVersion,
		SizeBytes:     4096,
		BlockBytes:    4096,
		Extents: []Extent{{
			LogicalOffset: math.MaxUint64 - 4095,
			Length:        math.MaxUint64,
		}},
	}
	if _, err := EstimateOverlayComposition(base, []LogicalRange{{Offset: 0, Length: 4096}}); err == nil {
		t.Fatal("malformed overflowing extent was accepted")
	}
}

func digestHex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}
