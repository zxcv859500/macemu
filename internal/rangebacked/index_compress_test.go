package rangebacked

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/indexeddeflate"
)

func TestCompressDeflateIndexesPreservesInputAndRemapsDefaultRoot(t *testing.T) {
	inputDir := t.TempDir()
	outputDir := t.TempDir()
	for _, directory := range []string{inputDir, outputDir} {
		if err := os.Chmod(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	index := compressionTestIndex()
	var indexBytes bytes.Buffer
	if _, err := index.WriteTo(&indexBytes); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(inputDir, "member.idx")
	if err := os.WriteFile(indexPath, indexBytes.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(indexBytes.Bytes())
	manifest := Manifest{
		SchemaVersion: 1,
		SizeBytes:     4096,
		BlockBytes:    4096,
		AllowedHosts:  []string{"example.com"},
		Sources: []Source{{
			ID: "zip", URL: "https://example.com/ipsw", SizeBytes: index.CompressedSize, ETag: `"stable"`,
			Deflate: &DeflateMember{
				Name: "member", CompressedSize: index.CompressedSize, UncompressedSize: index.UncompressedSize,
				IndexPath: "member.idx", IndexSHA256: hex.EncodeToString(digest[:]),
			},
		}},
		Extents: []Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	inputManifest := filepath.Join(inputDir, "range-map.json")
	if err := os.WriteFile(inputManifest, manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	outputManifest := filepath.Join(outputDir, "range-map-compressed.json")
	stats, err := CompressDeflateIndexes(context.Background(), inputManifest, outputManifest, 3)
	if err != nil {
		t.Fatal(err)
	}
	if stats.IndexFiles != 1 || stats.CompressedFiles != 1 || stats.AlreadyCompressed != 0 || stats.NoSavings != 0 || stats.BytesSaved == 0 {
		t.Fatalf("unexpected compression stats: %+v", stats)
	}
	output, err := readManifest(outputManifest)
	if err != nil {
		t.Fatal(err)
	}
	member := output.Sources[0].Deflate
	if member.IndexPath != "member.idx.zst" || member.IndexRootID == "" || member.IndexSHA256 != hex.EncodeToString(digest[:]) {
		t.Fatalf("compressed map did not preserve index identity and root: %+v", member)
	}
	root := output.LocalRoots[0].Path
	if root != inputDir {
		t.Fatalf("default input root was not preserved: %q", root)
	}
	decoded, err := readPrivateDeflateIndex(root, member.IndexPath, member.IndexSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.UncompressedSize != index.UncompressedSize || decoded.CompressedSize != index.CompressedSize || len(decoded.Checkpoints) != len(index.Checkpoints) {
		t.Fatalf("decoded index differs from source: %+v", decoded)
	}
	if _, err := os.Stat(indexPath); err != nil {
		t.Fatalf("original index was not retained: %v", err)
	}
	if _, err := os.Stat(filepath.Join(inputDir, "member.idx.zst")); err != nil {
		t.Fatalf("compressed index is missing: %v", err)
	}
	if !strings.Contains(string(manifestBytes), `"member.idx"`) {
		t.Fatal("test input manifest did not retain its original index path")
	}
	if err := validateManifest(output, Options{LocalDir: outputDir, CacheBytes: maxExtentBytes}); err != nil {
		t.Fatalf("validate output map: %v", err)
	}
}

func TestCompressDeflateIndexesRejectsExistingCopyWithoutOverwriting(t *testing.T) {
	inputDir := t.TempDir()
	if err := os.Chmod(inputDir, 0o700); err != nil {
		t.Fatal(err)
	}
	index := compressionTestIndex()
	var indexBytes bytes.Buffer
	if _, err := index.WriteTo(&indexBytes); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(indexBytes.Bytes())
	if err := os.WriteFile(filepath.Join(inputDir, "member.idx"), indexBytes.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := Manifest{
		SchemaVersion: 1, SizeBytes: 4096, BlockBytes: 4096, AllowedHosts: []string{"example.com"},
		Sources: []Source{{ID: "zip", URL: "https://example.com/ipsw", SizeBytes: index.CompressedSize, ETag: `"stable"`, Deflate: &DeflateMember{
			Name: "member", CompressedSize: index.CompressedSize, UncompressedSize: index.UncompressedSize,
			IndexPath: "member.idx", IndexSHA256: hex.EncodeToString(digest[:]),
		}}},
		Extents: []Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	inputManifest := filepath.Join(inputDir, "input.json")
	if err := os.WriteFile(inputManifest, manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	compressedPath := filepath.Join(inputDir, "member.idx.zst")
	if err := os.WriteFile(compressedPath, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	outputManifest := filepath.Join(inputDir, "output.json")
	if _, err := CompressDeflateIndexes(context.Background(), inputManifest, outputManifest, 3); err == nil {
		t.Fatal("expected existing compressed index to be rejected")
	}
	got, err := os.ReadFile(compressedPath)
	if err != nil || string(got) != "keep" {
		t.Fatalf("preexisting compressed index was changed: %q, %v", got, err)
	}
	if _, err := os.Stat(outputManifest); !os.IsNotExist(err) {
		t.Fatalf("failed operation published output map: %v", err)
	}
}

func compressionTestIndex() indexeddeflate.Index {
	checkpoints := []indexeddeflate.Checkpoint{{UncompressedOffset: 0, CompressedOffset: 0}}
	for index := uint64(1); index < 5; index++ {
		checkpoints = append(checkpoints, indexeddeflate.Checkpoint{
			UncompressedOffset: index * indexeddeflate.MinStride,
			CompressedOffset:   index,
			Dictionary:         bytes.Repeat([]byte{0}, 32<<10),
		})
	}
	return indexeddeflate.Index{
		CompressedSize:   5,
		UncompressedSize: 5 * indexeddeflate.MinStride,
		Stride:           indexeddeflate.MinStride,
		Checkpoints:      checkpoints,
	}
}
