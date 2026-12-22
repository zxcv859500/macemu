package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/zxcv859500/macemu/internal/indexeddeflate"
	"github.com/zxcv859500/macemu/internal/rangebacked"
)

func TestParseRangeMapCompressIndexesCLIArgs(t *testing.T) {
	parsed, err := parseRangeMapCompressIndexesCLIArgs([]string{
		"--input-manifest", "/private/input/range-map.json",
		"--output-manifest", "/private/output/range-map.json",
		"--json",
	})
	if err != nil {
		t.Fatal(err)
	}
	if parsed.inputManifest != "/private/input/range-map.json" || parsed.outputManifest != "/private/output/range-map.json" || parsed.level != 3 {
		t.Fatalf("unexpected parsed arguments: %+v", parsed)
	}
	parsed, err = parseRangeMapCompressIndexesCLIArgs([]string{
		"--level", "12",
		"--input-manifest", "/private/input/range-map.json",
		"--output-manifest", "/private/output/range-map.json",
		"--json",
	})
	if err != nil || parsed.level != 12 {
		t.Fatalf("parse configured level: %+v, %v", parsed, err)
	}
	if _, err := parseRangeMapCompressIndexesCLIArgs([]string{
		"--level", "20",
		"--input-manifest", "/private/input/range-map.json",
		"--output-manifest", "/private/output/range-map.json",
		"--json",
	}); err == nil {
		t.Fatal("expected out-of-range compression level rejection")
	}
}

func TestRunRangeMapCompressIndexesCLI(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	index := cliCompressionTestIndex()
	var binary bytes.Buffer
	if _, err := index.WriteTo(&binary); err != nil {
		t.Fatal(err)
	}
	indexDigest := sha256.Sum256(binary.Bytes())
	if err := os.WriteFile(filepath.Join(root, "member.idx"), binary.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := rangebacked.Manifest{
		SchemaVersion: 1,
		SizeBytes:     4096,
		BlockBytes:    4096,
		AllowedHosts:  []string{"example.com"},
		LocalRoots:    []rangebacked.LocalRoot{{ID: "restore-source", Path: root}},
		Sources: []rangebacked.Source{{
			ID: "zip", URL: "https://example.com/ipsw", SizeBytes: index.CompressedSize, ETag: `"stable"`,
			Deflate: &rangebacked.DeflateMember{
				Name: "member", CompressedSize: index.CompressedSize, UncompressedSize: index.UncompressedSize,
				IndexRootID: "restore-source", IndexPath: "member.idx", IndexSHA256: hex.EncodeToString(indexDigest[:]),
			},
		}},
		Extents: []rangebacked.Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	inputManifest := filepath.Join(root, "input.json")
	outputManifest := filepath.Join(root, "output.json")
	if err := os.WriteFile(inputManifest, manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	code := runRangeMapCompressIndexesCLI(context.Background(), []string{
		"--input-manifest", inputManifest,
		"--output-manifest", outputManifest,
		"--json",
	}, &stdout)
	if code != 0 {
		t.Fatalf("run exit=%d, output=%s", code, stdout.String())
	}
	var response rangeMapCompressIndexesCLIResponse
	if err := json.Unmarshal(stdout.Bytes(), &response); err != nil {
		t.Fatalf("decode response %q: %v", stdout.String(), err)
	}
	if response.Status != "succeeded" || response.Compression == nil || response.Compression.CompressedFiles != 1 || response.Compression.BytesSaved == 0 {
		t.Fatalf("unexpected CLI response: %+v", response)
	}
	decoded, err := rangebacked.InspectManifest(outputManifest, rangebacked.Options{CacheBytes: 64 << 20})
	if err != nil {
		t.Fatalf("inspect CLI output map: %v", err)
	}
	if decoded.Sources[0].Deflate.IndexPath != "member.idx.zst" {
		t.Fatalf("CLI did not publish the compressed index path: %+v", decoded.Sources[0].Deflate)
	}
}

func cliCompressionTestIndex() indexeddeflate.Index {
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
