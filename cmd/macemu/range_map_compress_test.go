package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/zxcv859500/macemu/internal/rangebacked"
)

func TestRunRangeMapCompressCLIProducesLoadableBoundedMap(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	manifest := rangebacked.Manifest{
		SchemaVersion: 1,
		SizeBytes:     4096,
		BlockBytes:    4096,
		Extents:       []rangebacked.Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	inputPath := filepath.Join(directory, "range-map.json")
	if err := os.WriteFile(inputPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	outputPath := filepath.Join(directory, "range-map.json.zst")
	var stdout bytes.Buffer
	code := runRangeMapCompressCLI(context.Background(), []string{
		"--manifest", inputPath,
		"--output", outputPath,
		"--json",
	}, &stdout)
	if code != 0 {
		t.Fatalf("run exit=%d, output=%s", code, stdout.String())
	}
	var response rangeMapCompressResult
	if err := json.Unmarshal(stdout.Bytes(), &response); err != nil {
		t.Fatalf("decode response %q: %v", stdout.String(), err)
	}
	if response.OperationStatus != "succeeded" || response.InputBytes != int64(len(data)) ||
		response.CompressedBytes <= 0 || response.CompressedBytes >= response.InputBytes ||
		response.BytesSaved != response.InputBytes-response.CompressedBytes || response.SHA256 == "" {
		t.Fatalf("unexpected compression response: %+v", response)
	}
	decoded, err := rangebacked.InspectManifest(outputPath, rangebacked.Options{CacheBytes: 64 << 20})
	if err != nil {
		t.Fatalf("inspect compressed map: %v", err)
	}
	if decoded.SchemaVersion != manifest.SchemaVersion || decoded.SizeBytes != manifest.SizeBytes ||
		len(decoded.Extents) != len(manifest.Extents) || !decoded.Extents[0].Zero {
		t.Fatalf("compressed map changed manifest: %+v", decoded)
	}
}
