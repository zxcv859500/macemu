package main

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zxcv859500/macemu/internal/indexeddeflate"
)

func TestRunDeflateRestrideCLIWritesVerifiedCoarserIndex(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	var compressed bytes.Buffer
	var plain []byte
	writer, err := flate.NewWriter(&compressed, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 8; n++ {
		chunk := bytes.Repeat([]byte{byte('a' + n)}, 64<<10)
		if _, err := writer.Write(chunk); err != nil {
			t.Fatal(err)
		}
		plain = append(plain, chunk...)
		if n < 7 {
			if err := writer.Flush(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	index, err := indexeddeflate.BuildIndex(bytes.NewReader(compressed.Bytes()), uint64(compressed.Len()), uint64(len(plain)), 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	inputPath := filepath.Join(directory, "input.idx")
	input, err := os.OpenFile(inputPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	var serialized bytes.Buffer
	if _, err := index.WriteTo(&serialized); err != nil {
		t.Fatal(err)
	}
	if _, err := input.Write(serialized.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	inputDigest := sha256.Sum256(serialized.Bytes())
	outputPath := filepath.Join(directory, "output.idx")
	var stdout bytes.Buffer
	code := runDeflateRestrideCLI([]string{
		"--index", inputPath,
		"--index-sha256", hex.EncodeToString(inputDigest[:]),
		"--output-index", outputPath,
		"--stride", "131072",
	}, &stdout)
	if code != 0 {
		t.Fatalf("run exit=%d, output=%s", code, stdout.String())
	}
	var response deflateRestrideResult
	if err := json.Unmarshal(stdout.Bytes(), &response); err != nil {
		t.Fatalf("decode response %q: %v", stdout.String(), err)
	}
	if response.OperationStatus != "succeeded" || response.InputStrideBytes != 64<<10 || response.StrideBytes != 128<<10 ||
		response.CheckpointCount >= response.InputCheckpoints || response.IndexBytes >= response.InputIndexBytes {
		t.Fatalf("unexpected restride response: %+v", response)
	}
	if response.OutputIndexSHA256 == "" || response.IndexPath != outputPath {
		t.Fatalf("missing output identity: %+v", response)
	}
	file, err := os.Open(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	decoded, readErr := indexeddeflate.ReadIndex(file)
	closeErr := file.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		t.Fatal(err)
	}
	if decoded.Stride != 128<<10 || len(decoded.Checkpoints) != response.CheckpointCount {
		t.Fatalf("saved index does not match response: stride=%d checkpoints=%d response=%+v", decoded.Stride, len(decoded.Checkpoints), response)
	}
}
