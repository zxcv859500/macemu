package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/zxcv859500/macemu/internal/rangebacked"
)

type rangeMapCompressResult struct {
	SchemaVersion   int    `json:"schema_version"`
	Operation       string `json:"operation"`
	OperationStatus string `json:"operation_status"`
	Manifest        string `json:"manifest,omitempty"`
	CompressedPath  string `json:"compressed_path,omitempty"`
	InputBytes      int64  `json:"input_bytes,omitempty"`
	CompressedBytes int64  `json:"compressed_bytes,omitempty"`
	BytesSaved      int64  `json:"bytes_saved,omitempty"`
	SHA256          string `json:"sha256,omitempty"`
	Error           string `json:"error,omitempty"`
}

// runRangeMapCompressCLI writes a zstd-compressed copy of a validated private
// JSON source map. The compressed map is bounded and can be loaded directly by
// rangebacked.LoadManifest when its filename ends in .zst.
func runRangeMapCompressCLI(ctx context.Context, args []string, stdout io.Writer) int {
	response := rangeMapCompressResult{SchemaVersion: 1, Operation: "range-map-compress", OperationStatus: "failed"}
	fail := func(err error) int {
		response.Error = err.Error()
		_ = json.NewEncoder(stdout).Encode(response)
		return 2
	}
	if len(args) != 5 || args[0] != "--manifest" || args[1] == "" || args[2] != "--output" || args[3] == "" || args[4] != "--json" {
		return fail(errors.New("usage: macemu range-map-compress --manifest PRIVATE_JSON_MAP --output PRIVATE_MAP.zst --json"))
	}
	inputPath, outputPath := args[1], args[3]
	if !filepath.IsAbs(inputPath) || filepath.Clean(inputPath) != inputPath || strings.ContainsAny(inputPath, "\r\n") {
		return fail(errors.New("--manifest must be an absolute clean path"))
	}
	if !strings.HasSuffix(outputPath, ".zst") {
		return fail(errors.New("--output must use the .zst suffix"))
	}
	if err := validatePrivateOutput(outputPath); err != nil {
		return fail(err)
	}
	if ctx == nil {
		return fail(errors.New("nil compression context"))
	}
	if _, err := rangebacked.InspectManifest(inputPath, rangebacked.Options{CacheBytes: 64 << 20}); err != nil {
		return fail(fmt.Errorf("validate input range map: %w", err))
	}
	before, err := os.Lstat(inputPath)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Mode().Perm()&0o077 != 0 || before.Size() <= 0 || before.Size() > 64<<20 {
		return fail(errors.New("input map must be a bounded private regular file"))
	}
	input, err := os.Open(inputPath)
	if err != nil {
		return fail(fmt.Errorf("open input range map: %w", err))
	}
	opened, statErr := input.Stat()
	if statErr != nil || !os.SameFile(before, opened) || opened.Size() != before.Size() {
		_ = input.Close()
		return fail(errors.New("input map changed while opening"))
	}
	output, err := os.OpenFile(outputPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = input.Close()
		return fail(fmt.Errorf("create compressed map: %w", err))
	}
	published := false
	defer func() {
		if !published {
			_ = os.Remove(outputPath)
		}
	}()
	hash := sha256.New()
	writer, err := zstd.NewWriter(io.MultiWriter(output, hash), zstd.WithEncoderLevel(zstd.SpeedFastest))
	if err != nil {
		_ = input.Close()
		_ = output.Close()
		return fail(fmt.Errorf("create zstd map encoder: %w", err))
	}
	if ctx.Err() != nil {
		writer.Close()
		_ = input.Close()
		_ = output.Close()
		return fail(ctx.Err())
	}
	written, writeErr := io.Copy(writer, input)
	encoderErr := writer.Close()
	after, afterErr := input.Stat()
	pathAfter, pathErr := os.Lstat(inputPath)
	inputCloseErr := input.Close()
	syncErr := output.Sync()
	outputCloseErr := output.Close()
	if err := errors.Join(writeErr, encoderErr, afterErr, pathErr, inputCloseErr, syncErr, outputCloseErr); err != nil {
		return fail(fmt.Errorf("compress private range map: %w", err))
	}
	if !os.SameFile(opened, after) || !os.SameFile(opened, pathAfter) || after.Size() != opened.Size() || after.ModTime() != opened.ModTime() || written != opened.Size() {
		return fail(errors.New("input map changed while compressing"))
	}
	if _, err := rangebacked.InspectManifest(outputPath, rangebacked.Options{CacheBytes: 64 << 20}); err != nil {
		return fail(fmt.Errorf("verify compressed range map: %w", err))
	}
	compressedInfo, err := os.Stat(outputPath)
	if err != nil || !compressedInfo.Mode().IsRegular() || compressedInfo.Mode().Perm()&0o077 != 0 {
		return fail(errors.New("compressed map changed after verification"))
	}
	response.OperationStatus = "succeeded"
	response.Manifest = inputPath
	response.CompressedPath = outputPath
	response.InputBytes = written
	response.CompressedBytes = compressedInfo.Size()
	response.BytesSaved = written - compressedInfo.Size()
	response.SHA256 = hex.EncodeToString(hash.Sum(nil))
	published = true
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		return 2
	}
	return 0
}
