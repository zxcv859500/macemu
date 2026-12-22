package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/zxcv859500/macemu/internal/indexeddeflate"
)

type deflateRestrideResult struct {
	SchemaVersion     int    `json:"schema_version"`
	Operation         string `json:"operation"`
	OperationStatus   string `json:"operation_status"`
	InputIndexSHA256  string `json:"input_index_sha256,omitempty"`
	OutputIndexSHA256 string `json:"output_index_sha256,omitempty"`
	InputStrideBytes  uint64 `json:"input_stride_bytes,omitempty"`
	StrideBytes       uint64 `json:"stride_bytes,omitempty"`
	InputCheckpoints  int    `json:"input_checkpoint_count,omitempty"`
	CheckpointCount   int    `json:"checkpoint_count,omitempty"`
	InputIndexBytes   int64  `json:"input_index_bytes,omitempty"`
	IndexBytes        int64  `json:"index_bytes,omitempty"`
	IndexPath         string `json:"index_path,omitempty"`
	Error             string `json:"error,omitempty"`
}

// runDeflateRestrideCLI derives a larger-stride index from a verified private
// index. It never opens or rereads the compressed source member.
func runDeflateRestrideCLI(args []string, stdout io.Writer) int {
	response := deflateRestrideResult{SchemaVersion: 1, Operation: "deflate-restride", OperationStatus: "failed"}
	fail := func(err error) int {
		response.Error = err.Error()
		_ = json.NewEncoder(stdout).Encode(response)
		return 2
	}
	flags := flag.NewFlagSet("macemu deflate-restride", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	inputFlag := flags.String("index", "", "existing private index path")
	inputHashFlag := flags.String("index-sha256", "", "expected SHA-256 of the existing index")
	outputFlag := flags.String("output-index", "", "new private index path")
	strideFlag := flags.Uint64("stride", 0, "new maximum uncompressed checkpoint stride")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return fail(errors.New("usage: macemu deflate-restride --index PRIVATE_PATH --index-sha256 SHA256 --output-index PRIVATE_PATH --stride BYTES"))
	}
	if *inputFlag == "" || *inputHashFlag == "" || *outputFlag == "" || *strideFlag == 0 {
		return fail(errors.New("input index, input SHA-256, output index, and positive stride are required"))
	}
	if err := validatePrivateOutput(*outputFlag); err != nil {
		return fail(err)
	}
	input, inputHash, err := readPrivateIndex(*inputFlag, *inputHashFlag)
	if err != nil {
		return fail(fmt.Errorf("read verified source index: %w", err))
	}
	outputIndex, err := input.ReStride(*strideFlag)
	if err != nil {
		return fail(err)
	}
	output, err := os.OpenFile(*outputFlag, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fail(fmt.Errorf("create new index: %w", err))
	}
	published := false
	defer func() {
		if !published {
			_ = os.Remove(*outputFlag)
		}
	}()
	hash := sha256.New()
	written, writeErr := outputIndex.WriteTo(io.MultiWriter(output, hash))
	syncErr := output.Sync()
	closeErr := output.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return fail(fmt.Errorf("write private index: %w", err))
	}
	published = true
	response.OperationStatus = "succeeded"
	response.InputIndexSHA256 = inputHash
	response.OutputIndexSHA256 = hex.EncodeToString(hash.Sum(nil))
	response.InputStrideBytes = input.Stride
	response.StrideBytes = outputIndex.Stride
	response.InputCheckpoints = len(input.Checkpoints)
	response.CheckpointCount = len(outputIndex.Checkpoints)
	response.InputIndexBytes = indexSerializedSize(input)
	response.IndexBytes = written
	response.IndexPath = *outputFlag
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		return 2
	}
	return 0
}

func indexSerializedSize(index indexeddeflate.Index) int64 {
	var size int64 = 48
	for _, checkpoint := range index.Checkpoints {
		size += 24 + int64(len(checkpoint.Dictionary))
	}
	return size
}
