package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/zxcv859500/macemu/internal/rangebacked"
)

const rangeMapRechunkManifestLimit = 64 << 20

type rangeMapRechunkCLIArgs struct {
	inputManifest  string
	outputManifest string
	maxExtentBytes uint64
}

type rangeMapRechunkCLIResponse struct {
	SchemaVersion  int                       `json:"schema_version"`
	Operation      string                    `json:"operation"`
	Status         string                    `json:"operation_status"`
	InputManifest  string                    `json:"input_manifest,omitempty"`
	OutputManifest string                    `json:"output_manifest,omitempty"`
	MaxExtentBytes uint64                    `json:"max_source_extent_bytes,omitempty"`
	Rechunk        *rangebacked.RechunkStats `json:"rechunk,omitempty"`
	Error          string                    `json:"error,omitempty"`
}

func runRangeMapRechunkCLI(ctx context.Context, args []string, stdout io.Writer) int {
	response := rangeMapRechunkCLIResponse{
		SchemaVersion: cliSchemaVersion,
		Operation:     "range_map_rechunk",
		Status:        "failed",
	}
	fail := func(err error, code int) int {
		response.Error = err.Error()
		_ = json.NewEncoder(stdout).Encode(response)
		return code
	}
	parsed, err := parseRangeMapRechunkCLIArgs(args)
	if err != nil {
		return fail(err, 2)
	}
	response.InputManifest = parsed.inputManifest
	response.OutputManifest = parsed.outputManifest
	response.MaxExtentBytes = parsed.maxExtentBytes
	device, err := rangebacked.LoadManifest(parsed.inputManifest, rangebacked.Options{CacheBytes: 64 << 20})
	if err != nil {
		return fail(fmt.Errorf("load input range map: %w", err), 4)
	}
	manifest, stats, rechunkErr := device.RechunkSourceExtents(ctx, parsed.maxExtentBytes)
	closeErr := device.Close()
	if err := errors.Join(rechunkErr, closeErr); err != nil {
		return fail(err, 4)
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fail(fmt.Errorf("encode rechunked range map: %w", err), 4)
	}
	encoded = append(encoded, '\n')
	if len(encoded) > rangeMapRechunkManifestLimit {
		return fail(errors.New("rechunked range map exceeds the 64 MiB manifest limit"), 4)
	}
	if err := writeRangeMapManifestExclusive(parsed.outputManifest, encoded); err != nil {
		return fail(err, 4)
	}
	response.Status = "succeeded"
	response.Rechunk = &stats
	_ = json.NewEncoder(stdout).Encode(response)
	return 0
}

func parseRangeMapRechunkCLIArgs(args []string) (rangeMapRechunkCLIArgs, error) {
	parsed := rangeMapRechunkCLIArgs{maxExtentBytes: rangebacked.DefaultVerifiedSourceExtentBytes}
	if len(args) == 0 {
		return parsed, errors.New("usage: macemu range-map-rechunk --input-manifest PRIVATE_PATH --output-manifest PRIVATE_PATH [--max-source-extent-bytes BYTES] --json")
	}
	seen := make(map[string]struct{}, 4)
	jsonRequested := false
	for i := 0; i < len(args); i++ {
		flag := args[i]
		if flag == "--json" {
			if _, duplicate := seen[flag]; duplicate {
				return parsed, errors.New("--json may be provided only once")
			}
			seen[flag] = struct{}{}
			jsonRequested = true
			continue
		}
		var destination *string
		switch flag {
		case "--input-manifest":
			destination = &parsed.inputManifest
		case "--output-manifest":
			destination = &parsed.outputManifest
		case "--max-source-extent-bytes":
			if _, duplicate := seen[flag]; duplicate || i+1 >= len(args) {
				return parsed, fmt.Errorf("%s must be provided only once with a value", flag)
			}
			seen[flag] = struct{}{}
			value, err := strconv.ParseUint(args[i+1], 10, 64)
			if err != nil || value == 0 {
				return parsed, fmt.Errorf("%s must be a positive decimal byte count", flag)
			}
			parsed.maxExtentBytes = value
			i++
			continue
		default:
			return parsed, fmt.Errorf("unsupported argument %q", flag)
		}
		if _, duplicate := seen[flag]; duplicate || i+1 >= len(args) || args[i+1] == "" {
			return parsed, fmt.Errorf("%s must be provided exactly once with a value", flag)
		}
		seen[flag] = struct{}{}
		*destination = args[i+1]
		i++
	}
	if !jsonRequested {
		return parsed, errors.New("--json is required")
	}
	for flag, path := range map[string]string{
		"--input-manifest":  parsed.inputManifest,
		"--output-manifest": parsed.outputManifest,
	} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\n\r") {
			return parsed, fmt.Errorf("%s must be an absolute clean path", flag)
		}
	}
	if parsed.inputManifest == parsed.outputManifest {
		return parsed, errors.New("input and output manifests must be different files")
	}
	return parsed, nil
}

func writeRangeMapManifestExclusive(path string, data []byte) error {
	directory := filepath.Dir(path)
	info, err := os.Stat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("output range-map directory must exist and be private")
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create output range map: %w", err)
	}
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}
