package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/zxcv859500/macemu/internal/rangebacked"
)

type rangeMapCompressIndexesCLIArgs struct {
	inputManifest  string
	outputManifest string
	level          int
}

type rangeMapCompressIndexesCLIResponse struct {
	SchemaVersion  int                                       `json:"schema_version"`
	Operation      string                                    `json:"operation"`
	Status         string                                    `json:"operation_status"`
	InputManifest  string                                    `json:"input_manifest,omitempty"`
	OutputManifest string                                    `json:"output_manifest,omitempty"`
	Level          int                                       `json:"level,omitempty"`
	Compression    *rangebacked.DeflateIndexCompressionStats `json:"compression,omitempty"`
	Error          string                                    `json:"error,omitempty"`
}

func runRangeMapCompressIndexesCLI(ctx context.Context, args []string, stdout io.Writer) int {
	response := rangeMapCompressIndexesCLIResponse{SchemaVersion: cliSchemaVersion, Operation: "range_map_compress_indexes", Status: "failed"}
	fail := func(err error, code int) int {
		response.Error = err.Error()
		_ = json.NewEncoder(stdout).Encode(response)
		return code
	}
	parsed, err := parseRangeMapCompressIndexesCLIArgs(args)
	if err != nil {
		return fail(err, 2)
	}
	response.InputManifest, response.OutputManifest, response.Level = parsed.inputManifest, parsed.outputManifest, parsed.level
	stats, err := rangebacked.CompressDeflateIndexes(ctx, parsed.inputManifest, parsed.outputManifest, parsed.level)
	if err != nil {
		return fail(err, 4)
	}
	response.Status = "succeeded"
	response.Compression = &stats
	_ = json.NewEncoder(stdout).Encode(response)
	return 0
}

func parseRangeMapCompressIndexesCLIArgs(args []string) (rangeMapCompressIndexesCLIArgs, error) {
	parsed := rangeMapCompressIndexesCLIArgs{level: 3}
	if len(args) == 0 {
		return parsed, errors.New("usage: macemu range-map-compress-indexes --input-manifest PRIVATE_PATH --output-manifest PRIVATE_PATH [--level 1..19] --json")
	}
	seen := make(map[string]struct{}, 4)
	jsonRequested := false
	for index := 0; index < len(args); index++ {
		flag := args[index]
		if flag == "--json" {
			if _, duplicate := seen[flag]; duplicate {
				return parsed, errors.New("--json may be provided only once")
			}
			seen[flag] = struct{}{}
			jsonRequested = true
			continue
		}
		if flag == "--level" {
			if _, duplicate := seen[flag]; duplicate || index+1 >= len(args) {
				return parsed, errors.New("--level must be provided once with a value")
			}
			seen[flag] = struct{}{}
			value, err := strconv.Atoi(args[index+1])
			if err != nil || value < 1 || value > 19 {
				return parsed, errors.New("--level must be between 1 and 19")
			}
			parsed.level = value
			index++
			continue
		}
		var destination *string
		switch flag {
		case "--input-manifest":
			destination = &parsed.inputManifest
		case "--output-manifest":
			destination = &parsed.outputManifest
		default:
			return parsed, fmt.Errorf("unsupported argument %q", flag)
		}
		if _, duplicate := seen[flag]; duplicate || index+1 >= len(args) || args[index+1] == "" {
			return parsed, fmt.Errorf("%s must be provided exactly once with a value", flag)
		}
		seen[flag] = struct{}{}
		*destination = args[index+1]
		index++
	}
	if !jsonRequested {
		return parsed, errors.New("--json is required")
	}
	for flag, path := range map[string]string{
		"--input-manifest":  parsed.inputManifest,
		"--output-manifest": parsed.outputManifest,
	} {
		if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\n\r") {
			return parsed, fmt.Errorf("%s must be an absolute clean path", flag)
		}
	}
	if parsed.inputManifest == parsed.outputManifest {
		return parsed, errors.New("input and output manifests must be different files")
	}
	return parsed, nil
}
