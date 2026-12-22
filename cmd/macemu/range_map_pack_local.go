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

type rangeMapPackLocalCLIArgs struct {
	inputManifest  string
	outputManifest string
	outputPack     string
	level          int
}

type rangeMapPackLocalCLIResponse struct {
	SchemaVersion  int                         `json:"schema_version"`
	Operation      string                      `json:"operation"`
	Status         string                      `json:"operation_status"`
	InputManifest  string                      `json:"input_manifest,omitempty"`
	OutputManifest string                      `json:"output_manifest,omitempty"`
	OutputPack     string                      `json:"output_pack,omitempty"`
	Level          int                         `json:"level,omitempty"`
	Pack           *rangebacked.LocalPackStats `json:"pack,omitempty"`
	Error          string                      `json:"error,omitempty"`
}

func runRangeMapPackLocalCLI(ctx context.Context, args []string, stdout io.Writer) int {
	response := rangeMapPackLocalCLIResponse{SchemaVersion: cliSchemaVersion, Operation: "range_map_pack_local", Status: "failed"}
	fail := func(err error, code int) int {
		response.Error = err.Error()
		_ = json.NewEncoder(stdout).Encode(response)
		return code
	}
	parsed, err := parseRangeMapPackLocalCLIArgs(args)
	if err != nil {
		return fail(err, 2)
	}
	response.InputManifest, response.OutputManifest, response.OutputPack, response.Level = parsed.inputManifest, parsed.outputManifest, parsed.outputPack, parsed.level
	stats, err := rangebacked.PackLocalExtents(ctx, parsed.inputManifest, parsed.outputManifest, parsed.outputPack, parsed.level)
	if err != nil {
		return fail(err, 4)
	}
	response.Status = "succeeded"
	response.Pack = &stats
	_ = json.NewEncoder(stdout).Encode(response)
	return 0
}

func parseRangeMapPackLocalCLIArgs(args []string) (rangeMapPackLocalCLIArgs, error) {
	parsed := rangeMapPackLocalCLIArgs{level: 1}
	if len(args) == 0 {
		return parsed, errors.New("usage: macemu range-map-pack-local --input-manifest PRIVATE_PATH --output-manifest PRIVATE_PATH --output-pack PRIVATE_PATH [--level 1..19] --json")
	}
	seen := make(map[string]struct{}, 5)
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
		case "--output-pack":
			destination = &parsed.outputPack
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
		"--output-pack":     parsed.outputPack,
	} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\n\r") {
			return parsed, fmt.Errorf("%s must be an absolute clean path", flag)
		}
	}
	if parsed.inputManifest == parsed.outputManifest || parsed.outputManifest == parsed.outputPack || parsed.inputManifest == parsed.outputPack {
		return parsed, errors.New("input manifest, output manifest, and output pack must be distinct files")
	}
	return parsed, nil
}
