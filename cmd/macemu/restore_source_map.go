package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/zxcv859500/macemu/internal/rangebacked"
)

type restoreSourceMapCLIResponse struct {
	SchemaVersion int                                      `json:"schema_version"`
	Operation     string                                   `json:"operation"`
	Status        string                                   `json:"operation_status"`
	SourceMap     string                                   `json:"source_map,omitempty"`
	RawDisk       string                                   `json:"raw_disk,omitempty"`
	Manifest      string                                   `json:"manifest,omitempty"`
	IndexManifest string                                   `json:"reusable_index_manifest,omitempty"`
	Import        *rangebacked.RestoreSourceMapImportStats `json:"import,omitempty"`
	Error         string                                   `json:"error,omitempty"`
}

type restoreSourceMapCLIArgs struct {
	sourceMap     string
	rawDisk       string
	manifest      string
	indexManifest string
}

func runRestoreSourceMapCLI(ctx context.Context, args []string, stdout io.Writer) int {
	response := restoreSourceMapCLIResponse{
		SchemaVersion: cliSchemaVersion,
		Operation:     "restore_source_map_import",
		Status:        "failed",
	}
	fail := func(err error, code int) int {
		response.Error = err.Error()
		_ = json.NewEncoder(stdout).Encode(response)
		return code
	}
	parsed, err := parseRestoreSourceMapCLIArgs(args)
	if err != nil {
		return fail(err, 2)
	}
	response.SourceMap = parsed.sourceMap
	response.RawDisk = parsed.rawDisk
	response.Manifest = parsed.manifest
	response.IndexManifest = parsed.indexManifest
	var stats rangebacked.RestoreSourceMapImportStats
	if parsed.indexManifest == "" {
		stats, err = rangebacked.ImportRestoreSourceMap(ctx, parsed.sourceMap, parsed.rawDisk, parsed.manifest)
	} else {
		stats, err = rangebacked.ImportRestoreSourceMapWithIndexManifest(ctx, parsed.sourceMap, parsed.rawDisk, parsed.manifest, parsed.indexManifest)
	}
	if err != nil {
		return fail(err, 4)
	}
	response.Status = "succeeded"
	response.Import = &stats
	_ = json.NewEncoder(stdout).Encode(response)
	return 0
}

func parseRestoreSourceMapCLIArgs(args []string) (restoreSourceMapCLIArgs, error) {
	var parsed restoreSourceMapCLIArgs
	if len(args) == 0 {
		return parsed, errors.New("usage: macemu restore-source-map --source-map PRIVATE_PATH --raw-disk RAW_PATH --output-manifest PRIVATE_PATH [--reuse-deflate-index-manifest PRIVATE_PATH] --json")
	}
	seen := make(map[string]struct{}, 5)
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
		case "--source-map":
			destination = &parsed.sourceMap
		case "--raw-disk":
			destination = &parsed.rawDisk
		case "--output-manifest":
			destination = &parsed.manifest
		case "--reuse-deflate-index-manifest":
			destination = &parsed.indexManifest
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
		"--source-map":      parsed.sourceMap,
		"--raw-disk":        parsed.rawDisk,
		"--output-manifest": parsed.manifest,
	} {
		if path == "" {
			return parsed, fmt.Errorf("%s is required", flag)
		}
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\n\r") {
			return parsed, fmt.Errorf("%s must be an absolute clean path", flag)
		}
	}
	if parsed.indexManifest != "" && (!filepath.IsAbs(parsed.indexManifest) || filepath.Clean(parsed.indexManifest) != parsed.indexManifest || strings.ContainsAny(parsed.indexManifest, "\n\r")) {
		return parsed, errors.New("--reuse-deflate-index-manifest must be an absolute clean path")
	}
	return parsed, nil
}
