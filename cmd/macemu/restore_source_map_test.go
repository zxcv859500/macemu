package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestRestoreSourceMapCLIValidatesArgumentsAndEmitsOneJSONResponse(t *testing.T) {
	var stdout strings.Builder
	code := run(context.Background(), []string{"restore-source-map", "--json"}, &stdout)
	if code != 2 {
		t.Fatalf("exit code=%d, want 2; output=%q", code, stdout.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected one JSON response, got %d lines: %q", len(lines), stdout.String())
	}
	var response restoreSourceMapCLIResponse
	if err := json.Unmarshal([]byte(lines[0]), &response); err != nil {
		t.Fatal(err)
	}
	if response.SchemaVersion != cliSchemaVersion || response.Operation != "restore_source_map_import" ||
		response.Status != "failed" || response.Error == "" {
		t.Fatalf("restore-source-map CLI response=%+v", response)
	}
}

func TestParseRestoreSourceMapCLIArgsRejectsDuplicatesAndRelativePaths(t *testing.T) {
	valid := []string{"--source-map", "/private/source-map.json", "--raw-disk", "/private/disk.raw", "--output-manifest", "/private/range-map.json", "--json"}
	if parsed, err := parseRestoreSourceMapCLIArgs(valid); err != nil || parsed.rawDisk != "/private/disk.raw" {
		t.Fatalf("parse valid source-map args=%+v, err=%v", parsed, err)
	}
	withIndexManifest := append(append([]string(nil), valid[:6]...), "--reuse-deflate-index-manifest", "/private/cache/range-map.json", "--json")
	if parsed, err := parseRestoreSourceMapCLIArgs(withIndexManifest); err != nil || parsed.indexManifest != "/private/cache/range-map.json" {
		t.Fatalf("parse reusable index manifest args=%+v, err=%v", parsed, err)
	}
	duplicate := append(append([]string(nil), valid...), "--json")
	if _, err := parseRestoreSourceMapCLIArgs(duplicate); err == nil {
		t.Fatal("duplicate --json was accepted")
	}
	duplicateIndex := append(append([]string(nil), withIndexManifest...), "--reuse-deflate-index-manifest", "/private/other/range-map.json")
	if _, err := parseRestoreSourceMapCLIArgs(duplicateIndex); err == nil {
		t.Fatal("duplicate reusable index manifest was accepted")
	}
	relative := append([]string(nil), valid...)
	relative[3] = "disk.raw"
	if _, err := parseRestoreSourceMapCLIArgs(relative); err == nil {
		t.Fatal("relative disk path was accepted")
	}
}
