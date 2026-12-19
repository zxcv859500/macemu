package main

import "testing"

func TestParseRangeMapRechunkCLIArgs(t *testing.T) {
	valid := []string{
		"--input-manifest", "/private/input.map.json",
		"--output-manifest", "/private/output.map.json",
		"--json",
	}
	parsed, err := parseRangeMapRechunkCLIArgs(valid)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.maxExtentBytes != 1<<20 || parsed.inputManifest != "/private/input.map.json" || parsed.outputManifest != "/private/output.map.json" {
		t.Fatalf("parsed rechunk args=%+v", parsed)
	}

	custom := append(append([]string(nil), valid[:4]...), "--max-source-extent-bytes", "4096")
	custom = append(custom, valid[4:]...)
	parsed, err = parseRangeMapRechunkCLIArgs(custom)
	if err != nil || parsed.maxExtentBytes != 4096 {
		t.Fatalf("parse custom rechunk extent=%+v, err=%v", parsed, err)
	}

	for _, invalid := range [][]string{
		{"--input-manifest", "relative.json", "--output-manifest", "/private/output.json", "--json"},
		{"--input-manifest", "/private/same.json", "--output-manifest", "/private/same.json", "--json"},
		{"--input-manifest", "/private/input.json", "--output-manifest", "/private/output.json", "--max-source-extent-bytes", "0", "--json"},
		{"--input-manifest", "/private/input.json", "--output-manifest", "/private/output.json"},
	} {
		if _, err := parseRangeMapRechunkCLIArgs(invalid); err == nil {
			t.Fatalf("invalid rechunk arguments were accepted: %v", invalid)
		}
	}
}
