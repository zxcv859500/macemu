package main

import "testing"

func TestParseRangeMapPackLocalCLIArgs(t *testing.T) {
	valid := []string{
		"--input-manifest", "/private/input.map.json",
		"--output-manifest", "/private/output.map.json",
		"--output-pack", "/private/extents.zst",
		"--json",
	}
	parsed, err := parseRangeMapPackLocalCLIArgs(valid)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.level != 1 || parsed.inputManifest != "/private/input.map.json" || parsed.outputManifest != "/private/output.map.json" || parsed.outputPack != "/private/extents.zst" {
		t.Fatalf("parsed pack args=%+v", parsed)
	}
	custom := append(append([]string(nil), valid[:6]...), "--level", "9")
	custom = append(custom, valid[6:]...)
	parsed, err = parseRangeMapPackLocalCLIArgs(custom)
	if err != nil || parsed.level != 9 {
		t.Fatalf("parse custom pack level=%+v, err=%v", parsed, err)
	}
	for _, invalid := range [][]string{
		{"--input-manifest", "relative.json", "--output-manifest", "/private/output.json", "--output-pack", "/private/extents.zst", "--json"},
		{"--input-manifest", "/private/input.json", "--output-manifest", "/private/same.json", "--output-pack", "/private/same.json", "--json"},
		{"--input-manifest", "/private/input.json", "--output-manifest", "/private/output.json", "--output-pack", "/private/extents.zst", "--level", "20", "--json"},
		{"--input-manifest", "/private/input.json", "--output-manifest", "/private/output.json", "--output-pack", "/private/extents.zst"},
	} {
		if _, err := parseRangeMapPackLocalCLIArgs(invalid); err == nil {
			t.Fatalf("invalid pack arguments were accepted: %v", invalid)
		}
	}
}
