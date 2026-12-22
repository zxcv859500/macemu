package main

import "testing"

func TestParseRangeMapVerifyLocalCLIArgs(t *testing.T) {
	if got, err := parseRangeMapVerifyLocalCLIArgs([]string{"--manifest", "/private/map.json", "--json"}); err != nil || got != "/private/map.json" {
		t.Fatalf("parse verify-local args=%q, err=%v", got, err)
	}
	for _, invalid := range [][]string{
		{"--manifest", "relative.json", "--json"},
		{"--manifest", "/private/map.json"},
		{"--manifest", "/private/map.json", "--json", "--json"},
	} {
		if _, err := parseRangeMapVerifyLocalCLIArgs(invalid); err == nil {
			t.Fatalf("invalid verify-local arguments were accepted: %v", invalid)
		}
	}
}
