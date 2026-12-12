package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestParseImageSnapshotArgs(t *testing.T) {
	args := []string{
		"image", "snapshot", "--run", "run-snapshot-001", "--backend-profile", "/private/backend.json",
		"--new-image-id", "snapshot-001", "--image-store", "/private/images", "--run-root", "/private/runs",
		"--timeout-seconds", "3600", "--json",
	}
	parsed, err := parseImageSnapshotArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.runID != "run-snapshot-001" || parsed.newImageID != "snapshot-001" || parsed.timeout != time.Hour {
		t.Fatalf("parsed args=%+v", parsed)
	}
	defaults := append([]string(nil), args[:len(args)-3]...)
	defaults = append(defaults, "--json")
	parsed, err = parseImageSnapshotArgs(defaults)
	if err != nil || parsed.timeout != 4*time.Hour {
		t.Fatalf("default timeout parsed=%+v err=%v", parsed, err)
	}
}

func TestParseImageSnapshotArgsRejectsMalformedInput(t *testing.T) {
	valid := []string{"image", "snapshot", "--run-root", "/private/runs", "--run", "run-1", "--image-store", "/private/images", "--backend-profile", "/private/backend.json", "--new-image-id", "image-1", "--json"}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "missing json", args: valid[:len(valid)-1], want: "--json is required"},
		{name: "unknown option", args: append(append([]string(nil), valid...), "--force"), want: "unsupported argument"},
		{name: "duplicate run", args: append(append([]string(nil), valid...), "--run", "other"), want: "provided exactly once"},
		{name: "relative store", args: replaceArg(valid, "--image-store", "relative"), want: "absolute clean path"},
		{name: "invalid timeout", args: append(append([]string(nil), valid[:len(valid)-1]...), "--timeout-seconds", "0", "--json"), want: "must be in"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseImageSnapshotArgs(test.args); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("parse error=%v, want substring %q", err, test.want)
			}
		})
	}
}

func TestRunImageCLIEmitsOneVersionedJSONError(t *testing.T) {
	var output bytes.Buffer
	status := runImageCLI(t.Context(), []string{"image", "snapshot", "--json"}, &output)
	if status != 2 {
		t.Fatalf("exit status=%d, want 2", status)
	}
	line := strings.TrimSpace(output.String())
	if strings.Count(line, "\n") != 0 || !strings.Contains(line, `"operation":"image_snapshot"`) || !strings.Contains(line, `"operation_status":"failed"`) {
		t.Fatalf("response=%q, want one versioned JSON error object", line)
	}
}

func replaceArg(args []string, flag, value string) []string {
	result := append([]string(nil), args...)
	for i := 0; i+1 < len(result); i++ {
		if result[i] == flag {
			result[i+1] = value
			return result
		}
	}
	return result
}
