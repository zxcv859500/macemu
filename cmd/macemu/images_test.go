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

func TestParseImageSealArgs(t *testing.T) {
	args := []string{
		"image", "seal", "--run", "run-seal-001", "--run-root", "/private/runs", "--image-store", "/private/images",
		"--backend-profile", "/private/backend.json", "--candidate-image-id", "candidate-001", "--new-image-id", "sealed-001",
		"--secret-root", "/private/secrets", "--secret-index", "/private/secrets/index.json", "--timeout-seconds", "3600", "--json",
	}
	parsed, err := parseImageSealArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.runID != "run-seal-001" || parsed.candidateImageID != "candidate-001" || parsed.newImageID != "sealed-001" || parsed.timeout != time.Hour {
		t.Fatalf("parsed args=%+v", parsed)
	}
	defaults := append([]string(nil), args[:len(args)-3]...)
	defaults = append(defaults, "--json")
	parsed, err = parseImageSealArgs(defaults)
	if err != nil || parsed.timeout != 4*time.Hour {
		t.Fatalf("default timeout parsed=%+v err=%v", parsed, err)
	}
}

func TestParseImageSealArgsRejectsMalformedInput(t *testing.T) {
	valid := []string{
		"image", "seal", "--run", "run-1", "--run-root", "/private/runs", "--image-store", "/private/images",
		"--backend-profile", "/private/backend.json", "--candidate-image-id", "candidate-1", "--new-image-id", "sealed-1",
		"--secret-root", "/private/secrets", "--secret-index", "/private/secrets/index.json", "--json",
	}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "missing json", args: valid[:len(valid)-1], want: "--json is required"},
		{name: "unknown option", args: append(append([]string(nil), valid...), "--force"), want: "unsupported argument"},
		{name: "duplicate run", args: append(append([]string(nil), valid...), "--run", "other"), want: "provided exactly once"},
		{name: "relative secret root", args: replaceArg(valid, "--secret-root", "secrets"), want: "absolute clean path"},
		{name: "missing secret index", args: withoutArg(valid, "--secret-index"), want: "--secret-index is required"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseImageSealArgs(test.args); err == nil || !strings.Contains(err.Error(), test.want) {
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

func TestRunImageSealCLIEmitsOneVersionedJSONError(t *testing.T) {
	var output bytes.Buffer
	status := runImageCLI(t.Context(), []string{"image", "seal", "--json"}, &output)
	if status != 2 {
		t.Fatalf("exit status=%d, want 2", status)
	}
	line := strings.TrimSpace(output.String())
	if strings.Count(line, "\n") != 0 || !strings.Contains(line, `"operation":"image_seal"`) || !strings.Contains(line, `"operation_status":"failed"`) {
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

func withoutArg(args []string, flag string) []string {
	result := make([]string, 0, len(args)-2)
	for i := 0; i < len(args); i++ {
		if args[i] == flag {
			i++
			continue
		}
		result = append(result, args[i])
	}
	return result
}
