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

type rangeMapVerifyLocalCLIResponse struct {
	SchemaVersion int                           `json:"schema_version"`
	Operation     string                        `json:"operation"`
	Status        string                        `json:"operation_status"`
	Manifest      string                        `json:"manifest,omitempty"`
	Verify        *rangebacked.LocalVerifyStats `json:"verify,omitempty"`
	Error         string                        `json:"error,omitempty"`
}

func runRangeMapVerifyLocalCLI(ctx context.Context, args []string, stdout io.Writer) int {
	response := rangeMapVerifyLocalCLIResponse{SchemaVersion: cliSchemaVersion, Operation: "range_map_verify_local", Status: "failed"}
	fail := func(err error, code int) int {
		response.Error = err.Error()
		_ = json.NewEncoder(stdout).Encode(response)
		return code
	}
	manifestPath, err := parseRangeMapVerifyLocalCLIArgs(args)
	if err != nil {
		return fail(err, 2)
	}
	response.Manifest = manifestPath
	device, err := rangebacked.LoadManifest(manifestPath, rangebacked.Options{CacheBytes: 64 << 20})
	if err != nil {
		return fail(fmt.Errorf("load private range map: %w", err), 4)
	}
	stats, verifyErr := device.VerifyLocalExtents(ctx)
	closeErr := device.Close()
	if err := errors.Join(verifyErr, closeErr); err != nil {
		return fail(err, 4)
	}
	response.Status = "succeeded"
	response.Verify = &stats
	_ = json.NewEncoder(stdout).Encode(response)
	return 0
}

func parseRangeMapVerifyLocalCLIArgs(args []string) (string, error) {
	if len(args) != 3 || args[0] != "--manifest" || args[1] == "" || args[2] != "--json" {
		return "", errors.New("usage: macemu range-map-verify-local --manifest PRIVATE_PATH --json")
	}
	path := args[1]
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\r\n") {
		return "", errors.New("--manifest must be an absolute clean path")
	}
	return path, nil
}
