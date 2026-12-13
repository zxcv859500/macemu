package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"time"

	"github.com/zxcv859500/macemu/internal/imagesnapshot"
)

type imageSnapshotArgs struct {
	runRoot        string
	runID          string
	imageStore     string
	backendProfile string
	newImageID     string
	timeout        time.Duration
}

type imageSnapshotResponse struct {
	SchemaVersion   int                   `json:"schema_version"`
	Operation       string                `json:"operation"`
	OperationStatus string                `json:"operation_status"`
	RunID           string                `json:"run_id,omitempty"`
	Snapshot        *imagesnapshot.Result `json:"snapshot,omitempty"`
	Error           string                `json:"error,omitempty"`
}

type imageSealArgs struct {
	runRoot          string
	runID            string
	imageStore       string
	backendProfile   string
	candidateImageID string
	newImageID       string
	secretRoot       string
	secretIndex      string
	timeout          time.Duration
}

type imageSealResponse struct {
	SchemaVersion   int                       `json:"schema_version"`
	Operation       string                    `json:"operation"`
	OperationStatus string                    `json:"operation_status"`
	RunID           string                    `json:"run_id,omitempty"`
	Seal            *imagesnapshot.SealResult `json:"seal,omitempty"`
	Error           string                    `json:"error,omitempty"`
}

func runImageCLI(ctx context.Context, args []string, stdout io.Writer) int {
	if len(args) >= 2 && args[0] == "image" && args[1] == "seal" {
		return runImageSealCLI(ctx, args, stdout)
	}
	parsed, err := parseImageSnapshotArgs(args)
	response := imageSnapshotResponse{SchemaVersion: cliSchemaVersion, Operation: "image_snapshot", OperationStatus: "failed"}
	if parsed.runID != "" {
		response.RunID = parsed.runID
	}
	if err != nil {
		response.Error = err.Error()
		return encodeImageSnapshotResponse(stdout, response, 2)
	}
	result, err := imagesnapshot.Create(ctx, imagesnapshot.Request{
		RunRoot: parsed.runRoot, RunID: parsed.runID, ImageStoreDir: parsed.imageStore,
		BackendProfile: parsed.backendProfile, NewImageID: parsed.newImageID, Timeout: parsed.timeout,
	})
	if err != nil {
		response.Error = err.Error()
		return encodeImageSnapshotResponse(stdout, response, 4)
	}
	response.OperationStatus = "succeeded"
	response.Snapshot = &result
	return encodeImageSnapshotResponse(stdout, response, 0)
}

func runImageSealCLI(ctx context.Context, args []string, stdout io.Writer) int {
	parsed, err := parseImageSealArgs(args)
	response := imageSealResponse{SchemaVersion: cliSchemaVersion, Operation: "image_seal", OperationStatus: "failed"}
	if parsed.runID != "" {
		response.RunID = parsed.runID
	}
	if err != nil {
		response.Error = err.Error()
		return encodeImageSealResponse(stdout, response, 2)
	}
	result, err := imagesnapshot.Seal(ctx, imagesnapshot.SealRequest{
		RunRoot: parsed.runRoot, RunID: parsed.runID, ImageStoreDir: parsed.imageStore,
		BackendProfile: parsed.backendProfile, CandidateImageID: parsed.candidateImageID,
		NewImageID: parsed.newImageID, SecretRoot: parsed.secretRoot, SecretIndex: parsed.secretIndex, Timeout: parsed.timeout,
	})
	if err != nil {
		response.Error = err.Error()
		return encodeImageSealResponse(stdout, response, 4)
	}
	response.OperationStatus = "succeeded"
	response.Seal = &result
	return encodeImageSealResponse(stdout, response, 0)
}

func parseImageSnapshotArgs(args []string) (imageSnapshotArgs, error) {
	parsed := imageSnapshotArgs{timeout: imagesnapshot.DefaultTimeout}
	if len(args) < 4 || args[0] != "image" || args[1] != "snapshot" {
		return parsed, errors.New("usage: macemu image snapshot --run-root DIR --run RUN_ID --image-store DIR --backend-profile FILE --new-image-id ID [--timeout-seconds N] --json")
	}
	values := map[string]*string{
		"--run-root": &parsed.runRoot, "--run": &parsed.runID, "--image-store": &parsed.imageStore,
		"--backend-profile": &parsed.backendProfile, "--new-image-id": &parsed.newImageID,
	}
	seen := make(map[string]struct{}, len(values)+1)
	jsonRequested := false
	for i := 2; i < len(args); i++ {
		flag := args[i]
		if flag == "--json" {
			if jsonRequested {
				return parsed, errors.New("--json may be provided only once")
			}
			jsonRequested = true
			continue
		}
		if flag == "--timeout-seconds" {
			if _, ok := seen[flag]; ok || i+1 >= len(args) {
				return parsed, errors.New("--timeout-seconds must be provided once with an integer value")
			}
			seen[flag] = struct{}{}
			seconds, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil || seconds <= 0 || seconds > int64(imagesnapshot.MaxTimeout/time.Second) {
				return parsed, fmt.Errorf("--timeout-seconds must be in (0,%d]", int64(imagesnapshot.MaxTimeout/time.Second))
			}
			parsed.timeout = time.Duration(seconds) * time.Second
			i++
			continue
		}
		target, ok := values[flag]
		if !ok {
			return parsed, fmt.Errorf("unsupported argument %q", flag)
		}
		if _, exists := seen[flag]; exists || i+1 >= len(args) || args[i+1] == "" {
			return parsed, fmt.Errorf("%s must be provided exactly once with a value", flag)
		}
		seen[flag] = struct{}{}
		*target = args[i+1]
		i++
	}
	if !jsonRequested {
		return parsed, errors.New("--json is required")
	}
	for flag, value := range values {
		if *value == "" {
			return parsed, fmt.Errorf("%s is required", flag)
		}
	}
	for flag, path := range map[string]string{"--run-root": parsed.runRoot, "--image-store": parsed.imageStore, "--backend-profile": parsed.backendProfile} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return parsed, fmt.Errorf("%s must be an absolute clean path", flag)
		}
	}
	return parsed, nil
}

func parseImageSealArgs(args []string) (imageSealArgs, error) {
	parsed := imageSealArgs{timeout: imagesnapshot.DefaultTimeout}
	if len(args) < 4 || args[0] != "image" || args[1] != "seal" {
		return parsed, errors.New("usage: macemu image seal --run-root DIR --run RUN_ID --image-store DIR --backend-profile FILE --candidate-image-id ID --new-image-id ID --secret-root DIR --secret-index FILE [--timeout-seconds N] --json")
	}
	values := map[string]*string{
		"--run-root": &parsed.runRoot, "--run": &parsed.runID, "--image-store": &parsed.imageStore,
		"--backend-profile": &parsed.backendProfile, "--candidate-image-id": &parsed.candidateImageID,
		"--new-image-id": &parsed.newImageID, "--secret-root": &parsed.secretRoot, "--secret-index": &parsed.secretIndex,
	}
	seen := make(map[string]struct{}, len(values)+1)
	jsonRequested := false
	for i := 2; i < len(args); i++ {
		flag := args[i]
		if flag == "--json" {
			if jsonRequested {
				return parsed, errors.New("--json may be provided only once")
			}
			jsonRequested = true
			continue
		}
		if flag == "--timeout-seconds" {
			if _, ok := seen[flag]; ok || i+1 >= len(args) {
				return parsed, errors.New("--timeout-seconds must be provided once with an integer value")
			}
			seen[flag] = struct{}{}
			seconds, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil || seconds <= 0 || seconds > int64(imagesnapshot.MaxTimeout/time.Second) {
				return parsed, fmt.Errorf("--timeout-seconds must be in (0,%d]", int64(imagesnapshot.MaxTimeout/time.Second))
			}
			parsed.timeout = time.Duration(seconds) * time.Second
			i++
			continue
		}
		target, ok := values[flag]
		if !ok {
			return parsed, fmt.Errorf("unsupported argument %q", flag)
		}
		if _, exists := seen[flag]; exists || i+1 >= len(args) || args[i+1] == "" {
			return parsed, fmt.Errorf("%s must be provided exactly once with a value", flag)
		}
		seen[flag] = struct{}{}
		*target = args[i+1]
		i++
	}
	if !jsonRequested {
		return parsed, errors.New("--json is required")
	}
	for flag, value := range values {
		if *value == "" {
			return parsed, fmt.Errorf("%s is required", flag)
		}
	}
	for flag, path := range map[string]string{
		"--run-root": parsed.runRoot, "--image-store": parsed.imageStore, "--backend-profile": parsed.backendProfile,
		"--secret-root": parsed.secretRoot, "--secret-index": parsed.secretIndex,
	} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return parsed, fmt.Errorf("%s must be an absolute clean path", flag)
		}
	}
	return parsed, nil
}

func encodeImageSnapshotResponse(stdout io.Writer, response imageSnapshotResponse, exitCode int) int {
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		return 4
	}
	return exitCode
}

func encodeImageSealResponse(stdout io.Writer, response imageSealResponse, exitCode int) int {
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		return 4
	}
	return exitCode
}
