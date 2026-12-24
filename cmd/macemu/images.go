package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/imagesnapshot"
	"github.com/zxcv859500/macemu/internal/qcow2overlay"
	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/restoreorchestrator"
	"github.com/zxcv859500/macemu/internal/storage"
	"github.com/zxcv859500/macemu/internal/stripenbd"
	"github.com/zxcv859500/macemu/internal/supervisor"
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

type imageImportArgs struct {
	restoreOutputDir        string
	imageStore              string
	imageID                 string
	rangeBackedManifestPath string
	reusablePackedManifest  string
	sourceURI               *string
	usageReviewRef          *string
	guestVersion            string
	guestBuild              *string
	maxImageDataBytes       uint64
	retainedFreeBytes       uint64
	consume                 bool
}

type imageImportSummary struct {
	ImageID      string                      `json:"image_id"`
	Directory    string                      `json:"directory"`
	ManifestPath string                      `json:"manifest_path"`
	Status       string                      `json:"status"`
	GuestVersion string                      `json:"guest_version"`
	GuestBuild   *string                     `json:"guest_build"`
	RootFormat   string                      `json:"root_format"`
	LocalPack    *rangebacked.LocalPackStats `json:"local_pack,omitempty"`
}

type imageImportResponse struct {
	SchemaVersion   int                 `json:"schema_version"`
	Operation       string              `json:"operation"`
	OperationStatus string              `json:"operation_status"`
	Import          *imageImportSummary `json:"import,omitempty"`
	StorageEstimate *storage.Estimate   `json:"storage_estimate,omitempty"`
	Error           string              `json:"error,omitempty"`
}

type imageRestoreArgs struct {
	request restoreorchestrator.Request
}

type imageAccessMapResponse struct {
	SchemaVersion int                           `json:"schema_version"`
	Operation     string                        `json:"operation"`
	Status        string                        `json:"operation_status"`
	Result        *qcow2overlay.AccessMapResult `json:"result,omitempty"`
	Error         string                        `json:"error,omitempty"`
}

type imageRestoreSummary struct {
	ImageID          string                 `json:"image_id"`
	Directory        string                 `json:"directory"`
	ManifestPath     string                 `json:"manifest_path"`
	Status           string                 `json:"status"`
	GuestVersion     string                 `json:"guest_version"`
	GuestBuild       *string                `json:"guest_build"`
	DiskBytes        uint64                 `json:"disk_bytes"`
	StoragePlan      stripenbd.CapacityPlan `json:"storage_plan"`
	RestoreStdoutLog string                 `json:"restore_stdout_log"`
	RestoreStderrLog string                 `json:"restore_stderr_log"`
}

type imageRestoreResponse struct {
	SchemaVersion   int                  `json:"schema_version"`
	Operation       string               `json:"operation"`
	OperationStatus string               `json:"operation_status"`
	RestoreOutput   string               `json:"restore_output_dir,omitempty"`
	Restore         *imageRestoreSummary `json:"restore,omitempty"`
	Error           string               `json:"error,omitempty"`
}

func runImageCLI(ctx context.Context, args []string, stdout io.Writer) int {
	if len(args) >= 2 && args[0] == "image" && args[1] == "gc" {
		return runImageGCCLI(args, stdout)
	}
	if len(args) >= 2 && args[0] == "image" && args[1] == "pack-access-map" {
		return runImageAccessMapCLI(ctx, args, stdout)
	}
	if len(args) >= 2 && args[0] == "image" && args[1] == "seal" {
		return runImageSealCLI(ctx, args, stdout)
	}
	if len(args) >= 2 && args[0] == "image" && args[1] == "import-restore" {
		return runImageImportCLI(ctx, args, stdout)
	}
	if len(args) >= 2 && args[0] == "image" && args[1] == "derive-range-map" {
		return runImageDeriveRangeMapCLI(ctx, args, stdout)
	}
	if len(args) >= 2 && args[0] == "image" && args[1] == "restore" {
		return runImageRestoreCLI(ctx, args, stdout)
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

type imageGCArgs struct {
	privateRoot    string
	imageID        string
	referenceRoots []string
	delete         bool
}

type imageGCResponse struct {
	SchemaVersion int                                      `json:"schema_version"`
	Operation     string                                   `json:"operation"`
	Status        string                                   `json:"operation_status"`
	Result        *supervisor.ImageGarbageCollectionResult `json:"image_gc,omitempty"`
	Error         string                                   `json:"error,omitempty"`
}

func runImageGCCLI(args []string, stdout io.Writer) int {
	response := imageGCResponse{SchemaVersion: cliSchemaVersion, Operation: "image_gc", Status: "failed"}
	parsed, err := parseImageGCArgs(args)
	if err != nil {
		response.Error = err.Error()
		return encodeImageGCResponse(stdout, response, 2)
	}
	if parsed.privateRoot == "" {
		parsed.privateRoot = inferredPrivateRoot()
	}
	if !filepath.IsAbs(parsed.privateRoot) || filepath.Clean(parsed.privateRoot) != parsed.privateRoot {
		response.Error = "--private-root or a standard MACEMU_RUN_ROOT/MACEMU_IMAGE_STORE is required"
		return encodeImageGCResponse(stdout, response, 2)
	}
	result, err := supervisor.GarbageCollectImage(parsed.privateRoot, parsed.imageID, parsed.delete, parsed.referenceRoots)
	response.Result = &result
	if err != nil {
		response.Error = err.Error()
		return encodeImageGCResponse(stdout, response, 4)
	}
	if parsed.delete && !result.Deleted {
		response.Status = "blocked"
		response.Error = strings.Join(result.Reasons, "; ")
		return encodeImageGCResponse(stdout, response, 4)
	}
	response.Status = "succeeded"
	return encodeImageGCResponse(stdout, response, 0)
}

func inferredPrivateRoot() string {
	if root := os.Getenv("MACEMU_PRIVATE_ROOT"); root != "" {
		return root
	}
	if runRoot := os.Getenv("MACEMU_RUN_ROOT"); filepath.Base(filepath.Clean(runRoot)) == "runs" {
		return filepath.Dir(filepath.Clean(runRoot))
	}
	if imageStore := os.Getenv("MACEMU_IMAGE_STORE"); filepath.Base(filepath.Clean(imageStore)) == "images" {
		return filepath.Dir(filepath.Clean(imageStore))
	}
	return ""
}

func parseImageGCArgs(args []string) (imageGCArgs, error) {
	parsed := imageGCArgs{privateRoot: os.Getenv("MACEMU_PRIVATE_ROOT")}
	if len(args) < 3 || args[0] != "image" || args[1] != "gc" {
		return parsed, errors.New("usage: macemu image gc --image-id ID [--private-root DIR] [--reference-root DIR ...] [--delete] --json")
	}
	jsonRequested := false
	imageIDSeen := false
	privateRootSeen := false
	deleteSeen := false
	for index := 2; index < len(args); index++ {
		switch args[index] {
		case "--image-id":
			if imageIDSeen || index+1 >= len(args) || args[index+1] == "" {
				return parsed, errors.New("--image-id must be provided exactly once with a value")
			}
			imageIDSeen = true
			parsed.imageID = args[index+1]
			index++
		case "--private-root":
			if privateRootSeen || index+1 >= len(args) || args[index+1] == "" {
				return parsed, errors.New("--private-root must be provided at most once with a value")
			}
			privateRootSeen = true
			parsed.privateRoot = args[index+1]
			index++
		case "--reference-root":
			if index+1 >= len(args) || args[index+1] == "" {
				return parsed, errors.New("--reference-root requires a directory")
			}
			parsed.referenceRoots = append(parsed.referenceRoots, args[index+1])
			index++
		case "--delete":
			if deleteSeen {
				return parsed, errors.New("--delete may be provided only once")
			}
			deleteSeen = true
			parsed.delete = true
		case "--dry-run":
			if deleteSeen {
				return parsed, errors.New("--dry-run cannot be combined with --delete")
			}
			deleteSeen = true
		case "--json":
			if jsonRequested {
				return parsed, errors.New("--json may be provided only once")
			}
			jsonRequested = true
		default:
			return parsed, fmt.Errorf("unsupported argument %q", args[index])
		}
	}
	if !jsonRequested {
		return parsed, errors.New("--json is required")
	}
	if !imageIDSeen || strings.TrimSpace(parsed.imageID) != parsed.imageID || parsed.imageID == "" {
		return parsed, errors.New("--image-id is required and must be a non-empty path-safe ID")
	}
	for _, path := range append([]string{parsed.privateRoot}, parsed.referenceRoots...) {
		if path != "" && (!filepath.IsAbs(path) || filepath.Clean(path) != path) {
			return parsed, errors.New("private and reference roots must be absolute clean paths")
		}
	}
	return parsed, nil
}

func encodeImageGCResponse(stdout io.Writer, response imageGCResponse, exitCode int) int {
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		return 4
	}
	return exitCode
}

func runImageAccessMapCLI(ctx context.Context, args []string, stdout io.Writer) int {
	request, err := parseImageAccessMapArgs(args)
	response := imageAccessMapResponse{SchemaVersion: cliSchemaVersion, Operation: "image_pack_access_map", Status: "failed"}
	if err != nil {
		response.Error = err.Error()
		return encodeImageAccessMapResponse(stdout, response, 2)
	}
	result, err := qcow2overlay.BuildAccessMap(ctx, request)
	if err != nil {
		response.Error = err.Error()
		return encodeImageAccessMapResponse(stdout, response, 4)
	}
	response.Status = "succeeded"
	response.Result = &result
	return encodeImageAccessMapResponse(stdout, response, 0)
}

func parseImageAccessMapArgs(args []string) (qcow2overlay.AccessMapRequest, error) {
	var request qcow2overlay.AccessMapRequest
	if len(args) < 4 || args[0] != "image" || args[1] != "pack-access-map" {
		return request, errors.New("usage: macemu image pack-access-map --image-store DIR --image-id ID --profile FILE [--profile FILE ...] [--unmapped-ranges JSONL ...] [--unmapped-read-ahead-bytes N] [--base-map FILE --output-map-name NAME --output-blob-name NAME] --output-dir DIR --run-dir DIR --qemu-img FILE [--library-path DIR] --json")
	}
	values := map[string]*string{
		"--image-store":      &request.ImageStoreDir,
		"--image-id":         &request.ImageID,
		"--base-map":         &request.BaseManifestPath,
		"--output-map-name":  &request.OutputManifestName,
		"--output-blob-name": &request.OutputBlobName,
		"--output-dir":       &request.OutputDir,
		"--run-dir":          &request.RunDir,
		"--qemu-img":         &request.QEMUImg,
		"--library-path":     &request.LibraryPath,
	}
	seen := make(map[string]struct{}, len(values)+1)
	jsonRequested := false
	for i := 2; i < len(args); i++ {
		flag := args[i]
		if flag == "--json" {
			if jsonRequested {
				return request, errors.New("--json may be provided only once")
			}
			jsonRequested = true
			continue
		}
		if flag == "--profile" {
			if i+1 >= len(args) || args[i+1] == "" {
				return request, errors.New("--profile requires a non-empty path")
			}
			profilePath := args[i+1]
			if request.ProfilePath == "" {
				request.ProfilePath = profilePath
			} else {
				request.ProfilePaths = append(request.ProfilePaths, profilePath)
			}
			i++
			continue
		}
		if flag == "--unmapped-ranges" {
			if i+1 >= len(args) || args[i+1] == "" {
				return request, errors.New("--unmapped-ranges requires a non-empty path")
			}
			request.UnmappedRangeLogPaths = append(request.UnmappedRangeLogPaths, args[i+1])
			i++
			continue
		}
		if flag == "--unmapped-read-ahead-bytes" {
			if _, duplicate := seen[flag]; duplicate {
				return request, fmt.Errorf("%s may be provided only once", flag)
			}
			if i+1 >= len(args) || args[i+1] == "" {
				return request, fmt.Errorf("%s requires a non-negative byte count", flag)
			}
			readAhead, err := strconv.ParseUint(args[i+1], 10, 64)
			if err != nil {
				return request, fmt.Errorf("%s requires a non-negative byte count", flag)
			}
			request.UnmappedRangeReadAheadBytes = readAhead
			seen[flag] = struct{}{}
			i++
			continue
		}
		value, ok := values[flag]
		if !ok || i+1 >= len(args) || args[i+1] == "" {
			return request, fmt.Errorf("unknown flag or missing value %q", flag)
		}
		if _, duplicate := seen[flag]; duplicate {
			return request, fmt.Errorf("%s may be provided only once", flag)
		}
		seen[flag] = struct{}{}
		*value = args[i+1]
		i++
	}
	for _, required := range []string{"--image-store", "--image-id", "--output-dir", "--run-dir", "--qemu-img"} {
		if _, ok := seen[required]; !ok {
			return request, fmt.Errorf("%s is required", required)
		}
	}
	if request.ProfilePath == "" {
		return request, errors.New("--profile is required at least once")
	}
	if request.BaseManifestPath != "" && (request.OutputManifestName == "" || request.OutputBlobName == "") {
		return request, errors.New("--base-map requires --output-map-name and --output-blob-name to preserve the base map")
	}
	if !jsonRequested {
		return request, errors.New("--json is required")
	}
	return request, nil
}

func encodeImageAccessMapResponse(stdout io.Writer, response imageAccessMapResponse, exitCode int) int {
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		return 4
	}
	return exitCode
}

func runImageRestoreCLI(ctx context.Context, args []string, stdout io.Writer) int {
	parsed, err := parseImageRestoreArgs(args)
	response := imageRestoreResponse{SchemaVersion: cliSchemaVersion, Operation: "image_restore", OperationStatus: "failed"}
	if parsed.request.RestoreOutputDir != "" {
		response.RestoreOutput = parsed.request.RestoreOutputDir
	}
	if err != nil {
		response.Error = err.Error()
		return encodeImageRestoreResponse(stdout, response, 2)
	}
	result, err := restoreorchestrator.Run(ctx, parsed.request)
	if err != nil {
		response.Error = err.Error()
		exitCode := 4
		if errors.Is(err, context.Canceled) {
			exitCode = 7
		} else if errors.Is(err, context.DeadlineExceeded) {
			exitCode = 6
		}
		return encodeImageRestoreResponse(stdout, response, exitCode)
	}
	response.OperationStatus = "succeeded"
	response.Restore = &imageRestoreSummary{
		ImageID: result.Image.Manifest.ImageID, Directory: result.Image.Directory,
		ManifestPath: result.Image.ManifestPath, Status: result.Image.Manifest.Status,
		GuestVersion: result.Image.Manifest.Guest.Version, GuestBuild: result.Image.Manifest.Guest.Build,
		DiskBytes: result.DiskBytes, StoragePlan: result.StoragePlan,
		RestoreStdoutLog: result.RestoreStdoutLog, RestoreStderrLog: result.RestoreStderrLog,
	}
	return encodeImageRestoreResponse(stdout, response, 0)
}

func parseImageRestoreArgs(args []string) (imageRestoreArgs, error) {
	var parsed imageRestoreArgs
	usage := "usage: macemu image restore --restore-program FILE --ipsw-url HTTPS_URL --ipsw-length N --ipsw-etag ETAG --restore-output DIR --restore-output-retained-free-bytes N --image-store DIR --image-id ID --guest-version VERSION [--range-backed [--reuse-deflate-index-manifest PRIVATE_MAP] [--reuse-local-pack-manifest PRIVATE_MAP] | --disk-gib N (--shard-root DIR [--shard-root DIR ...] [--shard-min-free-bytes DIR N ...] | --resume-descriptor FILE [--resume-replan-reserves])] --retained-free-bytes N --image-retained-free-bytes N --json"
	if len(args) < 4 || args[0] != "image" || args[1] != "restore" {
		return parsed, errors.New(usage)
	}
	values := map[string]*string{
		"--restore-program":              &parsed.request.RestoreProgram,
		"--ipsw-url":                     &parsed.request.IPSWURL,
		"--ipsw-etag":                    &parsed.request.IPSWETag,
		"--restore-output":               &parsed.request.RestoreOutputDir,
		"--image-store":                  &parsed.request.ImageStoreDir,
		"--image-id":                     &parsed.request.ImageID,
		"--guest-version":                &parsed.request.GuestVersion,
		"--resume-descriptor":            &parsed.request.ResumeDescriptorPath,
		"--reuse-deflate-index-manifest": &parsed.request.ReusableDeflateIndexManifestPath,
		"--reuse-local-pack-manifest":    &parsed.request.ReusablePackedManifestPath,
	}
	var guestBuild, usageRef *string
	uintValues := map[string]*uint64{
		"--ipsw-length":                        &parsed.request.IPSWLength,
		"--disk-gib":                           &parsed.request.DiskGiB,
		"--retained-free-bytes":                &parsed.request.RetainedFreeBytes,
		"--image-retained-free-bytes":          &parsed.request.ImageFreeFloor,
		"--restore-output-retained-free-bytes": &parsed.request.RestoreOutputFreeFloor,
	}
	seen := make(map[string]struct{})
	timeoutSeconds := uint64((12 * time.Hour).Seconds())
	jsonRequested := false
	for i := 2; i < len(args); i++ {
		flag := args[i]
		if flag == "--resume-replan-reserves" {
			if _, duplicate := seen[flag]; duplicate {
				return parsed, errors.New("--resume-replan-reserves may be provided only once")
			}
			seen[flag] = struct{}{}
			parsed.request.ReplanResumeReserves = true
			continue
		}
		if flag == "--range-backed" {
			if _, duplicate := seen[flag]; duplicate {
				return parsed, errors.New("--range-backed may be provided only once")
			}
			seen[flag] = struct{}{}
			parsed.request.RangeBacked = true
			continue
		}
		if flag == "--json" {
			if jsonRequested {
				return parsed, errors.New("--json may be provided only once")
			}
			jsonRequested = true
			continue
		}
		if flag == "--shard-root" {
			if i+1 >= len(args) || args[i+1] == "" {
				return parsed, errors.New("--shard-root requires a directory")
			}
			parsed.request.ShardRoots = append(parsed.request.ShardRoots, args[i+1])
			i++
			continue
		}
		if flag == "--shard-min-free-bytes" {
			if i+2 >= len(args) || args[i+1] == "" || args[i+2] == "" {
				return parsed, errors.New("--shard-min-free-bytes requires a root and a positive byte count")
			}
			value, err := strconv.ParseUint(args[i+2], 10, 64)
			if err != nil || value == 0 {
				return parsed, errors.New("--shard-min-free-bytes requires a root and a positive byte count")
			}
			parsed.request.ShardReserves = append(parsed.request.ShardReserves, stripenbd.ShardReserve{Path: args[i+1], Bytes: value})
			i += 2
			continue
		}
		if flag == "--guest-build" {
			guestBuild = new(string)
			if _, duplicate := seen[flag]; duplicate || i+1 >= len(args) || args[i+1] == "" {
				return parsed, errors.New("--guest-build must be provided once with a value")
			}
			seen[flag], *guestBuild = struct{}{}, args[i+1]
			parsed.request.GuestBuild = guestBuild
			i++
			continue
		}
		if flag == "--usage-review-ref" {
			usageRef = new(string)
			if _, duplicate := seen[flag]; duplicate || i+1 >= len(args) || args[i+1] == "" {
				return parsed, errors.New("--usage-review-ref must be provided once with a value")
			}
			seen[flag], *usageRef = struct{}{}, args[i+1]
			parsed.request.UsageReviewRef = usageRef
			i++
			continue
		}
		if flag == "--ecid" || flag == "--timeout-seconds" {
			if _, duplicate := seen[flag]; duplicate || i+1 >= len(args) || args[i+1] == "" {
				return parsed, fmt.Errorf("%s must be provided once with a value", flag)
			}
			seen[flag] = struct{}{}
			value := args[i+1]
			i++
			if flag == "--ecid" {
				parsedECID, err := strconv.ParseUint(value, 16, 64)
				if err != nil {
					return parsed, errors.New("--ecid must be an unsigned hexadecimal integer")
				}
				parsed.request.ECID = &parsedECID
			} else {
				parsedTimeout, err := strconv.ParseUint(value, 10, 64)
				if err != nil || parsedTimeout < 60 || parsedTimeout > uint64((48*time.Hour).Seconds()) {
					return parsed, errors.New("--timeout-seconds must be between 60 and 172800")
				}
				timeoutSeconds = parsedTimeout
			}
			continue
		}
		if target := values[flag]; target != nil {
			if _, duplicate := seen[flag]; duplicate || i+1 >= len(args) || args[i+1] == "" {
				return parsed, fmt.Errorf("%s must be provided exactly once with a value", flag)
			}
			seen[flag], *target = struct{}{}, args[i+1]
			i++
			continue
		}
		if target := uintValues[flag]; target != nil {
			if _, duplicate := seen[flag]; duplicate || i+1 >= len(args) || args[i+1] == "" {
				return parsed, fmt.Errorf("%s must be provided exactly once with a value", flag)
			}
			value, err := strconv.ParseUint(args[i+1], 10, 64)
			if err != nil || value == 0 {
				return parsed, fmt.Errorf("%s must be a positive unsigned integer", flag)
			}
			seen[flag], *target = struct{}{}, value
			i++
			continue
		}
		return parsed, fmt.Errorf("unsupported argument %q", flag)
	}
	if !jsonRequested {
		return parsed, errors.New("--json is required")
	}
	parsed.request.Timeout = time.Duration(timeoutSeconds) * time.Second
	required := []string{"--restore-program", "--ipsw-url", "--ipsw-etag", "--restore-output", "--restore-output-retained-free-bytes", "--image-store", "--image-id", "--guest-version", "--ipsw-length", "--retained-free-bytes", "--image-retained-free-bytes"}
	if !parsed.request.RangeBacked {
		required = append(required, "--disk-gib")
	}
	for _, required := range required {
		if _, ok := seen[required]; !ok {
			return parsed, fmt.Errorf("%s is required; %s", required, usage)
		}
	}
	if parsed.request.RangeBacked {
		if parsed.request.ResumeDescriptorPath != "" || parsed.request.ReplanResumeReserves || len(parsed.request.ShardRoots) != 0 || len(parsed.request.ShardReserves) != 0 {
			return parsed, errors.New("--range-backed cannot be combined with striped shard roots or a resume descriptor")
		}
	} else {
		if parsed.request.ReusableDeflateIndexManifestPath != "" {
			return parsed, errors.New("--reuse-deflate-index-manifest requires --range-backed")
		}
		if parsed.request.ReusablePackedManifestPath != "" {
			return parsed, errors.New("--reuse-local-pack-manifest requires --range-backed")
		}
		if parsed.request.ResumeDescriptorPath == "" {
			if parsed.request.ReplanResumeReserves {
				return parsed, errors.New("--resume-replan-reserves requires --resume-descriptor")
			}
			if len(parsed.request.ShardRoots) < 1 {
				return parsed, errors.New("at least one --shard-root value is required")
			}
			if len(parsed.request.ShardReserves) != 0 && len(parsed.request.ShardReserves) != len(parsed.request.ShardRoots) {
				return parsed, errors.New("--shard-min-free-bytes must specify every --shard-root exactly once")
			}
		} else if len(parsed.request.ShardRoots) != 0 {
			return parsed, errors.New("--resume-descriptor cannot be combined with --shard-root")
		} else if len(parsed.request.ShardReserves) != 0 {
			return parsed, errors.New("--resume-descriptor cannot be combined with --shard-min-free-bytes")
		}
	}
	return parsed, nil
}

func runImageImportCLI(ctx context.Context, args []string, stdout io.Writer) int {
	parsed, err := parseImageImportArgs(args)
	response := imageImportResponse{SchemaVersion: cliSchemaVersion, Operation: "image_import_restore", OperationStatus: "failed"}
	if err != nil {
		response.Error = err.Error()
		return encodeImageImportResponse(stdout, response, 2)
	}
	if err := os.MkdirAll(parsed.imageStore, 0o700); err != nil {
		response.Error = fmt.Sprintf("create private image store: %v", err)
		return encodeImageImportResponse(stdout, response, 4)
	}
	stripedRoot, err := imagemanifest.RestoreOutputUsesStripedQCOW2(parsed.restoreOutputDir)
	if err != nil {
		response.Error = err.Error()
		return encodeImageImportResponse(stdout, response, 4)
	}
	baseImageBytes := parsed.maxImageDataBytes
	retainedFreeBytes := parsed.retainedFreeBytes
	if stripedRoot {
		// The root payload already lives in the descriptor-backed shards. This
		// single-filesystem monitor accounts only the small marker/descriptor and
		// local AUX/ECID tuple files; NBD shard writes enforce their own floors.
		baseImageBytes = 128 << 20
	}
	knownZero := storage.Bound{Known: true}
	monitor, estimate, err := storage.NewMonitor(parsed.imageStore, storage.Inputs{
		BaseImageDataBytes:          storage.Bound{Bytes: baseImageBytes, Known: true},
		DownloadExtractionPeakBytes: knownZero,
		BuildToolchainBytes:         knownZero,
		RunRootAuxCopyBytes:         knownZero,
		RunWritableGrowthBytes:      knownZero,
		SourcePageCacheGrowthBytes:  knownZero,
		JobSourceArchiveBytes:       knownZero,
		JobSourceExtractedBytes:     knownZero,
		JobArtifactBytes:            knownZero,
		RetainedFreeSpaceBytes:      storage.Bound{Bytes: retainedFreeBytes, Known: true},
	})
	response.StorageEstimate = &estimate
	if err != nil {
		response.Error = err.Error()
		return encodeImageImportResponse(stdout, response, 4)
	}
	result, err := imagemanifest.ImportRestoreOutput(ctx, imagemanifest.ImportRequest{
		RestoreOutputDir: parsed.restoreOutputDir, ImageStoreDir: parsed.imageStore,
		StorageMonitor: monitor, ConsumeRestoreOutput: parsed.consume, ImageID: parsed.imageID,
		RangeBackedManifestPath: parsed.rangeBackedManifestPath, ReusablePackedManifestPath: parsed.reusablePackedManifest,
		SourceURI: parsed.sourceURI, UsageReviewRef: parsed.usageReviewRef,
		GuestVersion: parsed.guestVersion, GuestBuild: parsed.guestBuild,
	})
	if err != nil {
		response.Error = err.Error()
		return encodeImageImportResponse(stdout, response, 4)
	}
	response.OperationStatus = "succeeded"
	response.Import = &imageImportSummary{
		ImageID: result.Manifest.ImageID, Directory: result.Directory, ManifestPath: result.ManifestPath,
		Status: result.Manifest.Status, GuestVersion: result.Manifest.Guest.Version,
		GuestBuild: result.Manifest.Guest.Build, RootFormat: result.Manifest.Root.Format, LocalPack: result.LocalPack,
	}
	return encodeImageImportResponse(stdout, response, 0)
}

func parseImageImportArgs(args []string) (imageImportArgs, error) {
	var parsed imageImportArgs
	if len(args) < 4 || args[0] != "image" || args[1] != "import-restore" {
		return parsed, errors.New("usage: macemu image import-restore --restore-output DIR --image-store DIR --image-id ID --guest-version VERSION --max-image-data-bytes N --retained-free-bytes N [--guest-build BUILD] [--source-uri URI] [--usage-review-ref REF] [--range-backed-manifest MAP [--reuse-local-pack-manifest ABS_PATH]] [--consume] --json")
	}
	values := map[string]*string{
		"--restore-output": &parsed.restoreOutputDir,
		"--image-store":    &parsed.imageStore,
		"--image-id":       &parsed.imageID,
		"--guest-version":  &parsed.guestVersion,
	}
	uintValues := map[string]*uint64{
		"--max-image-data-bytes": &parsed.maxImageDataBytes,
		"--retained-free-bytes":  &parsed.retainedFreeBytes,
	}
	seen := make(map[string]struct{}, len(values)+len(uintValues)+4)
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
		if flag == "--consume" {
			if _, duplicate := seen[flag]; duplicate {
				return parsed, errors.New("--consume may be provided only once")
			}
			seen[flag] = struct{}{}
			parsed.consume = true
			continue
		}
		var target *string
		switch flag {
		case "--source-uri":
			target = new(string)
			parsed.sourceURI = target
		case "--usage-review-ref":
			target = new(string)
			parsed.usageReviewRef = target
		case "--guest-build":
			target = new(string)
			parsed.guestBuild = target
		case "--range-backed-manifest":
			target = &parsed.rangeBackedManifestPath
		case "--reuse-local-pack-manifest":
			target = &parsed.reusablePackedManifest
		default:
			target = values[flag]
		}
		if target != nil {
			if _, duplicate := seen[flag]; duplicate || i+1 >= len(args) || args[i+1] == "" {
				return parsed, fmt.Errorf("%s must be provided exactly once with a value", flag)
			}
			seen[flag] = struct{}{}
			*target = args[i+1]
			i++
			continue
		}
		uintTarget, ok := uintValues[flag]
		if !ok {
			return parsed, fmt.Errorf("unsupported argument %q", flag)
		}
		if _, duplicate := seen[flag]; duplicate || i+1 >= len(args) {
			return parsed, fmt.Errorf("%s must be provided exactly once with an integer value", flag)
		}
		value, err := strconv.ParseUint(args[i+1], 10, 64)
		if err != nil || value == 0 {
			return parsed, fmt.Errorf("%s must be a positive uint64 byte count", flag)
		}
		seen[flag] = struct{}{}
		*uintTarget = value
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
	for flag, value := range uintValues {
		if *value == 0 {
			return parsed, fmt.Errorf("%s is required and must be positive", flag)
		}
	}
	for flag, path := range map[string]string{
		"--restore-output": parsed.restoreOutputDir,
		"--image-store":    parsed.imageStore,
	} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return parsed, fmt.Errorf("%s must be an absolute clean path", flag)
		}
	}
	if parsed.guestBuild != nil && strings.TrimSpace(*parsed.guestBuild) == "" ||
		parsed.sourceURI != nil && strings.TrimSpace(*parsed.sourceURI) == "" ||
		parsed.usageReviewRef != nil && strings.TrimSpace(*parsed.usageReviewRef) == "" {
		return parsed, errors.New("optional metadata values must not be empty")
	}
	if parsed.rangeBackedManifestPath != "" {
		if !parsed.consume {
			return parsed, errors.New("--range-backed-manifest requires --consume")
		}
		if filepath.IsAbs(parsed.rangeBackedManifestPath) || filepath.Clean(parsed.rangeBackedManifestPath) != parsed.rangeBackedManifestPath ||
			filepath.Base(parsed.rangeBackedManifestPath) != parsed.rangeBackedManifestPath || strings.ContainsAny(parsed.rangeBackedManifestPath, "\\/\r\n") {
			return parsed, errors.New("--range-backed-manifest must be a clean filename in the restore output directory")
		}
	}
	if parsed.reusablePackedManifest != "" {
		if parsed.rangeBackedManifestPath == "" {
			return parsed, errors.New("--reuse-local-pack-manifest requires --range-backed-manifest")
		}
		if !filepath.IsAbs(parsed.reusablePackedManifest) || filepath.Clean(parsed.reusablePackedManifest) != parsed.reusablePackedManifest ||
			strings.ContainsAny(parsed.reusablePackedManifest, "\r\n") {
			return parsed, errors.New("--reuse-local-pack-manifest must be an absolute clean path")
		}
	}
	return parsed, nil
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

func encodeImageImportResponse(stdout io.Writer, response imageImportResponse, exitCode int) int {
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		return 4
	}
	return exitCode
}

func encodeImageRestoreResponse(stdout io.Writer, response imageRestoreResponse, exitCode int) int {
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		return 4
	}
	return exitCode
}
