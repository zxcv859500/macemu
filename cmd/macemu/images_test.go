package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash/adler32"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/stripenbd"
)

func TestParseImageAccessMapArgsSupportsMultipleProfiles(t *testing.T) {
	parsed, err := parseImageAccessMapArgs([]string{
		"image", "pack-access-map", "--image-store", "/private/images", "--image-id", "image-1",
		"--profile", "/private/profiles/boot.json", "--profile", "/private/profiles/native.json",
		"--unmapped-ranges", "/private/runs/boot/range-map-unmapped.jsonl",
		"--unmapped-read-ahead-bytes", "1048576",
		"--output-dir", "/private/map", "--run-dir", "/private/run", "--qemu-img", "/tools/qemu-img", "--json",
	})
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ProfilePath != "/private/profiles/boot.json" || len(parsed.ProfilePaths) != 1 || parsed.ProfilePaths[0] != "/private/profiles/native.json" {
		t.Fatalf("parsed profiles=%q %+v", parsed.ProfilePath, parsed.ProfilePaths)
	}
	if len(parsed.UnmappedRangeLogPaths) != 1 || parsed.UnmappedRangeLogPaths[0] != "/private/runs/boot/range-map-unmapped.jsonl" {
		t.Fatalf("parsed unmapped range logs=%q", parsed.UnmappedRangeLogPaths)
	}
	if parsed.UnmappedRangeReadAheadBytes != 1<<20 {
		t.Fatalf("parsed unmapped read-ahead=%d, want 1 MiB", parsed.UnmappedRangeReadAheadBytes)
	}
}

func TestParseImageGCArgs(t *testing.T) {
	parsed, err := parseImageGCArgs([]string{
		"image", "gc", "--private-root", "/private/macemu", "--image-id", "candidate-001",
		"--reference-root", "/workspace/macemu", "--delete", "--json",
	})
	if err != nil {
		t.Fatal(err)
	}
	if parsed.privateRoot != "/private/macemu" || parsed.imageID != "candidate-001" || !parsed.delete ||
		len(parsed.referenceRoots) != 1 || parsed.referenceRoots[0] != "/workspace/macemu" {
		t.Fatalf("parsed=%+v", parsed)
	}
	if _, err := parseImageGCArgs([]string{"image", "gc", "--image-id", "candidate-001", "--delete", "--dry-run", "--json"}); err == nil {
		t.Fatal("combined delete and dry-run were accepted")
	}
	if _, err := parseImageGCArgs([]string{"image", "gc", "--image-id", "candidate-001", "--private-root", "relative", "--json"}); err == nil {
		t.Fatal("relative private root was accepted")
	}
	if _, err := parseImageGCArgs([]string{"image", "gc", "--image-id", "candidate-001"}); err == nil {
		t.Fatal("missing JSON mode was accepted")
	}
}

func TestParseImageAccessMapArgsSupportsIncrementalOutput(t *testing.T) {
	parsed, err := parseImageAccessMapArgs([]string{
		"image", "pack-access-map", "--image-store", "/private/images", "--image-id", "image-1",
		"--profile", "/private/profiles/boot.json", "--base-map", "/private/map/base.json",
		"--output-map-name", "extended.json", "--output-blob-name", "delta.data",
		"--output-dir", "/private/map", "--run-dir", "/private/run", "--qemu-img", "/tools/qemu-img", "--json",
	})
	if err != nil {
		t.Fatal(err)
	}
	if parsed.BaseManifestPath != "/private/map/base.json" || parsed.OutputManifestName != "extended.json" || parsed.OutputBlobName != "delta.data" {
		t.Fatalf("incremental map arguments=%+v", parsed)
	}
	if _, err := parseImageAccessMapArgs([]string{
		"image", "pack-access-map", "--image-store", "/private/images", "--image-id", "image-1",
		"--profile", "/private/profiles/boot.json", "--base-map", "/private/map/base.json",
		"--output-dir", "/private/map", "--run-dir", "/private/run", "--qemu-img", "/tools/qemu-img", "--json",
	}); err == nil || !strings.Contains(err.Error(), "requires --output-map-name") {
		t.Fatalf("incremental map without distinct output names was accepted: %v", err)
	}
}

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

func TestParseImageImportArgs(t *testing.T) {
	args := imageImportTestArgs("/private/restore", "/private/images")
	args = append(args[:len(args)-1], "--guest-build", "23G93", "--source-uri", "file:///restore/14.6.1",
		"--usage-review-ref", "review-2026-12", "--range-backed-manifest", "range-map.json",
		"--reuse-local-pack-manifest", "/private/images/existing/range-map.json", "--consume", "--json")
	parsed, err := parseImageImportArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.imageID != "restore-candidate" || parsed.guestVersion != "14.6.1" || parsed.guestBuild == nil || *parsed.guestBuild != "23G93" ||
		parsed.sourceURI == nil || *parsed.sourceURI != "file:///restore/14.6.1" || parsed.usageReviewRef == nil || *parsed.usageReviewRef != "review-2026-12" || !parsed.consume ||
		parsed.rangeBackedManifestPath != "range-map.json" ||
		parsed.reusablePackedManifest != "/private/images/existing/range-map.json" ||
		parsed.maxImageDataBytes != 134217728 || parsed.retainedFreeBytes != 16777216 {
		t.Fatalf("parsed args=%+v", parsed)
	}
}

func TestParseImageImportArgsRejectsMalformedInput(t *testing.T) {
	valid := imageImportTestArgs("/private/restore", "/private/images")
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "missing JSON", args: valid[:len(valid)-1], want: "--json is required"},
		{name: "unknown option", args: append(append([]string(nil), valid...), "--force"), want: "unsupported argument"},
		{name: "duplicate image ID", args: append(append([]string(nil), valid...), "--image-id", "other"), want: "provided exactly once"},
		{name: "relative image store", args: replaceArg(valid, "--image-store", "relative"), want: "absolute clean path"},
		{name: "zero max bytes", args: replaceArg(valid, "--max-image-data-bytes", "0"), want: "positive uint64"},
		{name: "missing retained margin", args: withoutArg(valid, "--retained-free-bytes"), want: "--retained-free-bytes is required"},
		{name: "blank review reference", args: append(append([]string(nil), valid[:len(valid)-1]...), "--usage-review-ref", " ", "--json"), want: "optional metadata values"},
		{name: "duplicate consume", args: append(append([]string(nil), valid[:len(valid)-1]...), "--consume", "--consume", "--json"), want: "only once"},
		{name: "range map requires consume", args: append(append([]string(nil), valid[:len(valid)-1]...), "--range-backed-manifest", "range-map.json", "--json"), want: "requires --consume"},
		{name: "reusable pack requires range map", args: append(append([]string(nil), valid[:len(valid)-1]...), "--reuse-local-pack-manifest", "/private/packed/range-map.json", "--consume", "--json"), want: "requires --range-backed-manifest"},
		{name: "relative reusable pack map", args: append(append([]string(nil), valid[:len(valid)-1]...), "--range-backed-manifest", "range-map.json", "--reuse-local-pack-manifest", "packed/range-map.json", "--consume", "--json"), want: "absolute clean path"},
		{name: "nested range map", args: append(append([]string(nil), valid[:len(valid)-1]...), "--range-backed-manifest", "nested/range-map.json", "--consume", "--json"), want: "clean filename"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseImageImportArgs(test.args); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("parse error=%v, want substring %q", err, test.want)
			}
		})
	}
}

func TestParseImageRestoreArgs(t *testing.T) {
	args := imageRestoreTestArgs()
	args = append(args[:len(args)-1], "--guest-build", "23G93", "--usage-review-ref", "review-2026-12",
		"--ecid", "1234", "--timeout-seconds", "7200", "--json")
	parsed, err := parseImageRestoreArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	request := parsed.request
	if request.RestoreProgram != "/tools/reims-restore" || request.IPSWURL != "https://updates.example.invalid/restore.ipsw" ||
		request.IPSWLength != 14790601661 || request.IPSWETag != `"strong-etag"` || request.DiskGiB != 32 ||
		request.RetainedFreeBytes != 1<<30 || request.ImageFreeFloor != 1<<30 || request.RestoreOutputFreeFloor != 256<<20 || request.Timeout != 2*time.Hour ||
		request.GuestBuild == nil || *request.GuestBuild != "23G93" || request.UsageReviewRef == nil || *request.UsageReviewRef != "review-2026-12" ||
		request.ECID == nil || *request.ECID != 0x1234 || len(request.ShardRoots) != 2 {
		t.Fatalf("parsed image restore request=%+v", request)
	}
}

func TestParseImageRestoreArgsAcceptsPerRootFloors(t *testing.T) {
	args := imageRestoreTestArgs()
	args = append(args[:len(args)-1], "--shard-min-free-bytes", "/tmp/macemu-root-a", "671088640",
		"--shard-min-free-bytes", "/dev/shm/macemu-root-b", "671088640", "--json")
	parsed, err := parseImageRestoreArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.request.ShardReserves) != 2 || parsed.request.ShardReserves[0] != (stripenbd.ShardReserve{Path: "/tmp/macemu-root-a", Bytes: 671088640}) ||
		parsed.request.ShardReserves[1] != (stripenbd.ShardReserve{Path: "/dev/shm/macemu-root-b", Bytes: 671088640}) {
		t.Fatalf("parsed per-root reserves=%+v", parsed.request.ShardReserves)
	}
}

func TestParseImageRestoreArgsAcceptsResumeDescriptor(t *testing.T) {
	args := imageRestoreTestArgs()
	args = withoutNthArg(withoutNthArg(args, "--shard-root", 1), "--shard-root", 0)
	args = append(args[:len(args)-1], "--resume-descriptor", "/private/previous/disk.stripes.json", "--resume-replan-reserves", "--json")
	parsed, err := parseImageRestoreArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.request.ResumeDescriptorPath != "/private/previous/disk.stripes.json" || len(parsed.request.ShardRoots) != 0 || !parsed.request.ReplanResumeReserves {
		t.Fatalf("parsed resume request=%+v", parsed.request)
	}
}

func TestParseImageRestoreArgsAcceptsRangeBackedModeWithoutLocalShards(t *testing.T) {
	args := imageRestoreTestArgs()
	args = withoutNthArg(withoutNthArg(args, "--shard-root", 1), "--shard-root", 0)
	args = withoutArg(args, "--disk-gib")
	args = append(args[:len(args)-1], "--range-backed", "--json")
	parsed, err := parseImageRestoreArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.request.RangeBacked || len(parsed.request.ShardRoots) != 0 || parsed.request.DiskGiB != 0 {
		t.Fatalf("parsed range-backed request=%+v", parsed.request)
	}
}

func TestParseImageRestoreArgsAcceptsReusableDeflateIndexManifest(t *testing.T) {
	args := imageRestoreTestArgs()
	args = withoutNthArg(withoutNthArg(args, "--shard-root", 1), "--shard-root", 0)
	args = withoutArg(args, "--disk-gib")
	args = append(args[:len(args)-1], "--range-backed", "--reuse-deflate-index-manifest", "/private/images/base/range-map.json", "--json")
	parsed, err := parseImageRestoreArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.request.RangeBacked || parsed.request.ReusableDeflateIndexManifestPath != "/private/images/base/range-map.json" {
		t.Fatalf("parsed reusable index request=%+v", parsed.request)
	}
	withoutRangeBacked := imageRestoreTestArgs()
	withoutRangeBacked = append(withoutRangeBacked[:len(withoutRangeBacked)-1], "--reuse-deflate-index-manifest", "/private/images/base/range-map.json", "--json")
	if _, err := parseImageRestoreArgs(withoutRangeBacked); err == nil || !strings.Contains(err.Error(), "requires --range-backed") {
		t.Fatalf("reusable index manifest without range-backed mode: %v", err)
	}
}

func TestParseImageRestoreArgsAcceptsReusableLocalPackManifest(t *testing.T) {
	args := imageRestoreTestArgs()
	args = withoutNthArg(withoutNthArg(args, "--shard-root", 1), "--shard-root", 0)
	args = withoutArg(args, "--disk-gib")
	args = append(args[:len(args)-1], "--range-backed", "--reuse-local-pack-manifest", "/private/images/base/range-map.json", "--json")
	parsed, err := parseImageRestoreArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.request.RangeBacked || parsed.request.ReusablePackedManifestPath != "/private/images/base/range-map.json" {
		t.Fatalf("parsed reusable local pack request=%+v", parsed.request)
	}
	withoutRangeBacked := imageRestoreTestArgs()
	withoutRangeBacked = append(withoutRangeBacked[:len(withoutRangeBacked)-1], "--reuse-local-pack-manifest", "/private/images/base/range-map.json", "--json")
	if _, err := parseImageRestoreArgs(withoutRangeBacked); err == nil || !strings.Contains(err.Error(), "requires --range-backed") {
		t.Fatalf("reusable local pack manifest without range-backed mode: %v", err)
	}
}

func TestParseImageRestoreArgsRejectsMalformedInput(t *testing.T) {
	valid := imageRestoreTestArgs()
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "missing JSON", args: valid[:len(valid)-1], want: "--json is required"},
		{name: "unknown option", args: append(append([]string(nil), valid...), "--force"), want: "unsupported argument"},
		{name: "duplicate image ID", args: append(append([]string(nil), valid...), "--image-id", "other"), want: "provided exactly once"},
		{name: "missing strong ETag", args: withoutArg(valid, "--ipsw-etag"), want: "--ipsw-etag is required"},
		{name: "zero disk size", args: replaceArg(valid, "--disk-gib", "0"), want: "positive unsigned integer"},
		{name: "timeout too short", args: append(append([]string(nil), valid[:len(valid)-1]...), "--timeout-seconds", "0", "--json"), want: "between 60"},
		{name: "no shard", args: withoutNthArg(withoutNthArg(valid, "--shard-root", 1), "--shard-root", 0), want: "at least one"},
		{name: "incomplete explicit floors", args: append(append([]string(nil), valid[:len(valid)-1]...), "--shard-min-free-bytes", "/tmp/macemu-root-a", "671088640", "--json"), want: "must specify every"},
		{name: "zero explicit floor", args: append(append([]string(nil), valid[:len(valid)-1]...), "--shard-min-free-bytes", "/tmp/macemu-root-a", "0", "--json"), want: "positive byte count"},
		{name: "resume plus shard", args: append(append([]string(nil), valid[:len(valid)-1]...), "--resume-descriptor", "/private/previous/disk.stripes.json", "--json"), want: "cannot be combined"},
		{name: "replan without resume", args: append(append([]string(nil), valid[:len(valid)-1]...), "--resume-replan-reserves", "--json"), want: "requires --resume-descriptor"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseImageRestoreArgs(test.args); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("parse error=%v, want substring %q", err, test.want)
			}
		})
	}
}

func TestRunImageRestoreCLIEmitsOneVersionedJSONError(t *testing.T) {
	var output bytes.Buffer
	status := runImageCLI(t.Context(), []string{"image", "restore", "--json"}, &output)
	if status != 2 {
		t.Fatalf("exit status=%d, want 2", status)
	}
	line := strings.TrimSpace(output.String())
	if strings.Contains(line, "\n") || !strings.Contains(line, `"operation":"image_restore"`) || !strings.Contains(line, `"operation_status":"failed"`) {
		t.Fatalf("response=%q, want one versioned JSON error object", line)
	}
}

func imageRestoreTestArgs() []string {
	return []string{
		"image", "restore", "--restore-program", "/tools/reims-restore", "--ipsw-url", "https://updates.example.invalid/restore.ipsw",
		"--ipsw-length", "14790601661", "--ipsw-etag", `"strong-etag"`, "--restore-output", "/private/restore",
		"--image-store", "/private/images", "--image-id", "restore-candidate", "--guest-version", "14.6.1",
		"--disk-gib", "32", "--retained-free-bytes", "1073741824", "--image-retained-free-bytes", "1073741824",
		"--restore-output-retained-free-bytes", "268435456",
		"--shard-root", "/tmp/macemu-root-a", "--shard-root", "/dev/shm/macemu-root-b", "--json",
	}
}

func TestRunImageImportCLICreatesUnverifiedTuple(t *testing.T) {
	base := t.TempDir()
	restoreDir := filepath.Join(base, "restore")
	storeDir := filepath.Join(base, "images")
	if err := os.Mkdir(restoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenFile(filepath.Join(restoreDir, "disk.img"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.Truncate(2 << 20); err != nil {
		t.Fatal(err)
	}
	if _, err := root.WriteAt([]byte("synthetic root"), 0); err != nil {
		t.Fatal(err)
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "aux.img"), imageImportAuxFixture(), 0o600); err != nil {
		t.Fatal(err)
	}
	identifier, err := hex.DecodeString("62706c6973743030d10102544543494413123456789abcdef0080b100000000000000101000000000000000300000000000000000000000000000019")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "machine-identifier.bin"), identifier, 0o600); err != nil {
		t.Fatal(err)
	}
	args := imageImportTestArgs(restoreDir, storeDir)
	args = replaceArg(args, "--max-image-data-bytes", "41943040")
	args = append(args[:len(args)-1], "--guest-build", "23G93", "--source-uri", "file:///restore/14.6.1", "--usage-review-ref", "review-2026-12", "--consume", "--json")
	var output bytes.Buffer
	if status := runImageCLI(t.Context(), args, &output); status != 0 {
		t.Fatalf("status=%d response=%s", status, output.String())
	}
	var response imageImportResponse
	if err := json.Unmarshal(output.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Operation != "image_import_restore" || response.OperationStatus != "succeeded" || response.Import == nil || response.StorageEstimate == nil || response.Import.Status != "unverified" || response.Import.RootFormat != "raw" ||
		response.Import.GuestVersion != "14.6.1" || response.Import.GuestBuild == nil || *response.Import.GuestBuild != "23G93" {
		t.Fatalf("response=%+v", response)
	}
	manifestBytes, err := os.ReadFile(response.Import.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifest imagemanifest.Manifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Status != "unverified" || manifest.Source.Digest != nil || manifest.Source.URI == nil || *manifest.Source.URI != "file:///restore/14.6.1" ||
		manifest.Source.UsageReviewRef == nil || *manifest.Source.UsageReviewRef != "review-2026-12" || manifest.Machine.ECIDDecimal == nil || *manifest.Machine.ECIDDecimal != "1311768467463790320" {
		t.Fatalf("manifest overstates or loses import metadata: %+v", manifest)
	}
	for _, name := range []string{"disk.img", "aux.img"} {
		if _, err := os.Stat(filepath.Join(restoreDir, name)); !os.IsNotExist(err) {
			t.Errorf("consumed restore output %s still exists: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(restoreDir, "machine-identifier.bin")); err != nil {
		t.Errorf("machine identifier should remain in the restore output: %v", err)
	}
}

func TestRunImageImportCLIReturnsStoragePreflightFailureAsJSON(t *testing.T) {
	args := imageImportTestArgs("/missing/restore", filepath.Join(t.TempDir(), "images"))
	args = replaceArg(args, "--max-image-data-bytes", "18446744073709551614")
	args = replaceArg(args, "--retained-free-bytes", "1")
	var output bytes.Buffer
	if status := runImageCLI(t.Context(), args, &output); status != 4 {
		t.Fatalf("status=%d response=%s, want operation error", status, output.String())
	}
	var response imageImportResponse
	if err := json.Unmarshal(output.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Operation != "image_import_restore" || response.OperationStatus != "failed" || !strings.Contains(response.Error, "INSUFFICIENT_SPACE") || response.StorageEstimate == nil || response.StorageEstimate.MissingFreeBytes == 0 {
		t.Fatalf("response=%+v", response)
	}
}

func imageImportTestArgs(restoreDir, storeDir string) []string {
	return []string{
		"image", "import-restore", "--restore-output", restoreDir, "--image-store", storeDir,
		"--image-id", "restore-candidate", "--guest-version", "14.6.1", "--max-image-data-bytes", "134217728",
		"--retained-free-bytes", "16777216", "--json",
	}
}

func imageImportAuxFixture() []byte {
	const (
		payloadSize = 32 << 20
		nvramOffset = 0x00a00000
		eanOffset   = 0x01a00000
		eanBytes    = 0x00600000
		eanPage     = 0x1000
		eanCRCAt    = 0x0ffc
	)
	base := make([]byte, payloadSize)
	writeBank := func(bank []byte, generation uint32) {
		writeImageImportCHRPHeader(bank[:16], 0x5a, 0x20, "nvram")
		writeImageImportCHRPPartition(bank[0x20:0x60000], 0x71, "common", "restore-perform-shutdown=SHUTDOWN", "restore-outcome=initial_engine_success")
		writeImageImportCHRPPartition(bank[0x60000:], 0x70, "system", "auto-boot=true", "boop-storage-nonces=12345678901234567890123456789012", "boop-storage-misc=111", "boot-volume=type:container:group", "boot-args=", "bootdelay=0")
		binary.LittleEndian.PutUint32(bank[0x14:0x18], generation)
		binary.LittleEndian.PutUint32(bank[0x10:0x14], adler32.Checksum(bank[0x14:]))
	}
	writeBank(base[nvramOffset:nvramOffset+(512<<10)], 2)
	writeBank(base[nvramOffset+(512<<10):nvramOffset+(1<<20)], 1)
	ean := base[eanOffset : eanOffset+eanBytes]
	manifest := []byte("synthetic-localpolicy-manifest")
	slotBytes := eanPage
	copy(ean[eanPage:eanPage+len(manifest)], manifest)
	binary.LittleEndian.PutUint32(ean[0:4], 1)
	binary.LittleEndian.PutUint32(ean[4:8], 0xeaea_eaea)
	binary.LittleEndian.PutUint32(ean[8:12], 1)
	binary.LittleEndian.PutUint32(ean[0x0c:0x10], eanBytes)
	binary.LittleEndian.PutUint32(ean[0x10:0x14], uint32(eanPage+slotBytes))
	copy(ean[0x1ec:0x1f0], "ktpa")
	binary.LittleEndian.PutUint32(ean[0x1f0:0x1f4], eanPage)
	binary.LittleEndian.PutUint32(ean[0x1f4:0x1f8], uint32(slotBytes))
	binary.LittleEndian.PutUint32(ean[0x1f8:0x1fc], 1)
	binary.LittleEndian.PutUint32(ean[0x1fc:0x200], crc32.ChecksumIEEE(ean[eanPage:eanPage+slotBytes]))
	binary.LittleEndian.PutUint32(ean[eanCRCAt:eanCRCAt+4], crc32.ChecksumIEEE(ean[:eanCRCAt]))
	return base
}

func writeImageImportCHRPPartition(partition []byte, signature byte, name string, entries ...string) {
	writeImageImportCHRPHeader(partition[:16], signature, len(partition), name)
	position := 16
	for _, entry := range entries {
		copy(partition[position:], entry)
		position += len(entry)
		partition[position] = 0
		position++
	}
}

func writeImageImportCHRPHeader(header []byte, signature byte, length int, name string) {
	clear(header)
	header[0] = signature
	binary.LittleEndian.PutUint16(header[2:4], uint16(length/16))
	copy(header[4:16], name)
	sum := uint32(header[0])
	for _, value := range header[2:16] {
		sum += uint32(value)
		sum = (sum & 0xff) + (sum >> 8)
	}
	header[1] = byte(sum)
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

func withoutNthArg(args []string, flag string, occurrence int) []string {
	result := make([]string, 0, len(args)-2)
	seen := 0
	for i := 0; i < len(args); i++ {
		if args[i] == flag {
			if seen == occurrence {
				seen++
				i++
				continue
			}
			seen++
		}
		result = append(result, args[i])
	}
	return result
}
