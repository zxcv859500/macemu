// Package restoreorchestrator owns a descriptor-backed restore from range-pinned
// IPSW input through publication of an unverified private image tuple.
package restoreorchestrator

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/storage"
	"github.com/zxcv859500/macemu/internal/stripenbd"
)

const (
	defaultTimeout   = 12 * time.Hour
	maxRestoreGiB    = uint64(256)
	qcow2StripeBytes = uint64(64 << 10)
	localTupleBudget = uint64(128 << 20)
)

// Request is the Cloud-side restore configuration. IPSW input must be an HTTPS
// URL pinned by both byte length and a strong ETag; the full archive is never saved.
type Request struct {
	RestoreProgram string
	IPSWURL        string
	IPSWLength     uint64
	IPSWETag       string
	// RangeBacked uses a sparse raw root plus a verified source-range map instead
	// of materializing a full QCOW2 restore disk in striped local storage.
	RangeBacked bool
	// ReusableDeflateIndexManifestPath names a private range map whose source
	// pins and Deflate indexes may be reused by a range-backed restore.
	ReusableDeflateIndexManifestPath string
	// ReusablePackedManifestPath names a private packed range map whose local
	// extent payload may be reused when every restored local extent matches.
	ReusablePackedManifestPath string
	RestoreOutputDir           string
	ImageStoreDir              string
	ImageID                    string
	GuestVersion               string
	GuestBuild                 *string
	ShardRoots                 []string
	// ShardReserves configures a distinct minimum-free-space floor per fresh
	// shard root. It is intended for mixed-capacity filesystems such as /run.
	ShardReserves []stripenbd.ShardReserve
	// ResumeDescriptorPath reopens the backing shards from a prior failed restore.
	// The restore starts over from the pinned IPSW and reinitializes the QCOW2 root.
	ResumeDescriptorPath string
	// ReplanResumeReserves explicitly recalculates per-filesystem floors while
	// keeping the descriptor's logical-to-shard mapping unchanged.
	ReplanResumeReserves bool
	DiskGiB              uint64
	RetainedFreeBytes    uint64
	ImageFreeFloor       uint64
	// RestoreOutputFreeFloor is enforced by the pinned Rust output monitor. It
	// should match the capacity plan for the filesystem containing RestoreOutputDir.
	RestoreOutputFreeFloor uint64
	ECID                   *uint64
	UsageReviewRef         *string
	Timeout                time.Duration
}

// Result records the created logical root and tuple. The tuple intentionally
// remains unverified until Cloud guest execution qualifies it.
type Result struct {
	Image            imagemanifest.ImportResult
	DiskBytes        uint64
	StoragePlan      stripenbd.CapacityPlan
	RestoreStdoutLog string
	RestoreStderrLog string
}

type processRunner func(context.Context, string, []string, uint64, *os.File, *os.File) error
type importer func(context.Context, imagemanifest.ImportRequest) (imagemanifest.ImportResult, error)
type monitorFactory func(string, uint64) (*storage.Monitor, error)

// Run executes the pinned Linux restore program with a live striped NBD server,
// closes the store after the restore exits, then imports its marker and local outputs.
func Run(ctx context.Context, request Request) (Result, error) {
	return run(ctx, request, runRestoreProcess, imagemanifest.ImportRestoreOutput, newImportMonitor)
}

func run(ctx context.Context, request Request, execute processRunner, importOutput importer, makeMonitor monitorFactory) (result Result, retErr error) {
	if ctx == nil || execute == nil || importOutput == nil || makeMonitor == nil {
		return Result{}, errors.New("restore orchestrator: context and dependencies are required")
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if err := validateRequest(request); err != nil {
		return Result{}, err
	}
	var err error
	var resumeDescriptor *stripenbd.Descriptor
	var unlockResume func()
	if request.ResumeDescriptorPath != "" {
		unlockResume, err = lockResumeDescriptor(request.ResumeDescriptorPath)
		if err != nil {
			return Result{}, fmt.Errorf("restore orchestrator: lock resume descriptor: %w", err)
		}
		defer unlockResume()
		descriptor, err := stripenbd.ReadDescriptor(request.ResumeDescriptorPath)
		if err != nil {
			return Result{}, fmt.Errorf("restore orchestrator: read resume descriptor: %w", err)
		}
		if descriptor.SizeBytes != request.DiskGiB<<30 {
			return Result{}, errors.New("restore orchestrator: resume descriptor size does not match the requested disk size")
		}
		resumeDescriptor = &descriptor
	}
	if request.Timeout == 0 {
		request.Timeout = defaultTimeout
	}
	if request.Timeout < time.Minute || request.Timeout > 48*time.Hour {
		return Result{}, errors.New("restore orchestrator: timeout must be between 60 seconds and 48 hours")
	}
	workCtx, cancel := context.WithTimeout(ctx, request.Timeout)
	defer cancel()

	outputDir, err := createPrivateOutputDir(request.RestoreOutputDir)
	if err != nil {
		return Result{}, fmt.Errorf("restore orchestrator: prepare restore output: %w", err)
	}
	if err := os.MkdirAll(request.ImageStoreDir, 0o700); err != nil {
		return Result{}, fmt.Errorf("restore orchestrator: create image store: %w", err)
	}
	if err := requirePrivateDirectory(request.ImageStoreDir); err != nil {
		return Result{}, fmt.Errorf("restore orchestrator: image store: %w", err)
	}
	if pathsOverlap(outputDir, request.ImageStoreDir) {
		return Result{}, errors.New("restore orchestrator: restore output and image store must not overlap")
	}
	if request.RangeBacked {
		return runRangeBackedRestore(workCtx, request, outputDir, execute, importOutput, makeMonitor)
	}
	shardRoots := request.ShardRoots
	if resumeDescriptor != nil {
		shardRoots = make([]string, len(resumeDescriptor.Shards))
		for i, shard := range resumeDescriptor.Shards {
			shardRoots[i] = filepath.Dir(shard.Path)
		}
	}
	for _, root := range shardRoots {
		if pathsOverlap(outputDir, root) || pathsOverlap(request.ImageStoreDir, root) {
			return Result{}, errors.New("restore orchestrator: shard roots must not overlap restore output or image store")
		}
	}

	diskBytes := request.DiskGiB << 30
	var plan stripenbd.CapacityPlan
	var store *stripenbd.Store
	if resumeDescriptor == nil {
		if len(request.ShardReserves) != 0 {
			plan, err = stripenbd.PlanSparseCapacityWithShardReserves(
				request.ShardRoots, qcow2StripeBytes, diskBytes, request.RetainedFreeBytes, request.ShardReserves,
				stripenbd.FilesystemReserve{Path: request.ImageStoreDir, Bytes: request.ImageFreeFloor},
			)
		} else {
			plan, err = stripenbd.PlanSparseCapacity(
				request.ShardRoots, qcow2StripeBytes, diskBytes, request.RetainedFreeBytes,
				stripenbd.FilesystemReserve{Path: request.ImageStoreDir, Bytes: request.ImageFreeFloor},
			)
		}
		if err != nil {
			return Result{}, fmt.Errorf("restore orchestrator: plan sparse root storage: %w", err)
		}
		store, err = stripenbd.CreateShards(plan.Shards, qcow2StripeBytes)
	} else {
		if request.ReplanResumeReserves {
			plan, err = stripenbd.ReplanSparseDescriptor(
				*resumeDescriptor, request.RetainedFreeBytes,
				stripenbd.FilesystemReserve{Path: request.ImageStoreDir, Bytes: request.ImageFreeFloor},
			)
			if err == nil {
				store, err = stripenbd.OpenShards(plan.Shards, resumeDescriptor.StripeSizeBytes)
			}
		} else {
			plan, err = capacityPlanFromDescriptor(*resumeDescriptor)
			if err == nil && plan.RetainedBytes < request.RetainedFreeBytes {
				err = errors.New("restore orchestrator: resume descriptor retains less space than requested")
			}
			if err == nil {
				store, err = stripenbd.OpenDescriptor(request.ResumeDescriptorPath)
			}
		}
	}
	if err != nil {
		return Result{}, fmt.Errorf("restore orchestrator: open root storage: %w", err)
	}
	var server *stripenbd.Server
	socketDir := ""
	closeNBD := func() error {
		var closeErr error
		if server != nil {
			closeErr = errors.Join(closeErr, server.Close())
			server = nil
		}
		if store != nil {
			closeErr = errors.Join(closeErr, store.Sync(), store.Close())
			store = nil
		}
		if socketDir != "" {
			if err := os.Remove(socketDir); !errors.Is(err, os.ErrNotExist) {
				closeErr = errors.Join(closeErr, err)
			}
			socketDir = ""
		}
		return closeErr
	}
	defer func() { retErr = errors.Join(retErr, closeNBD()) }()

	descriptorPath := filepath.Join(outputDir, "disk.stripes.json")
	if err := stripenbd.WriteDescriptor(descriptorPath, store.Descriptor()); err != nil {
		return Result{}, fmt.Errorf("restore orchestrator: write striped root descriptor: %w", err)
	}
	socketDir, err = stripenbd.CreatePrivateSocketDir()
	if err != nil {
		return Result{}, fmt.Errorf("restore orchestrator: create NBD socket directory: %w", err)
	}
	socketPath := filepath.Join(socketDir, "b.sock")
	server, err = stripenbd.Start(socketPath, store)
	if err != nil {
		return Result{}, fmt.Errorf("restore orchestrator: start striped NBD: %w", err)
	}

	stdoutPath := filepath.Join(outputDir, "restore.stdout.log")
	stderrPath := filepath.Join(outputDir, "restore.stderr.log")
	stdout, err := os.OpenFile(stdoutPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return Result{}, fmt.Errorf("restore orchestrator: create stdout log: %w", err)
	}
	stderr, err := os.OpenFile(stderrPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = stdout.Close()
		return Result{}, fmt.Errorf("restore orchestrator: create stderr log: %w", err)
	}
	args := restoreArgs(request, outputDir, socketPath)
	runErr := execute(workCtx, request.RestoreProgram, args, request.RestoreOutputFreeFloor, stdout, stderr)
	logErr := errors.Join(stdout.Sync(), stdout.Close(), stderr.Sync(), stderr.Close())
	if contextErr := workCtx.Err(); contextErr != nil {
		return Result{}, errors.Join(contextErr, runErr, logErr)
	}
	if runErr != nil {
		return Result{}, errors.Join(fmt.Errorf("restore orchestrator: restore command failed: %w", runErr), logErr)
	}
	if logErr != nil {
		return Result{}, fmt.Errorf("restore orchestrator: sync restore logs: %w", logErr)
	}
	if err := closeNBD(); err != nil {
		return Result{}, fmt.Errorf("restore orchestrator: close striped NBD after restore: %w", err)
	}

	monitor, err := makeMonitor(request.ImageStoreDir, request.ImageFreeFloor)
	if err != nil {
		return Result{}, fmt.Errorf("restore orchestrator: image tuple storage preflight: %w", err)
	}
	sourceURI := request.IPSWURL
	imported, err := importOutput(workCtx, imagemanifest.ImportRequest{
		RestoreOutputDir: outputDir, ImageStoreDir: request.ImageStoreDir,
		StorageMonitor: monitor, ConsumeRestoreOutput: true, ImageID: request.ImageID,
		SourceURI: &sourceURI, UsageReviewRef: request.UsageReviewRef,
		GuestVersion: request.GuestVersion, GuestBuild: request.GuestBuild,
	})
	if err != nil {
		return Result{}, fmt.Errorf("restore orchestrator: import restore output: %w", err)
	}
	return Result{
		Image: imported, DiskBytes: diskBytes, StoragePlan: plan,
		RestoreStdoutLog: stdoutPath, RestoreStderrLog: stderrPath,
	}, nil
}

func capacityPlanFromDescriptor(descriptor stripenbd.Descriptor) (stripenbd.CapacityPlan, error) {
	plan := stripenbd.CapacityPlan{
		Shards:        make([]stripenbd.Shard, len(descriptor.Shards)),
		CapacityBytes: descriptor.SizeBytes,
	}
	for i, shard := range descriptor.Shards {
		plan.Shards[i] = stripenbd.Shard{
			Path: shard.Path, SizeBytes: shard.SizeBytes,
			MinFreeBytes: shard.MinFreeBytes, StripeWeight: shard.StripeWeight,
		}
		if shard.MinFreeBytes > ^uint64(0)-plan.RetainedBytes {
			return stripenbd.CapacityPlan{}, errors.New("restore orchestrator: resume descriptor retained-space total overflows")
		}
		plan.RetainedBytes += shard.MinFreeBytes
	}
	return plan, nil
}

func restoreArgs(request Request, outputDir, socketPath string) []string {
	if request.RangeBacked {
		args := []string{
			"restore", "--source-map", filepath.Join(outputDir, "restore-source-map.json"), "--omit-source-data", "--macemu-managed-eacs",
			"--ipsw-length", strconv.FormatUint(request.IPSWLength, 10), "--ipsw-etag", request.IPSWETag,
		}
		if request.ECID != nil {
			args = append(args, "--ecid", strconv.FormatUint(*request.ECID, 16))
		}
		return append(args, request.IPSWURL, outputDir)
	}
	args := []string{
		"restore", request.IPSWURL, outputDir,
		"--disk-gib", strconv.FormatUint(request.DiskGiB, 10),
		"--disk-format", "qcow2", "--disk-nbd-socket", socketPath,
		"--ipsw-length", strconv.FormatUint(request.IPSWLength, 10),
		"--ipsw-etag", request.IPSWETag,
	}
	if request.ECID != nil {
		args = append(args, "--ecid", strconv.FormatUint(*request.ECID, 16))
	}
	return args
}

func runRangeBackedRestore(ctx context.Context, request Request, outputDir string, execute processRunner, importOutput importer, makeMonitor monitorFactory) (Result, error) {
	stdoutPath := filepath.Join(outputDir, "restore.stdout.log")
	stderrPath := filepath.Join(outputDir, "restore.stderr.log")
	stdout, err := os.OpenFile(stdoutPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return Result{}, fmt.Errorf("restore orchestrator: create stdout log: %w", err)
	}
	stderr, err := os.OpenFile(stderrPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = stdout.Close()
		return Result{}, fmt.Errorf("restore orchestrator: create stderr log: %w", err)
	}
	runErr := execute(ctx, request.RestoreProgram, restoreArgs(request, outputDir, ""), request.RestoreOutputFreeFloor, stdout, stderr)
	logErr := errors.Join(stdout.Sync(), stdout.Close(), stderr.Sync(), stderr.Close())
	if contextErr := ctx.Err(); contextErr != nil {
		return Result{}, errors.Join(contextErr, runErr, logErr)
	}
	if runErr != nil {
		return Result{}, errors.Join(fmt.Errorf("restore orchestrator: range-backed restore command failed: %w", runErr), logErr)
	}
	if logErr != nil {
		return Result{}, fmt.Errorf("restore orchestrator: sync restore logs: %w", logErr)
	}
	rawRoot := filepath.Join(outputDir, "disk.img")
	provenance := filepath.Join(outputDir, "restore-source-map.json")
	mapPath := filepath.Join(outputDir, "range-map.json")
	var stats rangebacked.RestoreSourceMapImportStats
	if request.ReusableDeflateIndexManifestPath == "" {
		stats, err = rangebacked.ImportRestoreSourceMap(ctx, provenance, rawRoot, mapPath)
	} else {
		stats, err = rangebacked.ImportRestoreSourceMapWithIndexManifest(ctx, provenance, rawRoot, mapPath, request.ReusableDeflateIndexManifestPath)
	}
	if err != nil {
		return Result{}, fmt.Errorf("restore orchestrator: build range-backed disk map: %w", err)
	}
	monitor, err := makeMonitor(request.ImageStoreDir, request.ImageFreeFloor)
	if err != nil {
		return Result{}, fmt.Errorf("restore orchestrator: image tuple storage preflight: %w", err)
	}
	sourceURI := request.IPSWURL
	imported, err := importOutput(ctx, imagemanifest.ImportRequest{
		RestoreOutputDir: outputDir, ImageStoreDir: request.ImageStoreDir,
		StorageMonitor: monitor, ConsumeRestoreOutput: true, RangeBackedManifestPath: "range-map.json",
		ReusablePackedManifestPath:       request.ReusablePackedManifestPath,
		DeriveRangeBackedBaseImageBudget: true,
		ImageID:                          request.ImageID, SourceURI: &sourceURI, UsageReviewRef: request.UsageReviewRef,
		GuestVersion: request.GuestVersion, GuestBuild: request.GuestBuild,
	})
	if err != nil {
		return Result{}, fmt.Errorf("restore orchestrator: import range-backed restore output: %w", err)
	}
	return Result{
		Image: imported, DiskBytes: stats.DiskBytes,
		StoragePlan:      stripenbd.CapacityPlan{CapacityBytes: stats.DiskBytes, RetainedBytes: request.RetainedFreeBytes},
		RestoreStdoutLog: stdoutPath, RestoreStderrLog: stderrPath,
	}, nil
}

func validateRequest(request Request) error {
	if request.RestoreOutputFreeFloor == 0 {
		return errors.New("restore orchestrator: restore output retained-free-space floor must be positive")
	}
	if request.RestoreProgram == "" || !filepath.IsAbs(request.RestoreProgram) || filepath.Clean(request.RestoreProgram) != request.RestoreProgram {
		return errors.New("restore orchestrator: restore program must be an absolute clean path")
	}
	program, err := os.Stat(request.RestoreProgram)
	if err != nil {
		return fmt.Errorf("restore orchestrator: restore program must be an executable regular file: %w", err)
	}
	if !program.Mode().IsRegular() || program.Mode().Perm()&0o111 == 0 {
		return errors.New("restore orchestrator: restore program must be an executable regular file")
	}
	parsedURL, err := url.Parse(request.IPSWURL)
	if err != nil || len(request.IPSWURL) > 4096 || parsedURL.Scheme != "https" || parsedURL.Host == "" || parsedURL.User != nil || parsedURL.Fragment != "" {
		return errors.New("restore orchestrator: IPSW source must be an HTTPS URL without user info or fragment")
	}
	if request.IPSWLength == 0 || !strongETag(request.IPSWETag) || len(request.IPSWETag) > 1024 {
		return errors.New("restore orchestrator: IPSW length and strong ETag are both required")
	}
	for name, path := range map[string]string{
		"restore output": request.RestoreOutputDir, "image store": request.ImageStoreDir,
	} {
		if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return fmt.Errorf("restore orchestrator: %s path must be absolute and clean", name)
		}
	}
	if !request.RangeBacked && (request.DiskGiB == 0 || request.DiskGiB > maxRestoreGiB || request.DiskGiB > ^uint64(0)>>30) {
		return errors.New("restore orchestrator: disk size must be between 1 and 256 GiB")
	}
	if request.RetainedFreeBytes == 0 {
		return errors.New("restore orchestrator: striped storage needs a nonzero retained-space floor")
	}
	if request.ImageFreeFloor == 0 {
		return errors.New("restore orchestrator: image tuple needs a nonzero retained-space floor")
	}
	if !validID(request.ImageID) || !validMetadata(request.GuestVersion, 128) {
		return errors.New("restore orchestrator: safe image ID and guest version are required")
	}
	if request.GuestBuild != nil && !validMetadata(*request.GuestBuild, 128) {
		return errors.New("restore orchestrator: guest build must be non-empty when provided")
	}
	if request.UsageReviewRef != nil && (len(*request.UsageReviewRef) > 2048 || strings.ContainsAny(*request.UsageReviewRef, "\x00\r\n")) {
		return errors.New("restore orchestrator: usage review reference is invalid")
	}
	if request.RangeBacked {
		if request.ReusableDeflateIndexManifestPath != "" && (!filepath.IsAbs(request.ReusableDeflateIndexManifestPath) || filepath.Clean(request.ReusableDeflateIndexManifestPath) != request.ReusableDeflateIndexManifestPath) {
			return errors.New("restore orchestrator: reusable Deflate index manifest path must be absolute and clean")
		}
		if request.ReusablePackedManifestPath != "" && (!filepath.IsAbs(request.ReusablePackedManifestPath) || filepath.Clean(request.ReusablePackedManifestPath) != request.ReusablePackedManifestPath) {
			return errors.New("restore orchestrator: reusable packed local extent manifest path must be absolute and clean")
		}
		if request.ResumeDescriptorPath != "" || request.ReplanResumeReserves || len(request.ShardRoots) != 0 || len(request.ShardReserves) != 0 {
			return errors.New("restore orchestrator: range-backed restore does not use a resume descriptor or striped shard roots")
		}
	} else if request.ReusableDeflateIndexManifestPath != "" || request.ReusablePackedManifestPath != "" {
		return errors.New("restore orchestrator: reusable range-backed manifests require range-backed restore")
	} else if request.ResumeDescriptorPath == "" {
		if request.ReplanResumeReserves {
			return errors.New("restore orchestrator: resume reserve replanning requires a resume descriptor")
		}
		if len(request.ShardRoots) < 1 || len(request.ShardRoots) > 16 {
			return errors.New("restore orchestrator: 1 to 16 shard roots are required")
		}
		if len(request.ShardReserves) != 0 && len(request.ShardReserves) != len(request.ShardRoots) {
			return errors.New("restore orchestrator: explicit shard reserves must name every shard root")
		}
	} else {
		if !filepath.IsAbs(request.ResumeDescriptorPath) || filepath.Clean(request.ResumeDescriptorPath) != request.ResumeDescriptorPath {
			return errors.New("restore orchestrator: resume descriptor path must be absolute and clean")
		}
		if len(request.ShardRoots) != 0 {
			return errors.New("restore orchestrator: resume descriptor cannot be combined with shard roots")
		}
		if len(request.ShardReserves) != 0 {
			return errors.New("restore orchestrator: explicit shard reserves cannot be combined with a resume descriptor")
		}
	}
	for _, root := range request.ShardRoots {
		if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root {
			return errors.New("restore orchestrator: shard roots must be absolute and clean")
		}
	}
	return nil
}

func strongETag(value string) bool {
	return len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' &&
		!strings.ContainsAny(value, "\r\n") && !strings.Contains(value[1:len(value)-1], "\"")
}

func validID(value string) bool {
	if value == "" || len(value) > 128 || value == "." || value == ".." {
		return false
	}
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '-' || char == '_' || char == '.' {
			continue
		}
		return false
	}
	return true
}

func validMetadata(value string, limit int) bool {
	return strings.TrimSpace(value) != "" && len(value) <= limit && !strings.ContainsAny(value, "\x00\r\n")
}

func newImportMonitor(directory string, retained uint64) (*storage.Monitor, error) {
	zero := storage.Bound{Known: true}
	monitor, _, err := storage.NewMonitor(directory, storage.Inputs{
		BaseImageDataBytes:          storage.Bound{Bytes: localTupleBudget, Known: true},
		DownloadExtractionPeakBytes: zero, BuildToolchainBytes: zero,
		RunRootAuxCopyBytes: zero, RunWritableGrowthBytes: zero, SourcePageCacheGrowthBytes: zero,
		JobSourceArchiveBytes: zero, JobSourceExtractedBytes: zero, JobArtifactBytes: zero,
		RetainedFreeSpaceBytes: storage.Bound{Bytes: retained, Known: true},
	})
	return monitor, err
}

func createPrivateOutputDir(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("path must be absolute and clean")
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		return "", err
	}
	if err := requirePrivateDirectory(path); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func requirePrivateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return errors.New("directory must be private and must not be a symlink")
	}
	return nil
}

func pathsOverlap(left, right string) bool {
	left, leftErr := filepath.Abs(left)
	right, rightErr := filepath.Abs(right)
	if leftErr != nil || rightErr != nil {
		return true
	}
	left, right = filepath.Clean(left), filepath.Clean(right)
	return pathContains(left, right) || pathContains(right, left)
}

func pathContains(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && (rel == "." || rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
