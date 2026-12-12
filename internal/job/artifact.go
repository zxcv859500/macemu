package job

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/zxcv859500/macemu/internal/storage"
)

// ArtifactEvidence is the guest-side inspection result for one requested artifact.
type ArtifactEvidence struct {
	Path   string `json:"path"`
	Status string `json:"status"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

const (
	ArtifactPresent = "present"
	ArtifactMissing = "missing"
	ArtifactUnknown = "unknown"
)

const (
	ArtifactCollected       = "collected"
	ArtifactConfirmedAbsent = "missing"
	ArtifactWarning         = "warning"
	ArtifactCollectionError = "collection_error"
)

const (
	ArtifactReasonRequiredMissing = "REQUIRED_ARTIFACT_MISSING"
	ArtifactReasonOptionalMissing = "OPTIONAL_ARTIFACT_ABSENT"
	ArtifactReasonOptionalAbsent  = "OPTIONAL_ARTIFACT_UNAVAILABLE"
	ArtifactReasonGuestUnknown    = "GUEST_ARTIFACT_STATE_UNKNOWN"
	ArtifactReasonTransferFailed  = "ARTIFACT_TRANSFER_FAILED"
	ArtifactReasonIntegrityFailed = "ARTIFACT_INTEGRITY_MISMATCH"
	ArtifactReasonLimitExceeded   = "ARTIFACT_LIMIT_EXCEEDED"
	ArtifactReasonStoreFailed     = "ARTIFACT_STORE_FAILED"
	ArtifactReasonCancelled       = "ARTIFACT_COLLECTION_CANCELLED"
)

const artifactStorageReportInterval uint64 = 64 << 20

// ArtifactSource supplies bytes for paths that the guest has already reported as present.
// Implementations should use an authenticated transport and honor context cancellation.
type ArtifactSource interface {
	OpenArtifact(context.Context, string) (io.ReadCloser, error)
}

// LocalArtifactSource adapts an extracted, private host-side tree for local validation and tests.
type LocalArtifactSource struct {
	root *os.Root
}

// NewLocalArtifactSource opens a private root and refuses symlinks in any requested path.
func NewLocalArtifactSource(rootDir string) (*LocalArtifactSource, error) {
	root, err := openPrivateDirectory(rootDir)
	if err != nil {
		return nil, fmt.Errorf("job artifacts: open private source root: %w", err)
	}
	return &LocalArtifactSource{root: root}, nil
}

func (s *LocalArtifactSource) OpenArtifact(ctx context.Context, name string) (io.ReadCloser, error) {
	if ctx == nil {
		return nil, errors.New("job artifacts: context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateRelativePath(name, "artifact path", false); err != nil {
		return nil, err
	}
	current := ""
	components := strings.Split(name, "/")
	for index, component := range components {
		if current == "" {
			current = component
		} else {
			current = path.Join(current, component)
		}
		info, err := s.root.Lstat(filepath.FromSlash(current))
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("job artifacts: symlink paths are not collectable")
		}
		if index < len(components)-1 && !info.IsDir() {
			return nil, errors.New("job artifacts: path parent is not a directory")
		}
		if index == len(components)-1 && !info.Mode().IsRegular() {
			return nil, errors.New("job artifacts: only regular files can be collected")
		}
	}
	file, err := s.root.Open(filepath.FromSlash(name))
	if err != nil {
		return nil, err
	}
	openedInfo, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	pathInfo, err := s.root.Lstat(filepath.FromSlash(name))
	if err != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(pathInfo, openedInfo) {
		_ = file.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("job artifacts: source changed while opening")
	}
	return file, nil
}

func (s *LocalArtifactSource) Close() error {
	return s.root.Close()
}

// ArtifactItemResult records one collected, absent, warned, or failed artifact.
type ArtifactItemResult struct {
	Path       string `json:"path"`
	Required   bool   `json:"required"`
	Status     string `json:"status"`
	ReasonCode string `json:"reason_code,omitempty"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256,omitempty"`
}

// CollectionResult separates confirmed guest omissions from host collection failures.
type CollectionResult struct {
	Status                string               `json:"status"`
	BytesCollected        int64                `json:"bytes_collected"`
	RequiredMissing       []string             `json:"required_missing"`
	Warnings              []string             `json:"warnings"`
	InfrastructureReasons []string             `json:"infrastructure_reasons"`
	Items                 []ArtifactItemResult `json:"items"`
}

// ArtifactCollectionFailure creates explicit per-file collection errors when
// inspection or transfer cannot start, without claiming a guest-confirmed
// missing artifact.
func ArtifactCollectionFailure(spec Spec, reasonCode string) (CollectionResult, error) {
	if err := spec.Validate(DefaultPolicy()); err != nil {
		return CollectionResult{}, err
	}
	if len(spec.Artifacts) == 0 || !validOutcomeCode(reasonCode) || reasonCode == "" {
		return CollectionResult{}, errors.New("job artifacts: failure requires declared artifacts and a valid reason code")
	}
	result := CollectionResult{
		Status: "partial", RequiredMissing: []string{}, Warnings: []string{},
		InfrastructureReasons: []string{reasonCode}, Items: make([]ArtifactItemResult, 0, len(spec.Artifacts)),
	}
	for _, artifact := range spec.Artifacts {
		result.Items = append(result.Items, ArtifactItemResult{
			Path: artifact.Path, Required: artifact.Required,
			Status: ArtifactCollectionError, ReasonCode: reasonCode,
		})
	}
	return result, nil
}

// CollectArtifacts validates guest-side evidence, streams and hashes present files, and writes
// each verified file into a new private destination. Per-file failures are recorded so available
// artifacts can still be retained; the caller decides the final run outcome.
func CollectArtifacts(ctx context.Context, spec Spec, evidence []ArtifactEvidence, source ArtifactSource, destination string, policy Policy) (CollectionResult, error) {
	return collectArtifacts(ctx, spec, evidence, source, destination, policy, nil)
}

// CollectArtifactsWithMonitor tracks physical allocation while temporary artifact files are
// written, and completes the SPEC §5.3 job-artifact phase after verified files are published.
// The monitor may watch another private directory on the same filesystem.
func CollectArtifactsWithMonitor(ctx context.Context, spec Spec, evidence []ArtifactEvidence, source ArtifactSource, destination string, policy Policy, monitor *storage.Monitor) (CollectionResult, error) {
	return collectArtifacts(ctx, spec, evidence, source, destination, policy, monitor)
}

func collectArtifacts(ctx context.Context, spec Spec, evidence []ArtifactEvidence, source ArtifactSource, destination string, policy Policy, monitor *storage.Monitor) (CollectionResult, error) {
	if ctx == nil || source == nil {
		return CollectionResult{}, errors.New("job artifacts: context and source are required")
	}
	if err := spec.Validate(policy); err != nil {
		return CollectionResult{}, err
	}
	observed, err := validateArtifactEvidence(spec, evidence)
	if err != nil {
		return CollectionResult{}, err
	}
	destinationAbs, err := filepath.Abs(destination)
	if err != nil {
		return CollectionResult{}, fmt.Errorf("job artifacts: resolve destination: %w", err)
	}
	if filepath.Clean(destinationAbs) != destinationAbs {
		return CollectionResult{}, errors.New("job artifacts: destination must be a clean absolute path")
	}
	destinationParent := filepath.Dir(destinationAbs)
	if monitor != nil {
		if err := storage.ValidateSameFilesystem(filepath.Clean(monitor.Directory()), destinationParent); err != nil {
			return CollectionResult{}, fmt.Errorf("job artifacts: storage monitor does not cover the private destination: %w", err)
		}
	}
	destinationBase := filepath.Base(destinationAbs)
	if destinationBase == "." || destinationBase == string(filepath.Separator) || destinationBase == "" {
		return CollectionResult{}, errors.New("job artifacts: destination must name a new directory")
	}
	parentRoot, err := openPrivateDirectory(filepath.Dir(destinationAbs))
	if err != nil {
		return CollectionResult{}, fmt.Errorf("job artifacts: open private destination parent: %w", err)
	}
	defer parentRoot.Close()
	if _, err := parentRoot.Lstat(destinationBase); err == nil {
		return CollectionResult{}, fmt.Errorf("job artifacts: destination already exists: %w", fs.ErrExist)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return CollectionResult{}, fmt.Errorf("job artifacts: inspect destination: %w", err)
	}
	if err := parentRoot.Mkdir(destinationBase, 0o700); err != nil {
		return CollectionResult{}, fmt.Errorf("job artifacts: create private destination: %w", err)
	}
	outputRoot, err := parentRoot.OpenRoot(destinationBase)
	if err != nil {
		_ = parentRoot.RemoveAll(destinationBase)
		return CollectionResult{}, fmt.Errorf("job artifacts: open private destination: %w", err)
	}
	defer outputRoot.Close()

	limitBytes := int64(spec.ArtifactLimitMiB) << 20
	var storageProgress *artifactStorageTracker
	if monitor != nil {
		storageProgress = &artifactStorageTracker{monitor: monitor, outputDirectory: destinationAbs}
	}
	result := CollectionResult{Status: "complete", RequiredMissing: []string{}, Warnings: []string{}, InfrastructureReasons: []string{}, Items: make([]ArtifactItemResult, 0, len(spec.Artifacts))}
	for _, artifact := range spec.Artifacts {
		item := ArtifactItemResult{Path: artifact.Path, Required: artifact.Required}
		observation := observed[artifact.Path]
		if err := ctx.Err(); err != nil {
			item.Status = ArtifactCollectionError
			item.ReasonCode = ArtifactReasonCancelled
			result.InfrastructureReasons = append(result.InfrastructureReasons, item.ReasonCode)
			result.Status = "partial"
			result.Items = append(result.Items, item)
			continue
		}
		switch observation.Status {
		case ArtifactMissing:
			if artifact.Required {
				item.Status = ArtifactConfirmedAbsent
				item.ReasonCode = ArtifactReasonRequiredMissing
				result.RequiredMissing = append(result.RequiredMissing, artifact.Path)
			} else {
				item.Status = ArtifactWarning
				item.ReasonCode = ArtifactReasonOptionalMissing
				result.Warnings = append(result.Warnings, artifact.Path)
			}
			result.Items = append(result.Items, item)
			continue
		case ArtifactUnknown:
			item.Status = ArtifactCollectionError
			item.ReasonCode = ArtifactReasonGuestUnknown
			result.InfrastructureReasons = append(result.InfrastructureReasons, item.ReasonCode)
			result.Status = "partial"
			result.Items = append(result.Items, item)
			continue
		case ArtifactPresent:
			// Size and digest were validated before the output directory was created.
		default:
			return CollectionResult{}, errors.New("job artifacts: internal status mismatch")
		}
		if observation.Size > limitBytes-result.BytesCollected {
			item.Status = ArtifactCollectionError
			item.ReasonCode = ArtifactReasonLimitExceeded
			result.InfrastructureReasons = append(result.InfrastructureReasons, item.ReasonCode)
			result.Status = "partial"
			result.Items = append(result.Items, item)
			continue
		}
		collectedBytes, digest, collectErr := collectOneArtifact(ctx, source, outputRoot, artifact.Path, observation, storageProgress)
		if collectErr != nil {
			if storageProgress != nil {
				if _, resetErr := monitor.ResetPhaseAfterCleanup(storage.ComponentJobArtifacts, storageProgress.completedAllocatedBytes); resetErr != nil {
					item.Status = ArtifactCollectionError
					item.ReasonCode = ArtifactReasonStoreFailed
					result.InfrastructureReasons = append(result.InfrastructureReasons, ArtifactReasonStoreFailed)
					appendArtifactStorageReason(&result, resetErr)
					result.Status = "partial"
					result.Items = append(result.Items, item)
					break
				}
			}
			var storageFailure *artifactStorageFailure
			if errors.As(collectErr, &storageFailure) {
				item.Status = ArtifactCollectionError
				item.ReasonCode = ArtifactReasonStoreFailed
				result.InfrastructureReasons = append(result.InfrastructureReasons, ArtifactReasonStoreFailed)
				appendArtifactStorageReason(&result, storageFailure.cause)
				result.Status = "partial"
				result.Items = append(result.Items, item)
				break
			}
			item.Status = ArtifactCollectionError
			item.ReasonCode = ArtifactReasonTransferFailed
			if errors.Is(collectErr, errArtifactIntegrity) {
				item.ReasonCode = ArtifactReasonIntegrityFailed
			}
			if errors.Is(collectErr, context.Canceled) || errors.Is(collectErr, context.DeadlineExceeded) {
				item.ReasonCode = ArtifactReasonCancelled
			}
			if errors.Is(collectErr, errArtifactDestination) {
				item.ReasonCode = ArtifactReasonStoreFailed
			}
			if !artifact.Required && !errors.Is(collectErr, errArtifactIntegrity) && !errors.Is(collectErr, errArtifactDestination) && !errors.Is(collectErr, context.Canceled) && !errors.Is(collectErr, context.DeadlineExceeded) {
				item.Status = ArtifactWarning
				item.ReasonCode = ArtifactReasonOptionalAbsent
				result.Warnings = append(result.Warnings, artifact.Path)
			} else {
				result.InfrastructureReasons = append(result.InfrastructureReasons, item.ReasonCode)
				result.Status = "partial"
			}
			result.Items = append(result.Items, item)
			continue
		}
		item.Status = ArtifactCollected
		item.Size = collectedBytes
		item.SHA256 = "sha256:" + digest
		if storageProgress != nil {
			completed, ok := checkedAdd(storageProgress.completedAllocatedBytes, storageProgress.currentAllocatedBytes)
			if !ok {
				item.Status = ArtifactCollectionError
				item.ReasonCode = ArtifactReasonStoreFailed
				result.InfrastructureReasons = append(result.InfrastructureReasons, ArtifactReasonStoreFailed, storage.ErrResourceEstimateRequired.Error())
				result.Status = "partial"
				result.Items = append(result.Items, item)
				_ = outputRoot.Remove(filepath.FromSlash(artifact.Path))
				break
			}
			storageProgress.completedAllocatedBytes = completed
		}
		result.BytesCollected += collectedBytes
		result.Items = append(result.Items, item)
	}
	if err := syncOutputDirectory(destinationAbs); err != nil {
		result.Status = "partial"
		result.InfrastructureReasons = append(result.InfrastructureReasons, ArtifactReasonStoreFailed)
	}
	if storageProgress != nil {
		if _, err := monitor.CompletePhase(storage.ComponentJobArtifacts, storageProgress.completedAllocatedBytes); err != nil {
			result.Status = "partial"
			result.InfrastructureReasons = append(result.InfrastructureReasons, ArtifactReasonStoreFailed)
			appendArtifactStorageReason(&result, err)
			if _, resetErr := monitor.ResetPhaseAfterCleanup(storage.ComponentJobArtifacts, storageProgress.completedAllocatedBytes); resetErr != nil {
				appendArtifactStorageReason(&result, resetErr)
			}
		}
	}
	return result, nil
}

var (
	errArtifactIntegrity   = errors.New("job artifacts: content integrity check failed")
	errArtifactDestination = errors.New("job artifacts: destination write failed")
)

type artifactStorageTracker struct {
	monitor                 *storage.Monitor
	outputDirectory         string
	completedAllocatedBytes uint64
	currentAllocatedBytes   uint64
}

func (t *artifactStorageTracker) report(temporary string) error {
	current, err := storage.AllocatedBytes(filepath.Join(t.outputDirectory, temporary))
	if err != nil {
		return &artifactStorageFailure{cause: err}
	}
	total, ok := checkedAdd(t.completedAllocatedBytes, current)
	if !ok {
		return &artifactStorageFailure{cause: storage.ErrResourceEstimateRequired}
	}
	if _, err := t.monitor.ReportAllocated(storage.ComponentJobArtifacts, total); err != nil {
		return &artifactStorageFailure{cause: err}
	}
	t.currentAllocatedBytes = current
	return nil
}

type artifactStorageFailure struct{ cause error }

func (e *artifactStorageFailure) Error() string {
	return "job artifacts: storage monitor: " + e.cause.Error()
}
func (e *artifactStorageFailure) Unwrap() error { return e.cause }

func appendArtifactStorageReason(result *CollectionResult, err error) {
	switch {
	case errors.Is(err, storage.ErrInsufficientSpace):
		result.InfrastructureReasons = append(result.InfrastructureReasons, storage.ErrInsufficientSpace.Error())
	case errors.Is(err, storage.ErrResourceEstimateRequired):
		result.InfrastructureReasons = append(result.InfrastructureReasons, storage.ErrResourceEstimateRequired.Error())
	case errors.Is(err, storage.ErrInvalidProgress):
		result.InfrastructureReasons = append(result.InfrastructureReasons, "STORAGE_PROGRESS_INVALID")
	default:
		result.InfrastructureReasons = append(result.InfrastructureReasons, "STORAGE_MONITOR_ERROR")
	}
}

type artifactStorageProgressWriter struct {
	tracker      *artifactStorageTracker
	temporary    string
	written      uint64
	lastReported uint64
}

func (w *artifactStorageProgressWriter) Write(data []byte) (int, error) {
	if uint64(len(data)) > ^uint64(0)-w.written {
		return 0, &artifactStorageFailure{cause: storage.ErrResourceEstimateRequired}
	}
	w.written += uint64(len(data))
	if w.written-w.lastReported >= artifactStorageReportInterval {
		if err := w.tracker.report(w.temporary); err != nil {
			return 0, err
		}
		w.lastReported = w.written
	}
	return len(data), nil
}

func validateArtifactEvidence(spec Spec, evidence []ArtifactEvidence) (map[string]ArtifactEvidence, error) {
	wanted := make(map[string]struct{}, len(spec.Artifacts))
	for _, artifact := range spec.Artifacts {
		wanted[artifact.Path] = struct{}{}
	}
	observed := make(map[string]ArtifactEvidence, len(evidence))
	for _, item := range evidence {
		if _, ok := wanted[item.Path]; !ok {
			return nil, fmt.Errorf("job artifacts: guest reported unrequested path %q", item.Path)
		}
		if _, exists := observed[item.Path]; exists {
			return nil, fmt.Errorf("job artifacts: duplicate guest evidence for %q", item.Path)
		}
		if err := validateRelativePath(item.Path, "guest artifact path", false); err != nil {
			return nil, err
		}
		switch item.Status {
		case ArtifactPresent:
			if item.Size < 0 || !validPrefixedSHA256(item.SHA256) {
				return nil, fmt.Errorf("job artifacts: present evidence for %q has invalid size or digest", item.Path)
			}
		case ArtifactMissing, ArtifactUnknown:
			if item.Size != 0 || item.SHA256 != "" {
				return nil, fmt.Errorf("job artifacts: %s evidence for %q must not include size or digest", item.Status, item.Path)
			}
		default:
			return nil, fmt.Errorf("job artifacts: evidence for %q has unsupported status %q", item.Path, item.Status)
		}
		observed[item.Path] = item
	}
	for _, artifact := range spec.Artifacts {
		if _, ok := observed[artifact.Path]; !ok {
			return nil, fmt.Errorf("job artifacts: guest inspection omitted requested path %q", artifact.Path)
		}
	}
	return observed, nil
}

// ValidateArtifactEvidence checks that guest inspection evidence contains
// exactly one valid observation for every artifact declared by spec.
func ValidateArtifactEvidence(spec Spec, evidence []ArtifactEvidence) error {
	_, err := validateArtifactEvidence(spec, evidence)
	return err
}

func collectOneArtifact(ctx context.Context, source ArtifactSource, outputRoot *os.Root, name string, expected ArtifactEvidence, storageProgress *artifactStorageTracker) (int64, string, error) {
	reader, err := source.OpenArtifact(ctx, name)
	if err != nil {
		return 0, "", err
	}
	if reader == nil {
		return 0, "", errors.New("job artifacts: source returned a nil reader")
	}
	readerClosed := false
	defer func() {
		if !readerClosed {
			_ = reader.Close()
		}
	}()
	parent := path.Dir(name)
	if parent != "." {
		if err := outputRoot.MkdirAll(filepath.FromSlash(parent), 0o700); err != nil {
			return 0, "", fmt.Errorf("%w: create parent: %v", errArtifactDestination, err)
		}
	}
	suffix, err := randomHexID("", 8)
	if err != nil {
		return 0, "", fmt.Errorf("%w: create temporary name: %v", errArtifactDestination, err)
	}
	temporary := ".artifact-" + suffix + ".tmp"
	file, err := outputRoot.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, "", fmt.Errorf("%w: create temporary output: %v", errArtifactDestination, err)
	}
	keep := false
	defer func() {
		_ = file.Close()
		if !keep {
			_ = outputRoot.Remove(temporary)
		}
	}()
	hash := sha256.New()
	limited := io.LimitReader(contextReader{ctx: ctx, reader: reader}, expected.Size+1)
	var destination io.Writer = io.MultiWriter(file, hash)
	if storageProgress != nil {
		destination = io.MultiWriter(file, hash, &artifactStorageProgressWriter{tracker: storageProgress, temporary: temporary})
	}
	copied, copyErr := io.Copy(destination, limited)
	if copyErr != nil {
		return 0, "", fmt.Errorf("artifact source read: %w", copyErr)
	}
	readerCloseErr := reader.Close()
	readerClosed = true
	if readerCloseErr != nil {
		return 0, "", fmt.Errorf("artifact source close: %w", readerCloseErr)
	}
	if copied != expected.Size || "sha256:"+hex.EncodeToString(hash.Sum(nil)) != strings.ToLower(expected.SHA256) {
		return 0, "", errArtifactIntegrity
	}
	if err := file.Chmod(0o600); err != nil {
		return 0, "", fmt.Errorf("%w: set output mode: %v", errArtifactDestination, err)
	}
	if err := file.Sync(); err != nil {
		return 0, "", fmt.Errorf("%w: sync output: %v", errArtifactDestination, err)
	}
	if storageProgress != nil {
		if err := storageProgress.report(temporary); err != nil {
			return 0, "", err
		}
	}
	if err := file.Close(); err != nil {
		return 0, "", fmt.Errorf("%w: close output: %v", errArtifactDestination, err)
	}
	if err := outputRoot.Rename(temporary, filepath.FromSlash(name)); err != nil {
		return 0, "", fmt.Errorf("%w: publish output: %v", errArtifactDestination, err)
	}
	keep = true
	return copied, hex.EncodeToString(hash.Sum(nil)), nil
}

func validPrefixedSHA256(value string) bool {
	if len(value) != len("sha256:")+64 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil
}

func syncOutputDirectory(name string) error {
	directory, err := os.Open(name)
	if err != nil {
		return err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	return errors.Join(syncErr, closeErr)
}
