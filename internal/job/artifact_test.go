package job

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/storage"
)

func TestCollectArtifactsCopiesAndVerifiesPresentFiles(t *testing.T) {
	base := privateTempDir(t)
	sourceDir := filepath.Join(base, "guest-files")
	if err := os.Mkdir(sourceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	data := []byte("compiled executable bytes")
	writePrivateFile(t, sourceDir, "project/build/smoke", data)
	source, err := NewLocalArtifactSource(sourceDir)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	spec := artifactTestSpec(t,
		Artifact{Path: "project/build/smoke", Required: true},
		Artifact{Path: "logs/build.log", Required: false},
	)
	destination := filepath.Join(base, "collected")
	result, err := CollectArtifacts(context.Background(), spec, []ArtifactEvidence{
		{Path: "project/build/smoke", Status: ArtifactPresent, Size: int64(len(data)), SHA256: artifactDigest(data)},
		{Path: "logs/build.log", Status: ArtifactMissing},
	}, source, destination, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "complete" || result.BytesCollected != int64(len(data)) || len(result.RequiredMissing) != 0 || len(result.Warnings) != 1 || len(result.InfrastructureReasons) != 0 {
		t.Fatalf("collection result=%+v", result)
	}
	if result.Items[0].Status != ArtifactCollected || result.Items[0].SHA256 != artifactDigest(data) || result.Items[1].Status != ArtifactWarning {
		t.Fatalf("collection items=%+v", result.Items)
	}
	collectedPath := filepath.Join(destination, "project", "build", "smoke")
	collected, err := os.ReadFile(collectedPath)
	if err != nil || string(collected) != string(data) {
		t.Fatalf("collected bytes=%q err=%v", collected, err)
	}
	info, err := os.Stat(collectedPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("collected file mode=%v err=%v", info.Mode(), err)
	}
	dirInfo, err := os.Stat(filepath.Join(destination, "project", "build"))
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("collected directory mode=%v err=%v", dirInfo.Mode(), err)
	}
}

func TestCollectArtifactsWithMonitorCompletesStoragePhase(t *testing.T) {
	base := privateTempDir(t)
	sourceDir := filepath.Join(base, "guest-files")
	if err := os.Mkdir(sourceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	data := []byte("verified artifact bytes")
	writePrivateFile(t, sourceDir, "output.bin", data)
	source, err := NewLocalArtifactSource(sourceDir)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	spec := artifactTestSpec(t, Artifact{Path: "output.bin", Required: true})
	monitor := artifactTestStorageMonitor(t, base, 1<<20)
	destination := filepath.Join(base, "monitored")
	result, err := CollectArtifactsWithMonitor(context.Background(), spec, []ArtifactEvidence{{
		Path: "output.bin", Status: ArtifactPresent, Size: int64(len(data)), SHA256: artifactDigest(data),
	}}, source, destination, DefaultPolicy(), monitor)
	if err != nil || result.Status != "complete" || result.BytesCollected != int64(len(data)) {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if _, err := monitor.ReportAllocated(storage.ComponentJobArtifacts, 0); !errors.Is(err, storage.ErrInvalidProgress) {
		t.Fatalf("artifact storage phase remains writable after collection: %v", err)
	}
}

func TestCollectArtifactsWithMonitorRejectsOverBoundAndKeepsNoUnverifiedFile(t *testing.T) {
	base := privateTempDir(t)
	sourceDir := filepath.Join(base, "guest-files")
	if err := os.Mkdir(sourceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	data := []byte("artifact exceeds zero-byte storage bound")
	writePrivateFile(t, sourceDir, "output.bin", data)
	source, err := NewLocalArtifactSource(sourceDir)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	spec := artifactTestSpec(t, Artifact{Path: "output.bin", Required: true})
	monitor := artifactTestStorageMonitor(t, base, 0)
	destination := filepath.Join(base, "over-bound")
	result, err := CollectArtifactsWithMonitor(context.Background(), spec, []ArtifactEvidence{{
		Path: "output.bin", Status: ArtifactPresent, Size: int64(len(data)), SHA256: artifactDigest(data),
	}}, source, destination, DefaultPolicy(), monitor)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "partial" || result.Items[0].ReasonCode != ArtifactReasonStoreFailed {
		t.Fatalf("over-bound collection result=%+v", result)
	}
	if !strings.Contains(strings.Join(result.InfrastructureReasons, ","), storage.ErrResourceEstimateRequired.Error()) {
		t.Fatalf("storage bound reason is missing: %+v", result.InfrastructureReasons)
	}
	if _, err := os.Lstat(filepath.Join(destination, "output.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("over-bound artifact was retained: %v", err)
	}
	if _, err := monitor.ReportAllocated(storage.ComponentJobArtifacts, 0); !errors.Is(err, storage.ErrInvalidProgress) {
		t.Fatalf("artifact storage phase was not finalized after rejection: %v", err)
	}
}

func TestCollectArtifactsWithMonitorKeepsEarlierVerifiedFileOnOverBound(t *testing.T) {
	base := privateTempDir(t)
	sourceDir := filepath.Join(base, "guest-files")
	if err := os.Mkdir(sourceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	first := []byte("verified first artifact")
	second := bytes.Repeat([]byte("B"), 2<<20)
	writePrivateFile(t, sourceDir, "first.bin", first)
	writePrivateFile(t, sourceDir, "second.bin", second)
	source, err := NewLocalArtifactSource(sourceDir)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	spec := artifactTestSpec(t,
		Artifact{Path: "first.bin", Required: true},
		Artifact{Path: "second.bin", Required: true},
	)
	monitor := artifactTestStorageMonitor(t, base, 1<<20)
	destination := filepath.Join(base, "retained-on-over-bound")
	result, err := CollectArtifactsWithMonitor(context.Background(), spec, []ArtifactEvidence{
		{Path: "first.bin", Status: ArtifactPresent, Size: int64(len(first)), SHA256: artifactDigest(first)},
		{Path: "second.bin", Status: ArtifactPresent, Size: int64(len(second)), SHA256: artifactDigest(second)},
	}, source, destination, DefaultPolicy(), monitor)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "partial" || len(result.Items) != 2 || result.Items[0].Status != ArtifactCollected || result.Items[1].ReasonCode != ArtifactReasonStoreFailed {
		t.Fatalf("retained over-bound result=%+v", result)
	}
	if got, err := os.ReadFile(filepath.Join(destination, "first.bin")); err != nil || !bytes.Equal(got, first) {
		t.Fatalf("verified artifact was not retained: bytes=%d err=%v", len(got), err)
	}
	if _, err := os.Lstat(filepath.Join(destination, "second.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("over-bound artifact was published: %v", err)
	}
	if _, err := monitor.ReportAllocated(storage.ComponentJobArtifacts, 0); !errors.Is(err, storage.ErrInvalidProgress) {
		t.Fatalf("artifact storage phase was not finalized after retained-file rejection: %v", err)
	}
}

func TestCollectArtifactsWithMonitorStopsDuringLargeOverBoundTransfer(t *testing.T) {
	base := privateTempDir(t)
	const fill = byte('A')
	size := int64(artifactStorageReportInterval + (1 << 20))
	hash := sha256.New()
	chunk := make([]byte, 1<<20)
	for index := range chunk {
		chunk[index] = fill
	}
	for remaining := size; remaining > 0; {
		count := min(int64(len(chunk)), remaining)
		_, _ = hash.Write(chunk[:count])
		remaining -= count
	}
	spec := artifactTestSpec(t, Artifact{Path: "large.bin", Required: true})
	monitor := artifactTestStorageMonitor(t, base, 1<<20)
	destination := filepath.Join(base, "large-over-bound")
	result, err := CollectArtifactsWithMonitor(context.Background(), spec, []ArtifactEvidence{{
		Path: "large.bin", Status: ArtifactPresent, Size: size, SHA256: "sha256:" + hex.EncodeToString(hash.Sum(nil)),
	}}, repeatedByteArtifactSource{size: size, value: fill}, destination, DefaultPolicy(), monitor)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "partial" || result.Items[0].ReasonCode != ArtifactReasonStoreFailed {
		t.Fatalf("large over-bound result=%+v", result)
	}
	if !strings.Contains(strings.Join(result.InfrastructureReasons, ","), storage.ErrResourceEstimateRequired.Error()) {
		t.Fatalf("large transfer did not report its storage bound failure: %+v", result.InfrastructureReasons)
	}
	entries, err := os.ReadDir(destination)
	if err != nil || len(entries) != 0 {
		t.Fatalf("unverified temporary artifact remains: entries=%v err=%v", entries, err)
	}
	if _, err := monitor.ReportAllocated(storage.ComponentJobArtifacts, 0); !errors.Is(err, storage.ErrInvalidProgress) {
		t.Fatalf("artifact storage phase was not finalized after early rejection: %v", err)
	}
}

func TestCollectArtifactsWithMonitorRejectsSymlinkedWatchedFilesystem(t *testing.T) {
	base := privateTempDir(t)
	sourceDir := filepath.Join(base, "guest-files")
	if err := os.Mkdir(sourceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	source, err := NewLocalArtifactSource(sourceDir)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	spec := artifactTestSpec(t, Artifact{Path: "missing", Required: false})
	other := privateTempDir(t)
	monitorPath := filepath.Join(base, "storage-root-link")
	if err := os.Symlink(other, monitorPath); err != nil {
		t.Fatal(err)
	}
	monitor := artifactTestStorageMonitor(t, monitorPath, 1<<20)
	destination := filepath.Join(base, "mismatch")
	_, err = CollectArtifactsWithMonitor(context.Background(), spec, []ArtifactEvidence{{Path: "missing", Status: ArtifactMissing}}, source, destination, DefaultPolicy(), monitor)
	if err == nil || !strings.Contains(err.Error(), "does not cover the private destination") {
		t.Fatalf("mismatched monitor error=%v", err)
	}
	if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mismatched monitor created output: %v", err)
	}
}

func TestCollectArtifactsWithMonitorAllowsPrivateSubdirectoryOnWatchedFilesystem(t *testing.T) {
	base := privateTempDir(t)
	guestRoot := filepath.Join(base, "guest-files")
	if err := os.Mkdir(guestRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	source, err := NewLocalArtifactSource(guestRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	destinationParent := filepath.Join(base, "jobs", "job-0123456789abcdef0123456789abcdef")
	if err := os.MkdirAll(destinationParent, 0o700); err != nil {
		t.Fatal(err)
	}
	monitor := artifactTestStorageMonitor(t, base, 1<<20)
	spec := artifactTestSpec(t, Artifact{Path: "missing", Required: false})
	result, err := CollectArtifactsWithMonitor(context.Background(), spec, []ArtifactEvidence{{Path: "missing", Status: ArtifactMissing}}, source, filepath.Join(destinationParent, "artifacts"), DefaultPolicy(), monitor)
	if err != nil || result.Status != "complete" {
		t.Fatalf("collection result=%+v error=%v", result, err)
	}
	if _, err := monitor.ReportAllocated(storage.ComponentJobArtifacts, 0); !errors.Is(err, storage.ErrInvalidProgress) {
		t.Fatalf("artifact storage phase was not completed: %v", err)
	}
}

func artifactTestStorageMonitor(t *testing.T, directory string, artifactBound uint64) *storage.Monitor {
	t.Helper()
	knownZero := storage.Bound{Known: true}
	inputs := storage.Inputs{
		BaseImageDataBytes: knownZero, DownloadExtractionPeakBytes: knownZero,
		SourcePageCacheGrowthBytes: knownZero,
		BuildToolchainBytes:        knownZero, RunRootAuxCopyBytes: knownZero,
		RunWritableGrowthBytes: knownZero, JobSourceArchiveBytes: knownZero,
		JobSourceExtractedBytes: knownZero,
		JobArtifactBytes:        storage.Bound{Bytes: artifactBound, Known: true}, RetainedFreeSpaceBytes: knownZero,
	}
	monitor, _, err := storage.NewMonitor(directory, inputs)
	if err != nil {
		t.Fatalf("create artifact storage monitor: %v", err)
	}
	return monitor
}

type repeatedByteArtifactSource struct {
	size  int64
	value byte
}

func (s repeatedByteArtifactSource) OpenArtifact(ctx context.Context, _ string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return io.NopCloser(&repeatedByteArtifactReader{remaining: s.size, value: s.value}), nil
}

type repeatedByteArtifactReader struct {
	remaining int64
	value     byte
}

func (r *repeatedByteArtifactReader) Read(data []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	count := len(data)
	if int64(count) > r.remaining {
		count = int(r.remaining)
	}
	for index := 0; index < count; index++ {
		data[index] = r.value
	}
	r.remaining -= int64(count)
	return count, nil
}

func TestCollectArtifactsDistinguishesConfirmedMissingFromCollectionFailure(t *testing.T) {
	base := privateTempDir(t)
	sourceDir := filepath.Join(base, "guest-files")
	if err := os.Mkdir(sourceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	source, err := NewLocalArtifactSource(sourceDir)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	spec := artifactTestSpec(t,
		Artifact{Path: "required.out", Required: true},
		Artifact{Path: "optional.out", Required: false},
	)
	result, err := CollectArtifacts(context.Background(), spec, []ArtifactEvidence{
		{Path: "required.out", Status: ArtifactMissing},
		{Path: "optional.out", Status: ArtifactMissing},
	}, source, filepath.Join(base, "missing-output"), DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "complete" || len(result.RequiredMissing) != 1 || result.RequiredMissing[0] != "required.out" || len(result.Warnings) != 1 || len(result.InfrastructureReasons) != 0 {
		t.Fatalf("missing collection result=%+v", result)
	}
	if result.Items[0].ReasonCode != ArtifactReasonRequiredMissing || result.Items[1].ReasonCode != ArtifactReasonOptionalMissing {
		t.Fatalf("missing item results=%+v", result.Items)
	}

	presentSpec := artifactTestSpec(t, Artifact{Path: "actually-missing", Required: true})
	transfer, err := CollectArtifacts(context.Background(), presentSpec, []ArtifactEvidence{{
		Path: "actually-missing", Status: ArtifactPresent, Size: 1, SHA256: artifactDigest([]byte("x")),
	}}, source, filepath.Join(base, "transfer-failure"), DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if transfer.Status != "partial" || len(transfer.RequiredMissing) != 0 || len(transfer.InfrastructureReasons) != 1 || transfer.Items[0].ReasonCode != ArtifactReasonTransferFailed {
		t.Fatalf("transfer failure was treated as guest absence: %+v", transfer)
	}
	optionalSpec := artifactTestSpec(t, Artifact{Path: "optional-unavailable", Required: false})
	optional, err := CollectArtifacts(context.Background(), optionalSpec, []ArtifactEvidence{{
		Path: "optional-unavailable", Status: ArtifactPresent, Size: 1, SHA256: artifactDigest([]byte("x")),
	}}, source, filepath.Join(base, "optional-unavailable"), DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if optional.Status != "complete" || len(optional.InfrastructureReasons) != 0 || optional.Items[0].Status != ArtifactWarning || optional.Items[0].ReasonCode != ArtifactReasonOptionalAbsent {
		t.Fatalf("optional transfer warning=%+v", optional)
	}
}

func TestArtifactCollectionFailureDoesNotInventMissingFilesAndKeepsCancellation(t *testing.T) {
	spec := artifactTestSpec(t,
		Artifact{Path: "required.bin", Required: true},
		Artifact{Path: "optional.log", Required: false},
	)
	collection, err := ArtifactCollectionFailure(spec, ArtifactReasonGuestUnknown)
	if err != nil {
		t.Fatal(err)
	}
	if collection.Status != "partial" || len(collection.RequiredMissing) != 0 || len(collection.InfrastructureReasons) != 1 ||
		collection.InfrastructureReasons[0] != ArtifactReasonGuestUnknown || len(collection.Items) != 2 {
		t.Fatalf("failure collection=%+v", collection)
	}
	for _, item := range collection.Items {
		if item.Status != ArtifactCollectionError || item.ReasonCode != ArtifactReasonGuestUnknown {
			t.Fatalf("failure item=%+v", item)
		}
	}
	outcome, err := ResolveOutcome(OutcomeInput{Execution: successfulExecution(), ExpectedArtifacts: spec.Artifacts, Collection: &collection})
	if err != nil || outcome.Outcome != OutcomeInfrastructureError || outcome.GuestJobOutcome != GuestJobPassed {
		t.Fatalf("known completion with unverified artifacts: outcome=%+v err=%v", outcome, err)
	}
	cancelled := &CommandExecutionSummary{
		State: ExecutionCancelled, PrimaryReasonCode: ExecutionReasonCancelled,
		InfrastructureReasons: []string{}, Commands: []CommandRecord{{Index: 0, Status: CommandNotStarted, TimeoutSeconds: spec.Commands[0].TimeoutSeconds}},
	}
	outcome, err = ResolveOutcome(OutcomeInput{Execution: cancelled, ExpectedArtifacts: spec.Artifacts, Collection: &collection})
	if err != nil || outcome.Outcome != OutcomeCancelled || len(outcome.InfrastructureReasons) == 0 {
		t.Fatalf("cancellation lost collection failure: outcome=%+v err=%v", outcome, err)
	}
}

func TestWriteArtifactManifestUsesPrivatePerJobPathAndIsCreateOnly(t *testing.T) {
	spec := artifactTestSpec(t,
		Artifact{Path: "required.bin", Required: true},
		Artifact{Path: "optional.log", Required: false},
	)
	ticket := executionTestTicket(t, spec)
	collection := CollectionResult{
		Status: "complete", BytesCollected: 3, RequiredMissing: []string{},
		Warnings: []string{"optional.log"}, InfrastructureReasons: []string{},
		Items: []ArtifactItemResult{
			{Path: "required.bin", Required: true, Status: ArtifactCollected, Size: 3, SHA256: artifactDigest([]byte("bin"))},
			{Path: "optional.log", Required: false, Status: ArtifactWarning, ReasonCode: ArtifactReasonOptionalAbsent},
		},
	}
	runDir := privateTempDir(t)
	if err := WriteArtifactManifest(runDir, ticket, spec, collection); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(runDir, "jobs", ticket.JobID, "artifacts-manifest.json")
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifest ArtifactManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if manifest.SchemaVersion != ArtifactManifestSchemaVersion || manifest.RunID != ticket.RunID || manifest.JobID != ticket.JobID ||
		manifest.RequestID != spec.RequestID || manifest.JobSpecSHA256 != identity.Digest || len(manifest.ExpectedArtifacts) != 2 ||
		manifest.Collection.Items[0].SHA256 != artifactDigest([]byte("bin")) {
		t.Fatalf("artifact manifest=%+v", manifest)
	}
	info, err := os.Stat(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("manifest permissions=%v err=%v", info.Mode(), err)
	}
	if err := WriteArtifactManifest(runDir, ticket, spec, collection); err == nil {
		t.Fatal("artifact manifest write replaced an existing index")
	}
}

func TestWriteArtifactManifestRejectsSymlinkedJobOutputDirectory(t *testing.T) {
	spec := artifactTestSpec(t, Artifact{Path: "required.bin", Required: true})
	ticket := executionTestTicket(t, spec)
	runDir := privateTempDir(t)
	if err := os.Mkdir(filepath.Join(runDir, "jobs"), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := privateTempDir(t)
	if err := os.Symlink(outside, filepath.Join(runDir, "jobs", ticket.JobID)); err != nil {
		t.Fatal(err)
	}
	collection, err := ArtifactCollectionFailure(spec, ArtifactReasonGuestUnknown)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteArtifactManifest(runDir, ticket, spec, collection); err == nil {
		t.Fatal("artifact manifest followed a symlinked job output directory")
	}
	if _, err := os.ReadDir(outside); err != nil {
		t.Fatal(err)
	}
}

func TestCollectArtifactsDetectsTamperedContentAndUnsafeSymlink(t *testing.T) {
	base := privateTempDir(t)
	sourceDir := filepath.Join(base, "guest-files")
	if err := os.Mkdir(sourceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	original := []byte("expected")
	writePrivateFile(t, sourceDir, "output.bin", original)
	source, err := NewLocalArtifactSource(sourceDir)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if err := os.WriteFile(filepath.Join(sourceDir, "output.bin"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := artifactTestSpec(t, Artifact{Path: "output.bin", Required: true})
	destination := filepath.Join(base, "tamper-result")
	result, err := CollectArtifacts(context.Background(), spec, []ArtifactEvidence{{
		Path: "output.bin", Status: ArtifactPresent, Size: int64(len(original)), SHA256: artifactDigest(original),
	}}, source, destination, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "partial" || result.Items[0].ReasonCode != ArtifactReasonIntegrityFailed || len(result.InfrastructureReasons) != 1 {
		t.Fatalf("tampered artifact result=%+v", result)
	}
	if _, err := os.Lstat(filepath.Join(destination, "output.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unverified bytes were published: %v", err)
	}

	linkDir := filepath.Join(base, "link-guest")
	if err := os.Mkdir(linkDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(privateTempDir(t), "payload")
	if err := os.WriteFile(outside, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(linkDir, "link")); err != nil {
		t.Fatal(err)
	}
	linkSource, err := NewLocalArtifactSource(linkDir)
	if err != nil {
		t.Fatal(err)
	}
	defer linkSource.Close()
	linkSpec := artifactTestSpec(t, Artifact{Path: "link", Required: true})
	linkResult, err := CollectArtifacts(context.Background(), linkSpec, []ArtifactEvidence{{
		Path: "link", Status: ArtifactPresent, Size: int64(len(original)), SHA256: artifactDigest(original),
	}}, linkSource, filepath.Join(base, "link-result"), DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if linkResult.Items[0].ReasonCode != ArtifactReasonTransferFailed || linkResult.Status != "partial" {
		t.Fatalf("symlink artifact result=%+v", linkResult)
	}
}

func TestCollectArtifactsEnforcesSizeAndEvidenceContracts(t *testing.T) {
	base := privateTempDir(t)
	sourceDir := filepath.Join(base, "guest-files")
	if err := os.Mkdir(sourceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	source, err := NewLocalArtifactSource(sourceDir)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	spec := artifactTestSpec(t, Artifact{Path: "large.bin", Required: true})
	spec.ArtifactLimitMiB = 1
	destination := filepath.Join(base, "size-result")
	oversized := ArtifactEvidence{Path: "large.bin", Status: ArtifactPresent, Size: (1 << 20) + 1, SHA256: "sha256:" + strings.Repeat("a", 64)}
	result, err := CollectArtifacts(context.Background(), spec, []ArtifactEvidence{oversized}, source, destination, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "partial" || result.Items[0].ReasonCode != ArtifactReasonLimitExceeded || len(result.InfrastructureReasons) != 1 {
		t.Fatalf("oversized artifact result=%+v", result)
	}
	if _, err := os.Lstat(filepath.Join(destination, "large.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oversized artifact was collected: %v", err)
	}

	badEvidence := filepath.Join(base, "bad-evidence")
	if _, err := CollectArtifacts(context.Background(), spec, nil, source, badEvidence, DefaultPolicy()); err == nil {
		t.Fatal("missing guest evidence accepted")
	}
	if _, err := os.Lstat(badEvidence); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid evidence created a destination: %v", err)
	}
}

func TestCollectArtifactsRejectsPrefixConflictsAndPreservesExistingDestination(t *testing.T) {
	spec := artifactTestSpec(t, Artifact{Path: "build", Required: true}, Artifact{Path: "build/output", Required: true})
	if err := spec.Validate(DefaultPolicy()); err == nil || !strings.Contains(err.Error(), "conflict as file and directory") {
		t.Fatalf("prefix-conflicting artifact paths accepted: %v", err)
	}

	base := privateTempDir(t)
	sourceDir := filepath.Join(base, "guest-files")
	if err := os.Mkdir(sourceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	source, err := NewLocalArtifactSource(sourceDir)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	spec = artifactTestSpec(t, Artifact{Path: "missing", Required: false})
	destination := filepath.Join(base, "existing")
	if err := os.Mkdir(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(destination, "marker")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = CollectArtifacts(context.Background(), spec, []ArtifactEvidence{{Path: "missing", Status: ArtifactMissing}}, source, destination, DefaultPolicy())
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing destination error=%v", err)
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "keep" {
		t.Fatalf("existing result changed: %q err=%v", data, err)
	}
}

func artifactTestSpec(t *testing.T, artifacts ...Artifact) Spec {
	t.Helper()
	spec, err := Decode([]byte(validJobJSON))
	if err != nil {
		t.Fatal(err)
	}
	spec.Artifacts = artifacts
	return spec
}

func artifactDigest(data []byte) string {
	digest := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func writePrivateFile(t *testing.T, root, name string, data []byte) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
