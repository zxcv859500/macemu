package job

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
