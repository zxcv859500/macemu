package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/guestprotocol"
	"github.com/zxcv859500/macemu/internal/job"
)

func TestGuestRunnerCleanupRemovesOnlyTheJobTreeAndIsIdempotent(t *testing.T) {
	runRoot := t.TempDir()
	if err := os.Chmod(runRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	jobRoot := filepath.Join(runRoot, guestprotocol.GuestJobRootName)
	project := filepath.Join(jobRoot, "project")
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "output.bin"), []byte("job output"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "keep.bin")
	if err := os.WriteFile(outsideFile, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(project, "external")); err != nil {
		t.Fatal(err)
	}
	runner := filepath.Join(runRoot, "macemu-guest-runner")
	if err := os.WriteFile(runner, []byte("runner"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := removeGuestJobTree(runRoot); err != nil {
		t.Fatalf("removeGuestJobTree: %v", err)
	}
	if _, err := os.Lstat(jobRoot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("job tree remains: %v", err)
	}
	if data, err := os.ReadFile(outsideFile); err != nil || string(data) != "outside" {
		t.Fatalf("cleanup followed a symlink outside the job tree: data=%q err=%v", data, err)
	}
	if data, err := os.ReadFile(runner); err != nil || string(data) != "runner" {
		t.Fatalf("cleanup removed the deployed helper: data=%q err=%v", data, err)
	}
	if err := removeGuestJobTree(runRoot); err != nil {
		t.Fatalf("idempotent second cleanup: %v", err)
	}
}

func TestGuestRunnerCleanupRejectsSymlinkAndInsecureRunRoots(t *testing.T) {
	target := t.TempDir()
	if err := os.Chmod(target, 0o700); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(t.TempDir(), "run-root-link")
	if err := os.Symlink(target, symlink); err != nil {
		t.Fatal(err)
	}
	if err := removeGuestJobTree(symlink); err == nil {
		t.Fatal("accepted a symlinked run root")
	}
	insecure := t.TempDir()
	if err := os.Chmod(insecure, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := removeGuestJobTree(insecure); err == nil {
		t.Fatal("accepted a group/world accessible run root")
	}
}

func TestGuestRunnerCleanupCommandRejectsMismatchedRunRoot(t *testing.T) {
	runRoot := guestprotocol.GuestRunnerRemotePrefix + strings.Repeat("b", 64)
	request, err := guestprotocol.NewCleanupRequest(job.DispatchTicket{
		RunID: "run-cleanup", JobID: "job-0123456789abcdef0123456789abcdef", RequestID: "request-cleanup",
		Nonce: strings.Repeat("c", 64), SpecDigest: "sha256:" + strings.Repeat("d", 64),
	}, guestprotocol.GuestRunnerRemotePrefix+strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := guestprotocol.EncodeCleanupRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := cleanupJobTreeWithStreams(runRoot, bytes.NewReader(encoded), &stdout, &stderr); code != 2 {
		t.Fatalf("mismatched run root exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("mismatched cleanup wrote a success response: %q", stdout.String())
	}
}

func TestGuestRunnerSourceExtractionModeEmitsArchiveResult(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	archiveBytes := sourceExtractionTestArchive(t)
	archivePath := filepath.Join(root, "source.tar")
	if err := os.WriteFile(archivePath, archiveBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	spec := sourceExtractionTestSpec(archiveBytes)
	requestLine := sourceExtractionRequestLine(t, spec)
	var stdout, stderr bytes.Buffer
	called := false
	extract := func(_ context.Context, archiveRoot, destination string, got job.Spec) (job.ArchiveResult, error) {
		called = true
		if archiveRoot != root || destination != filepath.Join(root, guestprotocol.GuestJobRootName) {
			t.Fatalf("extract roots=%q %q", archiveRoot, destination)
		}
		if got.Source.SHA256 != spec.Source.SHA256 || got.Source.Archive != spec.Source.Archive {
			t.Fatalf("extract spec=%+v", got)
		}
		if err := os.MkdirAll(filepath.Join(destination, got.WorkingDirectory), 0o700); err != nil {
			t.Fatalf("create extracted working directory: %v", err)
		}
		return job.ArchiveResult{SHA256: spec.Source.SHA256, ArchiveBytes: int64(len(archiveBytes)), Files: 1}, nil
	}
	if code := extractSourceWithArchiveExtractor(root, bytes.NewReader(requestLine), &stdout, &stderr, extract); code != 0 {
		t.Fatalf("extractSource exit=%d stderr=%q", code, stderr.String())
	}
	if !called {
		t.Fatal("archive extractor was not called")
	}
	result, err := guestprotocol.DecodeSourceExtractResult(stdout.Bytes())
	if err != nil {
		t.Fatalf("decode extraction response: %v; stdout=%q", err, stdout.String())
	}
	if result.JobRoot != filepath.Join(root, guestprotocol.GuestJobRootName) || result.Archive.SHA256 != spec.Source.SHA256 || result.Archive.ArchiveBytes != int64(len(archiveBytes)) {
		t.Fatalf("extraction result=%+v", result)
	}
}

func TestGuestRunnerSourceExtractionRejectsMissingOrEscapingWorkingDirectory(t *testing.T) {
	archiveBytes := sourceExtractionTestArchive(t)
	t.Run("missing", func(t *testing.T) {
		root := privateSourceRoot(t, archiveBytes)
		spec := sourceExtractionTestSpec(archiveBytes)
		archive := job.ArchiveResult{SHA256: spec.Source.SHA256, ArchiveBytes: int64(len(archiveBytes)), Files: 1}
		requestLine := sourceExtractionRequestLine(t, spec)
		var stdout, stderr bytes.Buffer
		extract := func(_ context.Context, _, destination string, _ job.Spec) (job.ArchiveResult, error) {
			if err := os.Mkdir(destination, 0o700); err != nil {
				return job.ArchiveResult{}, err
			}
			return archive, nil
		}
		if code := extractSourceWithArchiveExtractor(root, bytes.NewReader(requestLine), &stdout, &stderr, extract); code != 4 {
			t.Fatalf("missing working directory exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if stdout.Len() != 0 {
			t.Fatalf("missing working directory produced a success response: %q", stdout.String())
		}
	})
	t.Run("symlink escapes root", func(t *testing.T) {
		root := privateSourceRoot(t, archiveBytes)
		spec := sourceExtractionTestSpec(archiveBytes)
		archive := job.ArchiveResult{SHA256: spec.Source.SHA256, ArchiveBytes: int64(len(archiveBytes)), Files: 1}
		requestLine := sourceExtractionRequestLine(t, spec)
		outside := t.TempDir()
		var stdout, stderr bytes.Buffer
		extract := func(_ context.Context, _, destination string, _ job.Spec) (job.ArchiveResult, error) {
			if err := os.Mkdir(destination, 0o700); err != nil {
				return job.ArchiveResult{}, err
			}
			if err := os.Symlink(outside, filepath.Join(destination, spec.WorkingDirectory)); err != nil {
				return job.ArchiveResult{}, err
			}
			return archive, nil
		}
		if code := extractSourceWithArchiveExtractor(root, bytes.NewReader(requestLine), &stdout, &stderr, extract); code != 4 {
			t.Fatalf("escaping working directory exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if stdout.Len() != 0 {
			t.Fatalf("escaping working directory produced a success response: %q", stdout.String())
		}
	})
}

func TestGuestRunnerSourceExtractionRejectsTicketMismatchAndReservedPath(t *testing.T) {
	archiveBytes := sourceExtractionTestArchive(t)
	t.Run("ticket mismatch", func(t *testing.T) {
		root := privateSourceRoot(t, archiveBytes)
		spec := sourceExtractionTestSpec(archiveBytes)
		request := sourceExtractionRequest(t, spec)
		request.SpecDigest = "sha256:" + strings.Repeat("0", 64)
		data, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		if code := extractSourceWithStreams(root, bytes.NewReader(append(data, '\n')), &stdout, &stderr); code == 0 {
			t.Fatalf("mismatched ticket succeeded: %s", stdout.String())
		}
		if _, err := os.Stat(filepath.Join(root, guestprotocol.GuestJobRootName)); !os.IsNotExist(err) {
			t.Fatalf("mismatched ticket created extraction output: %v", err)
		}
	})
	t.Run("reserved source path", func(t *testing.T) {
		root := privateSourceRoot(t, archiveBytes)
		spec := sourceExtractionTestSpec(archiveBytes)
		spec.Source.Archive = guestprotocol.GuestJobRootName
		var stdout, stderr bytes.Buffer
		if code := extractSourceWithStreams(root, bytes.NewReader(sourceExtractionRequestLine(t, spec)), &stdout, &stderr); code == 0 {
			t.Fatalf("reserved source path succeeded: %s", stdout.String())
		}
		if !strings.Contains(stderr.String(), "reserved path") {
			t.Fatalf("reserved path error=%q", stderr.String())
		}
		if _, err := os.Stat(filepath.Join(root, guestprotocol.GuestJobRootName)); !os.IsNotExist(err) {
			t.Fatalf("reserved source path created extraction output: %v", err)
		}
	})
}

func TestGuestRunnerArtifactInspectionReportsPresentMissingAndUnsafePaths(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "project"), 0o700); err != nil {
		t.Fatal(err)
	}
	content := []byte("artifact bytes")
	if err := os.WriteFile(filepath.Join(root, "project", "result.bin"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.bin"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "project", "escape")); err != nil {
		t.Fatal(err)
	}
	spec := sourceExtractionTestSpec(sourceExtractionTestArchive(t))
	spec.Artifacts = []job.Artifact{
		{Path: "project/result.bin", Required: true},
		{Path: "project/missing.bin"},
		{Path: "project/escape/secret.bin"},
	}
	requestLine := artifactInspectionRequestLine(t, spec)
	var stdout, stderr bytes.Buffer
	if code := inspectArtifactsWithStreams(root, bytes.NewReader(requestLine), &stdout, &stderr); code != 0 {
		t.Fatalf("inspect artifacts exit=%d stderr=%q", code, stderr.String())
	}
	result, err := guestprotocol.DecodeArtifactInspectResult(stdout.Bytes())
	if err != nil {
		t.Fatalf("decode inspection evidence: %v; stdout=%q", err, stdout.String())
	}
	if len(result.Evidence) != 3 || result.Evidence[0].Status != job.ArtifactPresent || result.Evidence[0].Size != int64(len(content)) ||
		result.Evidence[0].SHA256 != artifactDigestForRunner(content) || result.Evidence[1] != (job.ArtifactEvidence{Path: "project/missing.bin", Status: job.ArtifactMissing}) ||
		result.Evidence[2] != (job.ArtifactEvidence{Path: "project/escape/secret.bin", Status: job.ArtifactUnknown}) {
		t.Fatalf("inspection evidence=%+v", result.Evidence)
	}
	if err := job.ValidateArtifactEvidence(spec, result.Evidence); err != nil {
		t.Fatalf("validate evidence: %v", err)
	}
}

func TestGuestRunnerArtifactInspectionRejectsMismatchedTicketAndUnsafeRoot(t *testing.T) {
	archiveBytes := sourceExtractionTestArchive(t)
	spec := sourceExtractionTestSpec(archiveBytes)
	spec.Artifacts = []job.Artifact{{Path: "project/result.bin", Required: true}}
	request, _, err := guestprotocol.DecodeArtifactInspectRequest(artifactInspectionRequestLine(t, spec))
	if err != nil {
		t.Fatal(err)
	}
	requestLine, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		root string
		data []byte
	}{
		{name: "ticket mismatch", root: privateSourceRoot(t, archiveBytes), data: append(requestLine, '\n')},
		{name: "unsafe root", root: t.TempDir() + "/../unsafe", data: artifactInspectionRequestLine(t, spec)},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := test.data
			if test.name == "ticket mismatch" {
				var value guestprotocol.ArtifactInspectRequest
				if err := json.Unmarshal(data, &value); err != nil {
					t.Fatal(err)
				}
				value.SpecDigest = "sha256:" + strings.Repeat("0", 64)
				data, err = json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				data = append(data, '\n')
			}
			var stdout, stderr bytes.Buffer
			if code := inspectArtifactsWithStreams(test.root, bytes.NewReader(data), &stdout, &stderr); code == 0 {
				t.Fatalf("invalid inspection succeeded with %q", stdout.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("invalid inspection returned evidence %q", stdout.String())
			}
		})
	}
}

func TestGuestRunnerArtifactReadStreamsOnlyTicketedBytes(t *testing.T) {
	root := privateSourceRoot(t, sourceExtractionTestArchive(t))
	jobRoot := filepath.Join(root, guestprotocol.GuestJobRootName)
	if err := os.Mkdir(jobRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(jobRoot, "project"), 0o700); err != nil {
		t.Fatal(err)
	}
	content := []byte{0, 1, 2, '\n', 0xff, 0x7f}
	if err := os.WriteFile(filepath.Join(jobRoot, "project", "result.bin"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	spec := sourceExtractionTestSpec(sourceExtractionTestArchive(t))
	spec.Artifacts = []job.Artifact{{Path: "project/result.bin", Required: true}}
	evidence := job.ArtifactEvidence{Path: "project/result.bin", Status: job.ArtifactPresent, Size: int64(len(content)), SHA256: artifactDigestForRunner(content)}
	requestLine := artifactReadRequestLine(t, spec, evidence)
	var stdout, stderr bytes.Buffer
	if code := readArtifactWithStreams(jobRoot, bytes.NewReader(requestLine), &stdout, &stderr); code != 0 {
		t.Fatalf("read artifact exit=%d stderr=%q", code, stderr.String())
	}
	if !bytes.Equal(stdout.Bytes(), content) || stderr.Len() != 0 {
		t.Fatalf("artifact stream=%v stderr=%q", stdout.Bytes(), stderr.String())
	}
}

func TestGuestRunnerArtifactReadRejectsTamperingBeforeStreaming(t *testing.T) {
	archive := sourceExtractionTestArchive(t)
	root := privateSourceRoot(t, archive)
	jobRoot := filepath.Join(root, guestprotocol.GuestJobRootName)
	if err := os.Mkdir(jobRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(jobRoot, "project"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jobRoot, "project", "result.bin"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := sourceExtractionTestSpec(archive)
	spec.Artifacts = []job.Artifact{{Path: "project/result.bin", Required: true}}
	wasInspected := []byte("original")
	evidence := job.ArtifactEvidence{Path: "project/result.bin", Status: job.ArtifactPresent, Size: int64(len(wasInspected)), SHA256: artifactDigestForRunner(wasInspected)}
	var stdout, stderr bytes.Buffer
	if code := readArtifactWithStreams(jobRoot, bytes.NewReader(artifactReadRequestLine(t, spec, evidence)), &stdout, &stderr); code == 0 {
		t.Fatalf("tampered artifact read succeeded with %q", stdout.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("tampered artifact bytes were streamed before verification: %q", stdout.Bytes())
	}
}

func privateSourceRoot(t *testing.T, archiveBytes []byte) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "source.tar"), archiveBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

func sourceExtractionTestArchive(t *testing.T) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := tar.NewWriter(&output)
	content := []byte("#!/bin/sh\nprintf ok\n")
	if err := writer.WriteHeader(&tar.Header{Name: "project/tool", Mode: 0o700, Size: int64(len(content)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func sourceExtractionTestSpec(archiveBytes []byte) job.Spec {
	digest := sha256.Sum256(archiveBytes)
	return job.Spec{
		SchemaVersion: job.SchemaVersion, RequestID: "request-extract-runner",
		Profile:          job.Profile{Name: "native-cli", Version: 1},
		Source:           job.Source{Archive: "source.tar", SHA256: hex.EncodeToString(digest[:])},
		WorkingDirectory: "project", Commands: []job.Command{{Argv: []string{"./tool"}, TimeoutSeconds: 30}},
		Environment: map[string]string{}, SecretRefs: []string{}, Artifacts: []job.Artifact{},
		ArtifactLimitMiB: 1, TimeoutSeconds: 60,
	}
}

func sourceExtractionRequest(t *testing.T, spec job.Spec) guestprotocol.SourceExtractRequest {
	t.Helper()
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ticket := job.DispatchTicket{
		RunID: "run-source-extract", JobID: "job-0123456789abcdef0123456789abcdef",
		RequestID: spec.RequestID, SpecDigest: identity.Digest,
		Nonce: strings.Repeat("a", 64), SpecJSON: identity.JSON,
	}
	request, err := guestprotocol.NewSourceExtractRequest(ticket, spec)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func sourceExtractionRequestLine(t *testing.T, spec job.Spec) []byte {
	t.Helper()
	encoded, err := guestprotocol.EncodeSourceExtractRequest(sourceExtractionRequest(t, spec))
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func artifactInspectionRequestLine(t *testing.T, spec job.Spec) []byte {
	t.Helper()
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ticket := job.DispatchTicket{
		RunID: "run-artifact-inspect", JobID: "job-0123456789abcdef0123456789abcdef",
		RequestID: spec.RequestID, SpecDigest: identity.Digest,
		Nonce: strings.Repeat("b", 64), SpecJSON: identity.JSON,
	}
	request, err := guestprotocol.NewArtifactInspectRequest(ticket, spec)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := guestprotocol.EncodeArtifactInspectRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func artifactReadRequestLine(t *testing.T, spec job.Spec, evidence job.ArtifactEvidence) []byte {
	t.Helper()
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ticket := job.DispatchTicket{
		RunID: "run-artifact-read", JobID: "job-0123456789abcdef0123456789abcdef",
		RequestID: spec.RequestID, SpecDigest: identity.Digest,
		Nonce: strings.Repeat("c", 64), SpecJSON: identity.JSON,
	}
	request, err := guestprotocol.NewArtifactReadRequest(ticket, spec, evidence)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := guestprotocol.EncodeArtifactReadRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func artifactDigestForRunner(data []byte) string {
	digest := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(digest[:])
}
