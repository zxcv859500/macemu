package artifactsexport

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/job"
)

func TestWriteExportsAllowlistedResultsAndArtifactsOnly(t *testing.T) {
	runDir, ticket, spec, artifactBytes := exportFixture(t)
	for name, content := range map[string]string{
		"journal/run-export-001/events.jsonl": "event\n",
		"stdout.log":                          "qemu stdout\n",
		"stderr.log":                          "qemu stderr\n",
		"serial.log":                          "serial bytes\n",
		"qmp.jsonl":                           "qmp bytes\n",
		"daemon.json":                         `{"private":"config"}`,
		"job.json":                            `{"environment":{"TOKEN":"value"}}`,
		"job.lock":                            "lock",
		"disk.raw":                            "base disk",
		"private/ssh-key":                     "private key",
		".macemu-source-request-export-001.archive": "source archive",
	} {
		writePrivate(t, runDir, name, []byte(content))
	}
	writePrivate(t, runDir, filepath.ToSlash(filepath.Join(job.JobOutputDirectory(ticket), "commands", "000", "stdout.log")), []byte("native output\n"))
	writePrivate(t, runDir, filepath.ToSlash(filepath.Join(job.JobOutputDirectory(ticket), "commands", "000", "stderr.log")), []byte(""))
	writePrivate(t, runDir, filepath.ToSlash(filepath.Join(job.JobOutputDirectory(ticket), "artifacts", "nested", "result.bin")), artifactBytes)
	if err := job.WriteArtifactManifest(runDir, ticket, spec, exportCollection(artifactBytes)); err != nil {
		t.Fatal(err)
	}
	writeFinalizedExportResult(t, runDir, ticket, spec, exportCollection(artifactBytes))
	outputPath := filepath.Join(t.TempDir(), "result.tar")
	result, err := Write(runDir, ticket.RunID, outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if result.Path != outputPath || result.SizeBytes <= 0 || len(result.SHA256) != 64 || len(result.Entries) < 8 {
		t.Fatalf("export result=%+v", result)
	}
	info, err := os.Stat(outputPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("archive permissions info=%v err=%v", info, err)
	}
	archive, err := os.Open(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	reader := tar.NewReader(archive)
	files := map[string][]byte{}
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(header.Name, "private") || strings.Contains(header.Name, "disk.raw") || header.Name == "daemon.json" || header.Name == "job.json" || header.Name == "job.lock" {
			t.Fatalf("private or excluded path exported: %q", header.Name)
		}
		content, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		files[header.Name] = content
	}
	manifestPath := filepath.ToSlash(filepath.Join(job.JobOutputDirectory(ticket), "artifacts-manifest.json"))
	artifactPath := filepath.ToSlash(filepath.Join(job.JobOutputDirectory(ticket), "artifacts", "nested", "result.bin"))
	if len(files["result.json"]) == 0 || string(files["qemu.stdout.log"]) != "qemu stdout\n" ||
		string(files[artifactPath]) != string(artifactBytes) || len(files[manifestPath]) == 0 {
		t.Fatalf("missing or changed exported file: files=%v", sortedKeys(files))
	}
	if !contains(result.Entries, "result.json") || !contains(result.Entries, "events.jsonl") || !contains(result.Entries, "qemu.stderr.log") || !contains(result.Entries, "qmp-events.jsonl") {
		t.Fatalf("export entries do not use SPEC result/log paths: %v", result.Entries)
	}
	digest := sha256.Sum256(mustRead(t, outputPath))
	if result.SHA256 != hex.EncodeToString(digest[:]) {
		t.Fatalf("archive digest=%q, want %x", result.SHA256, digest)
	}
}

func TestWriteRejectsChangedCollectedArtifactAndDoesNotPublish(t *testing.T) {
	runDir, ticket, spec, _ := exportFixture(t)
	writePrivate(t, runDir, "journal/run-export-001/events.jsonl", []byte("event\n"))
	artifactPath := filepath.Join(runDir, filepath.FromSlash(job.JobOutputDirectory(ticket)), "artifacts", "nested", "result.bin")
	writePrivate(t, runDir, filepath.ToSlash(filepath.Join(job.JobOutputDirectory(ticket), "artifacts", "nested", "result.bin")), []byte("tampered"))
	if err := job.WriteArtifactManifest(runDir, ticket, spec, exportCollection([]byte("original"))); err != nil {
		t.Fatal(err)
	}
	writeFinalizedExportResult(t, runDir, ticket, spec, exportCollection([]byte("original")))
	outputPath := filepath.Join(t.TempDir(), "result.tar")
	if _, err := Write(runDir, ticket.RunID, outputPath); err == nil || !strings.Contains(err.Error(), "manifest digest") {
		t.Fatalf("changed artifact export error=%v", err)
	}
	if _, err := os.Lstat(outputPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed export published output: %v", err)
	}
	if _, err := os.Lstat(artifactPath); err != nil {
		t.Fatal(err)
	}
}

func TestWriteRejectsSymlinkedArtifactPath(t *testing.T) {
	runDir, ticket, spec, artifactBytes := exportFixture(t)
	writePrivate(t, runDir, "journal/run-export-001/events.jsonl", []byte("event\n"))
	outside := filepath.Join(t.TempDir(), "outside.bin")
	if err := os.WriteFile(outside, artifactBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	jobRoot := filepath.Join(runDir, filepath.FromSlash(job.JobOutputDirectory(ticket)))
	if err := os.MkdirAll(filepath.Join(jobRoot, "artifacts", "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(jobRoot, "artifacts", "nested", "result.bin")); err != nil {
		t.Fatal(err)
	}
	if err := job.WriteArtifactManifest(runDir, ticket, spec, exportCollection(artifactBytes)); err != nil {
		t.Fatal(err)
	}
	writeFinalizedExportResult(t, runDir, ticket, spec, exportCollection(artifactBytes))
	if _, err := Write(runDir, ticket.RunID, filepath.Join(t.TempDir(), "result.tar")); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlinked artifact export error=%v", err)
	}
}

func TestWriteRequiresFinalResultAndDoesNotFollowOutputSymlink(t *testing.T) {
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Write(runDir, "run-empty", filepath.Join(t.TempDir(), "empty.tar")); err == nil || !strings.Contains(err.Error(), "finalized run result") {
		t.Fatalf("missing result error=%v", err)
	}
	writePrivate(t, runDir, "journal/run-empty/result.json", []byte(`{"run_id":"run-empty"}`))
	parent := t.TempDir()
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(parent, "result.tar")
	if err := os.Symlink(target, output); err != nil {
		t.Fatal(err)
	}
	if _, err := Write(runDir, "run-empty", output); err == nil || !strings.Contains(err.Error(), "non-symlink") {
		t.Fatalf("output symlink error=%v", err)
	}
	if content := string(mustRead(t, target)); content != "keep" {
		t.Fatalf("symlink target changed to %q", content)
	}
}

func writeFinalizedExportResult(t *testing.T, runDir string, ticket job.DispatchTicket, spec job.Spec, collection job.CollectionResult) {
	t.Helper()
	document := job.JobResultDocument{
		SchemaVersion: job.JobResultSchemaVersion, RunID: ticket.RunID, JobID: ticket.JobID,
		RequestID: ticket.RequestID, JobSpecDigest: ticket.SpecDigest,
		ExpectedArtifacts: append([]job.Artifact{}, spec.Artifacts...), Collection: &collection,
	}
	result := struct {
		RunID         string                 `json:"run_id"`
		JobID         *string                `json:"job_id"`
		RequestID     *string                `json:"request_id"`
		JobSpecDigest *string                `json:"job_spec_digest"`
		JobResult     *job.JobResultDocument `json:"job_result"`
	}{
		RunID: ticket.RunID, JobID: &document.JobID, RequestID: &document.RequestID,
		JobSpecDigest: &document.JobSpecDigest, JobResult: &document,
	}
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	writePrivate(t, runDir, filepath.ToSlash(filepath.Join("journal", ticket.RunID, "result.json")), data)
}

func exportFixture(t *testing.T) (string, job.DispatchTicket, job.Spec, []byte) {
	t.Helper()
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	spec := job.Spec{
		SchemaVersion: job.SchemaVersion, RequestID: "request-export-001",
		Profile:          job.Profile{Name: "native-cli", Version: 1},
		Source:           job.Source{Archive: "source.tar", SHA256: strings.Repeat("a", 64)},
		WorkingDirectory: "project", Commands: []job.Command{{Argv: []string{"/usr/bin/true"}, TimeoutSeconds: 30}},
		Environment: map[string]string{}, SecretRefs: []string{}, Artifacts: []job.Artifact{{Path: "nested/result.bin", Required: true}},
		ArtifactLimitMiB: 1, TimeoutSeconds: 60,
	}
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ticket := job.DispatchTicket{
		RunID: "run-export-001", JobID: "job-0123456789abcdef0123456789abcdef",
		RequestID: spec.RequestID, SpecDigest: identity.Digest, Nonce: strings.Repeat("b", 64), SpecJSON: identity.JSON,
	}
	artifactBytes := []byte("verified artifact bytes")
	return runDir, ticket, spec, artifactBytes
}

func exportCollection(data []byte) job.CollectionResult {
	digest := sha256.Sum256(data)
	return job.CollectionResult{
		Status: "complete", BytesCollected: int64(len(data)), RequiredMissing: []string{}, Warnings: []string{}, InfrastructureReasons: []string{},
		Items: []job.ArtifactItemResult{{Path: "nested/result.bin", Required: true, Status: job.ArtifactCollected, Size: int64(len(data)), SHA256: "sha256:" + hex.EncodeToString(digest[:])}},
	}
}

func writePrivate(t *testing.T, root, name string, data []byte) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustRead(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func sortedKeys(values map[string][]byte) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
