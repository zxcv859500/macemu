package job

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	ArtifactManifestSchemaVersion = 1
	maxArtifactManifestBytes      = 2 << 20
)

// ArtifactManifest is the exportable index of a job's declared artifacts and
// the host's verified collection outcome. It contains no job environment or
// secret values.
type ArtifactManifest struct {
	SchemaVersion     int              `json:"schema_version"`
	RunID             string           `json:"run_id"`
	JobID             string           `json:"job_id"`
	RequestID         string           `json:"request_id"`
	JobSpecSHA256     string           `json:"job_spec_sha256"`
	ExpectedArtifacts []Artifact       `json:"expected_artifacts"`
	Collection        CollectionResult `json:"collection"`
}

// JobOutputDirectory returns the SPEC-layout path for the ticket's private
// command outputs, artifact manifest, and collected artifacts.
func JobOutputDirectory(ticket DispatchTicket) string {
	return filepath.ToSlash(filepath.Join("jobs", ticket.JobID))
}

// WriteArtifactManifest atomically writes the per-job collection index under
// the private run root. The job ID and canonical spec are validated before
// they are used in a path or persisted.
func WriteArtifactManifest(runDir string, ticket DispatchTicket, spec Spec, collection CollectionResult) error {
	if err := spec.Validate(DefaultPolicy()); err != nil {
		return fmt.Errorf("job artifact manifest: invalid job spec: %w", err)
	}
	if len(spec.Artifacts) == 0 {
		return errors.New("job artifact manifest: job has no declared artifacts")
	}
	if err := validateDispatchTicket(spec, ticket); err != nil {
		return fmt.Errorf("job artifact manifest: %w", err)
	}
	if _, err := ResolveOutcome(OutcomeInput{ExpectedArtifacts: spec.Artifacts, Collection: &collection}); err != nil {
		return fmt.Errorf("job artifact manifest: invalid collection result: %w", err)
	}
	manifest := ArtifactManifest{
		SchemaVersion: ArtifactManifestSchemaVersion, RunID: ticket.RunID, JobID: ticket.JobID,
		RequestID: ticket.RequestID, JobSpecSHA256: ticket.SpecDigest,
		ExpectedArtifacts: append([]Artifact{}, spec.Artifacts...), Collection: collection,
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		return fmt.Errorf("job artifact manifest: encode: %w", err)
	}
	if _, err := canonicalJSONObject(data, maxArtifactManifestBytes); err != nil {
		return fmt.Errorf("job artifact manifest: encoded document is invalid: %w", err)
	}
	runRoot, err := openPrivateDirectory(runDir)
	if err != nil {
		return fmt.Errorf("job artifact manifest: open private run directory: %w", err)
	}
	defer runRoot.Close()
	if err := ensurePrivateSubdirectory(runRoot, "jobs"); err != nil {
		return fmt.Errorf("job artifact manifest: prepare jobs directory: %w", err)
	}
	outputDirectory := JobOutputDirectory(ticket)
	if err := ensurePrivateSubdirectory(runRoot, filepath.FromSlash(outputDirectory)); err != nil {
		return fmt.Errorf("job artifact manifest: prepare job output directory: %w", err)
	}
	outputRoot, err := runRoot.OpenRoot(filepath.FromSlash(outputDirectory))
	if err != nil {
		return fmt.Errorf("job artifact manifest: open job output directory: %w", err)
	}
	defer outputRoot.Close()
	const manifestName = "artifacts-manifest.json"
	if _, err := outputRoot.Lstat(manifestName); err == nil {
		return fmt.Errorf("job artifact manifest: file already exists: %w", fs.ErrExist)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("job artifact manifest: inspect destination: %w", err)
	}
	temporary, err := randomHexID(".artifacts-manifest-", 8)
	if err != nil {
		return err
	}
	temporary += ".tmp"
	file, err := outputRoot.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("job artifact manifest: create temporary file: %w", err)
	}
	keep := false
	defer func() {
		if !keep {
			_ = outputRoot.Remove(temporary)
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return fmt.Errorf("job artifact manifest: set private mode: %w", err)
	}
	if err := writeAll(file, data); err != nil {
		_ = file.Close()
		return fmt.Errorf("job artifact manifest: write: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("job artifact manifest: sync: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("job artifact manifest: close: %w", err)
	}
	// Link publishes the fully synced inode atomically and fails with EEXIST
	// instead of replacing a manifest created concurrently by another writer.
	if err := outputRoot.Link(temporary, manifestName); err != nil {
		return fmt.Errorf("job artifact manifest: publish: %w", err)
	}
	if err := outputRoot.Remove(temporary); err != nil {
		return fmt.Errorf("job artifact manifest: remove temporary link: %w", err)
	}
	keep = true
	if err := syncOutputDirectory(filepath.Join(runDir, filepath.FromSlash(outputDirectory))); err != nil {
		return fmt.Errorf("job artifact manifest: sync output directory: %w", err)
	}
	return nil
}
