package artifactsexport

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/job"
)

type generatedArchiveEntry struct {
	data  []byte
	parts []commandLogPart
	size  int64
}

type commandLogPart struct {
	index  int
	offset int64
	path   string
	size   int64
	sha256 string
}

type exportedJobMetadata struct {
	SchemaVersion     int            `json:"schema_version"`
	Sanitized         bool           `json:"sanitized"`
	RunID             string         `json:"run_id"`
	JobID             string         `json:"job_id"`
	RequestID         string         `json:"request_id"`
	JobSpecSHA256     string         `json:"job_spec_sha256"`
	Profile           job.Profile    `json:"profile"`
	SourceSHA256      string         `json:"source_sha256"`
	JobTimeoutSeconds int            `json:"job_timeout_seconds"`
	CommandCount      int            `json:"command_count"`
	ExpectedArtifacts []job.Artifact `json:"expected_artifacts"`
}

type exportedJobExit struct {
	SchemaVersion         int                  `json:"schema_version"`
	Outcome               job.Outcome          `json:"outcome"`
	PrimaryReasonCode     string               `json:"primary_reason_code"`
	GuestJobOutcome       job.GuestJobOutcome  `json:"guest_job_outcome"`
	GuestExitCode         *int                 `json:"guest_exit_code"`
	TerminationSignal     *string              `json:"termination_signal"`
	ExecutionState        *string              `json:"execution_state"`
	TransportError        bool                 `json:"transport_error"`
	InfrastructureReasons []string             `json:"infrastructure_reasons"`
	CleanupReasonCodes    []string             `json:"cleanup_reason_codes"`
	Commands              []exportedJobCommand `json:"commands"`
}

type exportedJobCommand struct {
	Index              int                    `json:"index"`
	Status             string                 `json:"status"`
	TimeoutSeconds     int                    `json:"timeout_seconds"`
	ExitCode           *int                   `json:"exit_code"`
	TerminationSignal  *string                `json:"termination_signal"`
	StartedAtUTC       *string                `json:"started_at_utc"`
	EndedAtUTC         *string                `json:"ended_at_utc"`
	DurationNanos      int64                  `json:"duration_nanos"`
	Stdout             *exportedCommandOutput `json:"stdout"`
	Stderr             *exportedCommandOutput `json:"stderr"`
	TransportError     bool                   `json:"transport_error"`
	OutputCaptureError bool                   `json:"output_capture_error"`
}

type exportedCommandOutput struct {
	Path            string `json:"path"`
	OffsetBytes     int64  `json:"offset_bytes"`
	SizeBytes       int64  `json:"size_bytes"`
	SHA256          string `json:"sha256"`
	DiscardedBytes  int64  `json:"discarded_bytes"`
	Truncated       bool   `json:"truncated"`
	CollectionError bool   `json:"collection_error"`
}

type exportedAssertions struct {
	SchemaVersion int                      `json:"schema_version"`
	Profile       job.Profile              `json:"profile"`
	Assertions    []job.JobAssertionResult `json:"assertions"`
}

func appendGeneratedJobBundle(root *os.Root, jobPath string, result job.JobResultDocument, entries *[]string, generated map[string]generatedArchiveEntry) error {
	if result.OutputDirectory != nil && *result.OutputDirectory != jobPath {
		return errors.New("artifact export: finalized job output directory does not match its archive path")
	}
	metadata := exportedJobMetadata{
		SchemaVersion: 1, Sanitized: true, RunID: result.RunID, JobID: result.JobID,
		RequestID: result.RequestID, JobSpecSHA256: result.JobSpecDigest, Profile: result.Profile,
		SourceSHA256: result.SourceSHA256, JobTimeoutSeconds: result.JobTimeoutSeconds,
		CommandCount: len(result.Commands), ExpectedArtifacts: append([]job.Artifact{}, result.ExpectedArtifacts...),
	}
	metadataData, err := json.Marshal(metadata)
	if err != nil {
		return fmt.Errorf("artifact export: encode sanitized job metadata: %w", err)
	}
	var capturedBytes, discardedBytes int64
	for index, command := range result.Commands {
		if command.Index != index {
			return errors.New("artifact export: finalized command indexes are not sequential")
		}
		for _, output := range []*job.CommandOutput{command.Stdout, command.Stderr} {
			if output == nil {
				continue
			}
			if output.SizeBytes < 0 || output.DiscardedBytes < 0 || output.Truncated != (output.DiscardedBytes > 0) ||
				output.SizeBytes > job.DefaultPolicy().MaxCommandOutputBytes-capturedBytes || output.DiscardedBytes > int64(^uint64(0)>>1)-discardedBytes {
				return errors.New("artifact export: finalized command output accounting is invalid")
			}
			capturedBytes += output.SizeBytes
			discardedBytes += output.DiscardedBytes
		}
	}
	if capturedBytes != result.BytesCaptured || discardedBytes != result.BytesDiscarded {
		return errors.New("artifact export: finalized command output accounting does not match the job result")
	}
	stdout, err := commandLogParts(jobPath, result.Commands, true)
	if err != nil {
		return err
	}
	stderr, err := commandLogParts(jobPath, result.Commands, false)
	if err != nil {
		return err
	}
	exitData, err := json.Marshal(exportedJobExit{
		SchemaVersion: 1, Outcome: result.Outcome, PrimaryReasonCode: result.PrimaryReasonCode,
		GuestJobOutcome: result.GuestJobOutcome, GuestExitCode: result.GuestExitCode,
		TerminationSignal: result.TerminationSignal, ExecutionState: result.ExecutionState,
		TransportError: result.TransportError, InfrastructureReasons: append([]string{}, result.InfrastructureReasons...),
		CleanupReasonCodes: append([]string{}, result.CleanupReasonCodes...),
		Commands:           exportCommandResults(result.Commands, stdout, stderr),
	})
	if err != nil {
		return fmt.Errorf("artifact export: encode job exit record: %w", err)
	}
	assertionData, err := json.Marshal(exportedAssertions{
		SchemaVersion: 1, Profile: result.Profile, Assertions: append([]job.JobAssertionResult{}, result.Assertions...),
	})
	if err != nil {
		return fmt.Errorf("artifact export: encode job assertions: %w", err)
	}
	for name, data := range map[string][]byte{
		path.Join(jobPath, "job.json"):        metadataData,
		path.Join(jobPath, "exit.json"):       exitData,
		path.Join(jobPath, "assertions.json"): assertionData,
	} {
		if err := appendGeneratedEntry(root, name, generatedArchiveEntry{data: data, size: int64(len(data))}, entries, generated); err != nil {
			return err
		}
	}
	if err := appendGeneratedEntry(root, path.Join(jobPath, "stdout.log"), stdout, entries, generated); err != nil {
		return err
	}
	return appendGeneratedEntry(root, path.Join(jobPath, "stderr.log"), stderr, entries, generated)
}

func appendGeneratedArtifactManifest(root *os.Root, jobPath string, result job.JobResultDocument, entries *[]string, generated map[string]generatedArchiveEntry) error {
	collection := result.Collection
	if collection == nil {
		if len(result.ExpectedArtifacts) == 0 {
			collection = &job.CollectionResult{
				Status: "complete", RequiredMissing: []string{}, Warnings: []string{},
				InfrastructureReasons: []string{}, Items: []job.ArtifactItemResult{},
			}
		} else {
			collection = &job.CollectionResult{
				Status: "partial", RequiredMissing: []string{}, Warnings: []string{},
				InfrastructureReasons: []string{job.ArtifactReasonGuestUnknown},
				Items:                 make([]job.ArtifactItemResult, 0, len(result.ExpectedArtifacts)),
			}
			for _, artifact := range result.ExpectedArtifacts {
				collection.Items = append(collection.Items, job.ArtifactItemResult{
					Path: artifact.Path, Required: artifact.Required, Status: job.ArtifactCollectionError,
					ReasonCode: job.ArtifactReasonGuestUnknown,
				})
			}
		}
	}
	if _, err := job.ResolveOutcome(job.OutcomeInput{
		ExpectedArtifacts: result.ExpectedArtifacts, Collection: collection,
	}); err != nil {
		return fmt.Errorf("artifact export: finalized artifact collection is invalid: %w", err)
	}
	manifest, err := json.Marshal(job.ArtifactManifest{
		SchemaVersion: job.ArtifactManifestSchemaVersion, RunID: result.RunID, JobID: result.JobID,
		RequestID: result.RequestID, JobSpecSHA256: result.JobSpecDigest,
		ExpectedArtifacts: append([]job.Artifact{}, result.ExpectedArtifacts...), Collection: *collection,
	})
	if err != nil {
		return fmt.Errorf("artifact export: encode artifact manifest: %w", err)
	}
	return appendGeneratedEntry(root, path.Join(jobPath, "artifacts-manifest.json"), generatedArchiveEntry{
		data: manifest, size: int64(len(manifest)),
	}, entries, generated)
}

func commandLogParts(jobPath string, commands []job.JobCommandResult, stdout bool) (generatedArchiveEntry, error) {
	streamName := "stderr.log"
	if stdout {
		streamName = "stdout.log"
	}
	entry := generatedArchiveEntry{data: []byte{}}
	for index, command := range commands {
		if command.Index != index {
			return generatedArchiveEntry{}, errors.New("artifact export: finalized command indexes are not sequential")
		}
		output := command.Stderr
		if stdout {
			output = command.Stdout
		}
		if output == nil {
			continue
		}
		expected := path.Join("commands", fmt.Sprintf("%03d", index), streamName)
		if output.Path != expected || output.SizeBytes < 0 || output.DiscardedBytes < 0 ||
			output.Truncated != (output.DiscardedBytes > 0) || !validPrefixedDigest(output.SHA256) {
			return generatedArchiveEntry{}, fmt.Errorf("artifact export: command %d %s record is invalid", index, streamName)
		}
		if output.SizeBytes > job.DefaultPolicy().MaxCommandOutputBytes-entry.size {
			return generatedArchiveEntry{}, errors.New("artifact export: aggregate command output exceeds its limit")
		}
		offset := entry.size
		entry.size += output.SizeBytes
		entry.parts = append(entry.parts, commandLogPart{
			index: index, offset: offset,
			path: path.Join(jobPath, output.Path), size: output.SizeBytes, sha256: strings.TrimPrefix(output.SHA256, "sha256:"),
		})
	}
	return entry, nil
}

func exportCommandResults(commands []job.JobCommandResult, stdout, stderr generatedArchiveEntry) []exportedJobCommand {
	stdoutByIndex := make(map[int]commandLogPart, len(stdout.parts))
	for _, part := range stdout.parts {
		stdoutByIndex[part.index] = part
	}
	stderrByIndex := make(map[int]commandLogPart, len(stderr.parts))
	for _, part := range stderr.parts {
		stderrByIndex[part.index] = part
	}
	results := make([]exportedJobCommand, 0, len(commands))
	for _, command := range commands {
		result := exportedJobCommand{
			Index: command.Index, Status: command.Status, TimeoutSeconds: command.TimeoutSeconds,
			ExitCode: command.ExitCode, TerminationSignal: command.TerminationSignal,
			StartedAtUTC: command.StartedAtUTC, EndedAtUTC: command.EndedAtUTC, DurationNanos: command.DurationNanos,
			TransportError: command.TransportError, OutputCaptureError: command.OutputCaptureError,
		}
		if command.Stdout != nil {
			part := stdoutByIndex[command.Index]
			result.Stdout = &exportedCommandOutput{
				Path: "stdout.log", OffsetBytes: part.offset, SizeBytes: command.Stdout.SizeBytes, SHA256: command.Stdout.SHA256,
				DiscardedBytes: command.Stdout.DiscardedBytes, Truncated: command.Stdout.Truncated, CollectionError: command.Stdout.CollectionError,
			}
		}
		if command.Stderr != nil {
			part := stderrByIndex[command.Index]
			result.Stderr = &exportedCommandOutput{
				Path: "stderr.log", OffsetBytes: part.offset, SizeBytes: command.Stderr.SizeBytes, SHA256: command.Stderr.SHA256,
				DiscardedBytes: command.Stderr.DiscardedBytes, Truncated: command.Stderr.Truncated, CollectionError: command.Stderr.CollectionError,
			}
		}
		results = append(results, result)
	}
	return results
}

func expectedCommandLogPaths(jobPath string, commands []job.JobCommandResult) map[string]struct{} {
	expected := make(map[string]struct{}, len(commands)*2)
	for _, command := range commands {
		if command.Stdout != nil {
			expected[path.Join(jobPath, command.Stdout.Path)] = struct{}{}
		}
		if command.Stderr != nil {
			expected[path.Join(jobPath, command.Stderr.Path)] = struct{}{}
		}
	}
	return expected
}

func appendGeneratedEntry(root *os.Root, name string, entry generatedArchiveEntry, entries *[]string, generated map[string]generatedArchiveEntry) error {
	if !validArchivePath(name) {
		return fmt.Errorf("artifact export: refusing unsafe generated path %q", name)
	}
	if _, exists := generated[name]; exists {
		return fmt.Errorf("artifact export: duplicate generated path %q", name)
	}
	if _, err := root.Lstat(filepath.FromSlash(name)); err == nil {
		return fmt.Errorf("artifact export: generated path already exists %q", name)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("artifact export: inspect generated path %q: %w", name, err)
	}
	generated[name] = entry
	*entries = append(*entries, name)
	return nil
}

func writeGeneratedEntry(root *os.Root, archive *tar.Writer, archiveName string, entry generatedArchiveEntry) error {
	if !validArchivePath(archiveName) || entry.size < 0 || entry.size > maxRunResultBytes && len(entry.parts) == 0 {
		return fmt.Errorf("artifact export: generated entry %q is invalid", archiveName)
	}
	header := &tar.Header{Name: archiveName, Mode: 0o600, Size: entry.size, ModTime: time.Unix(0, 0).UTC(), Typeflag: tar.TypeReg, Format: tar.FormatPAX}
	if err := archive.WriteHeader(header); err != nil {
		return fmt.Errorf("artifact export: write generated header %q: %w", archiveName, err)
	}
	if len(entry.parts) == 0 {
		if int64(len(entry.data)) != entry.size {
			return fmt.Errorf("artifact export: generated entry %q length changed", archiveName)
		}
		if _, err := archive.Write(entry.data); err != nil {
			return fmt.Errorf("artifact export: write generated entry %q: %w", archiveName, err)
		}
		return nil
	}
	var total int64
	for _, part := range entry.parts {
		if part.size < 0 || !validHexDigest(part.sha256) {
			return fmt.Errorf("artifact export: generated log part %q is invalid", part.path)
		}
		info, err := root.Lstat(filepath.FromSlash(part.path))
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() != part.size {
			if err != nil {
				return fmt.Errorf("artifact export: inspect command log %q: %w", part.path, err)
			}
			return fmt.Errorf("artifact export: command log %q is not a private regular file with the recorded size", part.path)
		}
		file, err := root.Open(filepath.FromSlash(part.path))
		if err != nil {
			return fmt.Errorf("artifact export: open command log %q: %w", part.path, err)
		}
		opened, err := file.Stat()
		if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) || opened.Size() != part.size {
			_ = file.Close()
			return fmt.Errorf("artifact export: command log %q changed while opening", part.path)
		}
		digest := sha256.New()
		if _, err := io.CopyN(io.MultiWriter(archive, digest), file, part.size); err != nil {
			_ = file.Close()
			return fmt.Errorf("artifact export: stream command log %q: %w", part.path, err)
		}
		after, err := file.Stat()
		closeErr := file.Close()
		if err != nil || closeErr != nil || !after.Mode().IsRegular() || !os.SameFile(info, after) || after.Size() != part.size {
			return fmt.Errorf("artifact export: command log %q changed while exporting", part.path)
		}
		if hex.EncodeToString(digest.Sum(nil)) != part.sha256 {
			return fmt.Errorf("artifact export: command log %q does not match finalized job result digest", part.path)
		}
		total += part.size
	}
	if total != entry.size {
		return errors.New("artifact export: generated command log size accounting mismatch")
	}
	return nil
}

func validPrefixedDigest(value string) bool {
	return strings.HasPrefix(value, "sha256:") && validHexDigest(strings.TrimPrefix(value, "sha256:"))
}

func validHexDigest(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
