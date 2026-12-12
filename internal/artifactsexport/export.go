// Package artifactsexport writes a user-selected, allowlisted run archive.
// It deliberately excludes daemon configuration, job specifications, private
// credentials, image data, and every path outside the run-owned result tree.
package artifactsexport

import (
	"archive/tar"
	"bytes"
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
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/job"
	"github.com/zxcv859500/macemu/internal/runevidence"
)

const maxManifestBytes = 2 << 20
const maxRunResultBytes = 4 << 20

type Result struct {
	Path      string   `json:"path"`
	SizeBytes int64    `json:"size_bytes"`
	SHA256    string   `json:"sha256"`
	Entries   []string `json:"entries"`
}

type finalizedRunIdentity struct {
	RunID                 string                 `json:"run_id"`
	JobID                 *string                `json:"job_id"`
	RequestID             *string                `json:"request_id"`
	JobSpecDigest         *string                `json:"job_spec_digest"`
	CompletedAtUTC        time.Time              `json:"completed_at_utc"`
	EvidenceLevel         string                 `json:"evidence_level"`
	GuestPayload          json.RawMessage        `json:"guest"`
	BackendManifestSHA256 *string                `json:"backend_manifest_sha256"`
	ImageManifestSHA256   *string                `json:"image_manifest_sha256"`
	RuntimeSHA256         *string                `json:"runtime_sha256"`
	JobResultPayload      json.RawMessage        `json:"job_result"`
	JobResult             *job.JobResultDocument `json:"-"`
}

// Write creates or atomically replaces output with a deterministic tar of
// allowlisted final results, run logs, and the SPEC-shaped per-job result bundle.
func Write(runDir, runID, output string) (Result, error) {
	if !filepath.IsAbs(runDir) || filepath.Clean(runDir) != runDir || !validRunID(runID) {
		return Result{}, errors.New("artifact export: run directory must be absolute and clean")
	}
	rootInfo, err := os.Lstat(runDir)
	if err != nil {
		return Result{}, fmt.Errorf("artifact export: inspect run directory: %w", err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() || rootInfo.Mode().Perm()&0o077 != 0 {
		return Result{}, errors.New("artifact export: run directory must be a private real directory")
	}
	runRoot, err := os.OpenRoot(runDir)
	if err != nil {
		return Result{}, fmt.Errorf("artifact export: open run directory: %w", err)
	}
	defer runRoot.Close()
	runIdentity, err := readFinalizedRunIdentity(runRoot, runID)
	if err != nil {
		return Result{}, err
	}
	entries, artifactDigests, generated, err := collectEntries(runRoot, runIdentity)
	if err != nil {
		return Result{}, err
	}
	if !contains(entries, path.Join("journal", runID, "result.json")) {
		return Result{}, errors.New("artifact export: finalized run result is missing")
	}
	outputPath, err := filepath.Abs(output)
	if err != nil {
		return Result{}, fmt.Errorf("artifact export: resolve output path: %w", err)
	}
	if filepath.Clean(outputPath) != outputPath {
		return Result{}, errors.New("artifact export: output path must be clean")
	}
	if relative, err := filepath.Rel(runDir, outputPath); err != nil {
		return Result{}, fmt.Errorf("artifact export: compare output and run paths: %w", err)
	} else if relative == "." || relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return Result{}, errors.New("artifact export: output must be outside the private run directory")
	}
	parent := filepath.Dir(outputPath)
	parentInfo, err := os.Lstat(parent)
	if err != nil || !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 {
		if err != nil {
			return Result{}, fmt.Errorf("artifact export: inspect output directory: %w", err)
		}
		return Result{}, errors.New("artifact export: output parent must be a real directory")
	}
	if existing, err := os.Lstat(outputPath); err == nil {
		if existing.Mode()&os.ModeSymlink != 0 || !existing.Mode().IsRegular() {
			return Result{}, errors.New("artifact export: existing output must be a regular non-symlink file")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Result{}, fmt.Errorf("artifact export: inspect output file: %w", err)
	}
	temporary, err := os.CreateTemp(parent, ".macemu-artifacts-*.tmp")
	if err != nil {
		return Result{}, fmt.Errorf("artifact export: create temporary output: %w", err)
	}
	temporaryPath := temporary.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return Result{}, fmt.Errorf("artifact export: set private output mode: %w", err)
	}
	digest := sha256.New()
	counted := &countingWriter{writer: io.MultiWriter(temporary, digest)}
	archive := tar.NewWriter(counted)
	archiveEntries := make([]string, 0, len(entries))
	for _, name := range entries {
		archiveName := archivePath(name, runID)
		var writeErr error
		if entry, ok := generated[name]; ok {
			writeErr = writeGeneratedEntry(runRoot, archive, archiveName, entry)
		} else {
			writeErr = writeEntry(runRoot, archive, name, archiveName, artifactDigests)
		}
		if writeErr != nil {
			_ = archive.Close()
			_ = temporary.Close()
			return Result{}, writeErr
		}
		archiveEntries = append(archiveEntries, archiveName)
	}
	if err := archive.Close(); err != nil {
		_ = temporary.Close()
		return Result{}, fmt.Errorf("artifact export: finish tar archive: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return Result{}, fmt.Errorf("artifact export: sync archive: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return Result{}, fmt.Errorf("artifact export: close archive: %w", err)
	}
	if err := os.Rename(temporaryPath, outputPath); err != nil {
		return Result{}, fmt.Errorf("artifact export: publish archive: %w", err)
	}
	keep = true
	if err := syncDirectory(parent); err != nil {
		return Result{}, fmt.Errorf("artifact export: sync output directory: %w", err)
	}
	return Result{Path: outputPath, SizeBytes: counted.count, SHA256: hex.EncodeToString(digest.Sum(nil)), Entries: archiveEntries}, nil
}

func collectEntries(root *os.Root, run finalizedRunIdentity) ([]string, map[string]string, map[string]generatedArchiveEntry, error) {
	runID := run.RunID
	entries := make([]string, 0, 16)
	generated := map[string]generatedArchiveEntry{}
	resultPath := path.Join("journal", runID, "result.json")
	if err := requirePrivateDirectory(root, "journal"); err != nil {
		return nil, nil, nil, err
	}
	if err := requirePrivateDirectory(root, path.Join("journal", runID)); err != nil {
		return nil, nil, nil, err
	}
	for _, name := range []string{
		path.Join("journal", runID, "events.jsonl"), resultPath, "stdout.log", "stderr.log", "serial.log", "qmp.jsonl",
	} {
		added, err := appendIfRegular(root, name, &entries)
		if err != nil {
			return nil, nil, nil, err
		}
		if name == resultPath && !added {
			return nil, nil, nil, errors.New("artifact export: finalized run result is missing")
		}
	}
	if err := appendRunEvidenceEntries(root, run, &entries, generated); err != nil {
		return nil, nil, nil, err
	}
	artifactDigests := map[string]string{}
	jobsInfo, err := root.Lstat("jobs")
	if errors.Is(err, fs.ErrNotExist) {
		if run.JobResult != nil {
			if run.JobID == nil || *run.JobID != run.JobResult.JobID || !validJobID(run.JobResult.JobID) {
				return nil, nil, nil, errors.New("artifact export: finalized job identity is invalid")
			}
			jobPath := path.Join("jobs", run.JobResult.JobID)
			if err := appendGeneratedJobBundle(root, jobPath, *run.JobResult, &entries, generated); err != nil {
				return nil, nil, nil, err
			}
			if err := appendGeneratedArtifactManifest(root, jobPath, *run.JobResult, &entries, generated); err != nil {
				return nil, nil, nil, err
			}
		}
		sort.Strings(entries)
		return entries, artifactDigests, generated, nil
	}
	if err != nil || jobsInfo.Mode()&os.ModeSymlink != 0 || !jobsInfo.IsDir() || jobsInfo.Mode().Perm()&0o077 != 0 {
		if err != nil {
			return nil, nil, nil, fmt.Errorf("artifact export: inspect jobs directory: %w", err)
		}
		return nil, nil, nil, errors.New("artifact export: jobs path is not a private real directory")
	}
	jobDirs, err := readDirectory(root, "jobs")
	if err != nil {
		return nil, nil, nil, fmt.Errorf("artifact export: read jobs directory: %w", err)
	}
	jobOutputFound := false
	for _, item := range jobDirs {
		jobID := item.Name()
		if !validJobID(jobID) || run.JobResult == nil || run.JobID == nil || *run.JobID != jobID {
			return nil, nil, nil, fmt.Errorf("artifact export: invalid job directory %q", jobID)
		}
		jobPath := path.Join("jobs", jobID)
		info, err := root.Lstat(filepath.FromSlash(jobPath))
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
			if err != nil {
				return nil, nil, nil, fmt.Errorf("artifact export: inspect job directory: %w", err)
			}
			return nil, nil, nil, fmt.Errorf("artifact export: job path %q is not a private real directory", jobID)
		}
		if err := appendGeneratedJobBundle(root, jobPath, *run.JobResult, &entries, generated); err != nil {
			return nil, nil, nil, err
		}
		jobOutputFound = true
		manifestPath := path.Join(jobPath, "artifacts-manifest.json")
		if added, err := appendIfRegular(root, manifestPath, &entries); err != nil {
			return nil, nil, nil, err
		} else if added {
			manifest, err := readManifest(root, manifestPath)
			if err != nil {
				return nil, nil, nil, err
			}
			if manifest.JobID != jobID || manifest.RunID != runID {
				return nil, nil, nil, fmt.Errorf("artifact export: manifest run/job identity does not match directory %q", jobID)
			}
			if run.JobResult.RunID != runID || run.JobResult.JobID != jobID || run.JobResult.RequestID != manifest.RequestID ||
				run.JobResult.JobSpecDigest != manifest.JobSpecSHA256 || run.JobResult.Collection == nil ||
				!reflect.DeepEqual(run.JobResult.ExpectedArtifacts, manifest.ExpectedArtifacts) ||
				!reflect.DeepEqual(*run.JobResult.Collection, manifest.Collection) {
				return nil, nil, nil, fmt.Errorf("artifact export: manifest does not match finalized job result for %q", jobID)
			}
			for _, item := range manifest.Collection.Items {
				if item.Status != job.ArtifactCollected {
					continue
				}
				if !validArtifactPath(item.Path) || !validDigest(item.SHA256) {
					return nil, nil, nil, fmt.Errorf("artifact export: collected manifest item %q has invalid path or digest", item.Path)
				}
				archivePath := path.Join(jobPath, "artifacts", item.Path)
				if _, exists := artifactDigests[archivePath]; exists {
					return nil, nil, nil, fmt.Errorf("artifact export: duplicate artifact manifest path %q", item.Path)
				}
				artifactDigests[archivePath] = strings.TrimPrefix(item.SHA256, "sha256:")
			}
		} else if err := appendGeneratedArtifactManifest(root, jobPath, *run.JobResult, &entries, generated); err != nil {
			return nil, nil, nil, err
		}
		commandsPath := path.Join(jobPath, "commands")
		expectedCommandLogs := expectedCommandLogPaths(jobPath, run.JobResult.Commands)
		actualCommandLogs := make(map[string]struct{}, len(expectedCommandLogs))
		commandInfo, err := root.Lstat(filepath.FromSlash(commandsPath))
		if err == nil {
			if commandInfo.Mode()&os.ModeSymlink != 0 || !commandInfo.IsDir() || commandInfo.Mode().Perm()&0o077 != 0 {
				return nil, nil, nil, fmt.Errorf("artifact export: command output %q is not a private real directory", commandsPath)
			}
			commands, err := readDirectory(root, commandsPath)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("artifact export: read command output directory: %w", err)
			}
			for _, command := range commands {
				if !validCommandIndex(command.Name()) {
					return nil, nil, nil, fmt.Errorf("artifact export: invalid command output directory %q", command.Name())
				}
				commandDir := path.Join(commandsPath, command.Name())
				if err := requirePrivateDirectory(root, commandDir); err != nil {
					return nil, nil, nil, err
				}
				files, err := readDirectory(root, commandDir)
				if err != nil {
					return nil, nil, nil, fmt.Errorf("artifact export: read command output: %w", err)
				}
				for _, file := range files {
					if file.Name() != "stdout.log" && file.Name() != "stderr.log" {
						return nil, nil, nil, fmt.Errorf("artifact export: unexpected command output file %q", file.Name())
					}
					name := path.Join(commandDir, file.Name())
					if _, expected := expectedCommandLogs[name]; !expected {
						return nil, nil, nil, fmt.Errorf("artifact export: command output %q is not referenced by the finalized result", name)
					}
					var ignored []string
					if _, err := appendIfRegular(root, name, &ignored); err != nil {
						return nil, nil, nil, err
					}
					actualCommandLogs[name] = struct{}{}
				}
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, nil, nil, fmt.Errorf("artifact export: inspect command outputs: %w", err)
		}
		for name := range expectedCommandLogs {
			if _, ok := actualCommandLogs[name]; !ok {
				return nil, nil, nil, fmt.Errorf("artifact export: finalized command output %q is missing", name)
			}
		}
		artifactsPath := path.Join(jobPath, "artifacts")
		artifactInfo, err := root.Lstat(filepath.FromSlash(artifactsPath))
		if err == nil {
			if artifactInfo.Mode()&os.ModeSymlink != 0 || !artifactInfo.IsDir() || artifactInfo.Mode().Perm()&0o077 != 0 {
				return nil, nil, nil, fmt.Errorf("artifact export: artifact path %q is not a private real directory", artifactsPath)
			}
			files, err := walkRegularFiles(root, artifactsPath)
			if err != nil {
				return nil, nil, nil, err
			}
			for _, file := range files {
				if _, expected := artifactDigests[file]; !expected {
					return nil, nil, nil, fmt.Errorf("artifact export: unlisted artifact file %q", file)
				}
				entries = append(entries, file)
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, nil, nil, fmt.Errorf("artifact export: inspect artifacts: %w", err)
		}
		for name := range artifactDigests {
			if strings.HasPrefix(name, jobPath+"/artifacts/") && !contains(entries, name) {
				return nil, nil, nil, fmt.Errorf("artifact export: collected artifact %q is missing", name)
			}
		}
	}
	if run.JobResult != nil && !jobOutputFound {
		if run.JobID == nil || *run.JobID != run.JobResult.JobID || !validJobID(run.JobResult.JobID) {
			return nil, nil, nil, errors.New("artifact export: finalized job identity is invalid")
		}
		if err := appendGeneratedJobBundle(root, path.Join("jobs", run.JobResult.JobID), *run.JobResult, &entries, generated); err != nil {
			return nil, nil, nil, err
		}
		if err := appendGeneratedArtifactManifest(root, path.Join("jobs", run.JobResult.JobID), *run.JobResult, &entries, generated); err != nil {
			return nil, nil, nil, err
		}
	}
	sort.Strings(entries)
	return entries, artifactDigests, generated, nil
}

type guestIdentityEvidence struct {
	OSVersion        *string `json:"os_version"`
	OSBuild          *string `json:"os_build"`
	Arch             *string `json:"arch"`
	BootIdentity     *string `json:"boot_identity"`
	SSHAuthenticated *bool   `json:"ssh_authenticated"`
	FileIOVerified   *bool   `json:"file_io_verified"`
}

type exportedGuestInfo struct {
	SchemaVersion int                   `json:"schema_version"`
	RunID         string                `json:"run_id"`
	RecordedAtUTC time.Time             `json:"recorded_at_utc"`
	EvidenceLevel string                `json:"evidence_level"`
	Status        string                `json:"status"`
	Identity      guestIdentityEvidence `json:"identity"`
}

func appendRunEvidenceEntries(root *os.Root, run finalizedRunIdentity, entries *[]string, generated map[string]generatedArchiveEntry) error {
	if run.CompletedAtUTC.IsZero() {
		return errors.New("artifact export: finalized run result has no completion timestamp")
	}
	buildManifest := runevidence.UnavailableBuildManifest(run.RunID, run.CompletedAtUTC)
	if data, found, err := readPrivateEvidenceFile(root, "build-manifest.json"); err != nil {
		return err
	} else if found {
		buildManifest, err = runevidence.ParseBuildManifest(data)
		if err != nil {
			return fmt.Errorf("artifact export: validate build manifest: %w", err)
		}
	}
	if buildManifest.RunID != run.RunID {
		return errors.New("artifact export: build manifest run ID does not match finalized result")
	}
	if buildManifest.Status == "resolved" && run.BackendManifestSHA256 != nil && *run.BackendManifestSHA256 != buildManifest.BackendProfileSHA256 {
		return errors.New("artifact export: build manifest digest does not match finalized run result")
	}
	if err := appendSanitizedEvidence("build-manifest.json", buildManifest, entries, generated); err != nil {
		return err
	}

	runtimeResolved := runevidence.UnavailableRuntimeResolved(run.RunID, run.CompletedAtUTC)
	if data, found, err := readPrivateEvidenceFile(root, "runtime-resolved.json"); err != nil {
		return err
	} else if found {
		runtimeResolved, err = runevidence.ParseRuntimeResolved(data)
		if err != nil {
			return fmt.Errorf("artifact export: validate runtime resolution: %w", err)
		}
	}
	if runtimeResolved.RunID != run.RunID {
		return errors.New("artifact export: runtime resolution run ID does not match finalized result")
	}
	if runtimeResolved.Status == "resolved" {
		if buildManifest.Status == "resolved" && (runtimeResolved.BackendID != buildManifest.BackendID || runtimeResolved.BackendProfileSHA256 != buildManifest.BackendProfileSHA256) {
			return errors.New("artifact export: runtime and build evidence identify different backends")
		}
		for _, pair := range []struct {
			name               string
			expected, recorded *string
		}{
			{"runtime", run.RuntimeSHA256, &runtimeResolved.RuntimeSHA256},
			{"image manifest", run.ImageManifestSHA256, &runtimeResolved.ImageManifestSHA256},
			{"backend", run.BackendManifestSHA256, &runtimeResolved.BackendProfileSHA256},
		} {
			if pair.expected != nil && *pair.expected != *pair.recorded {
				return fmt.Errorf("artifact export: %s digest does not match finalized run result", pair.name)
			}
		}
	}
	if err := appendSanitizedEvidence("runtime-resolved.json", runtimeResolved, entries, generated); err != nil {
		return err
	}

	hostPreflight := runevidence.UnavailableHostPreflight(run.RunID, run.CompletedAtUTC)
	if data, found, err := readPrivateEvidenceFile(root, "host-preflight.json"); err != nil {
		return err
	} else if found {
		hostPreflight, err = runevidence.ParseHostPreflight(data)
		if err != nil {
			return fmt.Errorf("artifact export: validate host preflight: %w", err)
		}
	}
	if hostPreflight.RunID != run.RunID {
		return errors.New("artifact export: host preflight run ID does not match finalized result")
	}
	if err := appendSanitizedEvidence("host-preflight.json", hostPreflight, entries, generated); err != nil {
		return err
	}

	guest := guestIdentityEvidence{}
	if len(run.GuestPayload) > 0 && !bytes.Equal(bytes.TrimSpace(run.GuestPayload), []byte("null")) {
		if err := json.Unmarshal(run.GuestPayload, &guest); err != nil {
			return fmt.Errorf("artifact export: decode finalized guest identity: %w", err)
		}
	}
	status := "unavailable"
	if guest.OSVersion != nil || guest.OSBuild != nil || guest.Arch != nil || guest.BootIdentity != nil || guest.SSHAuthenticated != nil || guest.FileIOVerified != nil {
		status = "partial"
	}
	if guest.OSVersion != nil && guest.OSBuild != nil && guest.Arch != nil && guest.BootIdentity != nil &&
		guest.SSHAuthenticated != nil && *guest.SSHAuthenticated && guest.FileIOVerified != nil && *guest.FileIOVerified {
		status = "available"
	}
	guestInfo := exportedGuestInfo{SchemaVersion: 1, RunID: run.RunID, RecordedAtUTC: run.CompletedAtUTC.UTC(),
		EvidenceLevel: run.EvidenceLevel, Status: status, Identity: guest}
	return appendSanitizedEvidence("guest-info.json", guestInfo, entries, generated)
}

func appendSanitizedEvidence(name string, value any, entries *[]string, generated map[string]generatedArchiveEntry) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("artifact export: encode %s: %w", name, err)
	}
	data = append(data, '\n')
	if _, exists := generated[name]; exists {
		return fmt.Errorf("artifact export: duplicate generated evidence %q", name)
	}
	generated[name] = generatedArchiveEntry{data: data, size: int64(len(data))}
	*entries = append(*entries, name)
	return nil
}

func readPrivateEvidenceFile(root *os.Root, name string) ([]byte, bool, error) {
	info, err := root.Lstat(filepath.FromSlash(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("artifact export: inspect %q: %w", name, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > maxRunResultBytes {
		return nil, false, fmt.Errorf("artifact export: %q is not a bounded private regular file", name)
	}
	file, err := root.Open(filepath.FromSlash(name))
	if err != nil {
		return nil, false, fmt.Errorf("artifact export: open %q: %w", name, err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		if err != nil {
			return nil, false, fmt.Errorf("artifact export: stat %q: %w", name, err)
		}
		return nil, false, fmt.Errorf("artifact export: %q changed while opening", name)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxRunResultBytes+1))
	if err != nil || len(data) > maxRunResultBytes {
		if err == nil {
			err = errors.New("file exceeds size limit")
		}
		return nil, false, fmt.Errorf("artifact export: read %q: %w", name, err)
	}
	return data, true, nil
}

func readFinalizedRunIdentity(root *os.Root, runID string) (finalizedRunIdentity, error) {
	if _, err := root.Lstat("journal"); errors.Is(err, fs.ErrNotExist) {
		return finalizedRunIdentity{}, errors.New("artifact export: finalized run result is missing")
	} else if err != nil {
		return finalizedRunIdentity{}, fmt.Errorf("artifact export: inspect journal directory: %w", err)
	}
	if err := requirePrivateDirectory(root, "journal"); err != nil {
		return finalizedRunIdentity{}, err
	}
	directory := path.Join("journal", runID)
	if _, err := root.Lstat(filepath.FromSlash(directory)); errors.Is(err, fs.ErrNotExist) {
		return finalizedRunIdentity{}, errors.New("artifact export: finalized run result is missing")
	} else if err != nil {
		return finalizedRunIdentity{}, fmt.Errorf("artifact export: inspect run journal directory: %w", err)
	}
	if err := requirePrivateDirectory(root, directory); err != nil {
		return finalizedRunIdentity{}, err
	}
	name := path.Join(directory, "result.json")
	if added, err := appendIfRegular(root, name, new([]string)); err != nil {
		return finalizedRunIdentity{}, err
	} else if !added {
		return finalizedRunIdentity{}, errors.New("artifact export: finalized run result is missing")
	}
	file, err := root.Open(filepath.FromSlash(name))
	if err != nil {
		return finalizedRunIdentity{}, fmt.Errorf("artifact export: open finalized run result: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxRunResultBytes+1))
	if err != nil || len(data) > maxRunResultBytes {
		if err == nil {
			err = errors.New("result exceeds size limit")
		}
		return finalizedRunIdentity{}, fmt.Errorf("artifact export: read finalized run result: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	var result finalizedRunIdentity
	if err := decoder.Decode(&result); err != nil {
		return finalizedRunIdentity{}, fmt.Errorf("artifact export: decode finalized run result: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return finalizedRunIdentity{}, errors.New("artifact export: finalized run result has trailing JSON")
	}
	if result.RunID != runID {
		return finalizedRunIdentity{}, errors.New("artifact export: finalized run result identity does not match run directory")
	}
	if len(result.JobResultPayload) != 0 && !bytes.Equal(bytes.TrimSpace(result.JobResultPayload), []byte("null")) {
		jobDecoder := json.NewDecoder(bytes.NewReader(result.JobResultPayload))
		jobDecoder.DisallowUnknownFields()
		var jobResult job.JobResultDocument
		if err := jobDecoder.Decode(&jobResult); err != nil {
			return finalizedRunIdentity{}, fmt.Errorf("artifact export: decode finalized job result: %w", err)
		}
		var jobTrailing any
		if err := jobDecoder.Decode(&jobTrailing); !errors.Is(err, io.EOF) {
			return finalizedRunIdentity{}, errors.New("artifact export: finalized job result has trailing JSON")
		}
		result.JobResult = &jobResult
	}
	if result.JobResult != nil {
		if result.JobID == nil || result.RequestID == nil || result.JobSpecDigest == nil || result.JobResult.RunID != runID ||
			*result.JobID != result.JobResult.JobID || *result.RequestID != result.JobResult.RequestID || *result.JobSpecDigest != result.JobResult.JobSpecDigest {
			return finalizedRunIdentity{}, errors.New("artifact export: finalized job identity is inconsistent")
		}
		if result.JobResult.OutputDirectory != nil && *result.JobResult.OutputDirectory != path.Join("jobs", result.JobResult.JobID) {
			return finalizedRunIdentity{}, errors.New("artifact export: finalized job output directory is inconsistent")
		}
	}
	return result, nil
}

func appendIfRegular(root *os.Root, name string, entries *[]string) (bool, error) {
	info, err := root.Lstat(filepath.FromSlash(name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("artifact export: inspect %q: %w", name, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return false, fmt.Errorf("artifact export: %q is not a private regular file", name)
	}
	*entries = append(*entries, name)
	return true, nil
}

func walkRegularFiles(root *os.Root, directory string) ([]string, error) {
	children, err := readDirectory(root, directory)
	if err != nil {
		return nil, fmt.Errorf("artifact export: read %q: %w", directory, err)
	}
	files := make([]string, 0, len(children))
	for _, child := range children {
		name := path.Join(directory, child.Name())
		info, err := root.Lstat(filepath.FromSlash(name))
		if err != nil {
			return nil, fmt.Errorf("artifact export: inspect %q: %w", name, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("artifact export: refusing symlink %q", name)
		}
		if info.IsDir() {
			if info.Mode().Perm()&0o077 != 0 {
				return nil, fmt.Errorf("artifact export: directory %q is not private", name)
			}
			nested, err := walkRegularFiles(root, name)
			if err != nil {
				return nil, err
			}
			files = append(files, nested...)
		} else if info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0 {
			files = append(files, name)
		} else {
			return nil, fmt.Errorf("artifact export: path %q is not a private regular file", name)
		}
	}
	return files, nil
}

func readManifest(root *os.Root, name string) (job.ArtifactManifest, error) {
	file, err := root.Open(filepath.FromSlash(name))
	if err != nil {
		return job.ArtifactManifest{}, fmt.Errorf("artifact export: open manifest: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxManifestBytes+1))
	if err != nil || len(data) > maxManifestBytes {
		if err == nil {
			err = errors.New("manifest exceeds size limit")
		}
		return job.ArtifactManifest{}, fmt.Errorf("artifact export: read manifest: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var manifest job.ArtifactManifest
	if err := decoder.Decode(&manifest); err != nil {
		return job.ArtifactManifest{}, fmt.Errorf("artifact export: decode manifest: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return job.ArtifactManifest{}, errors.New("artifact export: manifest has trailing JSON")
	}
	if manifest.SchemaVersion != job.ArtifactManifestSchemaVersion || manifest.RunID == "" || !validJobID(manifest.JobID) || manifest.RequestID == "" ||
		!validDigest(manifest.JobSpecSHA256) || len(manifest.ExpectedArtifacts) == 0 {
		return job.ArtifactManifest{}, errors.New("artifact export: manifest identity or schema is invalid")
	}
	if _, err := job.ResolveOutcome(job.OutcomeInput{ExpectedArtifacts: manifest.ExpectedArtifacts, Collection: &manifest.Collection}); err != nil {
		return job.ArtifactManifest{}, fmt.Errorf("artifact export: manifest collection is invalid: %w", err)
	}
	return manifest, nil
}

func writeEntry(root *os.Root, archive *tar.Writer, sourcePath, archiveName string, artifactDigests map[string]string) error {
	if !validArchivePath(sourcePath) || !validArchivePath(archiveName) {
		return fmt.Errorf("artifact export: refusing unsafe archive path %q", archiveName)
	}
	info, err := root.Lstat(filepath.FromSlash(sourcePath))
	if err != nil {
		return fmt.Errorf("artifact export: stat %q: %w", sourcePath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("artifact export: %q is not a private regular file", sourcePath)
	}
	file, err := root.Open(filepath.FromSlash(sourcePath))
	if err != nil {
		return fmt.Errorf("artifact export: open %q: %w", sourcePath, err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) || opened.Size() != info.Size() {
		if err != nil {
			return fmt.Errorf("artifact export: stat opened %q: %w", sourcePath, err)
		}
		return fmt.Errorf("artifact export: %q changed while opening", sourcePath)
	}
	header := &tar.Header{
		Name: archiveName, Mode: 0o600, Size: info.Size(), ModTime: time.Unix(0, 0).UTC(),
		Typeflag: tar.TypeReg, Format: tar.FormatPAX,
	}
	if err := archive.WriteHeader(header); err != nil {
		return fmt.Errorf("artifact export: write header %q: %w", archiveName, err)
	}
	contentHash := sha256.New()
	if _, err := io.CopyN(io.MultiWriter(archive, contentHash), file, info.Size()); err != nil {
		return fmt.Errorf("artifact export: write file %q: %w", sourcePath, err)
	}
	openedAfter, err := file.Stat()
	if err != nil || !openedAfter.Mode().IsRegular() || !os.SameFile(info, openedAfter) || openedAfter.Size() != info.Size() {
		return fmt.Errorf("artifact export: %q changed during archive", sourcePath)
	}
	if expected, ok := artifactDigests[sourcePath]; ok && hex.EncodeToString(contentHash.Sum(nil)) != expected {
		return fmt.Errorf("artifact export: collected artifact %q no longer matches its manifest digest", sourcePath)
	}
	return nil
}

func archivePath(sourcePath, runID string) string {
	switch sourcePath {
	case path.Join("journal", runID, "result.json"):
		return "result.json"
	case path.Join("journal", runID, "events.jsonl"):
		return "events.jsonl"
	case "stdout.log":
		return "qemu.stdout.log"
	case "stderr.log":
		return "qemu.stderr.log"
	case "qmp.jsonl":
		return "qmp-events.jsonl"
	default:
		return sourcePath
	}
}

func requirePrivateDirectory(root *os.Root, name string) error {
	info, err := root.Lstat(filepath.FromSlash(name))
	if err != nil {
		return fmt.Errorf("artifact export: inspect %q: %w", name, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("artifact export: %q is not a private real directory", name)
	}
	return nil
}

func validJobID(value string) bool {
	if !strings.HasPrefix(value, "job-") || len(value) < len("job-")+1 || len(value) > 128 {
		return false
	}
	for _, char := range value {
		if char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-' || char == '_' {
			continue
		}
		return false
	}
	return true
}

func validRunID(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, char := range value {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-' || char == '_' {
			continue
		}
		return false
	}
	return true
}

func validCommandIndex(value string) bool {
	if len(value) != 3 {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func validArtifactPath(value string) bool {
	return validArchivePath(value)
}

func validArchivePath(value string) bool {
	if value == "" || value == "." || path.IsAbs(value) || path.Clean(value) != value || strings.ContainsAny(value, "\\\x00\r\n") {
		return false
	}
	for _, component := range strings.Split(value, "/") {
		if component == "" || component == "." || component == ".." {
			return false
		}
	}
	return true
}

func readDirectory(root *os.Root, directory string) ([]os.DirEntry, error) {
	file, err := root.Open(filepath.FromSlash(directory))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return file.ReadDir(-1)
}

func validDigest(value string) bool {
	if len(value) != len("sha256:")+64 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil
}

func contains(items []string, value string) bool {
	for _, item := range items {
		if item == value {
			return true
		}
	}
	return false
}

type countingWriter struct {
	writer io.Writer
	count  int64
}

func (writer *countingWriter) Write(data []byte) (int, error) {
	written, err := writer.writer.Write(data)
	if written < 0 || int64(written) > int64(^uint64(0)>>1)-writer.count {
		return 0, errors.New("artifact export: archive byte count overflow")
	}
	writer.count += int64(written)
	return written, err
}

func syncDirectory(name string) error {
	directory, err := os.Open(name)
	if err != nil {
		return err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	return errors.Join(syncErr, closeErr)
}
