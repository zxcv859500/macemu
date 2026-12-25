// Package runevidence defines the sanitized evidence records retained with a
// run and materialized by the public artifact exporter.
package runevidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/runtimeconfig"
	"github.com/zxcv859500/macemu/internal/storage"
)

const SchemaVersion = 1

// ErrWriteFailed identifies a run-evidence persistence failure so orchestration
// can report it as infrastructure failure rather than missing input.
var ErrWriteFailed = errors.New("run evidence: persistence failed")

var runIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var reasonPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,95}$`)
var sourcePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

type BuildManifest struct {
	SchemaVersion           int       `json:"schema_version"`
	RunID                   string    `json:"run_id"`
	RecordedAtUTC           time.Time `json:"recorded_at_utc"`
	Status                  string    `json:"status"`
	IdentityScope           string    `json:"identity_scope"`
	BackendID               string    `json:"backend_id,omitempty"`
	BackendProfileSHA256    string    `json:"backend_profile_sha256,omitempty"`
	QEMUProgramSHA256       string    `json:"qemu_program_sha256,omitempty"`
	QEMUImgSHA256           string    `json:"qemu_img_sha256,omitempty"`
	QEMUDataDirSHA256       string    `json:"qemu_data_dir_sha256,omitempty"`
	QEMURuntimeLibDirSHA256 string    `json:"qemu_runtime_lib_dir_sha256,omitempty"`
	FirmwareSHA256          string    `json:"firmware_sha256,omitempty"`
	SourceProvenanceStatus  string    `json:"source_provenance_status"`
}

type RuntimeResolved struct {
	SchemaVersion        int                    `json:"schema_version"`
	RunID                string                 `json:"run_id"`
	RecordedAtUTC        time.Time              `json:"recorded_at_utc"`
	Status               string                 `json:"status"`
	RuntimeSHA256        string                 `json:"runtime_sha256,omitempty"`
	Runtime              *runtimeconfig.Runtime `json:"runtime,omitempty"`
	BackendID            string                 `json:"backend_id,omitempty"`
	BackendProfileSHA256 string                 `json:"backend_profile_sha256,omitempty"`
	ImageID              string                 `json:"image_id,omitempty"`
	ImageManifestSHA256  string                 `json:"image_manifest_sha256,omitempty"`
	ImageRootSHA256      string                 `json:"image_root_sha256,omitempty"`
	ImageAuxSHA256       string                 `json:"image_aux_sha256,omitempty"`
	RootVirtualBytes     int64                  `json:"root_virtual_bytes,omitempty"`
	ReadinessProfile     string                 `json:"readiness_profile,omitempty"`
	ReadinessVersion     int                    `json:"readiness_version,omitempty"`
	BootTimeoutSeconds   int64                  `json:"boot_timeout_seconds,omitempty"`
	ReadinessTimeoutSecs int64                  `json:"readiness_timeout_seconds,omitempty"`
	IdleTimeoutSeconds   int64                  `json:"idle_timeout_seconds,omitempty"`
}

type HostPreflight struct {
	SchemaVersion int               `json:"schema_version"`
	RunID         string            `json:"run_id"`
	ObservedAtUTC time.Time         `json:"observed_at_utc"`
	Status        string            `json:"status"`
	HostOS        string            `json:"host_os"`
	HostArch      string            `json:"host_arch"`
	Resources     ResourcePreflight `json:"resources"`
	Storage       StoragePreflight  `json:"storage"`
	ReasonCode    string            `json:"reason_code,omitempty"`
}

type ResourcePreflight struct {
	Status               string                  `json:"status"`
	Requested            runtimeconfig.Resources `json:"requested"`
	EffectiveVCPUs       *int                    `json:"effective_vcpus,omitempty"`
	AvailableMemoryBytes *uint64                 `json:"available_memory_bytes,omitempty"`
	RequiredMemoryBytes  *uint64                 `json:"required_memory_bytes,omitempty"`
	MissingMemoryBytes   *uint64                 `json:"missing_memory_bytes,omitempty"`
	MeasurementSource    string                  `json:"measurement_source,omitempty"`
	ReasonCode           string                  `json:"reason_code,omitempty"`
}

type StoragePreflight struct {
	Status                             string                      `json:"status"`
	Estimate                           *storage.Estimate           `json:"estimate,omitempty"`
	ReasonCode                         string                      `json:"reason_code,omitempty"`
	GarbageCollectedRuns               []string                    `json:"garbage_collected_runs,omitempty"`
	GarbageCollectedFailedEACS         []FailedEACSArchiveEvidence `json:"garbage_collected_failed_eacs,omitempty"`
	SourcePageCacheLogicalBytesEvicted uint64                      `json:"source_page_cache_logical_bytes_evicted,omitempty"`
	BuildCacheBytesEvicted             uint64                      `json:"build_cache_bytes_evicted,omitempty"`
	BuildCachePathsEvicted             []string                    `json:"build_cache_paths_evicted,omitempty"`
	BuildCacheGCFailures               []string                    `json:"build_cache_gc_failures,omitempty"`
	BuildCacheGCSkipped                string                      `json:"build_cache_gc_skipped,omitempty"`
	AccessProfileRunsCompacted         int                         `json:"access_profile_runs_compacted,omitempty"`
	AccessProfileFilesCompacted        int                         `json:"access_profile_files_compacted,omitempty"`
	AccessProfileBytesReclaimed        uint64                      `json:"access_profile_allocated_bytes_reclaimed,omitempty"`
	AccessProfileCompactionFailures    []string                    `json:"access_profile_compaction_failures,omitempty"`
}

// FailedEACSArchiveEvidence binds an automatically removed failed EACS run to
// the private archive retained outside the run root.
type FailedEACSArchiveEvidence struct {
	RunID       string `json:"run_id"`
	ArchivePath string `json:"archive_path"`
	SHA256      string `json:"sha256"`
	Bytes       uint64 `json:"bytes"`
}

type BuildArtifacts struct {
	BackendID               string
	BackendProfileSHA256    string
	QEMUProgramSHA256       string
	QEMUImgSHA256           string
	QEMUDataDirSHA256       string
	QEMURuntimeLibDirSHA256 string
	FirmwareSHA256          string
}

func NewBuildManifest(runID string, backend BuildArtifacts) BuildManifest {
	return BuildManifest{
		SchemaVersion: SchemaVersion, RunID: runID, RecordedAtUTC: time.Now().UTC(),
		Status: "resolved", IdentityScope: "verified-artifact-digests",
		BackendID: backend.BackendID, BackendProfileSHA256: backend.BackendProfileSHA256,
		QEMUProgramSHA256: backend.QEMUProgramSHA256, QEMUImgSHA256: backend.QEMUImgSHA256,
		QEMUDataDirSHA256:       backend.QEMUDataDirSHA256,
		QEMURuntimeLibDirSHA256: backend.QEMURuntimeLibDirSHA256,
		FirmwareSHA256:          backend.FirmwareSHA256,
		SourceProvenanceStatus:  "not-included-in-backend-profile",
	}
}

func NewRuntimeResolved(runID string, runtime runtimeconfig.Runtime, runtimeSHA256, backendProfileSHA256, imageManifestSHA256, imageRootSHA256, imageAuxSHA256 string, rootVirtualBytes int64, readinessProfile string, readinessVersion int, bootTimeoutSeconds, readinessTimeoutSeconds, idleTimeoutSeconds int64) RuntimeResolved {
	copyRuntime := runtime
	return RuntimeResolved{
		SchemaVersion: SchemaVersion, RunID: runID, RecordedAtUTC: time.Now().UTC(), Status: "resolved",
		RuntimeSHA256: runtimeSHA256, Runtime: &copyRuntime,
		BackendID: runtime.BackendID, BackendProfileSHA256: backendProfileSHA256,
		ImageID: runtime.ImageID, ImageManifestSHA256: imageManifestSHA256,
		ImageRootSHA256: imageRootSHA256, ImageAuxSHA256: imageAuxSHA256,
		RootVirtualBytes: rootVirtualBytes, ReadinessProfile: readinessProfile,
		ReadinessVersion: readinessVersion, BootTimeoutSeconds: bootTimeoutSeconds,
		ReadinessTimeoutSecs: readinessTimeoutSeconds, IdleTimeoutSeconds: idleTimeoutSeconds,
	}
}

func UnavailableBuildManifest(runID string, at time.Time) BuildManifest {
	return BuildManifest{SchemaVersion: SchemaVersion, RunID: runID, RecordedAtUTC: stableTime(at),
		Status: "unavailable", IdentityScope: "unknown", SourceProvenanceStatus: "unknown"}
}

func UnavailableRuntimeResolved(runID string, at time.Time) RuntimeResolved {
	return RuntimeResolved{SchemaVersion: SchemaVersion, RunID: runID, RecordedAtUTC: stableTime(at), Status: "unavailable"}
}

func UnavailableHostPreflight(runID string, at time.Time) HostPreflight {
	return HostPreflight{SchemaVersion: SchemaVersion, RunID: runID, ObservedAtUTC: stableTime(at),
		Status: "unavailable", HostOS: "unknown", HostArch: "unknown",
		Resources: ResourcePreflight{Status: "unknown"}, Storage: StoragePreflight{Status: "unknown"},
		ReasonCode: "RUN_PREFLIGHT_NOT_RECORDED"}
}

func ParseBuildManifest(data []byte) (BuildManifest, error) {
	var record BuildManifest
	err := decodeStrict(data, &record)
	if err == nil {
		err = record.Validate()
	}
	return record, err
}

func ParseRuntimeResolved(data []byte) (RuntimeResolved, error) {
	var record RuntimeResolved
	err := decodeStrict(data, &record)
	if err == nil {
		err = record.Validate()
	}
	return record, err
}

func ParseHostPreflight(data []byte) (HostPreflight, error) {
	var record HostPreflight
	err := decodeStrict(data, &record)
	if err == nil {
		err = record.Validate()
	}
	return record, err
}

func (r BuildManifest) Validate() error {
	if r.SchemaVersion != SchemaVersion || !runIDPattern.MatchString(r.RunID) || r.RecordedAtUTC.IsZero() {
		return errors.New("run evidence: invalid build-manifest identity or timestamp")
	}
	if r.Status == "unavailable" {
		if r.IdentityScope != "unknown" || r.SourceProvenanceStatus != "unknown" || r.BackendID != "" {
			return errors.New("run evidence: unavailable build-manifest contains resolved values")
		}
		return nil
	}
	if r.Status != "resolved" || r.IdentityScope != "verified-artifact-digests" || r.SourceProvenanceStatus != "not-included-in-backend-profile" || !runIDPattern.MatchString(r.BackendID) {
		return errors.New("run evidence: unsupported build-manifest status")
	}
	for _, digest := range []string{r.BackendProfileSHA256, r.QEMUProgramSHA256, r.QEMUImgSHA256, r.QEMUDataDirSHA256, r.FirmwareSHA256} {
		if !validSHA256(digest) {
			return errors.New("run evidence: build-manifest has an invalid required digest")
		}
	}
	if r.QEMURuntimeLibDirSHA256 != "" && !validSHA256(r.QEMURuntimeLibDirSHA256) {
		return errors.New("run evidence: build-manifest has an invalid runtime-library digest")
	}
	return nil
}

func (r RuntimeResolved) Validate() error {
	if r.SchemaVersion != SchemaVersion || !runIDPattern.MatchString(r.RunID) || r.RecordedAtUTC.IsZero() {
		return errors.New("run evidence: invalid runtime-resolved identity or timestamp")
	}
	if r.Status == "unavailable" {
		if r.Runtime != nil || r.RuntimeSHA256 != "" || r.ImageManifestSHA256 != "" {
			return errors.New("run evidence: unavailable runtime record contains resolved values")
		}
		return nil
	}
	if r.Status != "resolved" || r.Runtime == nil || r.Runtime.Validate() != nil || r.Runtime.BackendID != r.BackendID || r.Runtime.ImageID != r.ImageID {
		return errors.New("run evidence: unsupported or inconsistent runtime-resolved record")
	}
	for _, digest := range []string{r.RuntimeSHA256, r.BackendProfileSHA256, r.ImageManifestSHA256, r.ImageRootSHA256, r.ImageAuxSHA256} {
		if !validSHA256(digest) {
			return errors.New("run evidence: runtime-resolved record has an invalid digest")
		}
	}
	encodedRuntime, err := json.Marshal(r.Runtime)
	if err != nil {
		return errors.New("run evidence: encode resolved runtime")
	}
	canonicalDigest := sha256.Sum256(encodedRuntime)
	if hex.EncodeToString(canonicalDigest[:]) != r.RuntimeSHA256 {
		return errors.New("run evidence: runtime digest does not match resolved runtime values")
	}
	if r.RootVirtualBytes <= 0 || r.ReadinessProfile != r.Runtime.Readiness.Profile || r.ReadinessVersion != r.Runtime.Readiness.Version ||
		r.BootTimeoutSeconds != int64(r.Runtime.Timeouts.Boot) || r.ReadinessTimeoutSecs != int64(r.Runtime.Timeouts.Readiness) || r.IdleTimeoutSeconds != int64(r.Runtime.Timeouts.Idle) {
		return errors.New("run evidence: runtime-resolved values do not match the selected runtime")
	}
	return nil
}

func (r HostPreflight) Validate() error {
	if r.SchemaVersion != SchemaVersion || !runIDPattern.MatchString(r.RunID) || r.ObservedAtUTC.IsZero() {
		return errors.New("run evidence: invalid host-preflight identity or timestamp")
	}
	if r.HostOS == "" || r.HostArch == "" || !validPreflightStatus(r.Status) || !validPreflightStatus(r.Resources.Status) || !validPreflightStatus(r.Storage.Status) {
		return errors.New("run evidence: invalid host-preflight status")
	}
	if r.Status == "passed" && (r.Resources.Status != "passed" || r.Storage.Status != "passed") {
		return errors.New("run evidence: passed preflight contains a non-passing component")
	}
	if r.Status == "blocked" && r.ReasonCode == "" {
		return errors.New("run evidence: blocked preflight is missing a reason code")
	}
	if r.ReasonCode != "" && !reasonPattern.MatchString(r.ReasonCode) {
		return errors.New("run evidence: invalid host-preflight reason code")
	}
	if r.Resources.Status == "passed" && (r.Resources.EffectiveVCPUs == nil || r.Resources.AvailableMemoryBytes == nil || r.Resources.MeasurementSource == "") {
		return errors.New("run evidence: passed resource preflight is missing measurements")
	}
	if r.Resources.RequiredMemoryBytes != nil || r.Resources.MissingMemoryBytes != nil {
		if r.Resources.RequiredMemoryBytes == nil {
			return errors.New("run evidence: memory shortfall evidence is missing the required capacity")
		}
		required, err := runtimeconfig.RequiredHostMemoryBytes(r.Resources.Requested)
		if err != nil || *r.Resources.RequiredMemoryBytes != required {
			return errors.New("run evidence: required memory capacity does not match requested resources")
		}
		if r.Resources.AvailableMemoryBytes == nil {
			if r.Resources.MissingMemoryBytes != nil {
				return errors.New("run evidence: memory shortfall requires a measured available capacity")
			}
		} else {
			if r.Resources.MissingMemoryBytes == nil {
				return errors.New("run evidence: measured memory capacity is missing its shortfall value")
			}
			missing := uint64(0)
			if required > *r.Resources.AvailableMemoryBytes {
				missing = required - *r.Resources.AvailableMemoryBytes
			}
			if *r.Resources.MissingMemoryBytes != missing {
				return errors.New("run evidence: memory shortfall does not match required and available capacity")
			}
		}
	}
	if r.Storage.Status == "passed" && r.Storage.Estimate == nil {
		return errors.New("run evidence: passed storage preflight is missing its estimate")
	}
	seenGarbageCollectedRuns := make(map[string]struct{}, len(r.Storage.GarbageCollectedRuns))
	for _, runID := range r.Storage.GarbageCollectedRuns {
		if !runIDPattern.MatchString(runID) {
			return errors.New("run evidence: storage preflight contains an invalid garbage-collected run ID")
		}
		if _, duplicate := seenGarbageCollectedRuns[runID]; duplicate {
			return errors.New("run evidence: storage preflight repeats a garbage-collected run ID")
		}
		seenGarbageCollectedRuns[runID] = struct{}{}
	}
	seenFailedEACSArchives := make(map[string]struct{}, len(r.Storage.GarbageCollectedFailedEACS))
	for _, archive := range r.Storage.GarbageCollectedFailedEACS {
		if !runIDPattern.MatchString(archive.RunID) {
			return errors.New("run evidence: storage preflight contains an invalid archived failed-EACS run ID")
		}
		if _, collected := seenGarbageCollectedRuns[archive.RunID]; !collected {
			return errors.New("run evidence: failed-EACS archive does not match a garbage-collected run")
		}
		if _, duplicate := seenFailedEACSArchives[archive.RunID]; duplicate {
			return errors.New("run evidence: storage preflight repeats a failed-EACS archive run ID")
		}
		seenFailedEACSArchives[archive.RunID] = struct{}{}
		archivePath := filepath.ToSlash(archive.ArchivePath)
		if archive.ArchivePath == "" || filepath.IsAbs(archive.ArchivePath) || filepath.Clean(archive.ArchivePath) != archive.ArchivePath ||
			!strings.HasPrefix(archivePath, "evidence/automatic-failed-eacs/") || strings.ContainsAny(archive.ArchivePath, "\\\r\n") {
			return errors.New("run evidence: storage preflight contains an unsafe failed-EACS archive path")
		}
		digest, err := hex.DecodeString(archive.SHA256)
		if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != archive.SHA256 || archive.Bytes == 0 {
			return errors.New("run evidence: storage preflight contains invalid failed-EACS archive metadata")
		}
	}
	if r.Storage.Estimate != nil {
		for _, file := range r.Storage.Estimate.SparseFiles {
			if file.Path != "" {
				return errors.New("run evidence: host-preflight sparse observations must omit private paths")
			}
		}
	}
	if r.Resources.MeasurementSource != "" && !sourcePattern.MatchString(r.Resources.MeasurementSource) {
		return errors.New("run evidence: invalid resource measurement source")
	}
	for _, code := range []string{r.Resources.ReasonCode, r.Storage.ReasonCode} {
		if code != "" && !reasonPattern.MatchString(code) {
			return errors.New("run evidence: invalid host-preflight component reason code")
		}
	}
	return nil
}

func WriteBuildManifest(directory string, record BuildManifest) error {
	if err := record.Validate(); err != nil {
		return errors.Join(ErrWriteFailed, fmt.Errorf("validate build manifest: %w", err))
	}
	if err := writeExclusive(directory, "build-manifest.json", record); err != nil {
		return errors.Join(ErrWriteFailed, fmt.Errorf("write build manifest: %w", err))
	}
	return nil
}

func WriteRuntimeResolved(directory string, record RuntimeResolved) error {
	if err := record.Validate(); err != nil {
		return errors.Join(ErrWriteFailed, fmt.Errorf("validate runtime record: %w", err))
	}
	if err := writeExclusive(directory, "runtime-resolved.json", record); err != nil {
		return errors.Join(ErrWriteFailed, fmt.Errorf("write runtime record: %w", err))
	}
	return nil
}

func WriteHostPreflight(directory string, record HostPreflight) error {
	if err := record.Validate(); err != nil {
		return errors.Join(ErrWriteFailed, fmt.Errorf("validate host preflight: %w", err))
	}
	if err := writeExclusive(directory, "host-preflight.json", record); err != nil {
		return errors.Join(ErrWriteFailed, fmt.Errorf("write host preflight: %w", err))
	}
	return nil
}

func writeExclusive(directory, name string, value any) error {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return errors.New("run evidence: directory must be absolute and clean")
	}
	dirInfo, err := os.Lstat(directory)
	if err != nil || dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() || dirInfo.Mode().Perm()&0o077 != 0 {
		if err != nil {
			return fmt.Errorf("run evidence: inspect private directory: %w", err)
		}
		return errors.New("run evidence: directory must be a private real directory")
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("run evidence: encode %s: %w", name, err)
	}
	data = append(data, '\n')
	file, err := os.OpenFile(filepath.Join(directory, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("run evidence: create %s: %w", name, err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("run evidence: write %s: %w", name, err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("run evidence: sync %s: %w", name, err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("run evidence: close %s: %w", name, err)
	}
	dir, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("run evidence: open directory for sync: %w", err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("run evidence: sync directory: %w", err)
	}
	return nil
}

func decodeStrict(data []byte, target any) error {
	if len(data) == 0 || len(data) > 2<<20 {
		return errors.New("run evidence: record size is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("run evidence: decode record: %w", err)
	}
	var trailing any
	if !errors.Is(decoder.Decode(&trailing), io.EOF) {
		return errors.New("run evidence: trailing JSON data")
	}
	return nil
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && value == strings.ToLower(value)
}

func validPreflightStatus(value string) bool {
	switch value {
	case "passed", "blocked", "unavailable", "not_checked", "unknown":
		return true
	default:
		return false
	}
}

func stableTime(value time.Time) time.Time {
	if value.IsZero() {
		return time.Unix(0, 0).UTC()
	}
	return value.UTC()
}
