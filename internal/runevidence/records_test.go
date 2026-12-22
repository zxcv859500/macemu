package runevidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/runtimeconfig"
	"github.com/zxcv859500/macemu/internal/storage"
)

func TestBuildManifestRequiresVerifiedDigestsAndWritesPrivateFile(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	const digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	record := NewBuildManifest("run-evidence-001", BuildArtifacts{
		BackendID: "backend-test", BackendProfileSHA256: digest,
		QEMUProgramSHA256: digest, QEMUImgSHA256: digest, QEMUDataDirSHA256: digest,
		FirmwareSHA256: digest,
	})
	if err := WriteBuildManifest(directory, record); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(directory, "build-manifest.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("evidence file info=%v err=%v, want mode 0600", info, err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "build-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseBuildManifest(data)
	if err != nil || parsed != record {
		t.Fatalf("parsed=%+v err=%v, want %+v", parsed, err, record)
	}
	if strings.Contains(string(data), directory) || strings.Contains(string(data), "qemu_program\"") {
		t.Fatal("build manifest contains paths or executable location fields")
	}
}

func TestBuildManifestRejectsUnknownFieldsAndBadDigests(t *testing.T) {
	record := UnavailableBuildManifest("run-evidence-002", time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC))
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	data = []byte(strings.TrimSuffix(string(data), "}") + `,"private_path":"/secret"}`)
	if _, err := ParseBuildManifest(data); err == nil {
		t.Fatal("build manifest parser accepted an unknown private-path field")
	}
	record.Status = "resolved"
	record.IdentityScope = "verified-artifact-digests"
	record.SourceProvenanceStatus = "not-included-in-backend-profile"
	record.BackendID = "backend-test"
	if err := record.Validate(); err == nil {
		t.Fatal("resolved build manifest accepted missing artifact digests")
	}
}

func TestPersistenceFailuresHaveInfrastructureSentinel(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	const digest = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	record := NewBuildManifest("run-evidence-005", BuildArtifacts{
		BackendID: "backend-test", BackendProfileSHA256: digest,
		QEMUProgramSHA256: digest, QEMUImgSHA256: digest, QEMUDataDirSHA256: digest,
		FirmwareSHA256: digest,
	})
	if err := WriteBuildManifest(directory, record); !errors.Is(err, ErrWriteFailed) {
		t.Fatalf("write error=%v, want ErrWriteFailed", err)
	}
}

func TestRuntimeResolvedRejectsRuntimeDigestAndPathMismatch(t *testing.T) {
	const digest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	runtime := runtimeconfig.Runtime{
		SchemaVersion: 1, BackendID: "backend-test", ImageID: "image-test",
		Resources: runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 4096}, Graphics: "none",
		Network:   runtimeconfig.Network{GuestEgress: "deny", SSHBind: "127.0.0.1"},
		Storage:   runtimeconfig.Storage{ResetPolicy: "fresh-root-and-aux", CopyMode: "qualified-backend-default"},
		Readiness: runtimeconfig.Readiness{Profile: "os-probe", Version: 1},
		Timeouts:  runtimeconfig.Timeouts{Boot: 900, Readiness: 600, Idle: 300, Shutdown: 30},
	}
	runtimeBytes, err := json.Marshal(runtime)
	if err != nil {
		t.Fatal(err)
	}
	runtimeDigest := sha256.Sum256(runtimeBytes)
	record := RuntimeResolved{
		SchemaVersion: 1, RunID: "run-evidence-003", RecordedAtUTC: time.Now().UTC(), Status: "resolved",
		RuntimeSHA256: hex.EncodeToString(runtimeDigest[:]), Runtime: &runtime, BackendID: runtime.BackendID,
		BackendProfileSHA256: digest, ImageID: runtime.ImageID, ImageManifestSHA256: digest,
		ImageRootSHA256: digest, ImageAuxSHA256: digest, RootVirtualBytes: 1,
		ReadinessProfile: "os-probe", ReadinessVersion: 1, BootTimeoutSeconds: 900,
		ReadinessTimeoutSecs: 600, IdleTimeoutSeconds: 300,
	}
	if err := record.Validate(); err != nil {
		t.Fatal(err)
	}
	record.RuntimeSHA256 = "not-a-digest"
	if err := record.Validate(); err == nil {
		t.Fatal("runtime record accepted an invalid digest")
	}
	record.RuntimeSHA256 = hex.EncodeToString(runtimeDigest[:])
	record.BackendID = "different-backend"
	if err := record.Validate(); err == nil {
		t.Fatal("runtime record accepted a backend mismatch")
	}
}

func TestHostPreflightRequiresMeasuredValuesAndOmitsPrivateSparsePaths(t *testing.T) {
	record := UnavailableHostPreflight("run-evidence-004", time.Now().UTC())
	if err := record.Validate(); err != nil {
		t.Fatalf("unavailable host preflight: %v", err)
	}
	record.Status = "passed"
	record.Resources = ResourcePreflight{Status: "passed", Requested: runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 4096}}
	record.Storage = StoragePreflight{Status: "passed", Estimate: &storage.Estimate{}}
	if err := record.Validate(); err == nil {
		t.Fatal("passed preflight accepted missing resource measurements")
	}
	effective, available := 4, uint64(16<<30)
	record.Resources.EffectiveVCPUs = &effective
	record.Resources.AvailableMemoryBytes = &available
	record.Resources.MeasurementSource = "linux-cgroup-v2"
	if err := record.Validate(); err != nil {
		t.Fatal(err)
	}
	// Existing schema-v1 JSON without the optional capacity values remains valid.
	legacyBytes, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseHostPreflight(legacyBytes); err != nil {
		t.Fatalf("parse legacy schema-v1 host preflight: %v", err)
	}
	required, missing := uint64(8<<30), uint64(0)
	record.Resources.RequiredMemoryBytes = &required
	record.Resources.MissingMemoryBytes = &missing
	if err := record.Validate(); err != nil {
		t.Fatalf("host preflight with exact memory capacity: %v", err)
	}
	record.Resources.MissingMemoryBytes = nil
	if err := record.Validate(); err == nil {
		t.Fatal("host preflight accepted measured memory without a missing-byte value")
	}
	record.Resources.MissingMemoryBytes = &missing
	missing = 1
	if err := record.Validate(); err == nil {
		t.Fatal("host preflight accepted an inconsistent memory shortfall")
	}
	missing = 0
	record.Storage.Estimate.SparseFiles = []storage.SparseFileObservation{{Path: "/private/disk.raw", LogicalBytes: 1024}}
	if err := record.Validate(); err == nil {
		t.Fatal("host preflight accepted an absolute private path")
	}
}

func TestHostPreflightRecordsAutomaticStorageCleanup(t *testing.T) {
	record := UnavailableHostPreflight("run-evidence-gc-001", time.Now().UTC())
	effective, available := 4, uint64(16<<30)
	record.Status = "passed"
	record.HostOS, record.HostArch = "linux", "amd64"
	record.Resources = ResourcePreflight{
		Status: "passed", Requested: runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 4096},
		EffectiveVCPUs: &effective, AvailableMemoryBytes: &available, MeasurementSource: "linux-cgroup-v2",
	}
	record.Storage = StoragePreflight{
		Status: "passed", Estimate: &storage.Estimate{}, GarbageCollectedRuns: []string{"run-auto-gc-001", "run-auto-gc-eacs-001"},
		GarbageCollectedFailedEACS: []FailedEACSArchiveEvidence{{
			RunID: "run-auto-gc-eacs-001", ArchivePath: "evidence/automatic-failed-eacs/run-auto-gc-eacs-001-123.tar.gz",
			SHA256: strings.Repeat("a", sha256.Size*2), Bytes: 4567,
		}},
		SourcePageCacheLogicalBytesEvicted: 12345,
	}
	if err := record.Validate(); err != nil {
		t.Fatalf("preflight with automatic GC evidence: %v", err)
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseHostPreflight(encoded)
	if err != nil || len(parsed.Storage.GarbageCollectedRuns) != 2 || parsed.Storage.GarbageCollectedRuns[0] != "run-auto-gc-001" ||
		len(parsed.Storage.GarbageCollectedFailedEACS) != 1 || parsed.Storage.GarbageCollectedFailedEACS[0].RunID != "run-auto-gc-eacs-001" ||
		parsed.Storage.GarbageCollectedFailedEACS[0].ArchivePath != "evidence/automatic-failed-eacs/run-auto-gc-eacs-001-123.tar.gz" ||
		parsed.Storage.GarbageCollectedFailedEACS[0].SHA256 != strings.Repeat("a", sha256.Size*2) ||
		parsed.Storage.GarbageCollectedFailedEACS[0].Bytes != 4567 || parsed.Storage.SourcePageCacheLogicalBytesEvicted != 12345 {
		t.Fatalf("round-trip automatic GC evidence = %+v, %v", parsed.Storage, err)
	}
	record.Storage.GarbageCollectedRuns = []string{"run-auto-gc-001", "run-auto-gc-001"}
	if err := record.Validate(); err == nil {
		t.Fatal("preflight accepted duplicate automatic GC run IDs")
	}
	record.Storage.GarbageCollectedRuns = []string{"run-auto-gc-001", "run-auto-gc-eacs-001"}
	record.Storage.GarbageCollectedFailedEACS[0].ArchivePath = "evidence/automatic-failed-eacs/../../outside.tar.gz"
	if err := record.Validate(); err == nil {
		t.Fatal("preflight accepted a failed-EACS archive path traversal")
	}
	record.Storage.GarbageCollectedFailedEACS[0].ArchivePath = "evidence/automatic-failed-eacs/run-auto-gc-eacs-001-123.tar.gz"
	record.Storage.GarbageCollectedFailedEACS[0].SHA256 = "not-a-digest"
	if err := record.Validate(); err == nil {
		t.Fatal("preflight accepted invalid failed-EACS archive metadata")
	}
}
