// Package imagesnapshot freezes a clean retained run disk pair into a new
// immutable but explicitly unverified image tuple.
package imagesnapshot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/readiness"
	"github.com/zxcv859500/macemu/internal/runconfig"
	"github.com/zxcv859500/macemu/internal/runevidence"
	"github.com/zxcv859500/macemu/internal/supervisor"
)

const (
	DefaultTimeout = 4 * time.Hour
	MaxTimeout     = 24 * time.Hour
	auxDiskBytes   = int64(32 << 20)
	maxEvidence    = int64(4 << 20)
	maxOutput      = 1 << 20
)

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Request identifies a finalized run, source image store, backend profile, and
// create-only destination. The output is always unverified and unusable as a base.
type Request struct {
	RunRoot        string
	RunID          string
	ImageStoreDir  string
	BackendProfile string
	NewImageID     string
	Timeout        time.Duration
}

// Result contains the frozen tuple paths and digests. Qualification is never
// inferred from the snapshot operation.
type Result struct {
	ImageDir                 string                 `json:"image_dir"`
	ManifestPath             string                 `json:"manifest_path"`
	Manifest                 imagemanifest.Manifest `json:"manifest"`
	SourceManifestSHA256     string                 `json:"source_manifest_sha256"`
	RunResultSHA256          string                 `json:"run_result_sha256"`
	BackendProfileSHA256     string                 `json:"backend_profile_sha256"`
	BackendFlushReportSHA256 string                 `json:"backend_flush_report_sha256"`
	RootSHA256               string                 `json:"root_sha256"`
	AuxSHA256                string                 `json:"aux_sha256"`
	RootVirtualBytes         int64                  `json:"root_virtual_bytes"`
	QualificationStatus      string                 `json:"qualification_status"`
	QualificationBoundary    string                 `json:"qualification_boundary"`
}

// Create verifies all run and source evidence, flattens the retained QCOW2 root
// overlay to raw, copies the normalized AUX disk, and publishes a new unverified
// tuple with explicit run lineage. It never changes the source tuple or run.
func Create(ctx context.Context, request Request) (_ Result, retErr error) {
	if ctx == nil {
		return Result{}, errors.New("image snapshot: nil context")
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if !absoluteClean(request.RunRoot) || !absoluteClean(request.ImageStoreDir) || !absoluteClean(request.BackendProfile) ||
		!idPattern.MatchString(request.RunID) || !idPattern.MatchString(request.NewImageID) {
		return Result{}, errors.New("image snapshot: absolute clean roots/profile and path-safe run/image IDs are required")
	}
	timeout := request.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < 0 || timeout > MaxTimeout {
		return Result{}, fmt.Errorf("image snapshot: timeout must be in (0,%s]", MaxTimeout)
	}
	if err := requirePrivateDirectory(request.RunRoot); err != nil {
		return Result{}, fmt.Errorf("image snapshot: %w", err)
	}
	if err := requirePrivateDirectory(request.ImageStoreDir); err != nil {
		return Result{}, fmt.Errorf("image snapshot: %w", err)
	}
	if pathsOverlap(request.RunRoot, request.ImageStoreDir) {
		return Result{}, errors.New("image snapshot: run root and image store must not overlap")
	}
	runDir := filepath.Join(request.RunRoot, request.RunID)
	if err := requirePrivateDirectory(runDir); err != nil {
		return Result{}, fmt.Errorf("image snapshot: inspect run directory: %w", err)
	}
	imageDir := filepath.Join(request.ImageStoreDir, request.NewImageID)
	if _, err := os.Lstat(imageDir); err == nil {
		return Result{}, fmt.Errorf("image snapshot: destination image ID already exists: %s", request.NewImageID)
	} else if !errors.Is(err, os.ErrNotExist) {
		return Result{}, fmt.Errorf("image snapshot: inspect destination image: %w", err)
	}

	journal, err := supervisor.ReadJournal(filepath.Join(runDir, "journal"), request.RunID)
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: verify finalized run journal: %w", err)
	}
	if journal.State != supervisor.StateFinished || journal.Finalization != "complete" || journal.Result == nil || journal.Result.RunID != request.RunID {
		return Result{}, errors.New("image snapshot: run must have a complete, integrity-checked final result")
	}
	if err := validateSnapshotRun(journal); err != nil {
		return Result{}, err
	}
	shutdownEvidence, qmpLogDigest, err := supervisor.ReadGuestShutdownEvidence(runDir, *journal.Result.Cleanup.StopResult)
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: verify guest-initiated QMP shutdown event: %w", err)
	}

	buildBytes, err := readPrivateFile(runDir, "build-manifest.json", maxEvidence)
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: read resolved backend evidence: %w", err)
	}
	build, err := runevidence.ParseBuildManifest(buildBytes)
	if err != nil || build.Status != "resolved" || build.RunID != request.RunID {
		return Result{}, errors.New("image snapshot: resolved backend evidence is missing or invalid")
	}
	runtimeBytes, err := readPrivateFile(runDir, "runtime-resolved.json", maxEvidence)
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: read resolved runtime evidence: %w", err)
	}
	runtimeEvidence, err := runevidence.ParseRuntimeResolved(runtimeBytes)
	if err != nil || runtimeEvidence.Status != "resolved" || runtimeEvidence.RunID != request.RunID || runtimeEvidence.Runtime == nil {
		return Result{}, errors.New("image snapshot: resolved runtime evidence is missing or invalid")
	}
	buildDigest := digestBytes(buildBytes)
	runtimeDigest := digestBytes(runtimeBytes)
	backend, err := runconfig.VerifyBackendProfile(request.BackendProfile)
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: verify backend profile and pinned files: %w", err)
	}
	profileBytes, err := readPrivateFile(filepath.Dir(request.BackendProfile), filepath.Base(request.BackendProfile), 64<<10)
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: read backend profile: %w", err)
	}
	backendDigest := digestBytes(profileBytes)
	if err := validateRunInputs(*journal.Result, build, runtimeEvidence, backend, backendDigest); err != nil {
		return Result{}, err
	}

	manifest, err := imagemanifest.LoadPrivate(request.ImageStoreDir, runtimeEvidence.ImageID)
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: load source tuple: %w", err)
	}
	if manifest.Status != "qualified" || manifest.Guest.OS != "macos" || manifest.Guest.Arch != "arm64" || manifest.Guest.Build == nil {
		return Result{}, errors.New("image snapshot: source tuple must be a qualified macOS ARM64 image")
	}
	if err := imagemanifest.CheckUsable(manifest, backend.ID); err != nil {
		return Result{}, fmt.Errorf("image snapshot: source tuple is not usable by the resolved backend: %w", err)
	}
	sourceImageDir := filepath.Join(request.ImageStoreDir, manifest.ImageID)
	verifiedBase, err := imagemanifest.VerifyFiles(ctx, sourceImageDir, manifest)
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: verify source root/AUX tuple: %w", err)
	}
	manifestBytes, err := readPrivateFile(sourceImageDir, "manifest.json", 1<<20)
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: read source manifest: %w", err)
	}
	sourceManifestDigest := digestBytes(manifestBytes)
	if err := validateRuntimeImage(runtimeEvidence, manifest, sourceManifestDigest, verifiedBase); err != nil {
		return Result{}, err
	}
	authRotationBytes, err := readPrivateFile(runDir, "auth-rotation.json", 16<<10)
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: read private authentication-rotation evidence: %w", err)
	}
	authRotationDigest, err := validateAuthRotationEvidence(authRotationBytes, request.RunID, manifest, journal.OSReady)
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: %w", err)
	}
	identifierBytes, err := readPrivateFile(sourceImageDir, "machine-identifier.bin", 1<<20)
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: read source machine identifier: %w", err)
	}
	ecid, err := imagemanifest.DecodeMachineIdentifierECID(identifierBytes)
	if err != nil || manifest.Machine.ECIDDecimal == nil || ecid != *manifest.Machine.ECIDDecimal {
		return Result{}, errors.New("image snapshot: machine identifier does not match source tuple ECID")
	}

	journalResultBytes, err := readPrivateFile(filepath.Join(runDir, "journal", request.RunID), "result.json", maxEvidence)
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: read finalized run result: %w", err)
	}
	resultDigest := digestBytes(journalResultBytes)
	evidenceDigests := snapshotEvidenceDigests{
		SourceManifest: sourceManifestDigest,
		RunResult:      resultDigest,
		Build:          buildDigest,
		Runtime:        runtimeDigest,
		BackendProfile: backendDigest,
		AuthRotation:   authRotationDigest,
		QMPLog:         qmpLogDigest,
	}
	runRootPath := filepath.Join(runDir, "root-overlay.qcow2")
	runAuxPath := filepath.Join(runDir, "aux.img.trimmed")
	if _, err := privateRegularFile(runRootPath); err != nil {
		return Result{}, fmt.Errorf("image snapshot: inspect retained root overlay: %w", err)
	}
	auxInfo, err := privateRegularFile(runAuxPath)
	if err != nil || auxInfo.Size() != auxDiskBytes {
		return Result{}, errors.New("image snapshot: retained AUX must be a private regular 32 MiB image")
	}
	rootRunDigest, err := hashFile(ctx, runRootPath)
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: hash retained root overlay: %w", err)
	}
	auxRunDigest, err := hashFile(ctx, runAuxPath)
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: hash retained AUX: %w", err)
	}
	stageDir, err := os.MkdirTemp(request.ImageStoreDir, "."+request.NewImageID+"-snapshot-")
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: create private staging directory: %w", err)
	}
	if err := os.Chmod(stageDir, 0o700); err != nil {
		_ = os.RemoveAll(stageDir)
		return Result{}, fmt.Errorf("image snapshot: secure staging directory: %w", err)
	}
	published := false
	defer func() {
		if !published {
			if err := os.RemoveAll(stageDir); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("image snapshot: remove staging directory: %w", err))
			}
		}
	}()

	operationCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	rootTarget := filepath.Join(stageDir, "disk.raw")
	auxTarget := filepath.Join(stageDir, "aux.img.trimmed")
	baseRoot := filepath.Join(sourceImageDir, filepath.FromSlash(manifest.Root.Path))
	if err := verifyBaseRootWithQEMU(operationCtx, backend, stageDir, baseRoot, manifest.Root.Format, verifiedBase.RootVirtualBytes); err != nil {
		return Result{}, err
	}
	var snapshotProgress *snapshotStorageProgress
	var rootDigest string
	var snapshotRangeMapPath, snapshotRangeMapSHA256 *string
	if manifest.Root.RangeBackedManifestPath != nil {
		view, err := openRangeBackedSnapshotView(operationCtx, backend, stageDir, sourceImageDir, baseRoot, runRootPath, manifest, verifiedBase.RootVirtualBytes)
		if err != nil {
			return Result{}, err
		}
		defer func() { retErr = errors.Join(retErr, view.close()) }()
		snapshotProgress, err = newRangeBackedSnapshotStorageProgress(request.ImageStoreDir, view.composition.MaterializedBytes, auxDiskBytes)
		if err != nil {
			return Result{}, err
		}
		deltaTarget := filepath.Join(stageDir, "snapshot-root.delta.raw")
		rangeMapTarget := filepath.Join(stageDir, "range-map.json")
		snapshotProgress.setTargets(deltaTarget, auxTarget)
		snapshotProgress.setMapTarget(rangeMapTarget)
		if err := os.Link(baseRoot, rootTarget); err != nil {
			return Result{}, fmt.Errorf("image snapshot: share the read-only range-backed root identity anchor: %w", err)
		}
		anchorInfo, err := privateRegularFile(rootTarget)
		if err != nil || anchorInfo.Size() != verifiedBase.RootVirtualBytes || anchorInfo.Mode().Perm()&0o222 != 0 {
			return Result{}, errors.New("image snapshot: shared root identity anchor is writable or has the wrong virtual size")
		}
		parentInfo, err := os.Stat(baseRoot)
		if err != nil || !os.SameFile(anchorInfo, parentInfo) {
			return Result{}, errors.New("image snapshot: range-backed root identity anchor was not shared by inode")
		}
		composedMap, composeStats, err := rangebacked.ComposeLocalOverlay(operationCtx, view.baseMap, view.overlayReader.proxy, view.ownedRanges,
			deltaTarget, rangebacked.Options{LocalDir: sourceImageDir, CacheBytes: 64 << 20})
		if err != nil {
			return Result{}, fmt.Errorf("image snapshot: compose only retained root overlay extents into range-backed map: %w", err)
		}
		if composeStats.MaterializedBytes != view.composition.MaterializedBytes || composeStats.MaterializedExtentCount != view.composition.MaterializedExtentCount {
			return Result{}, errors.New("image snapshot: composed range-backed output exceeded its preflight extent bound")
		}
		if err := view.close(); err != nil {
			return Result{}, fmt.Errorf("image snapshot: close retained range-backed overlay readers: %w", err)
		}
		if err := os.Chmod(deltaTarget, 0o400); err != nil {
			return Result{}, fmt.Errorf("image snapshot: make local overlay extents read-only: %w", err)
		}
		if err := syncFile(deltaTarget); err != nil {
			return Result{}, fmt.Errorf("image snapshot: sync local overlay extents: %w", err)
		}
		rangeMapBytes, err := json.Marshal(composedMap)
		if err != nil || len(rangeMapBytes) == 0 || len(rangeMapBytes) > maxSnapshotMapOutput {
			return Result{}, errors.New("image snapshot: composed range map is invalid or exceeds the bounded map size")
		}
		if err := writePrivateFile(stageDir, "range-map.json", append(rangeMapBytes, '\n'), 0o400); err != nil {
			return Result{}, fmt.Errorf("image snapshot: write composed range map: %w", err)
		}
		mapName, mapDigest := "range-map.json", digestBytes(append(rangeMapBytes, '\n'))
		snapshotRangeMapPath, snapshotRangeMapSHA256 = &mapName, &mapDigest
		rootDigest = composedMap.SourceRootSHA256
	} else {
		if err := verifyRetainedOverlay(operationCtx, backend, stageDir, runRootPath, baseRoot, manifest.Root.Format, verifiedBase.RootVirtualBytes); err != nil {
			return Result{}, err
		}
		snapshotProgress, err = newSnapshotStorageProgress(request.ImageStoreDir, verifiedBase.RootVirtualBytes, auxDiskBytes)
		if err != nil {
			return Result{}, err
		}
		snapshotProgress.setTargets(rootTarget, auxTarget)
		if _, err := runQEMUImgWithProgress(operationCtx, backend, stageDir, snapshotProgress.reportRootAllocation,
			"convert", "-S", "4k", "-f", "qcow2", "-O", "raw", runRootPath, rootTarget); err != nil {
			return Result{}, fmt.Errorf("image snapshot: flatten retained root overlay: %w", err)
		}
		if err := os.Chmod(rootTarget, 0o400); err != nil {
			return Result{}, fmt.Errorf("image snapshot: make flattened root read-only: %w", err)
		}
		rootInfo, err := privateRegularFile(rootTarget)
		if err != nil || rootInfo.Size() != verifiedBase.RootVirtualBytes {
			return Result{}, errors.New("image snapshot: flattened root size does not match source virtual size")
		}
		if err := syncFile(rootTarget); err != nil {
			return Result{}, fmt.Errorf("image snapshot: sync flattened root: %w", err)
		}
		if _, err := runQEMUImg(operationCtx, backend, stageDir, "compare", "-s", "-f", "qcow2", "-F", "raw", runRootPath, rootTarget); err != nil {
			return Result{}, fmt.Errorf("image snapshot: flattened root content comparison failed: %w", err)
		}
		rootDigest, err = hashFile(operationCtx, rootTarget)
		if err != nil {
			return Result{}, fmt.Errorf("image snapshot: hash flattened root: %w", err)
		}
	}
	if err := snapshotProgress.copyAux(operationCtx, runAuxPath, auxTarget, auxDiskBytes); err != nil {
		return Result{}, fmt.Errorf("image snapshot: copy retained AUX: %w", err)
	}
	if err := snapshotProgress.complete(); err != nil {
		return Result{}, err
	}
	auxDigest, err := hashFile(operationCtx, auxTarget)
	if err != nil || !strings.EqualFold(auxDigest, auxRunDigest) {
		return Result{}, errors.New("image snapshot: retained AUX changed while copying")
	}
	flushReport := BackendFlushReport{
		SchemaVersion: sealEvidenceSchemaVersion, RunID: request.RunID, BackendID: backend.ID,
		QEMUSHA256: backend.QEMUProgramSHA256, QMPLogSHA256: qmpLogDigest,
		GuestOSVersion: *journal.Result.Guest.OSVersion, GuestOSBuild: *journal.Result.Guest.OSBuild,
		GuestArchitecture: *journal.Result.Guest.Arch, RootSHA256: rootDigest, AuxSHA256: auxDigest,
		RootFlushConfirmed: true, AuxFlushConfirmed: true, ShutdownEvent: shutdownEvidence.Event,
		ShutdownGuest: shutdownEvidence.Guest, ShutdownReason: shutdownEvidence.Reason,
		ShutdownTimestamp: shutdownEvidence.Timestamp, QEMUExitCode: *journal.Result.Cleanup.QEMUExitCode,
	}
	flushReportBytes, err := encodeSealEvidence(flushReport)
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: encode backend flush evidence: %w", err)
	}
	if _, err := validateBackendFlushReport(flushReportBytes, request.RunID, backend,
		imagemanifest.Guest{OS: "macos", Version: *journal.Result.Guest.OSVersion, Build: journal.Result.Guest.OSBuild, Arch: *journal.Result.Guest.Arch},
		rootDigest, auxDigest, *journal.Result.Cleanup.QEMUExitCode, shutdownEvidence, qmpLogDigest); err != nil {
		return Result{}, fmt.Errorf("image snapshot: verify backend flush evidence: %w", err)
	}
	flushReportDigest := digestBytes(flushReportBytes)
	if err := writePrivateFile(stageDir, "machine-identifier.bin", identifierBytes, 0o400); err != nil {
		return Result{}, fmt.Errorf("image snapshot: preserve machine identifier: %w", err)
	}
	manifestForSnapshot := imagemanifest.Manifest{
		SchemaVersion: imagemanifest.SchemaVersion, ImageID: request.NewImageID, Status: "unverified",
		Source: manifest.Source,
		Guest:  imagemanifest.Guest{OS: "macos", Version: *journal.Result.Guest.OSVersion, Build: journal.Result.Guest.OSBuild, Arch: "arm64"},
		Root: imagemanifest.Root{Path: "disk.raw", Format: "raw", SHA256: stringPointer(rootDigest),
			RangeBackedManifestPath: snapshotRangeMapPath, RangeBackedManifestSHA256: snapshotRangeMapSHA256},
		Aux: imagemanifest.Aux{Path: "aux.img.trimmed", Format: "normalized-chrp-nvram", SHA256: stringPointer(auxDigest),
			SourceSHA256: stringPointer(auxRunDigest), HeaderRemovedBytes: uint64Pointer(0),
			NormalizerVersion: stringPointer("macemu-retained-run-aux-snapshot-v1")},
		Machine:      imagemanifest.Machine{ECIDDecimal: stringPointer(ecid), CompatibleBackendIDs: []string{}},
		Bootstrap:    imagemanifest.Bootstrap{SSHEnabled: nil, CredentialRef: nil, HostKeyEnrollment: nil},
		Capabilities: imagemanifest.Capabilities{NativeToolchain: journal.Result.Capabilities["native_toolchain"], GUISession: manifest.Capabilities.GUISession},
		Lineage: &imagemanifest.Lineage{
			Kind: "retained-run-snapshot-v1", ParentImageID: manifest.ImageID,
			ParentManifestSHA256: sourceManifestDigest, RunID: request.RunID,
			RunResultSHA256: resultDigest, BackendProfileSHA256: backendDigest,
			BackendFlushReportSHA256: flushReportDigest, AuthRotationSHA256: authRotationDigest,
			RunRootDiskSHA256: rootRunDigest, RunAuxDiskSHA256: auxRunDigest,
		},
	}
	manifestData, err := manifestForSnapshot.Encode()
	if err != nil {
		return Result{}, fmt.Errorf("image snapshot: encode new tuple manifest: %w", err)
	}
	if err := writePrivateFile(stageDir, "manifest.json", manifestData, 0o400); err != nil {
		return Result{}, fmt.Errorf("image snapshot: write new tuple manifest: %w", err)
	}
	qualificationDir := filepath.Join(stageDir, sealEvidenceDirectory)
	if err := os.Mkdir(qualificationDir, 0o700); err != nil {
		return Result{}, fmt.Errorf("image snapshot: create private qualification evidence directory: %w", err)
	}
	if err := writePrivateFile(qualificationDir, "backend-flush-report.json", flushReportBytes, 0o400); err != nil {
		return Result{}, fmt.Errorf("image snapshot: write backend flush evidence: %w", err)
	}
	if err := syncDirectory(qualificationDir); err != nil {
		return Result{}, fmt.Errorf("image snapshot: sync backend flush evidence: %w", err)
	}
	if _, err := imagemanifest.VerifyFiles(ctx, stageDir, manifestForSnapshot); err != nil {
		return Result{}, fmt.Errorf("image snapshot: verify staged tuple: %w", err)
	}
	if err := syncDirectory(stageDir); err != nil {
		return Result{}, fmt.Errorf("image snapshot: sync staged tuple: %w", err)
	}
	if err := verifyInputsUnchanged(ctx, request, runDir, sourceImageDir, manifest, verifiedBase, evidenceDigests, runRootPath, rootRunDigest, runAuxPath, auxRunDigest); err != nil {
		return Result{}, err
	}
	if err := os.Mkdir(imageDir, 0o700); err != nil {
		return Result{}, fmt.Errorf("image snapshot: reserve create-only destination: %w", err)
	}
	createdDestination := true
	defer func() {
		if createdDestination && !published {
			if err := os.RemoveAll(imageDir); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("image snapshot: remove incomplete destination: %w", err))
			}
		}
	}()
	publishNames := []string{"disk.raw", "aux.img.trimmed", "machine-identifier.bin", "manifest.json", sealEvidenceDirectory}
	if snapshotRangeMapPath != nil {
		publishNames = append(publishNames, "range-map.json", "snapshot-root.delta.raw")
	}
	for _, name := range publishNames {
		if err := os.Rename(filepath.Join(stageDir, name), filepath.Join(imageDir, name)); err != nil {
			return Result{}, fmt.Errorf("image snapshot: publish %s: %w", name, err)
		}
	}
	if err := os.Remove(stageDir); err != nil {
		return Result{}, fmt.Errorf("image snapshot: remove empty staging directory: %w", err)
	}
	if _, err := imagemanifest.VerifyFiles(ctx, imageDir, manifestForSnapshot); err != nil {
		return Result{}, fmt.Errorf("image snapshot: verify published tuple: %w", err)
	}
	publishedFlushBytes, err := readPrivateFile(filepath.Join(imageDir, sealEvidenceDirectory), "backend-flush-report.json", maxEvidence)
	if err != nil || digestBytes(publishedFlushBytes) != flushReportDigest {
		return Result{}, errors.New("image snapshot: published backend flush report does not match its lineage digest")
	}
	if _, err := validateBackendFlushReport(publishedFlushBytes, request.RunID, backend,
		imagemanifest.Guest{OS: "macos", Version: *journal.Result.Guest.OSVersion, Build: journal.Result.Guest.OSBuild, Arch: *journal.Result.Guest.Arch},
		rootDigest, auxDigest, *journal.Result.Cleanup.QEMUExitCode, shutdownEvidence, qmpLogDigest); err != nil {
		return Result{}, fmt.Errorf("image snapshot: verify published backend flush evidence: %w", err)
	}
	if err := syncDirectory(imageDir); err != nil {
		return Result{}, fmt.Errorf("image snapshot: sync published tuple: %w", err)
	}
	if err := syncDirectory(request.ImageStoreDir); err != nil {
		return Result{}, fmt.Errorf("image snapshot: sync image store: %w", err)
	}
	published, createdDestination = true, false
	return Result{
		ImageDir: imageDir, ManifestPath: filepath.Join(imageDir, "manifest.json"), Manifest: manifestForSnapshot,
		SourceManifestSHA256: sourceManifestDigest, RunResultSHA256: resultDigest, BackendProfileSHA256: backendDigest,
		BackendFlushReportSHA256: flushReportDigest,
		RootSHA256:               rootDigest, AuxSHA256: auxDigest, RootVirtualBytes: verifiedBase.RootVirtualBytes,
		QualificationStatus:   "unverified",
		QualificationBoundary: "snapshot records the run guest-shutdown event, QEMU exit, and retained root/AUX digests; it does not qualify the baseline or assert SPEC section 16.1 acceptance",
	}, nil
}

func validateAuthRotationEvidence(data []byte, runID string, parent imagemanifest.Manifest, ready *supervisor.OSReadyEvidence) (string, error) {
	evidence, err := guestprobe.ParseAuthRotationEvidence(data, runID)
	if err != nil {
		return "", fmt.Errorf("authentication-rotation evidence is invalid: %w", err)
	}
	if ready == nil || ready.KnownHostsSHA256 == "" || evidence.GuestHostKeySHA256 != ready.KnownHostsSHA256 {
		return "", errors.New("authentication-rotation evidence does not match the OS_READY host-key enrollment")
	}
	if parent.Qualification == nil || evidence.BootstrapPublicKeySHA256 != parent.Qualification.BootstrapIdentitySHA256 {
		return "", errors.New("authentication-rotation evidence does not match the parent baseline bootstrap identity")
	}
	if !evidence.PrivateIdentityRemoved {
		return "", errors.New("authentication-rotation evidence does not confirm temporary private-key cleanup")
	}
	return digestBytes(data), nil
}

func validateSnapshotRun(journal supervisor.RecoveredRun) error {
	result := journal.Result
	if result == nil || result.Outcome != supervisor.OutcomePassed || !result.Cleanup.RunDisksRetained {
		return errors.New("image snapshot: requires a PASSED run with explicitly retained disks")
	}
	stop := result.Cleanup.StopResult
	if stop == nil || !stop.ProcessExited || stop.Forced || !stop.GuestShutdown ||
		(stop.Method != "guest-powerdown" && stop.Method != "guest-shutdown") || stop.ExitCode != 0 ||
		result.Cleanup.QEMUProcessExited == nil || !*result.Cleanup.QEMUProcessExited || result.Cleanup.QEMUExitCode == nil || *result.Cleanup.QEMUExitCode != 0 ||
		result.Cleanup.GuestShutdown == nil || !*result.Cleanup.GuestShutdown || result.Cleanup.BaseIntegrityVerified == nil || !*result.Cleanup.BaseIntegrityVerified ||
		len(result.Cleanup.Errors) != 0 {
		return errors.New("image snapshot: run lacks clean guest-initiated QEMU shutdown and verified base-integrity evidence")
	}
	if result.JobResult == nil || result.JobResult.Outcome != "PASSED" || result.JobResult.GuestExitCode == nil || *result.JobResult.GuestExitCode != 0 ||
		result.NativeReadiness == nil || result.NativeReadiness.ValidatePassed() != nil || journal.OSReady == nil ||
		result.Guest.OSVersion == nil || result.Guest.OSBuild == nil || result.Guest.Arch == nil || *result.Guest.Arch != "arm64" ||
		result.Capabilities["native_toolchain"] != "available" || result.Capabilities["guest_boot"] != "available" {
		return errors.New("image snapshot: run lacks matching OS_READY, native-smoke, and passing guest-job evidence")
	}
	ready := journal.OSReady
	native := result.NativeReadiness.Observation
	if *result.Guest.OSVersion != ready.GuestOSVersion || *result.Guest.OSBuild != ready.GuestOSBuild || *result.Guest.Arch != ready.GuestArchitecture ||
		native.GuestOSVersion != ready.GuestOSVersion || native.GuestOSBuild != ready.GuestOSBuild || native.GuestArchitecture != ready.GuestArchitecture {
		return errors.New("image snapshot: guest identity differs across OS_READY, native-smoke, and final result")
	}
	return nil
}

func validateRunInputs(result supervisor.FinalRunResult, build runevidence.BuildManifest, runtimeEvidence runevidence.RuntimeResolved, backend runconfig.Backend, backendDigest string) error {
	if build.BackendID != backend.ID || build.BackendProfileSHA256 != backendDigest ||
		runtimeEvidence.BackendID != backend.ID || runtimeEvidence.BackendProfileSHA256 != backendDigest ||
		result.BackendManifestSHA256 == nil || *result.BackendManifestSHA256 != "sha256:"+backendDigest ||
		result.RuntimeSHA256 == nil || *result.RuntimeSHA256 != "sha256:"+runtimeEvidence.RuntimeSHA256 ||
		result.ImageManifestSHA256 == nil || *result.ImageManifestSHA256 != "sha256:"+runtimeEvidence.ImageManifestSHA256 ||
		runtimeEvidence.Runtime.BackendID != backend.ID || runtimeEvidence.ReadinessProfile != readiness.NativeSmokeV1ID ||
		runtimeEvidence.ReadinessVersion != readiness.NativeSmokeV1Version || !runtimeEvidence.Runtime.Storage.RetainForPromotion {
		return errors.New("image snapshot: final run, runtime evidence, and verified backend do not identify one retained native-smoke run")
	}
	if result.ProfileSHA256 == nil || *result.ProfileSHA256 == "" {
		return errors.New("image snapshot: final run is missing its job profile digest")
	}
	return nil
}

func validateRuntimeImage(runtimeEvidence runevidence.RuntimeResolved, manifest imagemanifest.Manifest, manifestDigest string, verification imagemanifest.FileVerification) error {
	if runtimeEvidence.ImageID != manifest.ImageID || runtimeEvidence.ImageManifestSHA256 != manifestDigest ||
		runtimeEvidence.ImageRootSHA256 != verification.RootSHA256 || runtimeEvidence.ImageAuxSHA256 != verification.AuxSHA256 ||
		runtimeEvidence.RootVirtualBytes != verification.RootVirtualBytes {
		return errors.New("image snapshot: runtime evidence does not match the verified source tuple")
	}
	return nil
}

func verifyBaseRootWithQEMU(ctx context.Context, backend runconfig.Backend, cwd, path, format string, virtualBytes int64) error {
	data, err := runQEMUImg(ctx, backend, cwd, "info", "--output=json", path)
	if err != nil {
		return fmt.Errorf("image snapshot: inspect source root with pinned qemu-img: %w", err)
	}
	info, err := parseImageInfo(data)
	if err != nil || filepath.Clean(info.Filename) != filepath.Clean(path) || info.Format != format || info.VirtualSize != virtualBytes ||
		info.BackingFilename != "" || info.FullBackingFilename != "" || info.IsCorrupt() {
		return errors.New("image snapshot: source root is not a standalone image of the expected format and size")
	}
	return nil
}

func verifyRetainedOverlay(ctx context.Context, backend runconfig.Backend, cwd, overlay, backing, backingFormat string, virtualBytes int64) error {
	data, err := runQEMUImg(ctx, backend, cwd, "info", "--output=json", overlay)
	if err != nil {
		return fmt.Errorf("image snapshot: inspect retained overlay: %w", err)
	}
	info, err := parseImageInfo(data)
	if err != nil {
		return err
	}
	fullBacking := info.FullBackingFilename
	if fullBacking == "" {
		fullBacking = info.BackingFilename
	}
	if filepath.Clean(info.Filename) != filepath.Clean(overlay) || info.Format != "qcow2" || info.VirtualSize != virtualBytes ||
		info.BackingFilenameFormat != backingFormat || filepath.Clean(fullBacking) != filepath.Clean(backing) || info.IsCorrupt() {
		return errors.New("image snapshot: retained overlay backing chain does not match the source root")
	}
	return nil
}

type imageInfo struct {
	Filename              string `json:"filename"`
	Format                string `json:"format"`
	VirtualSize           int64  `json:"virtual-size"`
	BackingFilename       string `json:"backing-filename"`
	FullBackingFilename   string `json:"full-backing-filename"`
	BackingFilenameFormat string `json:"backing-filename-format"`
	FormatSpecific        struct {
		Data struct {
			Corrupt bool `json:"corrupt"`
		} `json:"data"`
	} `json:"format-specific"`
}

func (i imageInfo) IsCorrupt() bool { return i.FormatSpecific.Data.Corrupt }

func parseImageInfo(data []byte) (imageInfo, error) {
	if len(data) == 0 || len(data) > maxOutput {
		return imageInfo{}, errors.New("image snapshot: qemu-img info output is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	var info imageInfo
	if err := decoder.Decode(&info); err != nil {
		return imageInfo{}, fmt.Errorf("image snapshot: decode qemu-img info: %w", err)
	}
	var extra any
	if !errors.Is(decoder.Decode(&extra), io.EOF) {
		return imageInfo{}, errors.New("image snapshot: qemu-img info contains trailing data")
	}
	return info, nil
}

func runQEMUImg(ctx context.Context, backend runconfig.Backend, cwd string, args ...string) ([]byte, error) {
	return runQEMUImgWithProgress(ctx, backend, cwd, nil, args...)
}

func runQEMUImgWithLimit(ctx context.Context, backend runconfig.Backend, cwd string, limit int, args ...string) ([]byte, error) {
	if limit <= 0 || limit > 128<<20 {
		return nil, errors.New("image snapshot: invalid pinned qemu-img output limit")
	}
	command := exec.CommandContext(ctx, backend.QEMUImg, args...)
	command.Dir = cwd
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + cwd, "TMPDIR=" + cwd, "LC_ALL=C"}
	if backend.QEMURuntimeLibDir != "" {
		name := "LD_LIBRARY_PATH"
		if runtime.GOOS == "darwin" {
			name = "DYLD_LIBRARY_PATH"
		}
		command.Env = append(command.Env, name+"="+backend.QEMURuntimeLibDir)
	}
	stdout, stderr := &boundedOutput{limit: limit}, &boundedOutput{limit: limit}
	command.Stdout, command.Stderr = stdout, stderr
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("qemu-img %v: %w: %s", args, err, strings.TrimSpace(string(append(stdout.Bytes(), stderr.Bytes()...))))
	}
	return stdout.Bytes(), nil
}

func runQEMUImgWithProgress(ctx context.Context, backend runconfig.Backend, cwd string, progress func() error, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, backend.QEMUImg, args...)
	command.Dir = cwd
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + cwd, "TMPDIR=" + cwd, "LC_ALL=C"}
	if backend.QEMURuntimeLibDir != "" {
		name := "LD_LIBRARY_PATH"
		if runtime.GOOS == "darwin" {
			name = "DYLD_LIBRARY_PATH"
		}
		env = append(env, name+"="+backend.QEMURuntimeLibDir)
	}
	command.Env = env
	stdout, stderr := &boundedOutput{limit: maxOutput}, &boundedOutput{limit: maxOutput}
	command.Stdout, command.Stderr = stdout, stderr
	if progress == nil {
		if err := command.Run(); err != nil {
			return nil, fmt.Errorf("qemu-img %v: %w: %s", args, err, strings.TrimSpace(string(append(stdout.Bytes(), stderr.Bytes()...))))
		}
		return stdout.Bytes(), nil
	}
	if err := command.Start(); err != nil {
		return nil, fmt.Errorf("qemu-img %v: %w", args, err)
	}
	wait := make(chan error, 1)
	go func() { wait <- command.Wait() }()
	finish := func(waitErr error) ([]byte, error) {
		if waitErr != nil {
			return nil, fmt.Errorf("qemu-img %v: %w: %s", args, waitErr, strings.TrimSpace(string(append(stdout.Bytes(), stderr.Bytes()...))))
		}
		return stdout.Bytes(), nil
	}
	stop := func(cause error) ([]byte, error) {
		if command.Process != nil {
			_ = command.Process.Kill()
		}
		waitErr := <-wait
		if waitErr != nil {
			cause = errors.Join(cause, waitErr)
		}
		return nil, fmt.Errorf("qemu-img %v stopped: %w", args, cause)
	}
	if err := progress(); err != nil {
		return stop(fmt.Errorf("report image allocation progress: %w", err))
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-wait:
			if err != nil {
				return finish(err)
			}
			if progressErr := progress(); progressErr != nil {
				return nil, fmt.Errorf("qemu-img %v completed but allocation progress failed: %w", args, progressErr)
			}
			return finish(nil)
		case <-ctx.Done():
			return stop(ctx.Err())
		case <-ticker.C:
			if err := progress(); err != nil {
				return stop(fmt.Errorf("report image allocation progress: %w", err))
			}
		}
	}
}

type boundedOutput struct {
	bytes.Buffer
	limit int
}

func (b *boundedOutput) Write(data []byte) (int, error) {
	remaining := b.limit - b.Len()
	if remaining > 0 {
		if len(data) > remaining {
			_, _ = b.Buffer.Write(data[:remaining])
		} else {
			_, _ = b.Buffer.Write(data)
		}
	}
	return len(data), nil
}

type snapshotEvidenceDigests struct {
	SourceManifest string
	RunResult      string
	Build          string
	Runtime        string
	BackendProfile string
	AuthRotation   string
	QMPLog         string
}

func verifyInputsUnchanged(ctx context.Context, request Request, runDir, sourceDir string, manifest imagemanifest.Manifest, expected imagemanifest.FileVerification, digests snapshotEvidenceDigests, rootPath, rootDigest, auxPath, auxDigest string) error {
	if err := verifyPrivateFileDigest(sourceDir, "manifest.json", 1<<20, digests.SourceManifest); err != nil {
		return fmt.Errorf("image snapshot: source manifest changed during snapshot creation: %w", err)
	}
	verified, err := imagemanifest.VerifyFiles(ctx, sourceDir, manifest)
	if err != nil || verified != expected {
		return errors.New("image snapshot: source image tuple changed during snapshot creation")
	}
	rootAfter, err := hashFile(ctx, rootPath)
	if err != nil || !strings.EqualFold(rootAfter, rootDigest) {
		return errors.New("image snapshot: retained root changed during snapshot creation")
	}
	auxAfter, err := hashFile(ctx, auxPath)
	if err != nil || !strings.EqualFold(auxAfter, auxDigest) {
		return errors.New("image snapshot: retained AUX changed during snapshot creation")
	}
	for _, item := range []struct {
		directory string
		name      string
		digest    string
	}{
		{directory: runDir, name: "build-manifest.json", digest: digests.Build},
		{directory: runDir, name: "runtime-resolved.json", digest: digests.Runtime},
		{directory: runDir, name: "auth-rotation.json", digest: digests.AuthRotation},
		{directory: filepath.Join(runDir, "journal", request.RunID), name: "result.json", digest: digests.RunResult},
	} {
		if err := verifyPrivateFileDigest(item.directory, item.name, maxEvidence, item.digest); err != nil {
			return fmt.Errorf("image snapshot: run evidence %s changed during snapshot creation: %w", item.name, err)
		}
	}
	journal, err := supervisor.ReadJournal(filepath.Join(runDir, "journal"), request.RunID)
	if err != nil || journal.State != supervisor.StateFinished || journal.Finalization != "complete" || validateSnapshotRun(journal) != nil {
		return errors.New("image snapshot: finalized run journal changed during snapshot creation")
	}
	if _, qmpDigest, err := supervisor.ReadGuestShutdownEvidence(runDir, *journal.Result.Cleanup.StopResult); err != nil || qmpDigest != digests.QMPLog {
		return errors.New("image snapshot: guest-shutdown QMP evidence changed during snapshot creation")
	}
	backend, err := runconfig.VerifyBackendProfile(request.BackendProfile)
	if err != nil || backend.ID == "" {
		return errors.New("image snapshot: backend profile or pinned files changed during snapshot creation")
	}
	if err := verifyPrivateFileDigest(filepath.Dir(request.BackendProfile), filepath.Base(request.BackendProfile), 64<<10, digests.BackendProfile); err != nil {
		return fmt.Errorf("image snapshot: backend profile changed during snapshot creation: %w", err)
	}
	return nil
}

func verifyPrivateFileDigest(directory, name string, limit int64, expected string) error {
	data, err := readPrivateFile(directory, name, limit)
	if err != nil {
		return err
	}
	if !strings.EqualFold(digestBytes(data), expected) {
		return errors.New("SHA-256 changed")
	}
	return nil
}

func readPrivateFile(directory, name string, limit int64) ([]byte, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	before, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Mode().Perm()&0o077 != 0 || before.Size() <= 0 || before.Size() > limit {
		return nil, errors.New("file must be private, regular, non-symlink, and within its size limit")
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() || after.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("file changed while opening or is not private")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != before.Size() || int64(len(data)) > limit {
		return nil, errors.New("file size changed while reading or exceeds its limit")
	}
	return data, nil
}

func privateRegularFile(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() <= 0 {
		return nil, errors.New("file must be a private non-empty regular file")
	}
	return info, nil
}

func hashFile(ctx context.Context, path string) (string, error) {
	before, err := privateRegularFile(path)
	if err != nil {
		return "", err
	}
	if before.Size() > 256<<30 {
		return "", errors.New("image snapshot: file exceeds the root virtual-size limit")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) {
		return "", errors.New("image snapshot: file changed while opening for hashing")
	}
	hash := sha256.New()
	buffer := make([]byte, 1<<20)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, readErr := file.Read(buffer)
		if n > 0 {
			_, _ = hash.Write(buffer[:n])
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return "", readErr
		}
		if n == 0 {
			return "", io.ErrNoProgress
		}
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func copyPrivateFile(ctx context.Context, source, destination string, expectedBytes int64) error {
	return copyPrivateFileWithProgress(ctx, source, destination, expectedBytes, nil)
}

func copyPrivateFileWithProgress(ctx context.Context, source, destination string, expectedBytes int64, progress func(uint64) error) error {
	before, err := privateRegularFile(source)
	if err != nil || before.Size() != expectedBytes {
		return errors.New("source must be private and have the expected size")
	}
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	after, err := input.Stat()
	if err != nil || !os.SameFile(before, after) {
		return errors.New("source changed while opening")
	}
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	written, copyErr := copyContext(ctx, output, input, expectedBytes, progress)
	if copyErr == nil && written != expectedBytes {
		copyErr = fmt.Errorf("copied %d bytes, want %d", written, expectedBytes)
	}
	if copyErr == nil {
		copyErr = output.Sync()
	}
	closeErr := output.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(destination)
		return errors.Join(copyErr, closeErr)
	}
	return os.Chmod(destination, 0o400)
}

func copyContext(ctx context.Context, destination io.Writer, source io.Reader, expected int64, progress func(uint64) error) (int64, error) {
	buffer := make([]byte, 1<<20)
	var total int64
	for total < expected {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		want := int64(len(buffer))
		if remaining := expected - total; remaining < want {
			want = remaining
		}
		n, err := source.Read(buffer[:want])
		if n > 0 {
			written, writeErr := destination.Write(buffer[:n])
			total += int64(written)
			if writeErr != nil {
				return total, writeErr
			}
			if written != n {
				return total, io.ErrShortWrite
			}
			if progress != nil {
				if err := progress(uint64(total)); err != nil {
					return total, err
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) && total == expected {
				return total, nil
			}
			return total, err
		}
		if n == 0 {
			return total, io.ErrNoProgress
		}
	}
	var extra [1]byte
	if n, err := source.Read(extra[:]); n != 0 || err != nil && !errors.Is(err, io.EOF) {
		return total, errors.New("source size changed while copying")
	}
	return total, nil
}

func writePrivateFile(directory, name string, data []byte, mode os.FileMode) error {
	if len(data) == 0 || int64(len(data)) > maxEvidence {
		return errors.New("image snapshot: private file is empty or oversized")
	}
	file, err := os.OpenFile(filepath.Join(directory, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Chmod(filepath.Join(directory, name), mode)
}

func syncFile(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func digestBytes(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func requirePrivateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect directory %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("directory %s must be a private real directory", path)
	}
	return nil
}

func absoluteClean(path string) bool { return filepath.IsAbs(path) && filepath.Clean(path) == path }

func pathsOverlap(left, right string) bool {
	return pathContains(left, right) || pathContains(right, left)
}

func pathContains(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err != nil || rel == "." || rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func stringPointer(value string) *string { return &value }
func uint64Pointer(value uint64) *uint64 { return &value }
