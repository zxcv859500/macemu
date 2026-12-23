package imagesnapshot

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/runconfig"
	"github.com/zxcv859500/macemu/internal/runevidence"
	"github.com/zxcv859500/macemu/internal/secretrefs"
	"github.com/zxcv859500/macemu/internal/supervisor"
)

const (
	sealEvidenceDirectory = "qualification"
	sealKeygenTimeout     = 10 * time.Second
)

type SealRequest struct {
	RunRoot          string
	RunID            string
	ImageStoreDir    string
	BackendProfile   string
	CandidateImageID string
	NewImageID       string
	SecretRoot       string
	SecretIndex      string
	Timeout          time.Duration
}

func linkRangeBackedSupportFiles(candidateDir, stageDir string, root imagemanifest.Root) ([]string, error) {
	if root.RangeBackedManifestPath == nil {
		return nil, nil
	}
	mapRelative := filepath.FromSlash(*root.RangeBackedManifestPath)
	mapSource := filepath.Join(candidateDir, mapRelative)
	parsed, err := rangebacked.InspectManifest(mapSource, rangebacked.Options{LocalDir: candidateDir, CacheBytes: 64 << 20})
	if err != nil {
		return nil, fmt.Errorf("inspect candidate range map: %w", err)
	}
	files := map[string]struct{}{mapRelative: {}}
	for _, extent := range parsed.Extents {
		if extent.LocalPath != "" && extent.LocalRootID == "" {
			files[filepath.Clean(filepath.FromSlash(extent.LocalPath))] = struct{}{}
		}
	}
	for _, source := range parsed.Sources {
		if source.Deflate != nil && source.Deflate.IndexRootID == "" {
			files[filepath.Clean(filepath.FromSlash(source.Deflate.IndexPath))] = struct{}{}
		}
	}
	paths := make([]string, 0, len(files))
	for name := range files {
		if name == "." || filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, ".."+string(filepath.Separator)) {
			return nil, errors.New("range map references an unsafe local support path")
		}
		if name == root.Path || name == "aux.img.trimmed" {
			continue
		}
		paths = append(paths, name)
	}
	sort.Strings(paths)
	for _, name := range paths {
		source := filepath.Join(candidateDir, name)
		destination := filepath.Join(stageDir, name)
		if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
			return nil, fmt.Errorf("create local support parent directory: %w", err)
		}
		if err := linkReadOnlyPrivateFile(source, destination); err != nil {
			return nil, fmt.Errorf("link local support file %q: %w", name, err)
		}
	}
	return paths, nil
}

func linkReadOnlyPrivateFile(source, destination string) error {
	info, err := privateRegularFile(source)
	if err != nil || info.Mode().Perm()&0o222 != 0 {
		return errors.New("range-backed support source is missing, writable, or not a private regular file")
	}
	if err := os.Link(source, destination); err != nil {
		return err
	}
	linked, err := os.Lstat(destination)
	if err != nil || !os.SameFile(info, linked) || linked.Mode().Perm()&0o222 != 0 {
		_ = os.Remove(destination)
		return errors.New("range-backed support link changed identity or permissions")
	}
	return nil
}

type SealResult struct {
	ImageDir                 string                 `json:"image_dir"`
	ManifestPath             string                 `json:"manifest_path"`
	CandidateImageID         string                 `json:"candidate_image_id"`
	ParentImageID            string                 `json:"parent_image_id"`
	RunID                    string                 `json:"run_id"`
	BackendFlushReportSHA256 string                 `json:"backend_flush_report_sha256"`
	GuestValidationSHA256    string                 `json:"guest_validation_sha256"`
	Manifest                 imagemanifest.Manifest `json:"manifest"`
}

type sealInputDigests struct {
	ParentManifest     string
	CandidateManifest  string
	RunResult          string
	QMPLog             string
	BuildManifest      string
	RuntimeResolved    string
	BackendProfile     string
	AuthRotation       string
	SupplierAudit      string
	BackendFlush       string
	BootstrapAudit     string
	BaselineChanges    string
	RunRootDisk        string
	RunAuxDisk         string
	ParentMachineID    string
	CandidateMachineID string
	SecretIndex        string
	BootstrapIdentity  string
	BootstrapPublicKey string
	KnownHosts         string
}

// Seal promotes a retained-run snapshot only after it verifies every private
// evidence record against the finalized run, its qualified parent, and the
// actual output tuple. It publishes a new image identity; it never edits the
// unverified snapshot or its source image.
func Seal(ctx context.Context, request SealRequest) (_ SealResult, retErr error) {
	if ctx == nil {
		return SealResult{}, errors.New("image seal: nil context")
	}
	if err := ctx.Err(); err != nil {
		return SealResult{}, err
	}
	if !absoluteClean(request.RunRoot) || !absoluteClean(request.ImageStoreDir) || !absoluteClean(request.BackendProfile) ||
		!absoluteClean(request.SecretRoot) || !absoluteClean(request.SecretIndex) ||
		!idPattern.MatchString(request.RunID) || !idPattern.MatchString(request.CandidateImageID) || !idPattern.MatchString(request.NewImageID) ||
		request.CandidateImageID == request.NewImageID {
		return SealResult{}, errors.New("image seal: absolute clean roots/profile and distinct path-safe run/candidate/new-image IDs are required")
	}
	timeout := request.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < 0 || timeout > MaxTimeout {
		return SealResult{}, fmt.Errorf("image seal: timeout must be in (0,%s]", MaxTimeout)
	}
	for name, path := range map[string]string{
		"run root": request.RunRoot, "image store": request.ImageStoreDir, "secret root": request.SecretRoot,
	} {
		if err := requirePrivateDirectory(path); err != nil {
			return SealResult{}, fmt.Errorf("image seal: %s: %w", name, err)
		}
	}
	if pathsOverlap(request.RunRoot, request.ImageStoreDir) || pathsOverlap(request.RunRoot, request.SecretRoot) ||
		pathsOverlap(request.ImageStoreDir, request.SecretRoot) {
		return SealResult{}, errors.New("image seal: run, image, and secret roots must be separate private trees")
	}
	runDir := filepath.Join(request.RunRoot, request.RunID)
	if err := requirePrivateDirectory(runDir); err != nil {
		return SealResult{}, fmt.Errorf("image seal: inspect run directory: %w", err)
	}
	runEvidenceDir := filepath.Join(runDir, sealEvidenceDirectory)
	if err := requirePrivateDirectory(runEvidenceDir); err != nil {
		return SealResult{}, fmt.Errorf("image seal: qualification evidence directory: %w", err)
	}
	imageDir := filepath.Join(request.ImageStoreDir, request.NewImageID)
	if _, err := os.Lstat(imageDir); err == nil {
		return SealResult{}, fmt.Errorf("image seal: destination image ID already exists: %s", request.NewImageID)
	} else if !errors.Is(err, os.ErrNotExist) {
		return SealResult{}, fmt.Errorf("image seal: inspect destination image: %w", err)
	}

	journal, err := supervisor.ReadJournal(filepath.Join(runDir, "journal"), request.RunID)
	if err != nil || journal.State != supervisor.StateFinished || journal.Finalization != "complete" ||
		journal.Result == nil || journal.Result.RunID != request.RunID {
		return SealResult{}, errors.New("image seal: run must have a complete, integrity-checked final result")
	}
	if err := validateSnapshotRun(journal); err != nil {
		return SealResult{}, fmt.Errorf("image seal: %w", err)
	}
	shutdownEvidence, qmpLogDigest, err := supervisor.ReadGuestShutdownEvidence(runDir, *journal.Result.Cleanup.StopResult)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: verify guest-initiated QMP shutdown event: %w", err)
	}
	buildBytes, err := readPrivateFile(runDir, "build-manifest.json", maxEvidence)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: read backend build evidence: %w", err)
	}
	build, err := runevidence.ParseBuildManifest(buildBytes)
	if err != nil || build.Status != "resolved" || build.RunID != request.RunID {
		return SealResult{}, errors.New("image seal: resolved backend build evidence is missing or invalid")
	}
	runtimeBytes, err := readPrivateFile(runDir, "runtime-resolved.json", maxEvidence)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: read resolved runtime evidence: %w", err)
	}
	runtimeEvidence, err := runevidence.ParseRuntimeResolved(runtimeBytes)
	if err != nil || runtimeEvidence.Status != "resolved" || runtimeEvidence.RunID != request.RunID || runtimeEvidence.Runtime == nil {
		return SealResult{}, errors.New("image seal: resolved runtime evidence is missing or invalid")
	}
	backend, err := runconfig.VerifyBackendProfile(request.BackendProfile)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: verify backend profile and pinned files: %w", err)
	}
	profileBytes, err := readPrivateFile(filepath.Dir(request.BackendProfile), filepath.Base(request.BackendProfile), 64<<10)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: read backend profile: %w", err)
	}
	backendDigest := digestBytes(profileBytes)
	if err := validateRunInputs(*journal.Result, build, runtimeEvidence, backend, backendDigest); err != nil {
		return SealResult{}, fmt.Errorf("image seal: %w", err)
	}
	candidate, err := imagemanifest.LoadPrivate(request.ImageStoreDir, request.CandidateImageID)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: load unverified candidate: %w", err)
	}
	if candidate.Status != "unverified" || candidate.Qualification != nil || candidate.Lineage == nil || candidate.Lineage.Kind != "retained-run-snapshot-v1" {
		return SealResult{}, errors.New("image seal: candidate must be an unverified retained-run snapshot with explicit lineage")
	}
	if candidate.Root.Path != "disk.raw" || candidate.Root.Format != "raw" || candidate.Aux.Path != "aux.img.trimmed" ||
		candidate.Aux.Format != "normalized-chrp-nvram" || len(candidate.Machine.CompatibleBackendIDs) != 0 ||
		candidate.Bootstrap.SSHEnabled != nil || candidate.Bootstrap.CredentialRef != nil || candidate.Bootstrap.HostKeyEnrollment != nil {
		return SealResult{}, errors.New("image seal: candidate must be an unverified normalized snapshot with no bootstrap identity or backend compatibility claims")
	}
	if candidate.Lineage.RunID != request.RunID || candidate.Lineage.BackendProfileSHA256 != backendDigest ||
		candidate.Lineage.ParentImageID != runtimeEvidence.ImageID ||
		candidate.Lineage.RunResultSHA256 == "" || candidate.Lineage.BackendFlushReportSHA256 == "" || candidate.Lineage.AuthRotationSHA256 == "" {
		return SealResult{}, errors.New("image seal: candidate lineage does not match the requested finalized run and backend")
	}
	parent, err := imagemanifest.LoadPrivate(request.ImageStoreDir, candidate.Lineage.ParentImageID)
	if err != nil || parent.Status != "qualified" || parent.Guest.OS != "macos" || parent.Guest.Arch != "arm64" || parent.Guest.Build == nil {
		return SealResult{}, errors.New("image seal: candidate parent must be a qualified macOS ARM64 baseline")
	}
	parentDir := filepath.Join(request.ImageStoreDir, parent.ImageID)
	candidateDir := filepath.Join(request.ImageStoreDir, candidate.ImageID)
	parentManifestBytes, err := readPrivateFile(parentDir, "manifest.json", 1<<20)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: read parent manifest: %w", err)
	}
	parentManifestDigest := digestBytes(parentManifestBytes)
	if parentManifestDigest != candidate.Lineage.ParentManifestSHA256 {
		return SealResult{}, errors.New("image seal: candidate lineage parent-manifest digest does not match the current parent")
	}
	parentFiles, err := imagemanifest.VerifyFiles(ctx, parentDir, parent)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: verify qualified parent tuple: %w", err)
	}
	candidateManifestBytes, err := readPrivateFile(candidateDir, "manifest.json", 1<<20)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: read candidate manifest: %w", err)
	}
	candidateFiles, err := imagemanifest.VerifyFiles(ctx, candidateDir, candidate)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: verify candidate root/AUX tuple: %w", err)
	}
	if candidateFiles.RootVirtualBytes <= 0 || candidateFiles.AuxBytes != auxDiskBytes {
		return SealResult{}, errors.New("image seal: retained-run candidate root/AUX sizes are not eligible for sealing")
	}
	for label, path := range map[string]string{
		"parent root":    filepath.Join(parentDir, filepath.FromSlash(parent.Root.Path)),
		"parent AUX":     filepath.Join(parentDir, filepath.FromSlash(parent.Aux.Path)),
		"candidate root": filepath.Join(candidateDir, filepath.FromSlash(candidate.Root.Path)),
		"candidate AUX":  filepath.Join(candidateDir, filepath.FromSlash(candidate.Aux.Path)),
	} {
		if _, err := privateRegularFile(path); err != nil {
			return SealResult{}, fmt.Errorf("image seal: %s disk is not a private regular file: %w", label, err)
		}
	}
	if err := validateRuntimeImage(runtimeEvidence, parent, parentManifestDigest, parentFiles); err != nil {
		return SealResult{}, fmt.Errorf("image seal: %w", err)
	}
	resultBytes, err := readPrivateFile(filepath.Join(runDir, "journal", request.RunID), "result.json", maxEvidence)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: read finalized result: %w", err)
	}
	resultDigest := digestBytes(resultBytes)
	if candidate.Lineage.RunResultSHA256 != resultDigest {
		return SealResult{}, errors.New("image seal: candidate lineage final-result digest does not match the current run")
	}
	if err := validateCandidateGuest(candidate, *journal.Result); err != nil {
		return SealResult{}, err
	}
	runRootDiskPath := filepath.Join(runDir, "root-overlay.qcow2")
	runAuxDiskPath := filepath.Join(runDir, "aux.img.trimmed")
	runRootDiskDigest, err := hashFile(ctx, runRootDiskPath)
	if err != nil || runRootDiskDigest != candidate.Lineage.RunRootDiskSHA256 {
		return SealResult{}, errors.New("image seal: retained run root overlay does not match candidate lineage")
	}
	runAuxDiskDigest, err := hashFile(ctx, runAuxDiskPath)
	if err != nil || runAuxDiskDigest != candidate.Lineage.RunAuxDiskSHA256 {
		return SealResult{}, errors.New("image seal: retained run AUX does not match candidate lineage")
	}
	parentIdentifierBytes, err := readPrivateFile(parentDir, "machine-identifier.bin", 1<<20)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: read parent machine metadata: %w", err)
	}
	parentECID, err := imagemanifest.DecodeMachineIdentifierECID(parentIdentifierBytes)
	if err != nil || parent.Machine.ECIDDecimal == nil || parentECID != *parent.Machine.ECIDDecimal {
		return SealResult{}, errors.New("image seal: qualified parent machine identifier does not match its ECID")
	}
	identifierBytes, err := readPrivateFile(candidateDir, "machine-identifier.bin", 1<<20)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: read candidate machine metadata: %w", err)
	}
	ecID, err := imagemanifest.DecodeMachineIdentifierECID(identifierBytes)
	if err != nil || candidate.Machine.ECIDDecimal == nil || parent.Machine.ECIDDecimal == nil ||
		ecID != *candidate.Machine.ECIDDecimal || *candidate.Machine.ECIDDecimal != *parent.Machine.ECIDDecimal || parentECID != ecID {
		return SealResult{}, errors.New("image seal: candidate machine identifier does not match the qualified parent ECID")
	}

	authRotationBytes, err := readPrivateFile(runDir, "auth-rotation.json", 16<<10)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: read authentication-rotation evidence: %w", err)
	}
	authRotationDigest, err := validateAuthRotationEvidence(authRotationBytes, request.RunID, parent, journal.OSReady)
	if err != nil || authRotationDigest != candidate.Lineage.AuthRotationSHA256 {
		return SealResult{}, errors.New("image seal: authentication-rotation evidence does not match candidate lineage and qualified parent")
	}

	supplierAuditPath := filepath.Join(parentDir, sealEvidenceDirectory)
	if err := requirePrivateDirectory(supplierAuditPath); err != nil {
		return SealResult{}, fmt.Errorf("image seal: parent qualification evidence directory: %w", err)
	}
	supplierAuditBytes, err := readPrivateFile(supplierAuditPath, "supplier-authentication-audit.json", maxEvidence)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: read parent supplier-authentication audit: %w", err)
	}
	if _, err := validateSupplierAuthenticationAudit(supplierAuditBytes, parent); err != nil {
		return SealResult{}, fmt.Errorf("image seal: %w", err)
	}
	candidateEvidenceDir := filepath.Join(candidateDir, sealEvidenceDirectory)
	backendFlushBytes, err := readPrivateFile(candidateEvidenceDir, "backend-flush-report.json", maxEvidence)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: read candidate backend flush report: %w", err)
	}
	if digestBytes(backendFlushBytes) != candidate.Lineage.BackendFlushReportSHA256 {
		return SealResult{}, errors.New("image seal: candidate backend flush report does not match its lineage digest")
	}
	if _, err := validateBackendFlushReport(backendFlushBytes, request.RunID, backend,
		candidate.Guest, candidateFiles.RootSHA256, candidateFiles.AuxSHA256, *journal.Result.Cleanup.QEMUExitCode,
		shutdownEvidence, qmpLogDigest); err != nil {
		return SealResult{}, fmt.Errorf("image seal: %w", err)
	}
	bootstrapAuditBytes, err := readPrivateFile(runEvidenceDir, "bootstrap-identity.json", maxEvidence)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: read bootstrap identity audit: %w", err)
	}
	authRotation, err := guestprobe.ParseAuthRotationEvidence(authRotationBytes, request.RunID)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: parse authentication-rotation evidence: %w", err)
	}
	bootstrapAudit, err := validateBootstrapIdentityAudit(bootstrapAuditBytes, request.RunID, parent, authRotation, journal.OSReady)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: %w", err)
	}
	baselineChangesBytes, err := readPrivateFile(runEvidenceDir, "baseline-changes.json", maxEvidence)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: read baseline changes audit: %w", err)
	}
	baselineChanges, err := validateBaselineChanges(baselineChangesBytes, request.RunID)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: %w", err)
	}
	guestValidationBytes, err := buildGuestValidationEvidence(request.RunID, resultDigest, digestBytes(backendFlushBytes),
		digestBytes(supplierAuditBytes), digestBytes(bootstrapAuditBytes), authRotationDigest, digestBytes(baselineChangesBytes),
		journal.OSReady, *journal.Result, baselineChanges)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: %w", err)
	}

	manifestForSeal := candidate
	manifestForSeal.ImageID = request.NewImageID
	manifestForSeal.Status = "qualified"
	manifestForSeal.Lineage = nil
	manifestForSeal.Machine.CompatibleBackendIDs = []string{backend.ID}
	manifestForSeal.Bootstrap = imagemanifest.Bootstrap{
		SSHEnabled: boolPointer(true), CredentialRef: stringPointer(bootstrapAudit.CredentialRef),
		HostKeyEnrollment: stringPointer(bootstrapAudit.HostKeyEnrollment),
	}
	qualification := &imagemanifest.Qualification{
		Kind: "baseline-seal-v1", ParentImageID: parent.ImageID, ParentManifestSHA256: parentManifestDigest,
		RunID: request.RunID, RunResultSHA256: resultDigest, BackendID: backend.ID,
		BackendProfileSHA256: backendDigest, BackendFlushReportSHA256: digestBytes(backendFlushBytes),
		SupplierAuthenticationAuditSHA256: digestBytes(supplierAuditBytes),
		BootstrapIdentitySHA256:           bootstrapAudit.NewBootstrapIdentitySHA256,
		GuestValidationSHA256:             digestBytes(guestValidationBytes),
		RootSHA256:                        candidateFiles.RootSHA256, AuxSHA256: candidateFiles.AuxSHA256,
		GuestOSVersion: candidate.Guest.Version, GuestOSBuild: *candidate.Guest.Build, GuestArchitecture: candidate.Guest.Arch,
		SupplierAuthenticationRemoved: true, BootstrapIdentityRotated: true, RootAuxFlushConfirmed: true,
		GuestInitiatedShutdown: true, QEMUExitCode: 0,
	}
	manifestForSeal.Qualification = qualification
	if err := imagemanifest.CheckUsable(manifestForSeal, backend.ID); err != nil {
		return SealResult{}, fmt.Errorf("image seal: construct qualified manifest: %w", err)
	}
	secretCredentials, err := secretrefs.Resolve(manifestForSeal, request.SecretRoot, request.SecretIndex)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: resolve rotated bootstrap secret references: %w", err)
	}
	if pathsOverlap(secretCredentials.IdentityFile, request.ImageStoreDir) || pathsOverlap(secretCredentials.IdentityFile, request.RunRoot) ||
		pathsOverlap(secretCredentials.KnownHostsFile, request.ImageStoreDir) || pathsOverlap(secretCredentials.KnownHostsFile, request.RunRoot) {
		return SealResult{}, errors.New("image seal: bootstrap private identity and host keys must remain outside image and run trees")
	}
	identityDigest, err := publicIdentityDigest(ctx, secretCredentials.IdentityFile)
	if err != nil || identityDigest != bootstrapAudit.NewBootstrapIdentitySHA256 {
		return SealResult{}, errors.New("image seal: private bootstrap identity does not match the installed public identity audit")
	}
	if _, err := privateRegularFile(secretCredentials.IdentityFile); err != nil {
		return SealResult{}, errors.New("image seal: bootstrap private identity is not a private regular file")
	}
	secretIndexDigest, err := hashFile(ctx, request.SecretIndex)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: hash private secret index: %w", err)
	}
	knownHostsDigest, err := hashFile(ctx, secretCredentials.KnownHostsFile)
	if err != nil || knownHostsDigest != journal.OSReady.KnownHostsSHA256 {
		return SealResult{}, errors.New("image seal: resolved known-hosts file changed or does not match OS_READY")
	}
	bootstrapIdentityFileDigest, err := hashFile(ctx, secretCredentials.IdentityFile)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: hash private bootstrap identity: %w", err)
	}

	manifestData, err := manifestForSeal.Encode()
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: encode qualified manifest: %w", err)
	}

	operationCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	sealProgress, err := newSealStorageProgress(request.ImageStoreDir, candidateFiles.RootBytes, candidateFiles.AuxBytes)
	if err != nil {
		return SealResult{}, err
	}
	stageDir, err := os.MkdirTemp(request.ImageStoreDir, "."+request.NewImageID+"-seal-")
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: create private staging directory: %w", err)
	}
	if err := os.Chmod(stageDir, 0o700); err != nil {
		_ = os.RemoveAll(stageDir)
		return SealResult{}, fmt.Errorf("image seal: secure staging directory: %w", err)
	}
	published := false
	defer func() {
		if !published {
			if err := os.RemoveAll(stageDir); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("image seal: remove staging directory: %w", err))
			}
		}
	}()
	rootTarget := filepath.Join(stageDir, filepath.FromSlash(manifestForSeal.Root.Path))
	auxTarget := filepath.Join(stageDir, filepath.FromSlash(manifestForSeal.Aux.Path))
	if err := sealProgress.linkFile(filepath.Join(candidateDir, filepath.FromSlash(candidate.Root.Path)),
		rootTarget, candidateFiles.RootBytes, true); err != nil {
		return SealResult{}, fmt.Errorf("image seal: reuse candidate root disk: %w", err)
	}
	if err := sealProgress.linkFile(filepath.Join(candidateDir, filepath.FromSlash(candidate.Aux.Path)),
		auxTarget, candidateFiles.AuxBytes, false); err != nil {
		return SealResult{}, fmt.Errorf("image seal: reuse candidate AUX disk: %w", err)
	}
	rangeSupport, err := linkRangeBackedSupportFiles(candidateDir, stageDir, candidate.Root)
	if err != nil {
		return SealResult{}, fmt.Errorf("image seal: reuse range-backed root support files: %w", err)
	}
	if err := sealProgress.complete(); err != nil {
		return SealResult{}, err
	}
	if err := writePrivateFile(stageDir, "machine-identifier.bin", identifierBytes, 0o400); err != nil {
		return SealResult{}, fmt.Errorf("image seal: preserve candidate machine metadata: %w", err)
	}
	if err := writePrivateFile(stageDir, "manifest.json", manifestData, 0o400); err != nil {
		return SealResult{}, fmt.Errorf("image seal: write qualified manifest: %w", err)
	}
	qualificationDir := filepath.Join(stageDir, sealEvidenceDirectory)
	if err := os.Mkdir(qualificationDir, 0o700); err != nil {
		return SealResult{}, fmt.Errorf("image seal: create private qualification evidence directory: %w", err)
	}
	for _, evidence := range []struct {
		name string
		data []byte
	}{
		{name: "backend-flush-report.json", data: backendFlushBytes},
		{name: "supplier-authentication-audit.json", data: supplierAuditBytes},
		{name: "bootstrap-identity.json", data: bootstrapAuditBytes},
		{name: "auth-rotation.json", data: authRotationBytes},
		{name: "baseline-changes.json", data: baselineChangesBytes},
		{name: "guest-validation.json", data: guestValidationBytes},
	} {
		if err := writePrivateFile(qualificationDir, evidence.name, evidence.data, 0o400); err != nil {
			return SealResult{}, fmt.Errorf("image seal: persist %s: %w", evidence.name, err)
		}
	}
	if _, err := imagemanifest.VerifyFiles(operationCtx, stageDir, manifestForSeal); err != nil {
		return SealResult{}, fmt.Errorf("image seal: verify staged qualified tuple: %w", err)
	}
	if err := syncDirectory(qualificationDir); err != nil {
		return SealResult{}, fmt.Errorf("image seal: sync qualification evidence: %w", err)
	}
	if err := syncDirectory(stageDir); err != nil {
		return SealResult{}, fmt.Errorf("image seal: sync staged tuple: %w", err)
	}
	expectedDigests := sealInputDigests{
		ParentManifest: digestBytes(parentManifestBytes), CandidateManifest: digestBytes(candidateManifestBytes),
		RunResult: resultDigest, QMPLog: qmpLogDigest, BuildManifest: digestBytes(buildBytes), RuntimeResolved: digestBytes(runtimeBytes),
		BackendProfile: backendDigest, AuthRotation: authRotationDigest, SupplierAudit: digestBytes(supplierAuditBytes),
		BackendFlush: digestBytes(backendFlushBytes), BootstrapAudit: digestBytes(bootstrapAuditBytes),
		BaselineChanges: digestBytes(baselineChangesBytes), RunRootDisk: runRootDiskDigest, RunAuxDisk: runAuxDiskDigest,
		ParentMachineID: digestBytes(parentIdentifierBytes), CandidateMachineID: digestBytes(identifierBytes),
		SecretIndex: secretIndexDigest, BootstrapIdentity: bootstrapIdentityFileDigest, KnownHosts: knownHostsDigest,
		BootstrapPublicKey: bootstrapAudit.NewBootstrapIdentitySHA256,
	}
	if err := verifySealInputsUnchanged(operationCtx, request, parentDir, candidateDir, runDir, runEvidenceDir,
		parent, candidate, parentFiles, candidateFiles, backend, expectedDigests, runRootDiskPath, runAuxDiskPath,
		secretCredentials.IdentityFile, secretCredentials.KnownHostsFile); err != nil {
		return SealResult{}, err
	}
	if err := os.Mkdir(imageDir, 0o700); err != nil {
		return SealResult{}, fmt.Errorf("image seal: reserve create-only destination: %w", err)
	}
	createdDestination := true
	defer func() {
		if createdDestination && !published {
			if err := os.RemoveAll(imageDir); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("image seal: remove incomplete destination: %w", err))
			}
		}
	}()
	publishNames := []string{manifestForSeal.Root.Path, manifestForSeal.Aux.Path, "machine-identifier.bin", "manifest.json", sealEvidenceDirectory}
	publishNames = append(publishNames, rangeSupport...)
	for _, name := range publishNames {
		if err := os.Rename(filepath.Join(stageDir, filepath.FromSlash(name)), filepath.Join(imageDir, filepath.FromSlash(name))); err != nil {
			return SealResult{}, fmt.Errorf("image seal: publish %s: %w", name, err)
		}
	}
	if err := os.Remove(stageDir); err != nil {
		return SealResult{}, fmt.Errorf("image seal: remove empty staging directory: %w", err)
	}
	if _, err := imagemanifest.VerifyFiles(operationCtx, imageDir, manifestForSeal); err != nil {
		return SealResult{}, fmt.Errorf("image seal: verify published qualified tuple: %w", err)
	}
	if err := verifyPublishedSealEvidence(imageDir, runDir, parent, backend, qualification, *journal.Result, journal.OSReady); err != nil {
		return SealResult{}, fmt.Errorf("image seal: verify published qualification evidence: %w", err)
	}
	if err := syncDirectory(imageDir); err != nil {
		return SealResult{}, fmt.Errorf("image seal: sync published tuple: %w", err)
	}
	if err := syncDirectory(request.ImageStoreDir); err != nil {
		return SealResult{}, fmt.Errorf("image seal: sync image store: %w", err)
	}
	published, createdDestination = true, false
	return SealResult{
		ImageDir: imageDir, ManifestPath: filepath.Join(imageDir, "manifest.json"), CandidateImageID: candidate.ImageID,
		ParentImageID: parent.ImageID, RunID: request.RunID, BackendFlushReportSHA256: qualification.BackendFlushReportSHA256,
		GuestValidationSHA256: qualification.GuestValidationSHA256, Manifest: manifestForSeal,
	}, nil
}

func validateCandidateGuest(candidate imagemanifest.Manifest, result supervisor.FinalRunResult) error {
	if candidate.Guest.Build == nil || result.Guest.OSVersion == nil || result.Guest.OSBuild == nil || result.Guest.Arch == nil ||
		candidate.Guest.Version != *result.Guest.OSVersion || *candidate.Guest.Build != *result.Guest.OSBuild ||
		candidate.Guest.Arch != *result.Guest.Arch || candidate.Guest.Arch != "arm64" {
		return errors.New("image seal: candidate guest identity does not match OS_READY and the finalized run")
	}
	return nil
}

func verifyPublishedSealEvidence(imageDir, runDir string, parent imagemanifest.Manifest, backend runconfig.Backend,
	qualification *imagemanifest.Qualification, result supervisor.FinalRunResult, ready *supervisor.OSReadyEvidence) error {
	if qualification == nil || ready == nil || result.Cleanup.QEMUExitCode == nil || result.Cleanup.StopResult == nil {
		return errors.New("qualification is missing its run or shutdown evidence")
	}
	shutdownEvidence, qmpLogDigest, err := supervisor.ReadGuestShutdownEvidence(runDir, *result.Cleanup.StopResult)
	if err != nil {
		return fmt.Errorf("read guest shutdown evidence: %w", err)
	}
	directory := filepath.Join(imageDir, sealEvidenceDirectory)
	read := func(name string) ([]byte, error) {
		return readPrivateFile(directory, name, maxEvidence)
	}
	flushBytes, err := read("backend-flush-report.json")
	if err != nil || digestBytes(flushBytes) != qualification.BackendFlushReportSHA256 {
		return errors.New("published backend flush report digest does not match the manifest")
	}
	supplierBytes, err := read("supplier-authentication-audit.json")
	if err != nil || digestBytes(supplierBytes) != qualification.SupplierAuthenticationAuditSHA256 {
		return errors.New("published supplier-authentication audit digest does not match the manifest")
	}
	bootstrapBytes, err := read("bootstrap-identity.json")
	if err != nil {
		return errors.New("published bootstrap-identity audit is missing")
	}
	authBytes, err := read("auth-rotation.json")
	if err != nil {
		return errors.New("published authentication-rotation evidence is missing")
	}
	changesBytes, err := read("baseline-changes.json")
	if err != nil {
		return errors.New("published baseline-changes audit is missing")
	}
	guestBytes, err := read("guest-validation.json")
	if err != nil || digestBytes(guestBytes) != qualification.GuestValidationSHA256 {
		return errors.New("published guest-validation evidence digest does not match the manifest")
	}
	auth, err := guestprobe.ParseAuthRotationEvidence(authBytes, qualification.RunID)
	if err != nil || validateAuthRotationMatchesParent(auth, parent, ready) != nil {
		return errors.New("published authentication-rotation evidence does not match its parent and run")
	}
	if _, err := validateSupplierAuthenticationAudit(supplierBytes, parent); err != nil {
		return fmt.Errorf("published supplier-authentication audit: %w", err)
	}
	if _, err := validateBackendFlushReport(flushBytes, qualification.RunID, backend,
		imagemanifest.Guest{OS: "macos", Version: qualification.GuestOSVersion,
			Build: stringPointer(qualification.GuestOSBuild), Arch: qualification.GuestArchitecture},
		qualification.RootSHA256, qualification.AuxSHA256, *result.Cleanup.QEMUExitCode, shutdownEvidence, qmpLogDigest); err != nil {
		return fmt.Errorf("published backend flush report: %w", err)
	}
	bootstrap, err := validateBootstrapIdentityAudit(bootstrapBytes, qualification.RunID, parent, auth, ready)
	if err != nil || bootstrap.NewBootstrapIdentitySHA256 != qualification.BootstrapIdentitySHA256 {
		return errors.New("published bootstrap identity does not match the manifest qualification")
	}
	changes, err := validateBaselineChanges(changesBytes, qualification.RunID)
	if err != nil {
		return fmt.Errorf("published baseline changes: %w", err)
	}
	guestValidation, err := parseSealEvidence[GuestValidationEvidence](guestBytes, "guest-validation")
	if err != nil || guestValidation.RunID != qualification.RunID ||
		guestValidation.RunResultSHA256 != qualification.RunResultSHA256 ||
		guestValidation.BackendFlushReportSHA256 != qualification.BackendFlushReportSHA256 ||
		guestValidation.SupplierAuthenticationAuditSHA256 != qualification.SupplierAuthenticationAuditSHA256 ||
		guestValidation.AuthRotationSHA256 != digestBytes(authBytes) ||
		guestValidation.BaselineChangesSHA256 != digestBytes(changesBytes) ||
		guestValidation.BootstrapIdentityAuditSHA256 != digestBytes(bootstrapBytes) ||
		guestValidation.BaselineChanges.RunID != changes.RunID || guestValidation.OSReady != *ready {
		return errors.New("published guest-validation evidence does not bind the manifest evidence and run")
	}
	canonicalGuestValidation, err := buildGuestValidationEvidence(qualification.RunID, qualification.RunResultSHA256,
		qualification.BackendFlushReportSHA256, qualification.SupplierAuthenticationAuditSHA256,
		digestBytes(bootstrapBytes), digestBytes(authBytes), digestBytes(changesBytes), ready, result, changes)
	if err != nil || digestBytes(canonicalGuestValidation) != qualification.GuestValidationSHA256 {
		return errors.New("published guest-validation evidence does not match OS_READY and the finalized native-smoke result")
	}
	return nil
}

func validateAuthRotationMatchesParent(auth guestprobe.AuthRotationEvidence, parent imagemanifest.Manifest, ready *supervisor.OSReadyEvidence) error {
	if ready == nil || auth.GuestHostKeySHA256 != ready.KnownHostsSHA256 || parent.Qualification == nil ||
		auth.BootstrapPublicKeySHA256 != parent.Qualification.BootstrapIdentitySHA256 || !auth.PrivateIdentityRemoved {
		return errors.New("authentication rotation does not match the qualified parent or OS_READY")
	}
	return nil
}

func publicIdentityDigest(ctx context.Context, privateKeyPath string) (string, error) {
	if ctx == nil {
		return "", errors.New("image seal: nil key-verification context")
	}
	keygenCtx, cancel := context.WithTimeout(ctx, sealKeygenTimeout)
	defer cancel()
	command := exec.CommandContext(keygenCtx, "/usr/bin/ssh-keygen", "-y", "-P", "", "-f", privateKeyPath)
	command.Dir = filepath.Dir(privateKeyPath)
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + filepath.Dir(privateKeyPath), "TMPDIR=" + filepath.Dir(privateKeyPath), "LC_ALL=C"}
	stdout, stderr := &boundedOutput{}, &boundedOutput{}
	command.Stdout, command.Stderr = stdout, stderr
	if err := command.Run(); err != nil {
		return "", fmt.Errorf("derive public bootstrap key from private identity: %w", err)
	}
	fields := strings.Fields(string(stdout.Bytes()))
	if len(fields) < 2 || len(fields) > 3 || fields[0] != "ssh-ed25519" {
		return "", errors.New("private bootstrap identity must be a valid unencrypted Ed25519 key")
	}
	keyBlob, err := base64.StdEncoding.Strict().DecodeString(fields[1])
	if err != nil || len(keyBlob) == 0 {
		return "", errors.New("private bootstrap identity produced an invalid public key blob")
	}
	return digestBytes([]byte(fields[0] + " " + fields[1])), nil
}

func boolPointer(value bool) *bool { return &value }

func verifySealInputsUnchanged(ctx context.Context, request SealRequest, parentDir, candidateDir, runDir, runEvidenceDir string,
	parent, candidate imagemanifest.Manifest, parentFiles, candidateFiles imagemanifest.FileVerification,
	backend runconfig.Backend, expected sealInputDigests, rootDiskPath, auxDiskPath, identityPath, knownHostsPath string) error {
	if err := verifyPrivateFileDigest(parentDir, "manifest.json", 1<<20, expected.ParentManifest); err != nil {
		return fmt.Errorf("image seal: parent manifest changed during sealing: %w", err)
	}
	if err := verifyPrivateFileDigest(candidateDir, "manifest.json", 1<<20, expected.CandidateManifest); err != nil {
		return fmt.Errorf("image seal: candidate manifest changed during sealing: %w", err)
	}
	parentAfter, err := imagemanifest.VerifyFiles(ctx, parentDir, parent)
	if err != nil || parentAfter != parentFiles {
		return errors.New("image seal: qualified parent tuple changed during sealing")
	}
	candidateAfter, err := imagemanifest.VerifyFiles(ctx, candidateDir, candidate)
	if err != nil || candidateAfter != candidateFiles {
		return errors.New("image seal: candidate tuple changed during sealing")
	}
	if err := verifyPrivateFileDigest(parentDir, "machine-identifier.bin", 1<<20, expected.ParentMachineID); err != nil {
		return errors.New("image seal: parent machine metadata changed during sealing")
	}
	if err := verifyPrivateFileDigest(candidateDir, "machine-identifier.bin", 1<<20, expected.CandidateMachineID); err != nil {
		return errors.New("image seal: candidate machine metadata changed during sealing")
	}
	rootDigest, err := hashFile(ctx, rootDiskPath)
	if err != nil || rootDigest != expected.RunRootDisk {
		return errors.New("image seal: retained run root overlay changed during sealing")
	}
	auxDigest, err := hashFile(ctx, auxDiskPath)
	if err != nil || auxDigest != expected.RunAuxDisk {
		return errors.New("image seal: retained run AUX changed during sealing")
	}
	checks := []struct {
		directory string
		name      string
		digest    string
	}{
		{directory: runDir, name: "auth-rotation.json", digest: expected.AuthRotation},
		{directory: filepath.Join(runDir, "journal", request.RunID), name: "result.json", digest: expected.RunResult},
		{directory: runDir, name: "build-manifest.json", digest: expected.BuildManifest},
		{directory: runDir, name: "runtime-resolved.json", digest: expected.RuntimeResolved},
		{directory: filepath.Join(candidateDir, sealEvidenceDirectory), name: "backend-flush-report.json", digest: expected.BackendFlush},
		{directory: runEvidenceDir, name: "bootstrap-identity.json", digest: expected.BootstrapAudit},
		{directory: runEvidenceDir, name: "baseline-changes.json", digest: expected.BaselineChanges},
	}
	for _, check := range checks {
		if err := verifyPrivateFileDigest(check.directory, check.name, maxEvidence, check.digest); err != nil {
			return fmt.Errorf("image seal: run evidence %s changed during sealing: %w", check.name, err)
		}
	}
	if err := verifyPrivateFileDigest(filepath.Join(parentDir, sealEvidenceDirectory), "supplier-authentication-audit.json", maxEvidence, expected.SupplierAudit); err != nil {
		return fmt.Errorf("image seal: supplier-authentication audit changed during sealing: %w", err)
	}
	if err := verifyPrivateFileDigest(filepath.Dir(request.BackendProfile), filepath.Base(request.BackendProfile), 64<<10, expected.BackendProfile); err != nil {
		return fmt.Errorf("image seal: backend profile changed during sealing: %w", err)
	}
	if err := verifyPrivateFileDigest(filepath.Dir(request.SecretIndex), filepath.Base(request.SecretIndex), 1<<20, expected.SecretIndex); err != nil {
		return fmt.Errorf("image seal: secret index changed during sealing: %w", err)
	}
	identityDigest, err := hashFile(ctx, identityPath)
	if err != nil || identityDigest != expected.BootstrapIdentity {
		return errors.New("image seal: private bootstrap identity changed during sealing")
	}
	knownHostsDigest, err := hashFile(ctx, knownHostsPath)
	if err != nil || knownHostsDigest != expected.KnownHosts {
		return errors.New("image seal: private known-hosts file changed during sealing")
	}
	publicDigest, err := publicIdentityDigest(ctx, identityPath)
	if err != nil || publicDigest != expected.BootstrapPublicKey {
		return errors.New("image seal: private bootstrap identity changed during sealing")
	}
	journ, err := supervisor.ReadJournal(filepath.Join(runDir, "journal"), request.RunID)
	if err != nil || journ.State != supervisor.StateFinished || journ.Finalization != "complete" || validateSnapshotRun(journ) != nil {
		return errors.New("image seal: finalized run journal changed during sealing")
	}
	if journ.Result.Cleanup.StopResult == nil {
		return errors.New("image seal: finalized run lost its guest shutdown result")
	}
	if _, qmpDigest, err := supervisor.ReadGuestShutdownEvidence(runDir, *journ.Result.Cleanup.StopResult); err != nil || qmpDigest != expected.QMPLog {
		return errors.New("image seal: guest-shutdown QMP evidence changed during sealing")
	}
	if err := runconfig.VerifyQEMUFlushContract(backend.QEMUFlushContract, backend.QEMUProgramSHA256); err != nil {
		return errors.New("image seal: backend flush contract changed during sealing")
	}
	return nil
}
