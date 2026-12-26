// Package runconfig resolves validated runtime policy and immutable local
// inputs into a supervisor-owned QEMU launch configuration.
package runconfig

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
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/job"
	"github.com/zxcv859500/macemu/internal/provisionproxy"
	"github.com/zxcv859500/macemu/internal/readiness"
	"github.com/zxcv859500/macemu/internal/runevidence"
	"github.com/zxcv859500/macemu/internal/runtimeconfig"
	"github.com/zxcv859500/macemu/internal/storage"
	"github.com/zxcv859500/macemu/internal/supervisor"
)

const (
	minimumRetainedFreeSpaceBytes              = uint64(1) << 30
	minimumQualificationRetainedFreeSpaceBytes = uint64(128) << 20
	minimumAuxCopyBytes                        = uint64(32) << 20
	maxProvisioningInputBytes                  = uint64(16) << 30
	provisioningIdleTimeout                    = 4 * time.Hour
	qualificationGuestReadinessTimeout         = 2 * time.Hour
	qualificationNativeProbeTimeout            = time.Hour
	qualificationProvisioningGrace             = time.Minute
)

const (
	QualificationDisplayHeadless = "headless"
	QualificationDisplayREIMS    = "reims"
	QualificationDisplayREIMSVNC = "reims-vnc"
	QualificationVNCMinPort      = 5901
	QualificationVNCMaxPort      = 5999
)

// Backend identifies the pinned executables and firmware for a trusted
// backend profile. Digests are required so executable paths alone are never
// treated as backend identity.
type Backend struct {
	ID                      string            `json:"id"`
	QEMUProgram             string            `json:"qemu_program"`
	QEMUProgramSHA256       string            `json:"qemu_program_sha256"`
	QEMUImg                 string            `json:"qemu_img"`
	QEMUImgSHA256           string            `json:"qemu_img_sha256"`
	QEMUDataDir             string            `json:"qemu_data_dir"`
	QEMUDataDirSHA256       string            `json:"qemu_data_dir_sha256"`
	QEMURuntimeLibDir       string            `json:"qemu_runtime_lib_dir,omitempty"`
	QEMURuntimeLibDirSHA256 string            `json:"qemu_runtime_lib_dir_sha256,omitempty"`
	Firmware                string            `json:"firmware"`
	FirmwareSHA256          string            `json:"firmware_sha256"`
	QEMUFlushContract       QEMUFlushContract `json:"qemu_flush_contract"`
}

// Request is the fully resolved set of local inputs needed to translate a
// runtime document into a private daemon config. RunRoot must already exist
// as a private directory; the image store must contain the immutable tuple.
type Request struct {
	Runtime                                 runtimeconfig.Runtime
	Qualification                           bool
	QualificationProvisioning               bool
	QualificationGuestReadiness             bool
	QualificationFirstBootHostKeyEnrollment bool
	QualificationDisplay                    string
	QualificationVNCPort                    int
	QualificationWriteBudgetBytes           uint64
	QualificationJobArtifactBudgetBytes     uint64
	// RangeBackedBaseManifestPath identifies a prevalidated guest-LBA map.
	// Strict mode lets the resolver validate the map and tuple metadata without
	// reading the full striped root container.
	RangeBackedBaseManifestPath        string
	RangeBackedBaseStrict              bool
	RangeBackedSourcePageCacheBytes    uint64
	RangeBackedDeflateCacheBudgetBytes uint64
	NetworkMode                        string
	ProvisioningHosts                  []string
	// ProvisioningInputBytes is the download allocation reservation, including
	// per-artifact filesystem allocation slack.
	ProvisioningInputBytes uint64
	RunID                  string
	RunRoot                string
	ImageStoreDir          string
	SecretRoot             string
	SecretIndexPath        string
	SSHHostPort            int
	GuestSSH               guestprobe.Credentials
	PromotionBootstrap     guestprobe.Credentials
	Backend                Backend
}

// Resolution is an execution configuration plus the evidence needed by the
// caller to record exactly what it resolved. It does not claim guest readiness.
type Resolution struct {
	DaemonConfig         supervisor.DaemonConfig
	RuntimeSHA256        string
	BackendProfileSHA256 string
	ImageManifestSHA256  string
	ImageRootSHA256      string
	ImageAuxSHA256       string
	RootVirtualBytes     int64
	ReadinessProfile     string
	ReadinessVersion     int
	BootTimeout          time.Duration
	ReadinessTimeout     time.Duration
	IdleTimeout          time.Duration
}

// ReadBackendFile reads a bounded, private, duplicate-free backend profile.
// The profile contains paths and digests only; Resolve still verifies every
// referenced executable, firmware file, and QEMU data-directory tree.
func ReadBackendFile(filename string) (Backend, error) {
	return readBackendFile(filename, false)
}

// ReadBackendFileForQualification reads a pinned backend for a bounded,
// non-promotable candidate run. It permits a missing flush contract only;
// any supplied contract must still be valid for the selected QEMU binary.
func ReadBackendFileForQualification(filename string) (Backend, error) {
	return readBackendFile(filename, true)
}

func readBackendFile(filename string, allowUnverifiedFlush bool) (Backend, error) {
	if !filepath.IsAbs(filename) {
		return Backend{}, errors.New("backend profile: path must be absolute")
	}
	before, err := os.Lstat(filename)
	if err != nil {
		return Backend{}, fmt.Errorf("backend profile: inspect file: %w", err)
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Mode().Perm()&0o077 != 0 || before.Size() <= 0 || before.Size() > 64<<10 {
		return Backend{}, errors.New("backend profile: file must be non-empty, regular, private, non-symlink, and at most 64 KiB")
	}
	file, err := os.Open(filename)
	if err != nil {
		return Backend{}, fmt.Errorf("backend profile: open file: %w", err)
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil {
		return Backend{}, fmt.Errorf("backend profile: stat opened file: %w", err)
	}
	if !os.SameFile(before, after) || !after.Mode().IsRegular() || after.Mode().Perm()&0o077 != 0 {
		return Backend{}, errors.New("backend profile: file changed while opening or is not private")
	}
	data, err := io.ReadAll(io.LimitReader(file, (64<<10)+1))
	if err != nil {
		return Backend{}, fmt.Errorf("backend profile: read file: %w", err)
	}
	if len(data) > 64<<10 {
		return Backend{}, errors.New("backend profile: file exceeds 64 KiB")
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return Backend{}, fmt.Errorf("backend profile: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var backend Backend
	if err := decoder.Decode(&backend); err != nil {
		return Backend{}, fmt.Errorf("backend profile: decode: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return Backend{}, errors.New("backend profile: trailing JSON data")
	}
	if !validRunID(backend.ID) || backend.QEMUProgram == "" || backend.QEMUProgramSHA256 == "" ||
		backend.QEMUImg == "" || backend.QEMUImgSHA256 == "" || backend.QEMUDataDir == "" ||
		backend.QEMUDataDirSHA256 == "" || backend.Firmware == "" || backend.FirmwareSHA256 == "" {
		return Backend{}, errors.New("backend profile: all identifiers, paths, and SHA-256 digests are required")
	}
	if (backend.QEMURuntimeLibDir == "") != (backend.QEMURuntimeLibDirSHA256 == "") {
		return Backend{}, errors.New("backend profile: QEMU runtime library path and digest must be supplied together")
	}
	if err := verifyBackendFlushContract(backend.QEMUFlushContract, backend.QEMUProgramSHA256, allowUnverifiedFlush); err != nil {
		return Backend{}, fmt.Errorf("backend profile: invalid QEMU flush contract: %w", err)
	}
	return backend, nil
}

func verifyBackendFlushContract(contract QEMUFlushContract, qemuSHA256 string, allowUnverified bool) error {
	if allowUnverified && contract.ReportSHA256 == "" && contract.ReportJSON == "" {
		return nil
	}
	return VerifyQEMUFlushContract(contract, qemuSHA256)
}

func rejectDuplicateJSONKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var walk func() error
	walk = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := make(map[string]struct{})
			for decoder.More() {
				token, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := token.(string)
				if !ok {
					return errors.New("invalid JSON object key")
				}
				if _, ok := seen[key]; ok {
					return fmt.Errorf("duplicate object key %q", key)
				}
				seen[key] = struct{}{}
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := decoder.Token()
			return err
		case '[':
			for decoder.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := decoder.Token()
			return err
		default:
			return errors.New("unexpected JSON delimiter")
		}
	}
	if err := walk(); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	return nil
}

// Resolve validates file identity and hashes before creating any daemon
// configuration. It admits only qualified image tuples compatible with the
// selected backend and the explicitly supported VMapple disk path.
func Resolve(ctx context.Context, request Request) (Resolution, error) {
	if ctx == nil {
		return Resolution{}, errors.New("run config: nil context")
	}
	if err := request.Runtime.Validate(); err != nil {
		return Resolution{}, err
	}
	if !validRunID(request.RunID) {
		return Resolution{}, errors.New("run config: invalid run ID")
	}
	if request.Runtime.RetryCount != 0 {
		return Resolution{}, errors.New("run config: retry_count is unsupported until retries create a separate run")
	}
	processContainment, err := supervisor.DefaultQEMUProcessContainment(ctx)
	if err != nil {
		return Resolution{}, fmt.Errorf("run config: establish QEMU process containment: %w", err)
	}
	networkMode := request.NetworkMode
	if request.Qualification {
		if request.Runtime.Storage.RetainForPromotion {
			return Resolution{}, errors.New("run config: qualification runs cannot retain promotion candidates")
		}
		if request.ProvisioningInputBytes != 0 {
			return Resolution{}, errors.New("run config: qualification runs cannot reserve provisioning downloads")
		}
		if request.QualificationWriteBudgetBytes == 0 {
			return Resolution{}, errors.New("run config: qualification writable-growth budget must be positive")
		}
		if networkMode == "" {
			networkMode = supervisor.NetworkModeDisabled
		}
		if networkMode != supervisor.NetworkModeDisabled && networkMode != supervisor.NetworkModeProvisioning &&
			!(request.QualificationGuestReadiness && networkMode == supervisor.NetworkModeOfflineValidation) {
			return Resolution{}, errors.New("run config: qualification networking must be disabled, SSH-only offline validation, or restricted provisioning")
		}
		if networkMode == supervisor.NetworkModeDisabled && len(request.ProvisioningHosts) != 0 {
			return Resolution{}, errors.New("run config: disabled qualification networking does not accept bootstrap hosts")
		}
	}
	if request.QualificationJobArtifactBudgetBytes != 0 && !request.Qualification {
		return Resolution{}, errors.New("run config: qualification job-artifact budget requires qualification mode")
	}
	maxQualificationJobArtifactBytes := uint64(job.DefaultPolicy().MaxArtifactLimitMiB) << 20
	if request.QualificationJobArtifactBudgetBytes > maxQualificationJobArtifactBytes {
		return Resolution{}, fmt.Errorf("run config: qualification job-artifact budget exceeds the %d-byte job policy cap", maxQualificationJobArtifactBytes)
	}
	if networkMode == "" {
		networkMode = supervisor.NetworkModeOfflineValidation
	}
	if request.QualificationProvisioning && (!request.Qualification || networkMode != supervisor.NetworkModeProvisioning || request.ProvisioningInputBytes != 0) {
		return Resolution{}, errors.New("run config: qualification provisioning requires an unverified candidate, restricted provisioning network, and streamed inputs")
	}
	if request.QualificationGuestReadiness && (!request.Qualification || request.QualificationProvisioning ||
		networkMode != supervisor.NetworkModeOfflineValidation || request.ProvisioningInputBytes != 0 ||
		len(request.ProvisioningHosts) != 0 || request.Runtime.Readiness.Profile != readiness.NativeSmokeV1ID ||
		request.Runtime.Readiness.Version != readiness.NativeSmokeV1Version) {
		return Resolution{}, errors.New("run config: qualification guest readiness requires a native-smoke candidate with offline SSH-only networking and no provisioning inputs")
	}
	switch networkMode {
	case supervisor.NetworkModeDisabled:
		if !request.Qualification {
			return Resolution{}, errors.New("run config: disabled networking is reserved for qualification runs")
		}
	case supervisor.NetworkModeOfflineValidation:
		if len(request.ProvisioningHosts) != 0 {
			return Resolution{}, errors.New("run config: offline-validation does not accept provisioning hosts")
		}
		if request.ProvisioningInputBytes != 0 {
			return Resolution{}, errors.New("run config: offline-validation does not accept provisioning input bytes")
		}
	case supervisor.NetworkModeProvisioning:
		if _, err := provisionproxy.New(request.ProvisioningHosts); err != nil {
			return Resolution{}, fmt.Errorf("run config: provisioning hosts: %w", err)
		}
		if request.Runtime.Storage.RetainForPromotion {
			return Resolution{}, errors.New("run config: provisioning mode cannot retain a promotion candidate")
		}
		if request.ProvisioningInputBytes > maxProvisioningInputBytes {
			return Resolution{}, errors.New("run config: provisioning input bytes exceed the bounded download budget")
		}
	default:
		return Resolution{}, fmt.Errorf("run config: unsupported network mode %q", networkMode)
	}
	if request.Backend.ID == "" || request.Runtime.BackendID != request.Backend.ID {
		return Resolution{}, fmt.Errorf("run config: runtime backend %q does not match resolved backend %q", request.Runtime.BackendID, request.Backend.ID)
	}
	if !filepath.IsAbs(request.RunRoot) || !filepath.IsAbs(request.ImageStoreDir) {
		return Resolution{}, errors.New("run config: run root and image store must be absolute paths")
	}
	if err := requirePrivateDirectory(request.RunRoot); err != nil {
		return Resolution{}, fmt.Errorf("run config: run root: %w", err)
	}
	needsGuestReadiness := !request.Qualification || request.QualificationProvisioning || request.QualificationGuestReadiness
	if needsGuestReadiness {
		if request.SSHHostPort < 1024 || request.SSHHostPort > 65535 {
			return Resolution{}, errors.New("run config: SSH host port must be between 1024 and 65535")
		}
		validateInputs := guestprobe.ValidateInputs
		if request.QualificationFirstBootHostKeyEnrollment {
			if !request.Qualification || (!request.QualificationProvisioning && !request.QualificationGuestReadiness) || request.SecretRoot == "" ||
				!runPathIsWithin(request.SecretRoot, request.GuestSSH.KnownHostsFile) {
				return Resolution{}, errors.New("run config: first-boot host-key enrollment requires qualification and a private indexed host-key path")
			}
			validateInputs = guestprobe.ValidateIdentityInputs
		}
		if err := validateInputs(guestprobe.DefaultSSHProgram, request.GuestSSH); err != nil {
			return Resolution{}, fmt.Errorf("run config: guest readiness credentials: %w", err)
		}
	}
	if (request.SecretRoot == "") != (request.SecretIndexPath == "") {
		return Resolution{}, errors.New("run config: private secret root and index must be configured together")
	}
	if request.QualificationProvisioning && (request.SecretRoot == "" ||
		!runPathIsWithin(request.SecretRoot, request.GuestSSH.IdentityFile) ||
		!runPathIsWithin(request.SecretRoot, request.GuestSSH.KnownHostsFile)) {
		return Resolution{}, errors.New("run config: qualification provisioning requires SSH identity and host trust inside the private secret root")
	}
	if request.SecretRoot != "" {
		if !filepath.IsAbs(request.SecretRoot) || filepath.Clean(request.SecretRoot) != request.SecretRoot ||
			!filepath.IsAbs(request.SecretIndexPath) || filepath.Clean(request.SecretIndexPath) != request.SecretIndexPath {
			return Resolution{}, errors.New("run config: private secret root and index paths must be absolute and clean")
		}
		relative, err := filepath.Rel(request.SecretRoot, request.SecretIndexPath)
		if err != nil || relative == "." || relative == ".." || filepath.IsAbs(relative) || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return Resolution{}, errors.New("run config: private secret index must be beneath its root")
		}
	}
	if err := verifyBackendForRun(request.Backend, request.Qualification); err != nil {
		return Resolution{}, err
	}

	manifest, err := imagemanifest.LoadPrivate(request.ImageStoreDir, request.Runtime.ImageID)
	if err != nil {
		return Resolution{}, fmt.Errorf("run config: load image tuple: %w", err)
	}
	if request.Qualification {
		if manifest.Status != "unverified" || manifest.Qualification != nil {
			return Resolution{}, errors.New("run config: qualification requires an unverified image tuple")
		}
		if manifest.Guest.OS != "macos" || manifest.Guest.Arch != "arm64" || manifest.Machine.ECIDDecimal == nil {
			return Resolution{}, errors.New("run config: qualification requires a macOS arm64 tuple with an ECID")
		}
	} else if err := imagemanifest.CheckUsable(manifest, request.Backend.ID); err != nil {
		return Resolution{}, fmt.Errorf("run config: image is not usable: %w", err)
	}
	var promotionBootstrap *supervisor.PromotionBootstrapConfig
	if request.Runtime.Storage.RetainForPromotion {
		if request.SecretRoot == "" {
			return Resolution{}, errors.New("run config: retained candidate requires a private external secret store")
		}
		if manifest.Qualification == nil || manifest.Bootstrap.CredentialRef == nil || manifest.Bootstrap.HostKeyEnrollment == nil ||
			request.Runtime.Storage.PromotionBootstrapCredentialRef == *manifest.Bootstrap.CredentialRef {
			return Resolution{}, errors.New("run config: retained candidate requires a new baseline credential reference and qualified parent identity")
		}
		if !filepath.IsAbs(request.PromotionBootstrap.IdentityFile) || filepath.Clean(request.PromotionBootstrap.IdentityFile) != request.PromotionBootstrap.IdentityFile ||
			!runPathIsWithin(request.SecretRoot, request.PromotionBootstrap.IdentityFile) ||
			runPathIsWithin(request.ImageStoreDir, request.PromotionBootstrap.IdentityFile) || runPathIsWithin(request.RunRoot, request.PromotionBootstrap.IdentityFile) ||
			request.PromotionBootstrap.Username != request.GuestSSH.Username ||
			filepath.Clean(request.PromotionBootstrap.KnownHostsFile) != filepath.Clean(request.GuestSSH.KnownHostsFile) ||
			request.PromotionBootstrap.HostKeyAlias != request.GuestSSH.HostKeyAlias {
			return Resolution{}, errors.New("run config: replacement bootstrap identity must use the baseline guest account and host-key pin")
		}
		if err := guestprobe.ValidateInputs(guestprobe.DefaultSSHProgram, request.PromotionBootstrap); err != nil {
			return Resolution{}, fmt.Errorf("run config: replacement bootstrap credentials: %w", err)
		}
		promotionBootstrap = &supervisor.PromotionBootstrapConfig{
			CredentialRef:                   request.Runtime.Storage.PromotionBootstrapCredentialRef,
			PreviousCredentialRef:           *manifest.Bootstrap.CredentialRef,
			IdentityFile:                    request.PromotionBootstrap.IdentityFile,
			PreviousBootstrapIdentitySHA256: manifest.Qualification.BootstrapIdentitySHA256,
			HostKeyEnrollment:               *manifest.Bootstrap.HostKeyEnrollment,
		}
	}
	imageDir := filepath.Join(request.ImageStoreDir, request.Runtime.ImageID)
	rangeMapPath := request.RangeBackedBaseManifestPath
	rangeMapStrict := request.RangeBackedBaseStrict
	if manifest.Root.RangeBackedManifestPath != nil {
		pinnedMapPath := filepath.Join(imageDir, filepath.FromSlash(*manifest.Root.RangeBackedManifestPath))
		if rangeMapPath != "" && filepath.Clean(rangeMapPath) != pinnedMapPath {
			return Resolution{}, errors.New("run config: range-backed map path differs from the map pinned by the image tuple")
		}
		rangeMapPath = pinnedMapPath
		rangeMapStrict = true
	}
	if rangeMapStrict && (rangeMapPath == "" || (!request.Qualification && manifest.Root.RangeBackedManifestPath == nil) ||
		!filepath.IsAbs(rangeMapPath) || filepath.Clean(rangeMapPath) != rangeMapPath) {
		return Resolution{}, errors.New("run config: strict range-backed base requires a qualification or tuple-pinned map and an absolute clean map path")
	}
	verified, err := verifyImageTuple(ctx, imageDir, manifest, rangeMapPath, rangeMapStrict)
	if err != nil {
		return Resolution{}, fmt.Errorf("run config: verify image tuple: %w", err)
	}
	manifestSHA256, err := hashFile(filepath.Join(imageDir, "manifest.json"))
	if err != nil {
		return Resolution{}, fmt.Errorf("run config: hash image manifest: %w", err)
	}
	runtimeBytes, err := json.Marshal(request.Runtime)
	if err != nil {
		return Resolution{}, fmt.Errorf("run config: encode runtime policy: %w", err)
	}
	backendBytes, err := json.Marshal(request.Backend)
	if err != nil {
		return Resolution{}, fmt.Errorf("run config: encode backend profile: %w", err)
	}

	runDir := filepath.Join(request.RunRoot, request.RunID)
	if err := os.Mkdir(runDir, 0o700); err != nil {
		return Resolution{}, fmt.Errorf("run config: create private run directory: %w", err)
	}
	keepRunDir := false
	defer func() {
		if !keepRunDir {
			_ = os.Remove(runDir)
		}
	}()
	if err := requirePrivateDirectory(runDir); err != nil {
		return Resolution{}, fmt.Errorf("run config: run directory: %w", err)
	}
	qmpPath := filepath.Join(runDir, "qmp.sock")
	qualificationDisplay := request.QualificationDisplay
	if qualificationDisplay == "" {
		qualificationDisplay = QualificationDisplayHeadless
	}
	if !request.Qualification && request.QualificationDisplay != "" {
		return Resolution{}, errors.New("run config: qualification display is only valid for an unverified qualification run")
	}
	if request.Qualification && qualificationDisplay != QualificationDisplayHeadless && qualificationDisplay != QualificationDisplayREIMS && qualificationDisplay != QualificationDisplayREIMSVNC {
		return Resolution{}, fmt.Errorf("run config: unsupported qualification display %q", qualificationDisplay)
	}
	if request.Qualification && qualificationDisplay == QualificationDisplayREIMSVNC {
		if request.QualificationVNCPort < QualificationVNCMinPort || request.QualificationVNCPort > QualificationVNCMaxPort {
			return Resolution{}, fmt.Errorf("run config: REIMS VNC port must be between %d and %d", QualificationVNCMinPort, QualificationVNCMaxPort)
		}
	} else if request.QualificationVNCPort != 0 {
		return Resolution{}, errors.New("run config: qualification VNC port is only valid with the reims-vnc display")
	}
	reimsDisplay := request.Qualification && (qualificationDisplay == QualificationDisplayREIMS || qualificationDisplay == QualificationDisplayREIMSVNC)
	qualificationRestoreConfigPath := ""
	if reimsDisplay {
		qualificationRestoreConfigPath = filepath.Join(request.Backend.QEMUDataDir, "reims-config.cpio")
		if err := verifyQualificationRestoreConfig(qualificationRestoreConfigPath); err != nil {
			return Resolution{}, err
		}
	}
	graphicsMode := "off"
	if reimsDisplay {
		graphicsMode = "on"
	}
	tcgAccelerator := "tcg"
	if request.Qualification {
		// Exercise the parallel TCG path in non-promotable Cloud qualification
		// runs before using it for ordinary managed guests.
		tcgAccelerator = "tcg,thread=multi"
	}
	displayArg := "none"
	if request.Qualification && qualificationDisplay == QualificationDisplayREIMSVNC {
		displayArg = fmt.Sprintf("vnc=127.0.0.1:%d", request.QualificationVNCPort-5900)
	}
	qemuArgs := []string{
		"-L", request.Backend.QEMUDataDir,
		// The supervisor binds vmapple's UUID to this image's verified ECID.
		// A placeholder here would reject every real imported tuple whose ECID
		// is not the synthetic value 1.
		"-machine", "vmapple,graphics=" + graphicsMode,
		"-accel", tcgAccelerator,
		"-bios", request.Backend.Firmware,
		"-display", displayArg,
		"-monitor", "none",
		"-qmp", fmt.Sprintf("unix:%s,server=on,wait=off", qmpPath),
	}
	if reimsDisplay {
		if err := verifyQualificationVulkanRuntime(request.Backend.QEMURuntimeLibDir); err != nil {
			return Resolution{}, err
		}
		qemuArgs = append(qemuArgs, "-device", "reims-graphics-pci")
	}
	zero := storage.Bound{Known: true}
	auxCopyBytes := uint64(verified.AuxBytes)
	if auxCopyBytes < minimumAuxCopyBytes {
		auxCopyBytes = minimumAuxCopyBytes
	}
	if verified.RootVirtualBytes <= 0 {
		return Resolution{}, errors.New("run config: image root virtual size must be positive")
	}
	promotionCopyBytes := zero
	if request.Runtime.Storage.RetainForPromotion {
		promotionCopyBytes = storage.Bound{Bytes: uint64(verified.RootVirtualBytes) + uint64(verified.AuxBytes), Known: true}
	}
	downloadBound := zero
	if request.ProvisioningInputBytes != 0 {
		downloadBound = storage.Bound{Bytes: request.ProvisioningInputBytes, Known: true}
	}
	runWritableGrowthBytes := uint64(verified.RootVirtualBytes)
	jobArtifactBytes := uint64(job.DefaultPolicy().MaxArtifactLimitMiB) << 20
	if request.Qualification {
		if request.QualificationWriteBudgetBytes > uint64(verified.RootVirtualBytes) {
			return Resolution{}, errors.New("run config: qualification writable-growth budget exceeds root virtual size")
		}
		runWritableGrowthBytes = request.QualificationWriteBudgetBytes
		jobArtifactBytes = request.QualificationJobArtifactBudgetBytes
	}
	retainedFreeSpaceBytes := minimumRetainedFreeSpaceBytes
	if request.Qualification {
		// Qualification writes are bounded separately, and writable overlay
		// shards enforce their own per-filesystem reserves before every write.
		// Keep a smaller aggregate floor so constrained Cloud hosts can still
		// attempt a real guest boot without weakening ordinary VM admission.
		retainedFreeSpaceBytes = minimumQualificationRetainedFreeSpaceBytes
	}
	budget := storage.Inputs{
		BaseImageDataBytes: promotionCopyBytes, DownloadExtractionPeakBytes: downloadBound, BuildToolchainBytes: zero,
		RunRootAuxCopyBytes:        storage.Bound{Bytes: auxCopyBytes, Known: true},
		RunWritableGrowthBytes:     storage.Bound{Bytes: runWritableGrowthBytes, Known: true},
		SourcePageCacheGrowthBytes: zero,
		JobSourceArchiveBytes:      zero, JobSourceExtractedBytes: zero,
		JobArtifactBytes:       storage.Bound{Bytes: jobArtifactBytes, Known: true},
		RetainedFreeSpaceBytes: storage.Bound{Bytes: retainedFreeSpaceBytes, Known: true},
	}
	idleTimeoutSeconds := request.Runtime.Timeouts.Idle
	if networkMode == supervisor.NetworkModeProvisioning {
		idleTimeoutSeconds = int(provisioningIdleTimeout.Seconds())
	}
	guestReadinessTimeoutSeconds := request.Runtime.Timeouts.Boot
	validationReadinessTimeoutSeconds := request.Runtime.Timeouts.Readiness
	if request.Qualification && request.QualificationProvisioning &&
		networkMode == supervisor.NetworkModeProvisioning && request.Runtime.Readiness.Profile == readiness.NativeSmokeV1ID {
		// Keep the detached supervisor alive while vm start streams the toolchain,
		// performs the cold compile prewarm, then signals native validation. Its
		// guest readiness context covers that whole bounded provisioning stage.
		workflowTimeout := time.Duration(request.Runtime.Timeouts.Boot+request.Runtime.Timeouts.Readiness)*time.Second +
			qualificationProvisioningGrace + 2*qualificationNativeProbeTimeout
		guestReadinessTimeoutSeconds = int(workflowTimeout.Seconds())
		validationReadinessTimeoutSeconds = int(qualificationNativeProbeTimeout.Seconds())
	} else if request.QualificationGuestReadiness && networkMode == supervisor.NetworkModeOfflineValidation &&
		request.Runtime.Readiness.Profile == readiness.NativeSmokeV1ID {
		// Cloud TCG first boots can spend over an hour reaching the guest's
		// first-account/SSH bootstrap. Keep this boot deadline separate from the
		// shorter native validation timeout used after OS_READY.
		guestReadinessTimeoutSeconds = int(qualificationGuestReadinessTimeout.Seconds())
		validationReadinessTimeoutSeconds = int(qualificationNativeProbeTimeout.Seconds())
	}
	config := supervisor.DaemonConfig{
		Version:            supervisor.DaemonConfigVersion,
		RunID:              request.RunID,
		Resources:          request.Runtime.Resources,
		IdleTimeoutSeconds: idleTimeoutSeconds,
		ControlSocketPath:  filepath.Join(runDir, "control.sock"),
		Network: supervisor.NetworkConfig{
			Mode: networkMode, SSHHostPort: request.SSHHostPort,
			ProvisioningHosts: append([]string(nil), request.ProvisioningHosts...),
		},
		VMappleDisks: &supervisor.VMappleDiskConfig{
			ImageStoreDir:                      request.ImageStoreDir,
			ImageID:                            request.Runtime.ImageID,
			BackendID:                          request.Backend.ID,
			QEMUImg:                            request.Backend.QEMUImg,
			Qualification:                      request.Qualification,
			QualificationProvisioning:          request.QualificationProvisioning,
			QualificationGuestReadiness:        request.QualificationGuestReadiness,
			QualificationRestoreConfigPath:     qualificationRestoreConfigPath,
			RetainForPromotion:                 request.Runtime.Storage.RetainForPromotion,
			RangeBackedBaseManifestPath:        rangeMapPath,
			RangeBackedBaseStrict:              rangeMapStrict,
			RangeBackedSourcePageCacheBytes:    request.RangeBackedSourcePageCacheBytes,
			RangeBackedDeflateCacheBudgetBytes: request.RangeBackedDeflateCacheBudgetBytes,
		},
		PromotionBootstrap: promotionBootstrap,
		Storage:            supervisor.StoragePreflightConfig{Directory: runDir, Budget: budget},
		QEMU: supervisor.Config{
			Program:             request.Backend.QEMUProgram,
			Args:                qemuArgs,
			ProcessContainment:  processContainment,
			Dir:                 runDir,
			QMPPath:             qmpPath,
			Stdout:              filepath.Join(runDir, "qemu.stdout"),
			Stderr:              filepath.Join(runDir, "qemu.stderr"),
			QMPLogPath:          filepath.Join(runDir, "qmp.jsonl"),
			SerialPath:          filepath.Join(runDir, "serial.log"),
			ConnectTimeout:      15 * time.Second,
			CommandTimeout:      5 * time.Second,
			GracefulStopTimeout: time.Duration(request.Runtime.Timeouts.Shutdown) * time.Second,
			QMPQuitTimeout:      5 * time.Second,
			TERMTimeout:         10 * time.Second,
			KILLTimeout:         3 * time.Second,
		},
	}
	if needsGuestReadiness {
		config.GuestReadiness = &supervisor.GuestReadinessConfig{
			SSHProgram: guestprobe.DefaultSSHProgram, Username: request.GuestSSH.Username,
			IdentityFile: request.GuestSSH.IdentityFile, KnownHostsFile: request.GuestSSH.KnownHostsFile,
			HostKeyAlias: request.GuestSSH.HostKeyAlias, TimeoutSeconds: guestReadinessTimeoutSeconds,
			FirstBootHostKeyEnrollment: request.QualificationFirstBootHostKeyEnrollment,
			FirstBootHostKeyEnrollmentRoot: func() string {
				if request.QualificationFirstBootHostKeyEnrollment {
					return request.SecretRoot
				}
				return ""
			}(),
		}
	}
	if request.SecretRoot != "" && !request.Qualification {
		config.JobSecretStore = &supervisor.JobSecretStoreConfig{
			Root: request.SecretRoot, IndexPath: request.SecretIndexPath,
		}
	}
	if needsGuestReadiness && request.Runtime.Readiness.Profile == readiness.NativeSmokeV1ID {
		config.ValidationReadiness = &supervisor.ValidationReadinessConfig{
			Profile: readiness.NativeSmokeV1ID, Version: readiness.NativeSmokeV1Version,
			TimeoutSeconds: validationReadinessTimeoutSeconds,
		}
	}
	if request.Backend.QEMURuntimeLibDir != "" {
		libraryPathVariable := "LD_LIBRARY_PATH"
		if runtime.GOOS == "darwin" {
			libraryPathVariable = "DYLD_LIBRARY_PATH"
		} else if runtime.GOOS != "linux" {
			return Resolution{}, fmt.Errorf("run config: QEMU runtime library paths are unsupported on %s", runtime.GOOS)
		}
		config.QEMU.Env = []string{libraryPathVariable + "=" + request.Backend.QEMURuntimeLibDir}
	}
	if reimsDisplay {
		vulkanManifest := filepath.Join(request.Backend.QEMURuntimeLibDir, "vulkan", "lvp_icd.json")
		config.QEMU.Env = append(config.QEMU.Env,
			"VK_ICD_FILENAMES="+vulkanManifest,
			"REIMS_VGPU_WINDOW=0",
		)
	}
	if err := supervisor.ValidateDaemonConfig(config); err != nil {
		return Resolution{}, fmt.Errorf("run config: generated daemon config is invalid: %w", err)
	}
	resolution := Resolution{
		DaemonConfig:         config,
		RuntimeSHA256:        sha256Hex(runtimeBytes),
		BackendProfileSHA256: sha256Hex(backendBytes),
		ImageManifestSHA256:  manifestSHA256,
		ImageRootSHA256:      verified.RootSHA256,
		ImageAuxSHA256:       verified.AuxSHA256,
		RootVirtualBytes:     verified.RootVirtualBytes,
		ReadinessProfile:     request.Runtime.Readiness.Profile,
		ReadinessVersion:     request.Runtime.Readiness.Version,
		BootTimeout:          time.Duration(request.Runtime.Timeouts.Boot) * time.Second,
		ReadinessTimeout:     time.Duration(request.Runtime.Timeouts.Readiness) * time.Second,
		IdleTimeout:          time.Duration(request.Runtime.Timeouts.Idle) * time.Second,
	}
	buildIdentity := runevidence.BuildArtifacts{
		BackendID: request.Backend.ID, BackendProfileSHA256: resolution.BackendProfileSHA256,
		QEMUProgramSHA256: request.Backend.QEMUProgramSHA256, QEMUImgSHA256: request.Backend.QEMUImgSHA256,
		QEMUDataDirSHA256:       request.Backend.QEMUDataDirSHA256,
		QEMURuntimeLibDirSHA256: request.Backend.QEMURuntimeLibDirSHA256,
		FirmwareSHA256:          request.Backend.FirmwareSHA256,
	}
	if err := runevidence.WriteBuildManifest(runDir, runevidence.NewBuildManifest(request.RunID, buildIdentity)); err != nil {
		return Resolution{}, fmt.Errorf("run config: write build evidence: %w", err)
	}
	runtimeEvidence := runevidence.NewRuntimeResolved(request.RunID, request.Runtime,
		resolution.RuntimeSHA256, resolution.BackendProfileSHA256, resolution.ImageManifestSHA256,
		resolution.ImageRootSHA256, resolution.ImageAuxSHA256, resolution.RootVirtualBytes,
		resolution.ReadinessProfile, resolution.ReadinessVersion,
		int64(resolution.BootTimeout.Seconds()), int64(resolution.ReadinessTimeout.Seconds()), int64(resolution.IdleTimeout.Seconds()))
	if err := runevidence.WriteRuntimeResolved(runDir, runtimeEvidence); err != nil {
		return Resolution{}, fmt.Errorf("run config: write runtime evidence: %w", err)
	}
	keepRunDir = true
	return resolution, nil
}

// verifyQualificationRestoreConfig checks the private REIMS-specific restore
// bundle that is covered by the already-verified QEMU data-directory digest.
func verifyQualificationRestoreConfig(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(path) != "reims-config.cpio" {
		return errors.New("run config: REIMS restore config path must be an absolute pinned QEMU data asset")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("run config: inspect pinned REIMS restore config: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() == 0 {
		return errors.New("run config: pinned REIMS restore config must be a nonempty regular file")
	}
	return nil
}

// verifyQualificationVulkanRuntime requires the CPU Vulkan driver and ICD manifest to live
// inside the backend's already-hashed runtime library tree. This keeps first-boot graphics
// reproducible without inheriting host Vulkan settings or using a host GPU.
func verifyQualificationVulkanRuntime(runtimeLibDir string) error {
	if runtimeLibDir == "" {
		return errors.New("run config: qualification graphics requires a pinned QEMU runtime library directory with lavapipe")
	}
	manifestPath := filepath.Join(runtimeLibDir, "vulkan", "lvp_icd.json")
	manifestInfo, err := os.Lstat(manifestPath)
	if err != nil {
		return fmt.Errorf("run config: inspect qualification Vulkan ICD manifest: %w", err)
	}
	if manifestInfo.Mode()&os.ModeSymlink != 0 || !manifestInfo.Mode().IsRegular() || manifestInfo.Size() > 16<<10 {
		return errors.New("run config: qualification Vulkan ICD manifest must be a small regular file inside the pinned runtime directory")
	}
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("run config: read qualification Vulkan ICD manifest: %w", err)
	}
	var manifest struct {
		FileFormatVersion string `json:"file_format_version"`
		ICD               struct {
			APIVersion  string `json:"api_version"`
			LibraryPath string `json:"library_path"`
		} `json:"ICD"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return fmt.Errorf("run config: decode qualification Vulkan ICD manifest: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("run config: qualification Vulkan ICD manifest has trailing data")
	}
	driverPath := filepath.Join(runtimeLibDir, "vulkan", "libvulkan_lvp.so")
	if manifest.FileFormatVersion != "1.0.0" || manifest.ICD.APIVersion == "" || manifest.ICD.LibraryPath != driverPath {
		return errors.New("run config: qualification Vulkan ICD must select the pinned lavapipe library inside the runtime directory")
	}
	driverInfo, err := os.Lstat(driverPath)
	if err != nil {
		return fmt.Errorf("run config: inspect qualification lavapipe library: %w", err)
	}
	if driverInfo.Mode()&os.ModeSymlink != 0 || !driverInfo.Mode().IsRegular() || driverInfo.Size() == 0 {
		return errors.New("run config: qualification lavapipe library must be a non-empty regular file inside the pinned runtime directory")
	}
	return nil
}

func runPathIsWithin(directory, filename string) bool {
	relative, err := filepath.Rel(filepath.Clean(directory), filepath.Clean(filename))
	return err == nil && relative != ".." && !filepath.IsAbs(relative) && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func verifyBackend(backend Backend) error {
	return verifyBackendForRun(backend, false)
}

func verifyBackendForRun(backend Backend, allowUnverifiedFlush bool) error {
	for _, item := range []struct {
		path, hash, name string
		executable       bool
	}{
		{backend.QEMUProgram, backend.QEMUProgramSHA256, "QEMU", true},
		{backend.QEMUImg, backend.QEMUImgSHA256, "qemu-img", true},
		{backend.Firmware, backend.FirmwareSHA256, "firmware", false},
	} {
		if !filepath.IsAbs(item.path) || !validSHA256(item.hash) {
			return fmt.Errorf("run config: %s path and pinned SHA-256 are required", item.name)
		}
		info, err := os.Lstat(item.path)
		if err != nil {
			return fmt.Errorf("run config: inspect %s: %w", item.name, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || (item.executable && info.Mode().Perm()&0o111 == 0) {
			return fmt.Errorf("run config: %s must be a regular non-symlink file with required permissions", item.name)
		}
		got, err := hashFile(item.path)
		if err != nil {
			return fmt.Errorf("run config: hash %s: %w", item.name, err)
		}
		if !strings.EqualFold(got, item.hash) {
			return fmt.Errorf("run config: %s SHA-256 %s does not match pinned digest", item.name, got)
		}
	}
	if err := verifyBackendFlushContract(backend.QEMUFlushContract, backend.QEMUProgramSHA256, allowUnverifiedFlush); err != nil {
		return fmt.Errorf("run config: QEMU flush contract: %w", err)
	}
	if !filepath.IsAbs(backend.QEMUDataDir) {
		return errors.New("run config: QEMU data directory must be absolute")
	}
	if !validSHA256(backend.QEMUDataDirSHA256) {
		return errors.New("run config: QEMU data directory pinned SHA-256 is required")
	}
	if err := verifyPinnedDirectory(backend.QEMUDataDir, backend.QEMUDataDirSHA256, "QEMU data directory", false); err != nil {
		return err
	}
	if (backend.QEMURuntimeLibDir == "") != (backend.QEMURuntimeLibDirSHA256 == "") {
		return errors.New("run config: QEMU runtime library directory path and pinned SHA-256 must be supplied together")
	}
	if backend.QEMURuntimeLibDir != "" {
		if !filepath.IsAbs(backend.QEMURuntimeLibDir) || strings.ContainsRune(backend.QEMURuntimeLibDir, os.PathListSeparator) || !validSHA256(backend.QEMURuntimeLibDirSHA256) {
			return errors.New("run config: QEMU runtime library directory path and pinned SHA-256 are required")
		}
		if err := verifyPinnedDirectory(backend.QEMURuntimeLibDir, backend.QEMURuntimeLibDirSHA256, "QEMU runtime library directory", true); err != nil {
			return err
		}
	}
	return nil
}

func verifyPinnedDirectory(path, expectedSHA256, name string, requireNonEmpty bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("run config: inspect %s: %w", name, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("run config: %s must be a non-symlink directory not writable by group or others", name)
	}
	fileCount := 0
	err = filepath.WalkDir(path, func(entryPath string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink is not permitted: %s", entryPath)
		}
		entryInfo, err := entry.Info()
		if err != nil {
			return err
		}
		if entryInfo.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("directory entry is writable by group or others: %s", entryPath)
		}
		if entryInfo.IsDir() {
			return nil
		}
		if !entryInfo.Mode().IsRegular() {
			return fmt.Errorf("non-regular runtime entry is not permitted: %s", entryPath)
		}
		fileCount++
		return nil
	})
	if err != nil {
		return fmt.Errorf("run config: inspect %s: %w", name, err)
	}
	if requireNonEmpty && fileCount == 0 {
		return fmt.Errorf("run config: %s must contain at least one regular file", name)
	}
	got, err := hashDirectory(path)
	if err != nil {
		return fmt.Errorf("run config: hash %s: %w", name, err)
	}
	if !strings.EqualFold(got, expectedSHA256) {
		return fmt.Errorf("run config: %s SHA-256 %s does not match pinned digest", name, got)
	}
	return nil
}

type directoryFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	Mode   uint32 `json:"mode"`
	SHA256 string `json:"sha256"`
}

func hashDirectory(path string) (string, error) {
	entries := make([]directoryFile, 0)
	err := filepath.WalkDir(path, func(entryPath string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink is not permitted: %s", entryPath)
		}
		if info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("non-regular file is not permitted: %s", entryPath)
		}
		relative, err := filepath.Rel(path, entryPath)
		if err != nil {
			return err
		}
		digest, err := hashFile(entryPath)
		if err != nil {
			return err
		}
		entries = append(entries, directoryFile{
			Path: filepath.ToSlash(relative), Size: info.Size(), Mode: uint32(info.Mode().Perm()), SHA256: digest,
		})
		return nil
	})
	if err != nil {
		return "", err
	}
	encoded, err := json.Marshal(entries)
	if err != nil {
		return "", err
	}
	return sha256Hex(encoded), nil
}

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	before, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, before) {
		return "", errors.New("file changed while opening")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func sha256Hex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validRunID(value string) bool {
	if value == "" || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '-' || char == '_' {
			continue
		}
		return false
	}
	return true
}

func requirePrivateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return errors.New("directory must be private and not a symlink")
	}
	return nil
}
