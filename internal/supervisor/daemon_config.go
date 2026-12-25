package supervisor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/readiness"
	"github.com/zxcv859500/macemu/internal/runtimeconfig"
	"github.com/zxcv859500/macemu/internal/storage"
)

const daemonConfigVersion = 13
const retainedEACSCompatibleDaemonConfigVersion = 12

// DaemonConfigVersion is the current private supervisor configuration schema.
const DaemonConfigVersion = daemonConfigVersion
const maxDaemonConfigBytes = 1 << 20
const maxDaemonPhaseTimeout = 10 * time.Minute
const maxDaemonIdleTimeoutSeconds = 300
const maxDaemonProvisioningIdleTimeoutSeconds = 4 * 60 * 60

// DaemonConfig contains the private inputs for one standalone supervisor
// process. Keep it in a mode-0600 file under a mode-0700 run directory.
type DaemonConfig struct {
	Version             int                        `json:"version"`
	RunID               string                     `json:"run_id"`
	Resources           runtimeconfig.Resources    `json:"resources"`
	IdleTimeoutSeconds  int                        `json:"idle_timeout_seconds"`
	ControlSocketPath   string                     `json:"control_socket_path"`
	QEMU                Config                     `json:"qemu"`
	Network             NetworkConfig              `json:"network"`
	GuestReadiness      *GuestReadinessConfig      `json:"guest_readiness,omitempty"`
	ValidationReadiness *ValidationReadinessConfig `json:"validation_readiness,omitempty"`
	VMappleDisks        *VMappleDiskConfig         `json:"vmapple_disks,omitempty"`
	PromotionBootstrap  *PromotionBootstrapConfig  `json:"promotion_bootstrap,omitempty"`
	JobSecretStore      *JobSecretStoreConfig      `json:"job_secret_store,omitempty"`
	Storage             StoragePreflightConfig     `json:"storage"`
}

// JobSecretStore points to the private reference index already used for
// bootstrap credentials. It contains paths and reference names, never values.
type JobSecretStoreConfig struct {
	Root      string `json:"root"`
	IndexPath string `json:"index_path"`
}

// GuestReadinessConfig names private host-side OpenSSH inputs. The supervisor
// runs the probe itself; a control client cannot submit readiness claims.
type GuestReadinessConfig struct {
	SSHProgram                     string `json:"ssh_program"`
	Username                       string `json:"username"`
	IdentityFile                   string `json:"identity_file"`
	KnownHostsFile                 string `json:"known_hosts_file"`
	HostKeyAlias                   string `json:"host_key_alias"`
	TimeoutSeconds                 int    `json:"timeout_seconds"`
	FirstBootHostKeyEnrollment     bool   `json:"first_boot_host_key_enrollment,omitempty"`
	FirstBootHostKeyEnrollmentRoot string `json:"first_boot_host_key_enrollment_root,omitempty"`
}

// ValidationReadinessConfig selects the only built-in native readiness
// profile the supervisor can execute and its post-OS_READY deadline.
type ValidationReadinessConfig struct {
	Profile        string `json:"profile"`
	Version        int    `json:"version"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

// VMappleDiskConfig selects one verified private image tuple and the pinned
// qemu-img utility used to prepare its per-run writable disks.
type VMappleDiskConfig struct {
	ImageStoreDir                      string `json:"image_store_dir"`
	ImageID                            string `json:"image_id"`
	BackendID                          string `json:"backend_id"`
	QEMUImg                            string `json:"qemu_img"`
	Qualification                      bool   `json:"qualification,omitempty"`
	QualificationProvisioning          bool   `json:"qualification_provisioning,omitempty"`
	QualificationGuestReadiness        bool   `json:"qualification_guest_readiness,omitempty"`
	QualificationRestoreConfigPath     string `json:"qualification_restore_config_path,omitempty"`
	RetainForEACS                      bool   `json:"retain_for_eacs,omitempty"`
	EACSResumeRunDir                   string `json:"eacs_resume_run_dir,omitempty"`
	EACSForkRunDir                     string `json:"eacs_fork_run_dir,omitempty"`
	AllowCrossBackendEACSFork          bool   `json:"allow_cross_backend_eacs_fork,omitempty"`
	AllowCrossBackendEACSResume        bool   `json:"allow_cross_backend_eacs_resume,omitempty"`
	EACSAuxSeedRunDir                  string `json:"eacs_aux_seed_run_dir,omitempty"`
	RangeBackedBaseManifestPath        string `json:"range_backed_base_manifest_path,omitempty"`
	RangeBackedBaseStrict              bool   `json:"range_backed_base_strict,omitempty"`
	RangeBackedSourcePageCacheBytes    uint64 `json:"range_backed_source_page_cache_bytes,omitempty"`
	RangeBackedDeflateCacheBudgetBytes uint64 `json:"range_backed_deflate_cache_budget_bytes,omitempty"`
	RetainForPromotion                 bool   `json:"retain_for_promotion,omitempty"`
	// QualificationDataDiskPaths preserves metadata from Cloud qualification
	// runs that included an auxiliary raw data device. An EACS resume validates
	// the source run identity but resolves devices afresh for its new run.
	QualificationDataDiskPaths []string `json:"qualification_data_disk_paths,omitempty"`
}

// PromotionBootstrapConfig names the replacement client identity used only
// while sealing a retained candidate. Its private key remains in the secret
// store and the run supervisor reads no key material into QEMU or the guest.
type PromotionBootstrapConfig struct {
	CredentialRef                   string `json:"credential_ref"`
	PreviousCredentialRef           string `json:"previous_credential_ref"`
	IdentityFile                    string `json:"identity_file"`
	PreviousBootstrapIdentitySHA256 string `json:"previous_bootstrap_identity_sha256"`
	HostKeyEnrollment               string `json:"host_key_enrollment"`
}

// StoragePreflightConfig names the private filesystem and complete known upper bounds checked
// before the daemon starts QEMU.
type StoragePreflightConfig struct {
	Directory string         `json:"directory"`
	Budget    storage.Inputs `json:"budget"`
}

// WriteDaemonConfig creates an exclusive private config file for one run.
func WriteDaemonConfig(path string, config DaemonConfig) error {
	if !filepath.IsAbs(path) {
		return errors.New("supervisor config: path must be absolute")
	}
	if err := validateDaemonConfig(config); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if filepath.Clean(dir) != filepath.Clean(filepath.Dir(config.QEMU.QMPPath)) {
		return errors.New("supervisor config: file must be in the private run directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("supervisor config: create directory: %w", err)
	}
	if err := requirePrivateDirectory(dir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return fmt.Errorf("supervisor config: encode: %w", err)
	}
	data = append(data, '\n')
	if len(data) > maxDaemonConfigBytes {
		return errors.New("supervisor config: encoded file exceeds size limit")
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("supervisor config: create file: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("supervisor config: write file: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("supervisor config: sync file: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("supervisor config: close file: %w", err)
	}
	if err := syncDirectory(dir); err != nil {
		return fmt.Errorf("supervisor config: sync directory: %w", err)
	}
	return nil
}

// ReadDaemonConfig checks path privacy, file size, JSON schema, and run identity.
func ReadDaemonConfig(path string) (DaemonConfig, error) {
	return readDaemonConfig(path, false)
}

// ReadRetainedEACSConfig accepts the immediately previous private schema for
// retained source runs. Version 12 differs only by the absence of the
// qualification_provisioning field; it is normalized before current validation.
func ReadRetainedEACSConfig(path string) (DaemonConfig, error) {
	return readDaemonConfig(path, true)
}

func readDaemonConfig(path string, allowPreviousRetainedSchema bool) (DaemonConfig, error) {
	if !filepath.IsAbs(path) {
		return DaemonConfig{}, errors.New("supervisor config: path must be absolute")
	}
	dir := filepath.Dir(path)
	if err := requirePrivateDirectory(dir); err != nil {
		return DaemonConfig{}, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return DaemonConfig{}, fmt.Errorf("supervisor config: inspect file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return DaemonConfig{}, fmt.Errorf("supervisor config: file must be regular and private: %s", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return DaemonConfig{}, fmt.Errorf("supervisor config: open file: %w", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return DaemonConfig{}, fmt.Errorf("supervisor config: stat opened file: %w", err)
	}
	if !openedInfo.Mode().IsRegular() || openedInfo.Mode().Perm()&0o077 != 0 || openedInfo.Size() > maxDaemonConfigBytes {
		return DaemonConfig{}, errors.New("supervisor config: opened file is not private, regular, or within size limit")
	}
	if !os.SameFile(info, openedInfo) {
		return DaemonConfig{}, errors.New("supervisor config: file changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxDaemonConfigBytes+1))
	if err != nil {
		return DaemonConfig{}, fmt.Errorf("supervisor config: read file: %w", err)
	}
	if len(data) > maxDaemonConfigBytes {
		return DaemonConfig{}, errors.New("supervisor config: file exceeds size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var config DaemonConfig
	if err := decoder.Decode(&config); err != nil {
		return DaemonConfig{}, fmt.Errorf("supervisor config: decode JSON: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return DaemonConfig{}, errors.New("supervisor config: trailing JSON value")
		}
		return DaemonConfig{}, fmt.Errorf("supervisor config: trailing data: %w", err)
	}
	if allowPreviousRetainedSchema && config.Version == retainedEACSCompatibleDaemonConfigVersion {
		if config.VMappleDisks != nil && config.VMappleDisks.QualificationProvisioning {
			return DaemonConfig{}, errors.New("supervisor config: previous retained schema cannot declare qualification provisioning")
		}
		config.Version = daemonConfigVersion
	}
	// Older private run configs predate the dynamically measured source-page
	// cache reservation. The daemon recomputes this value from the pinned map
	// before storage admission, so an absent field is safely normalized here.
	if !config.Storage.Budget.SourcePageCacheGrowthBytes.Known {
		config.Storage.Budget.SourcePageCacheGrowthBytes = storage.Bound{Known: true}
	}
	if err := validateDaemonConfig(config); err != nil {
		return DaemonConfig{}, err
	}
	if filepath.Clean(filepath.Dir(path)) != filepath.Clean(filepath.Dir(config.QEMU.QMPPath)) {
		return DaemonConfig{}, errors.New("supervisor config: file must be in the private run directory")
	}
	return config, nil
}

func validateDaemonConfig(config DaemonConfig) error {
	if config.Version != daemonConfigVersion {
		return fmt.Errorf("supervisor config: version must be %d", daemonConfigVersion)
	}
	if !validRunID(config.RunID) {
		return errors.New("supervisor config: invalid run ID")
	}
	if err := runtimeconfig.ValidateResources(config.Resources); err != nil {
		return fmt.Errorf("supervisor config: resources: %w", err)
	}
	maxIdleTimeout := maxDaemonIdleTimeoutSeconds
	if config.Network.Mode == NetworkModeProvisioning {
		maxIdleTimeout = maxDaemonProvisioningIdleTimeoutSeconds
	}
	if config.IdleTimeoutSeconds < 1 || config.IdleTimeoutSeconds > maxIdleTimeout {
		return fmt.Errorf("supervisor config: idle timeout must be between 1 and %d seconds for %s", maxIdleTimeout, config.Network.Mode)
	}
	if !filepath.IsAbs(config.ControlSocketPath) || !filepath.IsAbs(config.QEMU.QMPPath) {
		return errors.New("supervisor config: control and QMP socket paths must be absolute")
	}
	if !filepath.IsAbs(config.Storage.Directory) {
		return errors.New("supervisor config: storage directory must be absolute")
	}
	if err := requirePrivateDirectory(config.Storage.Directory); err != nil {
		return fmt.Errorf("supervisor config: storage directory: %w", err)
	}
	if err := storage.Validate(config.Storage.Budget); err != nil {
		return fmt.Errorf("supervisor config: storage budget: %w", err)
	}
	runDir := filepath.Clean(filepath.Dir(config.QEMU.QMPPath))
	if filepath.Clean(filepath.Dir(config.ControlSocketPath)) != runDir {
		return errors.New("supervisor config: control and QMP sockets must share the private run directory")
	}
	if config.QEMU.Program == "" || !filepath.IsAbs(config.QEMU.Program) {
		return errors.New("supervisor config: QEMU program path must be absolute")
	}
	if err := validateQEMUProcessContainment(config.QEMU.ProcessContainment); err != nil {
		return err
	}
	if err := validateNetworkConfig(config.Network); err != nil {
		return err
	}
	if config.JobSecretStore != nil {
		store := config.JobSecretStore
		if !filepath.IsAbs(store.Root) || !filepath.IsAbs(store.IndexPath) || filepath.Clean(store.Root) != store.Root || filepath.Clean(store.IndexPath) != store.IndexPath {
			return errors.New("supervisor config: job secret root and index paths must be absolute and clean")
		}
		relative, err := filepath.Rel(store.Root, store.IndexPath)
		if err != nil || relative == "." || relative == ".." || filepath.IsAbs(relative) || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return errors.New("supervisor config: job secret index must be beneath its private root")
		}
	}
	if err := validateManagedResourceArgs(config.QEMU.Args); err != nil {
		return err
	}
	if err := validateNoQEMUUserNetwork(config.QEMU.Args); err != nil {
		return err
	}
	qualificationOfflineNativeReadiness := false
	if config.VMappleDisks != nil {
		if path := config.VMappleDisks.QualificationRestoreConfigPath; path != "" {
			if !config.VMappleDisks.Qualification || !filepath.IsAbs(path) || filepath.Clean(path) != path {
				return errors.New("supervisor config: qualification restore config requires a qualification run and an absolute clean path")
			}
			info, err := os.Lstat(path)
			if err != nil {
				return fmt.Errorf("supervisor config: inspect qualification restore config: %w", err)
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() == 0 {
				return errors.New("supervisor config: qualification restore config must be a nonempty regular file")
			}
		}
		if len(config.VMappleDisks.QualificationDataDiskPaths) > 0 {
			if !config.VMappleDisks.Qualification {
				return errors.New("supervisor config: qualification data-disk paths require candidate qualification")
			}
			seen := make(map[string]struct{}, len(config.VMappleDisks.QualificationDataDiskPaths))
			for _, path := range config.VMappleDisks.QualificationDataDiskPaths {
				if !filepath.IsAbs(path) || filepath.Clean(path) != path {
					return errors.New("supervisor config: qualification data-disk paths must be absolute and clean")
				}
				if _, exists := seen[path]; exists {
					return errors.New("supervisor config: qualification data-disk paths must be unique")
				}
				seen[path] = struct{}{}
			}
		}
		if config.VMappleDisks.EACSResumeRunDir != "" {
			resumeDir := config.VMappleDisks.EACSResumeRunDir
			if !config.VMappleDisks.Qualification || !config.VMappleDisks.RetainForEACS || config.VMappleDisks.RetainForPromotion ||
				config.VMappleDisks.EACSAuxSeedRunDir != "" || !filepath.IsAbs(resumeDir) || filepath.Clean(resumeDir) != resumeDir || filepath.Dir(resumeDir) != filepath.Dir(runDir) {
				return errors.New("supervisor config: EACS resume requires a sibling retained qualification run and continued EACS retention")
			}
		}
		if config.VMappleDisks.AllowCrossBackendEACSResume &&
			(!config.VMappleDisks.Qualification || !config.VMappleDisks.RetainForEACS || config.VMappleDisks.EACSResumeRunDir == "" || config.VMappleDisks.EACSForkRunDir != "") {
			return errors.New("supervisor config: cross-backend EACS resume requires a retained qualification resume")
		}
		if config.VMappleDisks.EACSForkRunDir != "" {
			forkDir := config.VMappleDisks.EACSForkRunDir
			if !config.VMappleDisks.Qualification || config.VMappleDisks.RetainForEACS || config.VMappleDisks.RetainForPromotion ||
				config.VMappleDisks.EACSResumeRunDir != "" ||
				!filepath.IsAbs(forkDir) || filepath.Clean(forkDir) != forkDir || filepath.Dir(forkDir) != filepath.Dir(runDir) || forkDir == runDir {
				return errors.New("supervisor config: EACS fork requires a sibling retained qualification source and a disposable child run")
			}
		}
		if config.VMappleDisks.AllowCrossBackendEACSFork &&
			(!config.VMappleDisks.Qualification || config.VMappleDisks.EACSForkRunDir == "" || config.VMappleDisks.RetainForEACS || config.VMappleDisks.EACSResumeRunDir != "") {
			return errors.New("supervisor config: cross-backend EACS reuse requires a disposable qualification fork")
		}
		if config.VMappleDisks.RangeBackedBaseManifestPath != "" &&
			(!filepath.IsAbs(config.VMappleDisks.RangeBackedBaseManifestPath) ||
				filepath.Clean(config.VMappleDisks.RangeBackedBaseManifestPath) != config.VMappleDisks.RangeBackedBaseManifestPath ||
				(!config.VMappleDisks.RangeBackedBaseStrict && config.VMappleDisks.EACSForkRunDir == "")) {
			return errors.New("supervisor config: strict source maps require an absolute path; read-through maps require an EACS fork")
		}
		if config.VMappleDisks.RangeBackedBaseStrict && config.VMappleDisks.RangeBackedBaseManifestPath == "" {
			return errors.New("supervisor config: strict range-backed mode requires a source map")
		}
		if config.VMappleDisks.RangeBackedSourcePageCacheBytes > rangebacked.MaxPersistentSourcePageCacheBytes ||
			config.VMappleDisks.RangeBackedDeflateCacheBudgetBytes > rangebacked.MaxDeflateCacheBudgetBytes ||
			(config.VMappleDisks.RangeBackedBaseManifestPath == "" &&
				(config.VMappleDisks.RangeBackedSourcePageCacheBytes != 0 || config.VMappleDisks.RangeBackedDeflateCacheBudgetBytes != 0)) {
			return errors.New("supervisor config: source page-cache limit requires a range map and must not exceed the supported maximum")
		}
		if config.VMappleDisks.EACSAuxSeedRunDir != "" {
			seedDir := config.VMappleDisks.EACSAuxSeedRunDir
			if !config.VMappleDisks.Qualification || (!config.VMappleDisks.RetainForEACS && config.VMappleDisks.EACSForkRunDir == "") ||
				config.VMappleDisks.RetainForPromotion || config.VMappleDisks.EACSResumeRunDir != "" ||
				!filepath.IsAbs(seedDir) || filepath.Clean(seedDir) != seedDir || filepath.Dir(seedDir) != filepath.Dir(runDir) || seedDir == runDir {
				return errors.New("supervisor config: EACS AUX seeding requires a sibling retained qualification run and either continued retention or a disposable EACS fork")
			}
		}
		qualificationOfflineNativeReadiness = config.VMappleDisks.Qualification && !config.VMappleDisks.QualificationProvisioning &&
			config.Network.Mode == NetworkModeOfflineValidation && config.GuestReadiness != nil && config.ValidationReadiness != nil
		retainedCandidateManagedReadiness := (config.VMappleDisks.QualificationProvisioning && config.Network.Mode == NetworkModeProvisioning ||
			qualificationOfflineNativeReadiness) &&
			config.GuestReadiness != nil && config.ValidationReadiness != nil
		managedReadinessConfigured := config.GuestReadiness != nil || config.ValidationReadiness != nil
		if config.VMappleDisks.RetainForEACS && (!config.VMappleDisks.Qualification || config.VMappleDisks.RetainForPromotion ||
			(managedReadinessConfigured && !retainedCandidateManagedReadiness) || config.PromotionBootstrap != nil || config.JobSecretStore != nil) {
			return errors.New("supervisor config: EACS retention requires an uncredentialed qualification or managed non-promotable candidate readiness")
		}
		if config.VMappleDisks.QualificationProvisioning && !config.VMappleDisks.Qualification {
			return errors.New("supervisor config: qualification provisioning requires an unverified candidate run")
		}
		if config.VMappleDisks.QualificationGuestReadiness && (!config.VMappleDisks.Qualification || config.VMappleDisks.QualificationProvisioning ||
			config.Network.Mode != NetworkModeOfflineValidation) {
			return errors.New("supervisor config: qualification guest readiness requires a non-provisioning SSH-only candidate run")
		}
		if config.VMappleDisks.Qualification {
			if config.VMappleDisks.QualificationProvisioning {
				if config.GuestReadiness == nil || config.ValidationReadiness == nil || config.Network.Mode != NetworkModeProvisioning ||
					config.VMappleDisks.RetainForPromotion || config.PromotionBootstrap != nil || config.JobSecretStore != nil ||
					!config.Storage.Budget.RunWritableGrowthBytes.Known || config.Storage.Budget.RunWritableGrowthBytes.Bytes == 0 {
					return errors.New("supervisor config: qualification provisioning requires restricted networking, private SSH readiness, native validation, and a bounded non-promotable disk")
				}
			} else if qualificationOfflineNativeReadiness {
				if config.VMappleDisks.RetainForPromotion || config.PromotionBootstrap != nil || config.JobSecretStore != nil ||
					!config.Storage.Budget.RunWritableGrowthBytes.Known || config.Storage.Budget.RunWritableGrowthBytes.Bytes == 0 {
					return errors.New("supervisor config: offline qualification readiness requires private SSH, native validation, no promotion or job secrets, and a bounded disk")
				}
			} else if config.GuestReadiness != nil || config.ValidationReadiness != nil ||
				(config.Network.Mode != NetworkModeDisabled && config.Network.Mode != NetworkModeProvisioning) ||
				config.VMappleDisks.RetainForPromotion || config.PromotionBootstrap != nil || config.JobSecretStore != nil ||
				config.Storage.Budget.RunWritableGrowthBytes.Bytes == 0 {
				return errors.New("supervisor config: candidate qualification requires disabled or restricted provisioning networking, no guest credentials, and a bounded writable disk")
			}
		} else if config.GuestReadiness == nil {
			return errors.New("supervisor config: managed VMapple guests require supervisor-owned OS_READY probing")
		}
		if !filepath.IsAbs(config.VMappleDisks.ImageStoreDir) || !filepath.IsAbs(config.VMappleDisks.QEMUImg) {
			return errors.New("supervisor config: vmapple image store and qemu-img paths must be absolute")
		}
		if strings.TrimSpace(config.VMappleDisks.ImageID) == "" || strings.TrimSpace(config.VMappleDisks.BackendID) == "" {
			return errors.New("supervisor config: vmapple image and backend IDs must be non-empty")
		}
		if config.VMappleDisks.RetainForPromotion &&
			(config.ValidationReadiness == nil || config.ValidationReadiness.Profile != "native-smoke" || config.ValidationReadiness.Version != 1) {
			return errors.New("supervisor config: retaining VMapple disks requires native-smoke readiness version 1")
		}
		if config.VMappleDisks.RetainForPromotion {
			if config.PromotionBootstrap == nil || config.JobSecretStore == nil {
				return errors.New("supervisor config: retained candidates require an external replacement bootstrap identity")
			}
			promotion := config.PromotionBootstrap
			if !strings.HasPrefix(promotion.CredentialRef, "secret://") || len(promotion.CredentialRef) > 512 ||
				!strings.HasPrefix(promotion.PreviousCredentialRef, "secret://") || len(promotion.PreviousCredentialRef) > 512 ||
				promotion.CredentialRef == promotion.PreviousCredentialRef ||
				!validSHA256Hex(promotion.PreviousBootstrapIdentitySHA256) || !strings.HasPrefix(promotion.HostKeyEnrollment, "hostkey://") ||
				promotion.HostKeyEnrollment == "hostkey://" || !filepath.IsAbs(promotion.IdentityFile) || filepath.Clean(promotion.IdentityFile) != promotion.IdentityFile {
				return errors.New("supervisor config: replacement bootstrap identity reference or lineage is invalid")
			}
			if !pathIsWithin(config.JobSecretStore.Root, promotion.IdentityFile) ||
				pathIsWithin(config.VMappleDisks.ImageStoreDir, promotion.IdentityFile) || pathIsWithin(runDir, promotion.IdentityFile) {
				return errors.New("supervisor config: replacement bootstrap private key must remain in the external secret store")
			}
			if config.GuestReadiness == nil || promotion.HostKeyEnrollment == "" ||
				guestprobe.HostKeyAlias(promotion.HostKeyEnrollment) != config.GuestReadiness.HostKeyAlias {
				return errors.New("supervisor config: replacement bootstrap identity must use the enrolled guest host key")
			}
			promotionCredentials := guestprobe.Credentials{
				Username: config.GuestReadiness.Username, IdentityFile: promotion.IdentityFile,
				KnownHostsFile: config.GuestReadiness.KnownHostsFile, HostKeyAlias: config.GuestReadiness.HostKeyAlias,
			}
			if err := guestprobe.ValidateInputs(config.GuestReadiness.SSHProgram, promotionCredentials); err != nil {
				return fmt.Errorf("supervisor config: replacement bootstrap inputs: %w", err)
			}
		} else if config.PromotionBootstrap != nil {
			return errors.New("supervisor config: replacement bootstrap identity requires retained promotion disks")
		}
		if filepath.Clean(config.Storage.Directory) != runDir {
			return errors.New("supervisor config: vmapple storage preflight directory must be the private QEMU run directory")
		}
		if err := validateVMappleDiskArgs(config.QEMU.Args); err != nil {
			return err
		}
	}
	if config.GuestReadiness != nil {
		if config.VMappleDisks == nil || !networkAllowsGuestSSH(config.Network.Mode) {
			return errors.New("supervisor config: guest readiness requires a managed image and supervisor-managed loopback SSH")
		}
		if config.GuestReadiness.SSHProgram != guestprobe.DefaultSSHProgram {
			return errors.New("supervisor config: guest readiness must use the system OpenSSH client")
		}
		guestReadinessTimeoutLimit := 15 * 60
		if config.VMappleDisks.Qualification && config.VMappleDisks.QualificationProvisioning && config.Network.Mode == NetworkModeProvisioning ||
			qualificationOfflineNativeReadiness {
			guestReadinessTimeoutLimit = 3 * 60 * 60
		}
		if config.GuestReadiness.TimeoutSeconds < 1 || config.GuestReadiness.TimeoutSeconds > guestReadinessTimeoutLimit {
			return fmt.Errorf("supervisor config: guest readiness timeout must be between 1 and %d seconds", guestReadinessTimeoutLimit)
		}
		credentials := guestprobe.Credentials{
			Username: config.GuestReadiness.Username, IdentityFile: config.GuestReadiness.IdentityFile,
			KnownHostsFile: config.GuestReadiness.KnownHostsFile, HostKeyAlias: config.GuestReadiness.HostKeyAlias,
		}
		validateInputs := guestprobe.ValidateInputs
		if config.GuestReadiness.FirstBootHostKeyEnrollment {
			root := config.GuestReadiness.FirstBootHostKeyEnrollmentRoot
			if config.VMappleDisks == nil || !config.VMappleDisks.Qualification ||
				(!config.VMappleDisks.QualificationProvisioning && !config.VMappleDisks.QualificationGuestReadiness) ||
				!filepath.IsAbs(root) || filepath.Clean(root) != root || !pathIsWithin(root, credentials.KnownHostsFile) ||
				config.QEMU.SerialPath == "" || !filepath.IsAbs(config.QEMU.SerialPath) {
				return errors.New("supervisor config: first-boot host-key enrollment requires a qualification guest, private host-key path, and serial capture")
			}
			if err := requirePrivateDirectory(root); err != nil {
				return fmt.Errorf("supervisor config: first-boot host-key root: %w", err)
			}
			validateInputs = guestprobe.ValidateIdentityInputs
		} else if config.GuestReadiness.FirstBootHostKeyEnrollmentRoot != "" {
			return errors.New("supervisor config: first-boot host-key root requires enrollment mode")
		}
		if err := validateInputs(config.GuestReadiness.SSHProgram, credentials); err != nil {
			return fmt.Errorf("supervisor config: guest readiness inputs: %w", err)
		}
	}
	if config.ValidationReadiness != nil {
		qualificationProvisioning := config.VMappleDisks != nil && config.VMappleDisks.Qualification &&
			config.VMappleDisks.QualificationProvisioning && config.Network.Mode == NetworkModeProvisioning
		if config.GuestReadiness == nil || config.VMappleDisks == nil ||
			(config.Network.Mode != NetworkModeOfflineValidation && !qualificationProvisioning) {
			return errors.New("supervisor config: native readiness requires a managed guest with restricted loopback SSH")
		}
		if config.ValidationReadiness.Profile != readiness.NativeSmokeV1ID || config.ValidationReadiness.Version != readiness.NativeSmokeV1Version {
			return errors.New("supervisor config: unsupported native readiness profile")
		}
		validationReadinessTimeoutLimit := 600
		if qualificationProvisioning || qualificationOfflineNativeReadiness {
			validationReadinessTimeoutLimit = 60 * 60
		}
		if config.ValidationReadiness.TimeoutSeconds < 1 || config.ValidationReadiness.TimeoutSeconds > validationReadinessTimeoutLimit {
			return fmt.Errorf("supervisor config: native readiness timeout must be between 1 and %d seconds", validationReadinessTimeoutLimit)
		}
	}
	for name, timeout := range map[string]time.Duration{
		"connect": config.QEMU.ConnectTimeout, "command": config.QEMU.CommandTimeout,
		"graceful stop": config.QEMU.GracefulStopTimeout, "QMP quit": config.QEMU.QMPQuitTimeout,
		"TERM": config.QEMU.TERMTimeout, "KILL": config.QEMU.KILLTimeout,
	} {
		if timeout > maxDaemonPhaseTimeout {
			return fmt.Errorf("supervisor config: %s timeout exceeds %s", name, maxDaemonPhaseTimeout)
		}
	}
	for _, entry := range []struct{ name, path string }{
		{name: "stdout", path: config.QEMU.Stdout},
		{name: "stderr", path: config.QEMU.Stderr},
		{name: "QMP log", path: config.QEMU.QMPLogPath},
		{name: "serial log", path: config.QEMU.SerialPath},
	} {
		name, path := entry.name, entry.path
		if path == "" && name == "serial log" {
			continue
		}
		if !filepath.IsAbs(path) || filepath.Clean(filepath.Dir(path)) != runDir {
			return fmt.Errorf("supervisor config: %s must be directly in the private run directory", name)
		}
	}
	if config.QEMU.Dir != "" {
		if !filepath.IsAbs(config.QEMU.Dir) {
			return errors.New("supervisor config: QEMU working directory must be absolute")
		}
		relative, err := filepath.Rel(runDir, filepath.Clean(config.QEMU.Dir))
		if err != nil || relative == ".." || filepath.IsAbs(relative) || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return errors.New("supervisor config: QEMU working directory must stay inside the private run directory")
		}
	}
	paths := []string{config.ControlSocketPath, config.QEMU.QMPPath, config.QEMU.Stdout, config.QEMU.Stderr, config.QEMU.QMPLogPath}
	if config.QEMU.SerialPath != "" {
		paths = append(paths, config.QEMU.SerialPath, serialSocketPath(config.QEMU.QMPPath))
	}
	seen := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		clean := filepath.Clean(path)
		if _, ok := seen[clean]; ok {
			return fmt.Errorf("supervisor config: paths must be distinct: %s", path)
		}
		seen[clean] = struct{}{}
	}
	return nil
}

func pathIsWithin(directory, filename string) bool {
	if !filepath.IsAbs(directory) || !filepath.IsAbs(filename) {
		return false
	}
	relative, err := filepath.Rel(filepath.Clean(directory), filepath.Clean(filename))
	return err == nil && relative != ".." && !filepath.IsAbs(relative) && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

// ValidateDaemonConfig exposes the strict daemon-config checks to the runtime
// resolver before it writes a private config file.
func ValidateDaemonConfig(config DaemonConfig) error {
	return validateDaemonConfig(config)
}

func validateManagedResourceArgs(args []string) error {
	for _, arg := range args {
		if arg == "-m" || arg == "-smp" || strings.HasPrefix(arg, "-m=") || strings.HasPrefix(arg, "-smp=") {
			return fmt.Errorf("supervisor config: %s is managed by the explicit resources field", arg)
		}
	}
	return nil
}

func qemuResourceArgs(resources runtimeconfig.Resources) []string {
	return []string{
		"-smp", strconv.Itoa(resources.VCPUs),
		"-m", strconv.Itoa(resources.GuestMemoryMiB) + "M",
	}
}
