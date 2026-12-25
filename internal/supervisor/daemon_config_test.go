package supervisor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/runtimeconfig"
	"github.com/zxcv859500/macemu/internal/storage"
)

func emptyStorageBudget() storage.Inputs {
	knownZero := storage.Bound{Known: true}
	return storage.Inputs{
		BaseImageDataBytes:          knownZero,
		DownloadExtractionPeakBytes: knownZero,
		BuildToolchainBytes:         knownZero,
		RunRootAuxCopyBytes:         knownZero,
		RunWritableGrowthBytes:      knownZero,
		SourcePageCacheGrowthBytes:  knownZero,
		JobSourceArchiveBytes:       knownZero,
		JobSourceExtractedBytes:     knownZero,
		JobArtifactBytes:            knownZero,
		RetainedFreeSpaceBytes:      knownZero,
	}
}

func testDaemonConfig(t *testing.T) (DaemonConfig, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	config := DaemonConfig{
		Version:            daemonConfigVersion,
		RunID:              "run-daemon-config-001",
		Resources:          runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 512},
		IdleTimeoutSeconds: maxDaemonIdleTimeoutSeconds,
		ControlSocketPath:  filepath.Join(dir, "control.sock"),
		Network:            NetworkConfig{Mode: NetworkModeDisabled},
		Storage: StoragePreflightConfig{
			Directory: dir,
			Budget:    emptyStorageBudget(),
		},
		QEMU: Config{
			Program:        "/usr/bin/qemu-system-aarch64",
			Args:           []string{"-S"},
			QMPPath:        filepath.Join(dir, "qmp.sock"),
			Stdout:         filepath.Join(dir, "stdout.log"),
			Stderr:         filepath.Join(dir, "stderr.log"),
			QMPLogPath:     filepath.Join(dir, "qmp.jsonl"),
			ConnectTimeout: time.Second,
		},
	}
	return config, filepath.Join(dir, "daemon.json")
}

func TestDaemonConfigWriteReadRoundTrip(t *testing.T) {
	config, path := testDaemonConfig(t)
	if err := WriteDaemonConfig(path, config); err != nil {
		t.Fatalf("WriteDaemonConfig: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("config file info=%v error=%v, want mode 600", info, err)
	}
	got, err := ReadDaemonConfig(path)
	if err != nil {
		t.Fatalf("ReadDaemonConfig: %v", err)
	}
	if got.Version != config.Version || got.RunID != config.RunID || got.Resources != config.Resources || got.IdleTimeoutSeconds != config.IdleTimeoutSeconds || got.ControlSocketPath != config.ControlSocketPath || got.QEMU.Program != config.QEMU.Program || got.QEMU.QMPPath != config.QEMU.QMPPath || !reflect.DeepEqual(got.Network, config.Network) || len(got.QEMU.Args) != 1 || got.QEMU.Args[0] != "-S" {
		t.Fatalf("read config=%+v, want %+v", got, config)
	}
	if err := WriteDaemonConfig(path, config); err == nil || !strings.Contains(err.Error(), "file exists") {
		t.Fatalf("second WriteDaemonConfig error=%v, want exclusive-create error", err)
	}
}

func TestDaemonConfigNormalizesMissingSourcePageCacheBudget(t *testing.T) {
	config, path := testDaemonConfig(t)
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	storageConfig := document["storage"].(map[string]any)
	delete(storageConfig["budget"].(map[string]any), "source_page_cache_growth_bytes")
	data, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadDaemonConfig(path)
	if err != nil {
		t.Fatalf("read prior daemon config without cache budget: %v", err)
	}
	if !got.Storage.Budget.SourcePageCacheGrowthBytes.Known || got.Storage.Budget.SourcePageCacheGrowthBytes.Bytes != 0 {
		t.Fatalf("normalized cache storage bound=%+v, want known zero before map-specific measurement", got.Storage.Budget.SourcePageCacheGrowthBytes)
	}
}

func TestReadRetainedEACSConfigMigratesOnlyPreviousSchema(t *testing.T) {
	config := testDaemonConfigForGuestReadiness(t)
	config.GuestReadiness = nil
	config.Network = NetworkConfig{Mode: NetworkModeDisabled}
	config.VMappleDisks.Qualification = true
	config.VMappleDisks.RetainForEACS = true
	config.Storage.Budget.RunWritableGrowthBytes = storage.Bound{Known: true, Bytes: 1 << 20}
	config.Version = retainedEACSCompatibleDaemonConfigVersion
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(config.QEMU.QMPPath), "daemon.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDaemonConfig(path); err == nil || !strings.Contains(err.Error(), "version must be") {
		t.Fatalf("ReadDaemonConfig accepted previous schema: %v", err)
	}
	got, err := ReadRetainedEACSConfig(path)
	if err != nil || got.Version != daemonConfigVersion || got.RunID != config.RunID {
		t.Fatalf("ReadRetainedEACSConfig=%+v error=%v; want normalized schema %d", got, err, daemonConfigVersion)
	}
	config.VMappleDisks.QualificationProvisioning = true
	data, err = json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRetainedEACSConfig(path); err == nil || !strings.Contains(err.Error(), "cannot declare qualification provisioning") {
		t.Fatalf("ReadRetainedEACSConfig accepted unsupported field in previous schema: %v", err)
	}
}

func TestDaemonConfigReadsQualificationDataDiskPaths(t *testing.T) {
	config := testDaemonConfigForGuestReadiness(t)
	config.GuestReadiness = nil
	config.Network = NetworkConfig{Mode: NetworkModeDisabled}
	config.VMappleDisks.Qualification = true
	config.VMappleDisks.QualificationDataDiskPaths = []string{"/dev/shm/macemu-tools.raw"}
	config.Storage.Budget.RunWritableGrowthBytes = storage.Bound{Known: true, Bytes: 1 << 20}
	path := filepath.Join(filepath.Dir(config.QEMU.QMPPath), "daemon.json")
	if err := WriteDaemonConfig(path, config); err != nil {
		t.Fatalf("WriteDaemonConfig: %v", err)
	}
	got, err := ReadDaemonConfig(path)
	if err != nil {
		t.Fatalf("ReadDaemonConfig: %v", err)
	}
	if got.VMappleDisks == nil || !reflect.DeepEqual(got.VMappleDisks.QualificationDataDiskPaths, config.VMappleDisks.QualificationDataDiskPaths) {
		t.Fatalf("qualification data-disk paths=%v, want %v", got.VMappleDisks, config.VMappleDisks.QualificationDataDiskPaths)
	}
}

func TestDaemonConfigAllowsProvisioningForManagedGuestButNotValidation(t *testing.T) {
	config := testDaemonConfigForGuestReadiness(t)
	config.Network = NetworkConfig{
		Mode: NetworkModeProvisioning, SSHHostPort: 10022,
		ProvisioningHosts: []string{"packages.example"},
	}
	config.GuestReadiness.SSHProgram = guestprobe.DefaultSSHProgram
	if err := ValidateDaemonConfig(config); err != nil {
		t.Fatalf("ValidateDaemonConfig provisioning guest: %v", err)
	}
	config.ValidationReadiness = &ValidationReadinessConfig{Profile: "native-smoke", Version: 1, TimeoutSeconds: 60}
	if err := ValidateDaemonConfig(config); err == nil || !strings.Contains(err.Error(), "native readiness requires") {
		t.Fatalf("ValidateDaemonConfig accepted native validation with provisioning networking: %v", err)
	}
}

func TestDaemonConfigAllowsRestrictedNetworkingForCandidateQualification(t *testing.T) {
	config := testDaemonConfigForGuestReadiness(t)
	config.GuestReadiness = nil
	config.ValidationReadiness = nil
	config.Network = NetworkConfig{
		Mode: NetworkModeProvisioning, SSHHostPort: 10022,
		ProvisioningHosts: []string{"swscan.apple.com", "osrecovery.apple.com"},
	}
	if config.VMappleDisks == nil {
		t.Fatal("candidate qualification fixture has no VMapple disks")
	}
	config.VMappleDisks.Qualification = true
	config.Storage.Budget.RunWritableGrowthBytes = storage.Bound{Known: true, Bytes: 1 << 20}
	if err := ValidateDaemonConfig(config); err != nil {
		t.Fatalf("ValidateDaemonConfig restricted qualification: %v", err)
	}
	config.Network.Mode = NetworkModeOfflineValidation
	config.Network.ProvisioningHosts = nil
	if err := ValidateDaemonConfig(config); err == nil || !strings.Contains(err.Error(), "candidate qualification requires disabled or restricted provisioning networking") {
		t.Fatalf("ValidateDaemonConfig accepted unsupported qualification network: %v", err)
	}
}

func TestDaemonConfigValidatesPersistentSourcePageCacheLimit(t *testing.T) {
	config := testDaemonConfigForGuestReadiness(t)
	config.GuestReadiness.SSHProgram = guestprobe.DefaultSSHProgram
	config.VMappleDisks.RangeBackedBaseManifestPath = filepath.Join(t.TempDir(), "root.map.json")
	config.VMappleDisks.RangeBackedBaseStrict = true
	config.VMappleDisks.RangeBackedSourcePageCacheBytes = 2 << 30
	if err := ValidateDaemonConfig(config); err != nil {
		t.Fatalf("valid 2 GiB range-map source cache: %v", err)
	}
	config.VMappleDisks.RangeBackedSourcePageCacheBytes = rangebacked.MaxPersistentSourcePageCacheBytes + 1
	if err := ValidateDaemonConfig(config); err == nil || !strings.Contains(err.Error(), "source page-cache limit") {
		t.Fatalf("oversized source cache limit error=%v", err)
	}
	config.VMappleDisks.RangeBackedSourcePageCacheBytes = 1 << 30
	config.VMappleDisks.RangeBackedBaseManifestPath = ""
	config.VMappleDisks.RangeBackedBaseStrict = false
	if err := ValidateDaemonConfig(config); err == nil || !strings.Contains(err.Error(), "source page-cache limit") {
		t.Fatalf("source cache limit without range map error=%v", err)
	}
}

func TestDaemonConfigAllowsLongNativeQualificationProvisioningWindow(t *testing.T) {
	config := testDaemonConfigForGuestReadiness(t)
	config.Network = NetworkConfig{
		Mode: NetworkModeProvisioning, SSHHostPort: 10022,
		ProvisioningHosts: []string{"packages.example"},
	}
	config.VMappleDisks.Qualification = true
	config.VMappleDisks.QualificationProvisioning = true
	config.Storage.Budget.RunWritableGrowthBytes = storage.Bound{Known: true, Bytes: 1 << 20}
	config.GuestReadiness.SSHProgram = guestprobe.DefaultSSHProgram
	config.GuestReadiness.TimeoutSeconds = 8_760
	config.ValidationReadiness = &ValidationReadinessConfig{
		Profile: "native-smoke", Version: 1, TimeoutSeconds: 60 * 60,
	}
	if err := ValidateDaemonConfig(config); err != nil {
		t.Fatalf("ValidateDaemonConfig bounded Cloud native-provisioning deadlines: %v", err)
	}
	if got := nativeSmokeAttemptTimeoutForConfig(config); got != time.Hour {
		t.Fatalf("native smoke qualification attempt timeout=%s, want one hour", got)
	}

	config.VMappleDisks.QualificationProvisioning = false
	if err := ValidateDaemonConfig(config); err == nil {
		t.Fatal("ValidateDaemonConfig accepted an extended native-provisioning timeout outside qualification provisioning")
	}
}

func TestDaemonConfigAllowsEACSRetentionForUncredentialedOrManagedCandidateQualification(t *testing.T) {
	config := testDaemonConfigForGuestReadiness(t)
	config.GuestReadiness = nil
	config.ValidationReadiness = nil
	config.Network = NetworkConfig{Mode: NetworkModeDisabled}
	config.VMappleDisks.Qualification = true
	config.VMappleDisks.RetainForEACS = true
	config.Storage.Budget.RunWritableGrowthBytes = storage.Bound{Known: true, Bytes: 1 << 20}
	if err := ValidateDaemonConfig(config); err != nil {
		t.Fatalf("ValidateDaemonConfig EACS retention: %v", err)
	}
	config.VMappleDisks.EACSResumeRunDir = filepath.Join(filepath.Dir(filepath.Dir(config.QEMU.QMPPath)), "run-eacs-source-001")
	if err := ValidateDaemonConfig(config); err != nil {
		t.Fatalf("ValidateDaemonConfig EACS resume: %v", err)
	}
	config.VMappleDisks.RetainForEACS = false
	if err := ValidateDaemonConfig(config); err == nil || !strings.Contains(err.Error(), "EACS resume requires") {
		t.Fatalf("ValidateDaemonConfig accepted EACS resume without retention: %v", err)
	}
	config.VMappleDisks.RetainForEACS = true
	config.VMappleDisks.EACSResumeRunDir = filepath.Join(filepath.Dir(config.QEMU.QMPPath), "nested-run")
	if err := ValidateDaemonConfig(config); err == nil || !strings.Contains(err.Error(), "EACS resume requires") {
		t.Fatalf("ValidateDaemonConfig accepted nested EACS resume directory: %v", err)
	}
	config.VMappleDisks.Qualification = false
	config.VMappleDisks.EACSResumeRunDir = ""
	if err := ValidateDaemonConfig(config); err == nil || !strings.Contains(err.Error(), "EACS retention requires") {
		t.Fatalf("ValidateDaemonConfig accepted EACS retention outside qualification: %v", err)
	}

	candidate := testDaemonConfigForGuestReadiness(t)
	candidate.VMappleDisks.Qualification = true
	candidate.VMappleDisks.QualificationProvisioning = true
	candidate.VMappleDisks.RetainForEACS = true
	candidate.VMappleDisks.EACSResumeRunDir = filepath.Join(filepath.Dir(filepath.Dir(candidate.QEMU.QMPPath)), "run-eacs-source-002")
	candidate.Network = NetworkConfig{Mode: NetworkModeProvisioning, SSHHostPort: 10022, ProvisioningHosts: []string{"swcdn.apple.com"}}
	candidate.GuestReadiness.SSHProgram = guestprobe.DefaultSSHProgram
	candidate.ValidationReadiness = &ValidationReadinessConfig{Profile: "native-smoke", Version: 1, TimeoutSeconds: 60}
	candidate.Storage.Budget.RunWritableGrowthBytes = storage.Bound{Known: true, Bytes: 1 << 20}
	if err := ValidateDaemonConfig(candidate); err != nil {
		t.Fatalf("ValidateDaemonConfig retained candidate provisioning resume: %v", err)
	}
	candidate.VMappleDisks.EACSResumeRunDir = ""
	candidate.VMappleDisks.EACSAuxSeedRunDir = filepath.Join(filepath.Dir(filepath.Dir(candidate.QEMU.QMPPath)), "run-eacs-seed-002")
	if err := ValidateDaemonConfig(candidate); err != nil {
		t.Fatalf("ValidateDaemonConfig retained candidate provisioning with a fresh root and seeded AUX: %v", err)
	}
	candidate.VMappleDisks.EACSAuxSeedRunDir = ""
	if err := ValidateDaemonConfig(candidate); err != nil {
		t.Fatalf("ValidateDaemonConfig retained candidate provisioning with a fresh root and fresh image AUX: %v", err)
	}
	candidate.VMappleDisks.RetainForEACS = false
	runRoot := filepath.Dir(filepath.Dir(candidate.QEMU.QMPPath))
	candidate.VMappleDisks.EACSForkRunDir = filepath.Join(runRoot, "run-eacs-source-003")
	if err := ValidateDaemonConfig(candidate); err != nil {
		t.Fatalf("ValidateDaemonConfig disposable EACS fork: %v", err)
	}
	candidate.VMappleDisks.RetainForEACS = true
	candidate.VMappleDisks.AllowCrossBackendEACSFork = true
	if err := ValidateDaemonConfig(candidate); err == nil || !strings.Contains(err.Error(), "EACS fork requires") {
		t.Fatalf("ValidateDaemonConfig accepted retained disposable EACS child: %v", err)
	}
	candidate.VMappleDisks.RetainForEACS = false
	candidate.VMappleDisks.AllowCrossBackendEACSFork = false
	candidate.VMappleDisks.EACSForkRunDir = ""
	candidate.VMappleDisks.EACSResumeRunDir = filepath.Join(runRoot, "run-eacs-resume-cross-004")
	candidate.VMappleDisks.RetainForEACS = true
	candidate.VMappleDisks.AllowCrossBackendEACSResume = true
	if err := ValidateDaemonConfig(candidate); err != nil {
		t.Fatalf("ValidateDaemonConfig retained cross-backend EACS resume: %v", err)
	}
	candidate.VMappleDisks.EACSResumeRunDir = ""
	candidate.VMappleDisks.AllowCrossBackendEACSResume = false
	candidate.VMappleDisks.RetainForEACS = false
	candidate.VMappleDisks.EACSForkRunDir = filepath.Join(runRoot, "run-eacs-fork-004")
	candidate.VMappleDisks.EACSAuxSeedRunDir = filepath.Join(runRoot, "run-eacs-seed-004")
	if err := ValidateDaemonConfig(candidate); err != nil {
		t.Fatalf("ValidateDaemonConfig disposable EACS fork with independently seeded AUX: %v", err)
	}
	candidate.VMappleDisks.EACSForkRunDir = ""
	if err := ValidateDaemonConfig(candidate); err == nil || !strings.Contains(err.Error(), "AUX seeding requires") {
		t.Fatalf("ValidateDaemonConfig accepted disposable AUX seeding without a fork or retention: %v", err)
	}
	candidate.VMappleDisks.EACSForkRunDir = filepath.Join(filepath.Dir(candidate.QEMU.QMPPath), "nested-run")
	if err := ValidateDaemonConfig(candidate); err == nil || !strings.Contains(err.Error(), "EACS fork requires") {
		t.Fatalf("ValidateDaemonConfig accepted nested EACS fork directory: %v", err)
	}

	offlineCandidate := testDaemonConfigForGuestReadiness(t)
	offlineCandidate.VMappleDisks.Qualification = true
	offlineCandidate.VMappleDisks.QualificationGuestReadiness = true
	offlineCandidate.VMappleDisks.RetainForEACS = true
	offlineCandidate.VMappleDisks.EACSResumeRunDir = filepath.Join(filepath.Dir(filepath.Dir(offlineCandidate.QEMU.QMPPath)), "run-eacs-source-004")
	offlineCandidate.Network = NetworkConfig{Mode: NetworkModeOfflineValidation, SSHHostPort: 10022}
	offlineCandidate.GuestReadiness.SSHProgram = guestprobe.DefaultSSHProgram
	offlineCandidate.GuestReadiness.TimeoutSeconds = 8_760
	offlineCandidate.ValidationReadiness = &ValidationReadinessConfig{Profile: "native-smoke", Version: 1, TimeoutSeconds: 60 * 60}
	offlineCandidate.Storage.Budget.RunWritableGrowthBytes = storage.Bound{Known: true, Bytes: 4 << 30}
	if err := ValidateDaemonConfig(offlineCandidate); err != nil {
		t.Fatalf("ValidateDaemonConfig retained offline native qualification: %v", err)
	}
	offlineCandidate.VMappleDisks.QualificationGuestReadiness = false
	if err := ValidateDaemonConfig(offlineCandidate); err != nil {
		t.Fatalf("ValidateDaemonConfig retained pre-handoff offline qualification config: %v", err)
	}
}

func TestDaemonConfigAllowsExtendedIdleOnlyForProvisioning(t *testing.T) {
	config := testDaemonConfigForGuestReadiness(t)
	config.Network = NetworkConfig{Mode: NetworkModeProvisioning, SSHHostPort: 10022, ProvisioningHosts: []string{"packages.example"}}
	config.GuestReadiness.SSHProgram = guestprobe.DefaultSSHProgram
	config.IdleTimeoutSeconds = maxDaemonProvisioningIdleTimeoutSeconds
	if err := ValidateDaemonConfig(config); err != nil {
		t.Fatalf("ValidateDaemonConfig provisioning lifetime: %v", err)
	}
	config.Network = NetworkConfig{Mode: NetworkModeOfflineValidation, SSHHostPort: 10022}
	if err := ValidateDaemonConfig(config); err == nil || !strings.Contains(err.Error(), "idle timeout") {
		t.Fatalf("ValidateDaemonConfig accepted extended offline-validation idle timeout: %v", err)
	}
}

func testDaemonConfigForGuestReadiness(t *testing.T) DaemonConfig {
	t.Helper()
	config := guestReadinessFixture(t, "printf '%s\\n' '14.6.1' '23G93' 'arm64' '{ sec = 123, usec = 0 }'\n")
	runDir := filepath.Dir(config.QEMU.QMPPath)
	config.Version = daemonConfigVersion
	config.RunID = "run-provisioning-config-001"
	config.Resources = runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 512}
	config.IdleTimeoutSeconds = 300
	config.ControlSocketPath = filepath.Join(runDir, "control.sock")
	config.QEMU.Program = "/usr/bin/qemu-system-aarch64"
	config.QEMU.Args = []string{"-machine", "vmapple,graphics=off"}
	config.QEMU.Stdout = filepath.Join(runDir, "stdout.log")
	config.QEMU.Stderr = filepath.Join(runDir, "stderr.log")
	config.QEMU.QMPLogPath = filepath.Join(runDir, "qmp.jsonl")
	config.VMappleDisks.QEMUImg = "/usr/bin/qemu-img"
	config.Storage = StoragePreflightConfig{Directory: runDir, Budget: emptyStorageBudget()}
	return config
}

func TestDaemonConfigRoundTripsPrivateJobSecretStorePaths(t *testing.T) {
	config, path := testDaemonConfig(t)
	secretRoot := filepath.Join(t.TempDir(), "secrets")
	if err := os.Mkdir(secretRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	config.JobSecretStore = &JobSecretStoreConfig{Root: secretRoot, IndexPath: filepath.Join(secretRoot, "index.json")}
	if err := WriteDaemonConfig(path, config); err != nil {
		t.Fatal(err)
	}
	got, err := ReadDaemonConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.JobSecretStore == nil || *got.JobSecretStore != *config.JobSecretStore {
		t.Fatalf("job secret store=%+v, want %+v", got.JobSecretStore, config.JobSecretStore)
	}
	config.JobSecretStore.IndexPath = filepath.Join(filepath.Dir(secretRoot), "outside-index.json")
	if err := ValidateDaemonConfig(config); err == nil || !strings.Contains(err.Error(), "beneath") {
		t.Fatalf("ValidateDaemonConfig accepted an index outside the secret root: %v", err)
	}
}

func TestDaemonConfigRejectsInvalidPathsAndIdentity(t *testing.T) {
	config, path := testDaemonConfig(t)
	cases := map[string]func(*DaemonConfig){
		"unknown version":            func(c *DaemonConfig) { c.Version++ },
		"invalid run ID":             func(c *DaemonConfig) { c.RunID = "../outside" },
		"relative storage directory": func(c *DaemonConfig) { c.Storage.Directory = "run" },
		"shared storage directory": func(c *DaemonConfig) {
			shared := filepath.Join(t.TempDir(), "shared")
			if err := os.Mkdir(shared, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(shared, 0o755); err != nil {
				t.Fatal(err)
			}
			c.Storage.Directory = shared
		},
		"unknown storage bound": func(c *DaemonConfig) {
			c.Storage.Budget.JobArtifactBytes = storage.Bound{}
		},
		"relative program":            func(c *DaemonConfig) { c.QEMU.Program = "qemu-system-aarch64" },
		"unknown process containment": func(c *DaemonConfig) { c.QEMU.ProcessContainment = "unknown" },
		"missing network mode":        func(c *DaemonConfig) { c.Network = NetworkConfig{} },
		"invalid offline network port": func(c *DaemonConfig) {
			c.Network = NetworkConfig{Mode: NetworkModeOfflineValidation, SSHHostPort: 65536}
		},
		"caller network option":           func(c *DaemonConfig) { c.QEMU.Args = []string{"-nic", "none"} },
		"caller memory option":            func(c *DaemonConfig) { c.QEMU.Args = []string{"-m", "8G"} },
		"caller CPU count option":         func(c *DaemonConfig) { c.QEMU.Args = []string{"-smp", "4"} },
		"caller QEMU config file":         func(c *DaemonConfig) { c.QEMU.Args = []string{"-readconfig", "/tmp/qemu.conf"} },
		"invalid resources":               func(c *DaemonConfig) { c.Resources = runtimeconfig.Resources{VCPUs: 0, GuestMemoryMiB: 512} },
		"missing idle timeout":            func(c *DaemonConfig) { c.IdleTimeoutSeconds = 0 },
		"idle timeout exceeds V1 maximum": func(c *DaemonConfig) { c.IdleTimeoutSeconds = maxDaemonIdleTimeoutSeconds + 1 },
		"socket directory": func(c *DaemonConfig) {
			c.ControlSocketPath = filepath.Join(filepath.Dir(c.QEMU.QMPPath), "sub", "control.sock")
		},
		"external output": func(c *DaemonConfig) {
			c.QEMU.Stdout = filepath.Join(filepath.Dir(filepath.Dir(c.QEMU.QMPPath)), "stdout.log")
		},
		"duplicate output":  func(c *DaemonConfig) { c.QEMU.Stderr = c.QEMU.Stdout },
		"external work dir": func(c *DaemonConfig) { c.QEMU.Dir = filepath.Dir(filepath.Dir(c.QEMU.QMPPath)) },
		"unbounded timeout": func(c *DaemonConfig) { c.QEMU.KILLTimeout = maxDaemonPhaseTimeout + time.Second },
		"vmapple relative image store": func(c *DaemonConfig) {
			c.VMappleDisks = &VMappleDiskConfig{ImageStoreDir: "images", ImageID: "test", BackendID: "ambrosia-vmapple-tcg", QEMUImg: "/usr/bin/qemu-img"}
		},
		"vmapple missing machine": func(c *DaemonConfig) {
			c.VMappleDisks = &VMappleDiskConfig{ImageStoreDir: t.TempDir(), ImageID: "test", BackendID: "ambrosia-vmapple-tcg", QEMUImg: "/usr/bin/qemu-img"}
		},
		"vmapple storage path mismatch": func(c *DaemonConfig) {
			c.VMappleDisks = &VMappleDiskConfig{ImageStoreDir: t.TempDir(), ImageID: "test", BackendID: "ambrosia-vmapple-tcg", QEMUImg: "/usr/bin/qemu-img"}
			c.Storage.Directory = t.TempDir()
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			invalid := config
			mutate(&invalid)
			if err := WriteDaemonConfig(path, invalid); err == nil {
				t.Fatal("WriteDaemonConfig accepted invalid config")
			}
		})
	}
	invalidIdle := config
	invalidIdle.IdleTimeoutSeconds = 0
	if err := ValidateDaemonConfig(invalidIdle); err == nil || !strings.Contains(err.Error(), "idle timeout") {
		t.Fatalf("ValidateDaemonConfig accepted missing idle timeout: %v", err)
	}
	if err := WriteDaemonConfig("relative.json", config); err == nil {
		t.Fatal("WriteDaemonConfig accepted relative path")
	}
}

func TestQEMUResourceArgsAreBoundedAndManaged(t *testing.T) {
	args := qemuResourceArgs(runtimeconfig.Resources{VCPUs: 4, GuestMemoryMiB: 8192})
	want := []string{"-smp", "4", "-m", "8192M"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("qemuResourceArgs=%q, want %q", args, want)
	}
	for _, args := range [][]string{{"-m", "1G"}, {"-m=1G"}, {"-smp", "1"}, {"-smp=1"}} {
		if err := validateManagedResourceArgs(args); err == nil {
			t.Errorf("validateManagedResourceArgs(%q) accepted caller-controlled resource args", args)
		}
	}
}

func TestDaemonConfigVMappleDiskRoundTrip(t *testing.T) {
	config, path := testDaemonConfig(t)
	config.QEMU.Args = []string{"-machine", "vmapple,uuid=1,graphics=off", "-S"}
	config.Network = NetworkConfig{Mode: NetworkModeOfflineValidation, SSHHostPort: 10022}
	runDir := filepath.Dir(config.QEMU.QMPPath)
	identity := filepath.Join(runDir, "guest-readiness-id")
	knownHosts := filepath.Join(runDir, "guest-readiness-known-hosts")
	if err := os.WriteFile(identity, []byte("synthetic private identity"), 0o600); err != nil {
		t.Fatal(err)
	}
	knownHostEntry := guestprobe.HostKeyAlias("hostkey://macemu/baseline") + " ssh-ed25519 c3ludGhldGlj\n"
	if err := os.WriteFile(knownHosts, []byte(knownHostEntry), 0o600); err != nil {
		t.Fatal(err)
	}
	config.GuestReadiness = &GuestReadinessConfig{
		SSHProgram: "/usr/bin/ssh", Username: "macemu", IdentityFile: identity,
		KnownHostsFile: knownHosts, HostKeyAlias: guestprobe.HostKeyAlias("hostkey://macemu/baseline"), TimeoutSeconds: 900,
	}
	config.ValidationReadiness = &ValidationReadinessConfig{Profile: "native-smoke", Version: 1, TimeoutSeconds: 600}
	config.VMappleDisks = &VMappleDiskConfig{
		ImageStoreDir: filepath.Join(t.TempDir(), "images"),
		ImageID:       "qualified-image-1",
		BackendID:     "ambrosia-vmapple-tcg",
		QEMUImg:       "/usr/bin/qemu-img",
	}
	if err := os.Mkdir(config.VMappleDisks.ImageStoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteDaemonConfig(path, config); err != nil {
		t.Fatal(err)
	}
	got, err := ReadDaemonConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.VMappleDisks == nil || !reflect.DeepEqual(got.VMappleDisks, config.VMappleDisks) {
		t.Fatalf("vmapple disk config=%+v, want %+v", got.VMappleDisks, config.VMappleDisks)
	}
	if got.ValidationReadiness == nil || *got.ValidationReadiness != *config.ValidationReadiness {
		t.Fatalf("native validation config=%+v, want %+v", got.ValidationReadiness, config.ValidationReadiness)
	}
}

func TestDaemonConfigRejectsNativeReadinessWithoutManagedGuest(t *testing.T) {
	config, _ := testDaemonConfig(t)
	config.ValidationReadiness = &ValidationReadinessConfig{Profile: "native-smoke", Version: 1, TimeoutSeconds: 60}
	if err := ValidateDaemonConfig(config); err == nil || !strings.Contains(err.Error(), "requires a managed guest") {
		t.Fatalf("ValidateDaemonConfig error=%v, want native guest prerequisite", err)
	}
}

func TestQEMUStopBoundIncludesEscalationWindows(t *testing.T) {
	got := qemuStopBound(Config{})
	want := 3*3*time.Second + 30*time.Second + 5*time.Second + 10*time.Second + 3*time.Second + daemonShutdownMargin
	if got != want {
		t.Fatalf("qemuStopBound=%s, want %s", got, want)
	}
	config := Config{CommandTimeout: 2 * time.Second, GracefulStopTimeout: 4 * time.Second}
	if got := qemuStopBound(config); got <= config.GracefulStopTimeout {
		t.Fatalf("custom qemuStopBound=%s, want all configured escalation windows", got)
	}
}

func TestDaemonConfigRejectsUntrustedFileForms(t *testing.T) {
	t.Run("group-readable", func(t *testing.T) {
		config, path := testDaemonConfig(t)
		if err := WriteDaemonConfig(path, config); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadDaemonConfig(path); err == nil || !strings.Contains(err.Error(), "private") {
			t.Fatalf("ReadDaemonConfig error=%v, want privacy error", err)
		}
	})

	t.Run("symlink", func(t *testing.T) {
		config, path := testDaemonConfig(t)
		target := filepath.Join(filepath.Dir(path), "target.json")
		data, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadDaemonConfig(path); err == nil || !strings.Contains(err.Error(), "regular and private") {
			t.Fatalf("ReadDaemonConfig error=%v, want symlink rejection", err)
		}
	})

	for name, data := range map[string]string{
		"unknown field":  `{"version":1,"run_id":"run-daemon-config-001","control_socket_path":"/tmp/control.sock","qemu":{},"extra":true}`,
		"trailing value": `{} {}`,
	} {
		t.Run(name, func(t *testing.T) {
			config, path := testDaemonConfig(t)
			_ = config
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := ReadDaemonConfig(path); err == nil {
				t.Fatal("ReadDaemonConfig accepted invalid JSON document")
			}
		})
	}
}
