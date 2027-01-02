// Package vmstart wires the public synchronous vm start operation to strict
// runtime resolution, private inputs, the detached supervisor, and OS_READY.
package vmstart

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/guestprotocol"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/provisioning"
	"github.com/zxcv859500/macemu/internal/provisionproxy"
	"github.com/zxcv859500/macemu/internal/qcow2overlay"
	"github.com/zxcv859500/macemu/internal/readiness"
	"github.com/zxcv859500/macemu/internal/runconfig"
	"github.com/zxcv859500/macemu/internal/runevidence"
	"github.com/zxcv859500/macemu/internal/runtimeconfig"
	"github.com/zxcv859500/macemu/internal/secretrefs"
	"github.com/zxcv859500/macemu/internal/storage"
	"github.com/zxcv859500/macemu/internal/supervisor"
)

const (
	sshPortReservationAddress       = "127.0.0.1:0"
	readinessPollInterval           = 250 * time.Millisecond
	bootDeadlineGrace               = 60 * time.Second
	artifactAllocationSlack         = uint64(1) << 20
	defaultQualificationWriteBudget = uint64(1) << 30
	defaultNativeSmokeWriteBudget   = uint64(4) << 30
	nativeSmokeProvisioningTimeout  = 4 * time.Hour
	toolchainRAMDiskCapacityBytes   = uint64(2) << 30
	toolchainRAMDiskHostReserve     = uint64(4) << 30
)

// Inputs names non-secret configuration for one run. SSH private keys remain
// files resolved from the private reference index.
type Inputs struct {
	RuntimePath                         string
	ProvisioningManifestPath            string
	ToolchainResourceRoot               string
	Qualification                       bool
	RetainForEACS                       bool
	ResumeEACSRunID                     string
	ForkEACSRunID                       string
	AllowCrossBackendEACSFork           bool
	AllowCrossBackendEACSResume         bool
	RangeBackedBaseManifestPath         string
	RangeBackedBaseStrict               bool
	RangeBackedSourcePageCacheBytes     uint64
	RangeBackedDeflateCacheBudgetBytes  uint64
	EACSAuxSeedRunID                    string
	QualificationDisplay                string
	QualificationWriteBudgetBytes       uint64
	QualificationJobArtifactBudgetBytes uint64
	BootstrapHosts                      []string
	QualificationCredentialRef          string
	QualificationHostKeyRef             string
	GuestRunnerProgram                  string
	BackendProfilePath                  string
	ImageStoreDir                       string
	RunRoot                             string
	SecretRoot                          string
	SecretIndexPath                     string
	SupervisorProgram                   string
	BuildCacheRoot                      string
}

func resolveBuildCacheRoot(explicit, runRoot string) string {
	if explicit != "" {
		return explicit
	}
	cleanRunRoot := filepath.Clean(runRoot)
	if filepath.Base(cleanRunRoot) == "runs" && cleanRunRoot != "." && cleanRunRoot != string(filepath.Separator) {
		return filepath.Dir(cleanRunRoot)
	}
	return ""
}

func qualificationWriteBudget(inputs Inputs, streamedNativeSmoke bool) (uint64, error) {
	budget := inputs.QualificationWriteBudgetBytes
	if !inputs.Qualification && budget != 0 {
		return 0, errors.New("qualification writable-growth budget requires qualification mode")
	}
	if inputs.Qualification && budget == 0 {
		budget = defaultQualificationWriteBudget
		if streamedNativeSmoke {
			// A resumed EACS root had only 242 MiB left under the former 2 GiB
			// chain cap, and the stream crossed that threshold before provisioning
			// completed. Four GiB provides a larger bounded attempt; host preflight
			// still checks the actual free-space budget.
			budget = defaultNativeSmokeWriteBudget
		}
	}
	return budget, nil
}

// Result contains the state observed by vm start. A nil OSReady means the
// configured target was not reached.
type Result struct {
	RunID                string
	ProcessRunning       bool
	Recovered            *supervisor.RecoveredRun
	SupervisorPID        int
	SSHHostPort          int
	QualificationVNCPort int
	Provisioning         *ProvisioningStage
	Qualification        bool
	SerialLogPath        string
}

// ProvisioningStage records host-side downloads and their guest-side verified
// locations. It contains no source URLs or credential paths.
type ProvisioningStage struct {
	PlanID                    string                                        `json:"plan_id"`
	PlanSHA256                string                                        `json:"plan_sha256"`
	BuildVolumeMode           string                                        `json:"build_volume_mode,omitempty"`
	HostMemoryAvailableBytes  uint64                                        `json:"host_memory_available_bytes,omitempty"`
	HostMemorySource          string                                        `json:"host_memory_source,omitempty"`
	Downloads                 []provisioning.ArtifactResult                 `json:"downloads"`
	Transfer                  guestprobe.ProvisioningArtifactTransferResult `json:"transfer"`
	Packages                  []provisioning.Package                        `json:"packages,omitempty"`
	Install                   *guestprotocol.ProvisioningInstallResult      `json:"install,omitempty"`
	FirstBootAccountBootstrap *guestprobe.MacOSAccountBootstrapResult       `json:"first_boot_account_bootstrap,omitempty"`
	NativeToolchainStream     *guestprobe.AppleToolchainStreamResult        `json:"native_toolchain_stream,omitempty"`
	NativeToolchainRuntime    *guestprobe.AppleCLTRuntimeEvidence           `json:"native_toolchain_runtime,omitempty"`
	ExistingToolchainReused   bool                                          `json:"existing_toolchain_reused,omitempty"`
	NativeSmokePrewarm        *nativeSmokePrewarmEvidence                   `json:"native_smoke_prewarm,omitempty"`
	NativeReadiness           *supervisor.NativeReadinessEvidence           `json:"-"`
}

func selectToolchainBuildVolumeMode(limits runtimeconfig.HostLimits) string {
	// Reserve the full bounded RAM disk plus the runtime's existing 4 GiB
	// headroom. An unknown reading keeps the persistent sparse fallback.
	required := toolchainRAMDiskCapacityBytes + toolchainRAMDiskHostReserve
	if limits.Source != "" && limits.AvailableMemoryBytes >= required {
		return guestprobe.MacOSBuildVolumeModeRAM
	}
	return guestprobe.MacOSBuildVolumeModeSparse
}

func planToolchainBuildVolume(limits runtimeconfig.HostLimits) (mode string, prepareBeforeReuse bool) {
	mode = selectToolchainBuildVolumeMode(limits)
	// When Cloud has enough measured headroom, prepare RAM storage before
	// probing an existing tree. A cold compile on the guest-root sparse image
	// can spend hours and grow the retained QCOW2 overlay before we reach the
	// storage-saving path. Below the RAM threshold, retain reuse-first behavior.
	return mode, mode == guestprobe.MacOSBuildVolumeModeRAM
}

type nativeSmokePrewarmEvidence struct {
	SourceSHA256        string               `json:"source_sha256"`
	CompilerToolchainID string               `json:"compiler_toolchain_id"`
	CompilerVersion     string               `json:"compiler_version"`
	SDKIdentity         string               `json:"sdk_identity"`
	SDKPath             string               `json:"sdk_path"`
	CompileTarget       string               `json:"compile_target"`
	CompileExitCode     *int                 `json:"compile_exit_code,omitempty"`
	CompilerOutput      string               `json:"compiler_output,omitempty"`
	ExecutableSHA256    string               `json:"executable_sha256"`
	ExecutionExitCode   *int                 `json:"execution_exit_code,omitempty"`
	ExecutionStdout     string               `json:"execution_stdout,omitempty"`
	ExecutionStderr     string               `json:"execution_stderr,omitempty"`
	Passed              bool                 `json:"passed"`
	Evaluation          readiness.Evaluation `json:"evaluation"`
}

type nativeSmokePrewarmFailureRecord struct {
	SchemaVersion int    `json:"schema_version"`
	RunID         string `json:"run_id"`
	ErrorCode     string `json:"error_code"`
	Error         string `json:"error"`
	ObservedAtUTC string `json:"observed_at_utc"`
}

const maximumNativeSmokePrewarmFailureErrorBytes = 16 << 10

// StartError carries the SPEC CLI exit code separately from its safe reason.
type StartError struct {
	Code     string
	ExitCode int
	Err      error
}

func (e *StartError) Error() string {
	if e == nil {
		return "vm start failed"
	}
	if e.Err == nil {
		return e.Code
	}
	return e.Code + ": " + e.Err.Error()
}

func (e *StartError) Unwrap() error { return e.Err }

// Start resolves the selected runtime, creates its private run config, starts
// the detached supervisor, then waits for the runtime's selected readiness gate.
func Start(ctx context.Context, inputs Inputs) (Result, error) {
	if ctx == nil {
		return Result{}, startError("INPUT_INVALID", 2, errors.New("nil context"))
	}
	if err := ctx.Err(); err != nil {
		return Result{}, startError("USER_CANCELLED", 7, err)
	}
	if inputs.ResumeEACSRunID != "" && (!inputs.Qualification || !inputs.RetainForEACS || !validResumeRunID(inputs.ResumeEACSRunID)) {
		return Result{}, startError("INPUT_INVALID", 2, errors.New("EACS resume requires qualification mode, retained EACS state, and a path-safe prior run ID"))
	}
	if inputs.ForkEACSRunID != "" && (!inputs.Qualification || inputs.RetainForEACS || !validResumeRunID(inputs.ForkEACSRunID)) {
		return Result{}, startError("INPUT_INVALID", 2, errors.New("EACS fork requires qualification mode, a disposable child, and a path-safe prior run ID"))
	}
	if inputs.ForkEACSRunID != "" && inputs.ResumeEACSRunID != "" {
		return Result{}, startError("INPUT_INVALID", 2, errors.New("EACS fork cannot be combined with resume"))
	}
	if inputs.AllowCrossBackendEACSFork && inputs.ForkEACSRunID == "" {
		return Result{}, startError("INPUT_INVALID", 2, errors.New("cross-backend EACS compatibility is available only for an explicit disposable qualification fork"))
	}
	if inputs.AllowCrossBackendEACSResume && (!inputs.Qualification || !inputs.RetainForEACS || inputs.ResumeEACSRunID == "") {
		return Result{}, startError("INPUT_INVALID", 2, errors.New("cross-backend EACS resume requires a retained qualification resume"))
	}
	if inputs.RangeBackedBaseManifestPath != "" && (!inputs.Qualification || !filepath.IsAbs(inputs.RangeBackedBaseManifestPath) ||
		filepath.Clean(inputs.RangeBackedBaseManifestPath) != inputs.RangeBackedBaseManifestPath) {
		return Result{}, startError("INPUT_INVALID", 2, errors.New("range-backed base map requires qualification mode and an absolute clean manifest path"))
	}
	if inputs.RangeBackedBaseStrict && inputs.RangeBackedBaseManifestPath == "" {
		return Result{}, startError("INPUT_INVALID", 2, errors.New("strict range-backed mode requires a source map"))
	}
	if inputs.EACSAuxSeedRunID != "" && (!inputs.Qualification || (!inputs.RetainForEACS && inputs.ForkEACSRunID == "") || !validResumeRunID(inputs.EACSAuxSeedRunID) || inputs.ResumeEACSRunID != "") {
		return Result{}, startError("INPUT_INVALID", 2, errors.New("EACS AUX seeding requires qualification mode, retained or forked EACS state, and a path-safe prior run ID; it cannot be combined with EACS resume"))
	}
	runtime, err := runtimeconfig.ReadFile(inputs.RuntimePath)
	if err != nil {
		return Result{}, startError("RUNTIME_CONFIG_INVALID", 2, err)
	}
	var provisioningManifest *provisioning.Manifest
	qualificationProvisioning := false
	if inputs.ProvisioningManifestPath != "" {
		manifest, err := readProvisioningManifest(inputs.ProvisioningManifestPath)
		if err != nil {
			return Result{}, startError("PROVISIONING_MANIFEST_INVALID", 2, err)
		}
		if inputs.Qualification {
			if err := validateQualificationProvisioningInputs(inputs, manifest); err != nil {
				return Result{}, startError("QUALIFICATION_INPUT_INVALID", 2, err)
			}
			qualificationProvisioning = true
		}
		if inputs.GuestRunnerProgram == "" && provisioningNeedsGuestRunner(manifest) {
			return Result{}, startError("GUEST_RUNNER_UNAVAILABLE", 3, errors.New("MACEMU_GUEST_RUNNER must name the pinned darwin/arm64 guest-runner binary"))
		}
		provisioningManifest = &manifest
	}
	if (inputs.QualificationCredentialRef == "") != (inputs.QualificationHostKeyRef == "") {
		return Result{}, startError("QUALIFICATION_INPUT_INVALID", 2, errors.New("qualification bootstrap credential and host-key references must be provided together"))
	}
	if (inputs.QualificationCredentialRef != "" || inputs.QualificationHostKeyRef != "") && !inputs.Qualification {
		return Result{}, startError("QUALIFICATION_INPUT_INVALID", 2, errors.New("explicit bootstrap references require an unverified qualification run"))
	}
	qualificationGuestReadiness := inputs.Qualification && !qualificationProvisioning && inputs.QualificationCredentialRef != ""
	if qualificationGuestReadiness && len(inputs.BootstrapHosts) != 0 {
		return Result{}, startError("QUALIFICATION_INPUT_INVALID", 2, errors.New("SSH-only qualification readiness cannot be combined with bootstrap hosts"))
	}
	if len(inputs.BootstrapHosts) != 0 {
		if !inputs.Qualification {
			return Result{}, startError("INPUT_INVALID", 2, errors.New("bootstrap hosts are only supported by an unverified qualification run"))
		}
		if _, err := provisionproxy.New(inputs.BootstrapHosts); err != nil {
			return Result{}, startError("INPUT_INVALID", 2, fmt.Errorf("bootstrap hosts: %w", err))
		}
	}
	paths := map[string]string{
		"backend profile": inputs.BackendProfilePath,
		"image store":     inputs.ImageStoreDir,
		"run root":        inputs.RunRoot,
	}
	needsGuestReadiness := !inputs.Qualification || qualificationProvisioning || qualificationGuestReadiness
	if needsGuestReadiness {
		paths["secret root"] = inputs.SecretRoot
		paths["secret index"] = inputs.SecretIndexPath
	}
	for name, value := range paths {
		if value == "" || !filepath.IsAbs(value) {
			return Result{}, startError("RUN_INPUT_UNAVAILABLE", 3, fmt.Errorf("%s must be configured as an absolute path", name))
		}
	}
	var backend runconfig.Backend
	if inputs.Qualification {
		backend, err = runconfig.ReadBackendFileForQualification(inputs.BackendProfilePath)
	} else {
		backend, err = runconfig.ReadBackendFile(inputs.BackendProfilePath)
	}
	if err != nil {
		code, exitCode := "BACKEND_PROFILE_INVALID", 2
		if errors.Is(err, os.ErrNotExist) {
			code, exitCode = "BACKEND_PROFILE_UNAVAILABLE", 3
		}
		return Result{}, startError(code, exitCode, err)
	}
	manifest, err := imagemanifest.LoadPrivate(inputs.ImageStoreDir, runtime.ImageID)
	if err != nil {
		return Result{}, startError("IMAGE_TUPLE_UNAVAILABLE", 3, err)
	}
	var credentials guestprobe.Credentials
	var promotionCredentials guestprobe.Credentials
	qualificationFirstBootHostKeyEnrollment := inputs.Qualification && inputs.QualificationCredentialRef != ""
	if needsGuestReadiness {
		if qualificationProvisioning || qualificationGuestReadiness {
			if qualificationFirstBootHostKeyEnrollment {
				credentials, err = secretrefs.ResolveBootstrapReferencesForFirstBoot(
					inputs.QualificationCredentialRef, inputs.QualificationHostKeyRef,
					inputs.SecretRoot, inputs.SecretIndexPath,
				)
			} else {
				credentials, err = secretrefs.ResolveBootstrapReferences(
					inputs.QualificationCredentialRef, inputs.QualificationHostKeyRef,
					inputs.SecretRoot, inputs.SecretIndexPath,
				)
			}
		} else {
			credentials, err = secretrefs.Resolve(manifest, inputs.SecretRoot, inputs.SecretIndexPath)
		}
		if err != nil {
			return Result{}, startError("SSH_TRUST_UNRESOLVED", 3, err)
		}
	}
	if !inputs.Qualification {
		if runtime.Storage.RetainForPromotion {
			promotionCredentials, err = secretrefs.ResolveCredential(
				manifest, runtime.Storage.PromotionBootstrapCredentialRef, inputs.SecretRoot, inputs.SecretIndexPath,
			)
			if err != nil {
				return Result{}, startError("SSH_TRUST_UNRESOLVED", 3, err)
			}
		}
	}
	supervisorProgram, err := resolveSupervisorProgram(inputs.SupervisorProgram)
	if err != nil {
		return Result{}, startError("SUPERVISOR_UNAVAILABLE", 3, err)
	}
	var portListener net.Listener
	port := 0
	if needsGuestReadiness || len(inputs.BootstrapHosts) != 0 {
		portListener, err = net.Listen("tcp4", sshPortReservationAddress)
		if err != nil {
			return Result{}, startError("SSH_PORT_UNAVAILABLE", 3, err)
		}
		port = portListener.Addr().(*net.TCPAddr).Port
		if port < 1024 || port > 65535 {
			_ = portListener.Close()
			return Result{}, startError("SSH_PORT_UNAVAILABLE", 3, errors.New("OS did not allocate a valid loopback SSH port"))
		}
	}
	var vncListener net.Listener
	vncPort := 0
	if inputs.Qualification && inputs.QualificationDisplay == runconfig.QualificationDisplayREIMSVNC {
		vncListener, vncPort, err = reserveQualificationVNCPort()
		if err != nil {
			if portListener != nil {
				_ = portListener.Close()
			}
			return Result{}, startError("VNC_PORT_UNAVAILABLE", 3, err)
		}
		defer func() {
			if vncListener != nil {
				_ = vncListener.Close()
			}
		}()
	}
	runID, err := newRunID()
	if err != nil {
		if portListener != nil {
			_ = portListener.Close()
		}
		return Result{}, startError("RUN_ID_UNAVAILABLE", 4, err)
	}
	networkMode := ""
	var provisioningHosts []string
	var provisioningBytes uint64
	if provisioningManifest != nil {
		networkMode = supervisor.NetworkModeProvisioning
		provisioningHosts = append([]string(nil), provisioningManifest.SourceHosts...)
		provisioningBytes, err = provisioningStorageReservationBytes(*provisioningManifest)
		if err != nil {
			if portListener != nil {
				_ = portListener.Close()
			}
			return Result{}, startError("PROVISIONING_MANIFEST_INVALID", 2, err)
		}
	}
	if inputs.Qualification {
		if qualificationProvisioning {
			networkMode = supervisor.NetworkModeProvisioning
			provisioningHosts = append([]string(nil), provisioningManifest.SourceHosts...)
		} else if qualificationGuestReadiness {
			networkMode = supervisor.NetworkModeOfflineValidation
		} else if len(inputs.BootstrapHosts) == 0 {
			networkMode = supervisor.NetworkModeDisabled
		} else {
			networkMode = supervisor.NetworkModeProvisioning
			provisioningHosts = append([]string(nil), inputs.BootstrapHosts...)
		}
	}
	streamedNativeSmoke := qualificationProvisioning && provisioningManifest != nil &&
		provisioningManifest.StreamedToolchainProfile == provisioning.CloudNativeSmokeStreamProfile
	qualificationBudget, err := qualificationWriteBudget(inputs, streamedNativeSmoke)
	if err != nil {
		return Result{}, startError("INPUT_INVALID", 2, err)
	}
	resolution, err := runconfig.Resolve(ctx, runconfig.Request{
		Runtime: runtime, Qualification: inputs.Qualification, QualificationProvisioning: qualificationProvisioning,
		QualificationGuestReadiness:             qualificationGuestReadiness,
		QualificationFirstBootHostKeyEnrollment: qualificationFirstBootHostKeyEnrollment,
		QualificationDisplay:                    inputs.QualificationDisplay,
		QualificationVNCPort:                    vncPort,
		QualificationWriteBudgetBytes:           qualificationBudget,
		QualificationJobArtifactBudgetBytes:     inputs.QualificationJobArtifactBudgetBytes,
		RangeBackedBaseManifestPath:             inputs.RangeBackedBaseManifestPath,
		RangeBackedBaseStrict:                   inputs.RangeBackedBaseStrict,
		RangeBackedSourcePageCacheBytes:         inputs.RangeBackedSourcePageCacheBytes,
		RangeBackedDeflateCacheBudgetBytes:      inputs.RangeBackedDeflateCacheBudgetBytes,
		RunID:                                   runID, RunRoot: inputs.RunRoot,
		NetworkMode: networkMode, ProvisioningHosts: provisioningHosts, ProvisioningInputBytes: provisioningBytes,
		ImageStoreDir:   inputs.ImageStoreDir,
		SecretRoot:      optionalCleanPath(inputs.SecretRoot, !needsGuestReadiness),
		SecretIndexPath: optionalCleanPath(inputs.SecretIndexPath, !needsGuestReadiness), SSHHostPort: port,
		GuestSSH: credentials, PromotionBootstrap: promotionCredentials, Backend: backend,
	})
	if err != nil {
		if portListener != nil {
			_ = portListener.Close()
		}
		if errors.Is(err, runevidence.ErrWriteFailed) {
			return Result{RunID: runID}, startError("RUN_EVIDENCE_WRITE_FAILED", 4, err)
		}
		return Result{RunID: runID}, startError("RUN_INPUT_UNAVAILABLE", 3, err)
	}
	if inputs.RetainForEACS {
		if !inputs.Qualification || resolution.DaemonConfig.VMappleDisks == nil {
			if portListener != nil {
				_ = portListener.Close()
			}
			return Result{RunID: runID}, startError("INPUT_INVALID", 2, errors.New("EACS disk retention requires a VMapple qualification run"))
		}
		resolution.DaemonConfig.VMappleDisks.RetainForEACS = true
	}
	if inputs.ResumeEACSRunID != "" {
		if resolution.DaemonConfig.VMappleDisks == nil {
			return Result{RunID: runID}, startError("INPUT_INVALID", 2, errors.New("EACS resume requires a VMapple disk tuple"))
		}
		if _, err := supervisor.RecoverEACSRunForResume(ctx, inputs.RunRoot, inputs.ResumeEACSRunID); err != nil {
			return Result{RunID: runID}, startError("EACS_RESUME_UNAVAILABLE", 3, fmt.Errorf("recover selected retained EACS run: %w", err))
		}
		resumeDir, err := retainedEACSRunDir(inputs.RunRoot, inputs.ResumeEACSRunID, *resolution.DaemonConfig.VMappleDisks, inputs.AllowCrossBackendEACSResume)
		if err != nil {
			return Result{RunID: runID}, startError("EACS_RESUME_UNAVAILABLE", 3, err)
		}
		resolution.DaemonConfig.VMappleDisks.EACSResumeRunDir = resumeDir
		resolution.DaemonConfig.VMappleDisks.AllowCrossBackendEACSResume = inputs.AllowCrossBackendEACSResume
	}
	if inputs.ForkEACSRunID != "" {
		if resolution.DaemonConfig.VMappleDisks == nil {
			return Result{RunID: runID}, startError("INPUT_INVALID", 2, errors.New("EACS fork requires a VMapple disk tuple"))
		}
		if _, err := supervisor.RecoverEACSRunForResume(ctx, inputs.RunRoot, inputs.ForkEACSRunID); err != nil {
			return Result{RunID: runID}, startError("EACS_FORK_UNAVAILABLE", 3, fmt.Errorf("recover selected retained EACS fork source: %w", err))
		}
		parentDir, err := retainedEACSRunDir(inputs.RunRoot, inputs.ForkEACSRunID, *resolution.DaemonConfig.VMappleDisks, inputs.AllowCrossBackendEACSFork)
		if err != nil {
			return Result{RunID: runID}, startError("EACS_FORK_UNAVAILABLE", 3, err)
		}
		resolution.DaemonConfig.VMappleDisks.EACSForkRunDir = parentDir
		resolution.DaemonConfig.VMappleDisks.AllowCrossBackendEACSFork = inputs.AllowCrossBackendEACSFork
		if inputs.RangeBackedBaseManifestPath != "" {
			resolution.DaemonConfig.VMappleDisks.RangeBackedBaseManifestPath = inputs.RangeBackedBaseManifestPath
			resolution.DaemonConfig.VMappleDisks.RangeBackedBaseStrict = inputs.RangeBackedBaseStrict
		}
	}
	if inputs.EACSAuxSeedRunID != "" {
		if resolution.DaemonConfig.VMappleDisks == nil {
			return Result{RunID: runID}, startError("INPUT_INVALID", 2, errors.New("EACS AUX seeding requires a VMapple disk tuple"))
		}
		seedDir, err := retainedEACSAuxRunDir(inputs.RunRoot, inputs.EACSAuxSeedRunID, *resolution.DaemonConfig.VMappleDisks)
		if err != nil {
			return Result{RunID: runID}, startError("EACS_AUX_SEED_UNAVAILABLE", 3, err)
		}
		resolution.DaemonConfig.VMappleDisks.EACSAuxSeedRunDir = seedDir
	}
	configPath := filepath.Join(filepath.Dir(resolution.DaemonConfig.QEMU.QMPPath), "daemon.json")
	if err := supervisor.WriteDaemonConfig(configPath, resolution.DaemonConfig); err != nil {
		if portListener != nil {
			_ = portListener.Close()
		}
		return Result{RunID: runID}, startError("RUN_CONFIG_WRITE_FAILED", 4, err)
	}
	if portListener != nil {
		if err := portListener.Close(); err != nil {
			return Result{RunID: runID}, startError("SSH_PORT_UNAVAILABLE", 3, err)
		}
	}
	if vncListener != nil {
		if err := vncListener.Close(); err != nil {
			return Result{RunID: runID}, startError("VNC_PORT_UNAVAILABLE", 3, err)
		}
		vncListener = nil
	}
	bootAndReadiness := readinessWorkflowTimeout(runtime, provisioningManifest)
	bootCtx, cancelBoot := context.WithTimeout(ctx, bootAndReadiness)
	defer cancelBoot()
	launch, err := supervisor.Launch(bootCtx, supervisor.LaunchConfig{
		Program: supervisorProgram, ConfigPath: configPath,
		LogPath: filepath.Join(filepath.Dir(configPath), "supervisor.log"), StartupTimeout: bootAndReadiness,
		BuildCacheRoot: resolveBuildCacheRoot(inputs.BuildCacheRoot, inputs.RunRoot),
	})
	result := Result{
		RunID: runID, ProcessRunning: err == nil, SupervisorPID: launch.PID,
		SSHHostPort: port, QualificationVNCPort: vncPort,
	}
	result.Qualification = inputs.Qualification
	if inputs.Qualification {
		result.SerialLogPath = resolution.DaemonConfig.QEMU.SerialPath
	}
	if err != nil {
		if ctx.Err() != nil {
			return stopAfterCallerCancellation(result, resolution.DaemonConfig, err, runID, inputs.RunRoot)
		}
		if errors.Is(bootCtx.Err(), context.DeadlineExceeded) {
			return result, stopAfterReadinessDeadline(resolution.DaemonConfig, err, runID, inputs.RunRoot)
		}
		if recoveredResult, recoveredErr, ok := recoverTerminalLaunchFailure(resolution.DaemonConfig, result); ok {
			return recoveredResult, recoveredErr
		}
		return result, startError("SUPERVISOR_LAUNCH_FAILED", 4, err)
	}
	if inputs.Qualification && !qualificationProvisioning {
		return result, nil
	}
	readinessProfile := runtime.Readiness.Profile
	if provisioningManifest != nil {
		readinessProfile = "os-probe"
	}
	recovered, err := waitForReadiness(bootCtx, resolution.DaemonConfig, readinessProfile)
	if err == nil {
		result.Recovered = &recovered
		result.ProcessRunning = recovered.State != supervisor.StateFinished
		if provisioningManifest != nil {
			if recovered.OSReady == nil {
				return stopAfterProvisioningFailure(ctx, result, resolution.DaemonConfig, errors.New("provisioning requires durable OS_READY evidence"), runID, inputs.RunRoot)
			}
			stage, stageErr := stageProvisioningWhileRunReady(ctx, resolution.DaemonConfig, func(stageCtx context.Context) (*ProvisioningStage, error) {
				return stageProvisioningArtifacts(stageCtx, inputs, resolution.DaemonConfig, *provisioningManifest, *recovered.OSReady)
			})
			result.Provisioning = stage
			if stageErr != nil {
				return stopAfterProvisioningFailure(ctx, result, resolution.DaemonConfig, stageErr, runID, inputs.RunRoot)
			}
			if resolution.DaemonConfig.ValidationReadiness != nil {
				response, signalErr := supervisor.Control(ctx, resolution.DaemonConfig.ControlSocketPath, supervisor.ControlRequest{
					Version: supervisor.ControlProtocolVersion, RunID: runID, Operation: "native_validation_start",
					NativeReadiness: stage.NativeReadiness,
				})
				if signalErr != nil || response.OperationStatus != "succeeded" {
					if signalErr == nil {
						signalErr = errors.New(response.Error)
					}
					return stopAfterProvisioningFailure(ctx, result, resolution.DaemonConfig, fmt.Errorf("start native readiness after provisioning: %w", signalErr), runID, inputs.RunRoot)
				}
				validationTimeout := time.Duration(resolution.DaemonConfig.ValidationReadiness.TimeoutSeconds)*time.Second + bootDeadlineGrace
				validationCtx, cancelValidation := context.WithTimeout(ctx, validationTimeout)
				validated, validationErr := waitForReadiness(validationCtx, resolution.DaemonConfig, "native-smoke")
				cancelValidation()
				if validationErr != nil {
					result.Recovered = recoveredRunPointer(validated)
					if ctx.Err() != nil {
						return stopAfterCallerCancellation(result, resolution.DaemonConfig, validationErr, runID, inputs.RunRoot)
					}
					if validated.State == supervisor.StateFinished {
						return result, startErrorForOutcome(validated)
					}
					return result, stopAfterReadinessDeadline(resolution.DaemonConfig, validationErr, runID, inputs.RunRoot)
				}
				recovered = validated
				result.Recovered = &recovered
				result.ProcessRunning = recovered.State != supervisor.StateFinished
			}
		}
		return result, nil
	}
	result.Recovered = recoveredRunPointer(recovered)
	if ctx.Err() != nil {
		return stopAfterCallerCancellation(result, resolution.DaemonConfig, err, runID, inputs.RunRoot)
	}
	if errors.Is(bootCtx.Err(), context.DeadlineExceeded) {
		return result, stopAfterReadinessDeadline(resolution.DaemonConfig, err, runID, inputs.RunRoot)
	}
	if recovered.State == supervisor.StateFinished {
		return result, startErrorForOutcome(recovered)
	}
	return result, startError("OS_READY_WAIT_FAILED", 4, err)
}

func validateQualificationProvisioningInputs(inputs Inputs, manifest provisioning.Manifest) error {
	if manifest.StreamedToolchainProfile != provisioning.CloudNativeSmokeStreamProfile || len(inputs.BootstrapHosts) != 0 {
		return errors.New("unverified candidate provisioning is limited to the pinned streamed native-smoke toolchain profile")
	}
	if inputs.QualificationCredentialRef == "" || inputs.QualificationHostKeyRef == "" {
		return errors.New("candidate provisioning requires explicit private SSH credential and host-key references")
	}
	return nil
}

func retainedEACSRunDir(runRoot, runID string, current supervisor.VMappleDiskConfig, allowCrossBackend bool) (string, error) {
	if !filepath.IsAbs(runRoot) || filepath.Clean(runRoot) != runRoot || !validResumeRunID(runID) {
		return "", errors.New("EACS resume requires an absolute private run root and path-safe run ID")
	}
	previousDir := filepath.Join(runRoot, runID)
	info, err := os.Lstat(previousDir)
	if err != nil {
		return "", fmt.Errorf("inspect prior EACS run: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("prior EACS run directory must be private and not a symlink")
	}
	previous, err := supervisor.ReadRetainedEACSConfig(filepath.Join(previousDir, "daemon.json"))
	if err != nil {
		return "", fmt.Errorf("read prior EACS run config: %w", err)
	}
	if previous.RunID != runID || previous.VMappleDisks == nil || !previous.VMappleDisks.Qualification ||
		!previous.VMappleDisks.RetainForEACS || previous.VMappleDisks.ImageStoreDir != current.ImageStoreDir ||
		(previous.VMappleDisks.BackendID != current.BackendID && !allowCrossBackend) {
		return "", errors.New("prior run did not retain the same qualified image tuple for EACS")
	}
	if previous.VMappleDisks.ImageID != current.ImageID || previous.VMappleDisks.BackendID != current.BackendID {
		previousManifest, previousErr := imagemanifest.LoadPrivate(current.ImageStoreDir, previous.VMappleDisks.ImageID)
		currentManifest, currentErr := imagemanifest.LoadPrivate(current.ImageStoreDir, current.ImageID)
		if previousErr != nil || currentErr != nil || !imagemanifest.SameRestoredDiskIdentity(previousManifest, currentManifest) {
			return "", errors.New("prior EACS run does not identify the same imported root, AUX, ECID, and guest build")
		}
	}
	recovered, err := supervisor.ReadJournal(filepath.Join(previousDir, "journal"), runID)
	if err != nil {
		return "", fmt.Errorf("verify prior EACS run result: %w", err)
	}
	if err := validateEACSResumeJournalEvidence(recovered); err != nil {
		return "", err
	}
	return retainedEACSStorageDir(runRoot, previousDir, previous.VMappleDisks.EACSResumeRunDir)
}

func validateEACSResumeJournalEvidence(recovered supervisor.RecoveredRun) error {
	if recovered.State != supervisor.StateFinished || recovered.Finalization != "complete" || recovered.Result == nil {
		return errors.New("prior run has no finalized retained EACS overlay evidence")
	}
	if !recovered.Result.Cleanup.EACSOverlayRetained &&
		(recovered.Result.Cleanup.QEMUProcessExited == nil || !*recovered.Result.Cleanup.QEMUProcessExited) {
		return errors.New("prior run has no retained EACS marker or verified QEMU exit")
	}
	return nil
}

func retainedEACSAuxRunDir(runRoot, runID string, current supervisor.VMappleDiskConfig) (string, error) {
	if !filepath.IsAbs(runRoot) || filepath.Clean(runRoot) != runRoot || !validResumeRunID(runID) {
		return "", errors.New("EACS AUX seed requires an absolute private run root and path-safe run ID")
	}
	seedDir := filepath.Join(runRoot, runID)
	info, err := os.Lstat(seedDir)
	if err != nil {
		return "", fmt.Errorf("inspect EACS AUX seed run: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("EACS AUX seed run directory must be private and not a symlink")
	}
	previous, err := supervisor.ReadRetainedEACSConfig(filepath.Join(seedDir, "daemon.json"))
	if err != nil {
		return "", fmt.Errorf("read EACS AUX seed run config: %w", err)
	}
	if previous.RunID != runID || previous.VMappleDisks == nil || !previous.VMappleDisks.Qualification ||
		!previous.VMappleDisks.RetainForEACS || previous.VMappleDisks.ImageStoreDir != current.ImageStoreDir ||
		previous.VMappleDisks.BackendID != current.BackendID {
		return "", errors.New("EACS AUX seed run did not retain the same qualified image tuple")
	}
	if previous.VMappleDisks.ImageID != current.ImageID {
		previousManifest, previousErr := imagemanifest.LoadPrivate(current.ImageStoreDir, previous.VMappleDisks.ImageID)
		currentManifest, currentErr := imagemanifest.LoadPrivate(current.ImageStoreDir, current.ImageID)
		if previousErr != nil || currentErr != nil || !imagemanifest.SameRestoredDiskIdentity(previousManifest, currentManifest) {
			return "", errors.New("EACS AUX seed run does not identify the same imported root, AUX, ECID, and guest build")
		}
	}
	recovered, err := supervisor.ReadJournal(filepath.Join(seedDir, "journal"), runID)
	if err != nil {
		return "", fmt.Errorf("verify EACS AUX seed result: %w", err)
	}
	if recovered.State != supervisor.StateFinished || recovered.Finalization != "complete" || recovered.Result == nil ||
		!recovered.Result.Cleanup.EACSOverlayRetained {
		return "", errors.New("EACS AUX seed run has no finalized retained overlay evidence")
	}
	if err := qcow2overlay.VerifyRetainedRun(seedDir); err != nil {
		return "", fmt.Errorf("verify EACS AUX seed root/AUX pair: %w", err)
	}
	return seedDir, nil
}

func retainedEACSStorageDir(runRoot, previousDir, resumeDir string) (string, error) {
	if !filepath.IsAbs(runRoot) || filepath.Clean(runRoot) != runRoot {
		return "", errors.New("EACS resume requires an absolute clean run root")
	}
	if !filepath.IsAbs(previousDir) || filepath.Clean(previousDir) != previousDir || filepath.Dir(previousDir) != runRoot {
		return "", errors.New("prior EACS run points outside its private run root")
	}
	if err := qcow2overlay.VerifyRetainedRun(previousDir); err == nil {
		return previousDir, nil
	} else if resumeDir == "" {
		return "", fmt.Errorf("prior EACS run has no retained root/AUX pair: %w", err)
	}
	if !filepath.IsAbs(resumeDir) || filepath.Clean(resumeDir) != resumeDir || filepath.Dir(resumeDir) != runRoot {
		return "", errors.New("prior EACS run points outside its private run root")
	}
	if err := qcow2overlay.VerifyRetainedRun(resumeDir); err != nil {
		return "", fmt.Errorf("prior EACS run's retained source is no longer available: %w", err)
	}
	return resumeDir, nil
}

func validResumeRunID(runID string) bool {
	if !strings.HasPrefix(runID, "run-") || len(runID) < 5 || len(runID) > 128 || strings.TrimSpace(runID) != runID {
		return false
	}
	for _, r := range runID {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func waitForOSReady(ctx context.Context, config supervisor.DaemonConfig) (supervisor.RecoveredRun, error) {
	return waitForReadiness(ctx, config, "os-probe")
}

func readinessWorkflowTimeout(runtime runtimeconfig.Runtime, manifest *provisioning.Manifest) time.Duration {
	timeout := (time.Duration(runtime.Timeouts.Boot)+time.Duration(runtime.Timeouts.Readiness))*time.Second + bootDeadlineGrace
	if manifest != nil && manifest.StreamedToolchainProfile == provisioning.CloudNativeSmokeStreamProfile {
		// The streamed Cloud qualification performs one cold prewarm before it
		// asks the supervisor to run the final native-readiness probe.
		timeout += 2 * nativeSmokeProvisioningTimeout
	}
	return timeout
}

func waitForReadiness(ctx context.Context, config supervisor.DaemonConfig, profile string) (supervisor.RecoveredRun, error) {
	journalRoot := filepath.Join(filepath.Dir(config.QEMU.QMPPath), "journal")
	ticker := time.NewTicker(readinessPollInterval)
	defer ticker.Stop()
	for {
		recovered, err := supervisor.ReadJournal(journalRoot, config.RunID)
		if err == nil {
			if recovered.State == supervisor.StateFinished {
				return recovered, fmt.Errorf("supervisor finalized before returning a live %s run (%s)", readinessTarget(profile), recovered.Outcome)
			}
			if profile == "native-smoke" && recovered.ValidationReady != nil {
				return recovered, nil
			}
			if profile == "os-probe" && recovered.OSReady != nil {
				return recovered, nil
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return supervisor.RecoveredRun{}, fmt.Errorf("read run journal: %w", err)
		}
		select {
		case <-ctx.Done():
			return recovered, ctx.Err()
		case <-ticker.C:
		}
	}
}

func readinessTarget(profile string) string {
	if profile == "native-smoke" {
		return string(supervisor.StateValidationReady)
	}
	return string(supervisor.StateOSReady)
}

func stopAfterCallerCancellation(result Result, config supervisor.DaemonConfig, cause error, runID, runRoot string) (Result, error) {
	cleanupTimeout := time.Duration(config.QEMU.GracefulStopTimeout + 40*time.Second)
	cleanupCtx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	recovered, stopErr := stopAndRead(cleanupCtx, config, runRoot)
	if stopErr != nil {
		return result, startError("CANCEL_UNCONFIRMED", 4, errors.Join(cause, stopErr))
	}
	result.Recovered = &recovered
	result.ProcessRunning = false
	return result, startError("USER_CANCELLED", 7, fmt.Errorf("vm start cancelled after run %s was stopped (outcome %s)", runID, recovered.Outcome))
}

func stopAfterReadinessDeadline(config supervisor.DaemonConfig, cause error, runID, runRoot string) error {
	cleanupTimeout := time.Duration(config.QEMU.GracefulStopTimeout + 40*time.Second)
	cleanupCtx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	recovered, stopErr := stopAndRead(cleanupCtx, config, runRoot)
	if stopErr != nil {
		if config.ValidationReadiness != nil {
			return startError("NATIVE_SMOKE_TIMEOUT", 6, errors.Join(cause, stopErr))
		}
		return startError("OS_READY_TIMEOUT", 6, errors.Join(cause, stopErr))
	}
	if config.ValidationReadiness != nil {
		return startError("NATIVE_SMOKE_TIMEOUT", 6, fmt.Errorf("run %s stopped before the configured VALIDATION_READY deadline; final outcome %s", runID, recovered.Outcome))
	}
	return startError("OS_READY_TIMEOUT", 6, fmt.Errorf("run %s stopped before the configured OS_READY deadline; final outcome %s", runID, recovered.Outcome))
}

func stopAndRead(ctx context.Context, config supervisor.DaemonConfig, runRoot string) (supervisor.RecoveredRun, error) {
	response, err := supervisor.Control(ctx, config.ControlSocketPath, supervisor.ControlRequest{
		Version: supervisor.ControlProtocolVersion, RunID: config.RunID, Operation: "stop",
	})
	journalRoot := filepath.Join(runRoot, config.RunID, "journal")
	if err == nil && (response.OperationStatus != "succeeded" || response.StopResult == nil || !response.StopResult.ProcessExited) {
		return supervisor.RecoveredRun{}, errors.New("supervisor did not confirm process exit")
	}
	for {
		recovered, journalErr := supervisor.ReadJournal(journalRoot, config.RunID)
		if journalErr == nil && recovered.State == supervisor.StateFinished && recovered.Finalization == "complete" {
			return recovered, nil
		}
		if ctx.Err() != nil {
			if err != nil {
				return recovered, errors.Join(err, ctx.Err())
			}
			if journalErr != nil {
				return recovered, errors.Join(journalErr, ctx.Err())
			}
			return recovered, fmt.Errorf("supervisor stop did not finalize the run journal before the cleanup deadline: %w", ctx.Err())
		}
		// QEMU may be confirmed exited just before the supervisor commits the
		// durable FINISHED record. A vanished control socket can have the same
		// short race while the supervisor completes its final journal write.
		if err != nil && journalErr == nil && recovered.State != supervisor.StateStopping && recovered.State != supervisor.StateFinished {
			return recovered, err
		}
		if err := waitForStopJournalTick(ctx); err != nil {
			continue
		}
	}
}

func waitForStopJournalTick(ctx context.Context) error {
	timer := time.NewTimer(25 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func resolveSupervisorProgram(explicit string) (string, error) {
	program := explicit
	if program == "" {
		executable, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("locate macemu executable: %w", err)
		}
		program = filepath.Join(filepath.Dir(executable), "macemu-supervisor")
	}
	if !filepath.IsAbs(program) {
		return "", errors.New("supervisor program path must be absolute")
	}
	info, err := os.Lstat(program)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", errors.New("supervisor program must be an executable regular non-symlink file")
	}
	return program, nil
}

func newRunID() (string, error) {
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", err
	}
	return "run-" + time.Now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(suffix[:]), nil
}

func reserveQualificationVNCPort() (net.Listener, int, error) {
	var lastErr error
	for port := runconfig.QualificationVNCMinPort; port <= runconfig.QualificationVNCMaxPort; port++ {
		listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			return listener, port, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no VNC loopback port was available")
	}
	return nil, 0, fmt.Errorf("reserve loopback VNC port between %d and %d: %w",
		runconfig.QualificationVNCMinPort, runconfig.QualificationVNCMaxPort, lastErr)
}

func optionalCleanPath(path string, omit bool) string {
	if omit {
		return ""
	}
	return filepath.Clean(path)
}

func startErrorForOutcome(recovered supervisor.RecoveredRun) error {
	switch recovered.Outcome {
	case supervisor.OutcomeBlocked:
		return startError("RUN_BLOCKED", 3, errors.New(recovered.Reason))
	case supervisor.OutcomeTimedOut:
		if recovered.Result != nil && recovered.Result.TimeoutPhase != nil && *recovered.Result.TimeoutPhase == "guest_validation_ready" {
			return startError("NATIVE_SMOKE_TIMEOUT", 6, errors.New(recovered.Reason))
		}
		return startError("OS_READY_TIMEOUT", 6, errors.New(recovered.Reason))
	case supervisor.OutcomeCancelled:
		return startError("USER_CANCELLED", 7, errors.New(recovered.Reason))
	default:
		if recovered.Result != nil && strings.HasPrefix(recovered.Result.PrimaryReasonCode, "NATIVE_SMOKE_") {
			return startError(recovered.Result.PrimaryReasonCode, 4, errors.New(recovered.Reason))
		}
		return startError("OS_READY_FAILED", 4, errors.New(recovered.Reason))
	}
}

func recoverTerminalLaunchFailure(config supervisor.DaemonConfig, result Result) (Result, error, bool) {
	journalRoot := filepath.Join(filepath.Dir(config.QEMU.QMPPath), "journal")
	recovered, err := supervisor.ReadJournal(journalRoot, config.RunID)
	if err != nil || recovered.State != supervisor.StateFinished || recovered.Finalization != "complete" {
		return result, nil, false
	}
	result.Recovered = &recovered
	result.ProcessRunning = false
	return result, startErrorForOutcome(recovered), true
}

func startError(code string, exitCode int, err error) *StartError {
	return &StartError{Code: code, ExitCode: exitCode, Err: err}
}

type provisioningStageRecord struct {
	SchemaVersion int                         `json:"schema_version"`
	RunID         string                      `json:"run_id"`
	Stage         ProvisioningStage           `json:"stage"`
	GuestRunner   guestprobe.RunnerDeployment `json:"guest_runner"`
}

type provisioningInstallRecord struct {
	SchemaVersion int                                     `json:"schema_version"`
	RunID         string                                  `json:"run_id"`
	PlanID        string                                  `json:"plan_id"`
	PlanSHA256    string                                  `json:"plan_sha256"`
	Result        guestprotocol.ProvisioningInstallResult `json:"result"`
}

type nativeSmokePrewarmRecord struct {
	SchemaVersion int                        `json:"schema_version"`
	RunID         string                     `json:"run_id"`
	Evidence      nativeSmokePrewarmEvidence `json:"evidence"`
}

type nativeToolchainStreamRecord struct {
	SchemaVersion    int                                     `json:"schema_version"`
	RunID            string                                  `json:"run_id"`
	PlanID           string                                  `json:"plan_id"`
	PlanSHA256       string                                  `json:"plan_sha256"`
	AccountBootstrap *guestprobe.MacOSAccountBootstrapResult `json:"account_bootstrap,omitempty"`
	Stream           guestprobe.AppleToolchainStreamResult   `json:"stream"`
	Runtime          guestprobe.AppleCLTRuntimeEvidence      `json:"runtime"`
}

func readProvisioningManifest(path string) (provisioning.Manifest, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return provisioning.Manifest{}, errors.New("provisioning manifest path must be absolute and clean")
	}
	before, err := os.Lstat(path)
	if err != nil {
		return provisioning.Manifest{}, fmt.Errorf("inspect provisioning manifest: %w", err)
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > 256<<10 {
		return provisioning.Manifest{}, errors.New("provisioning manifest must be a non-empty regular file no larger than 256 KiB")
	}
	file, err := os.Open(path)
	if err != nil {
		return provisioning.Manifest{}, fmt.Errorf("open provisioning manifest: %w", err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) || opened.Size() != before.Size() {
		return provisioning.Manifest{}, errors.New("provisioning manifest changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, (256<<10)+1))
	if err != nil || len(data) > 256<<10 {
		return provisioning.Manifest{}, errors.New("provisioning manifest could not be read within its size bound")
	}
	return provisioning.Parse(data)
}

func provisioningNeedsGuestRunner(manifest provisioning.Manifest) bool {
	return manifest.StreamedToolchainProfile != provisioning.CloudNativeSmokeStreamProfile
}

// stageProvisioningWhileRunReady cancels host-side downloads and guest writes
// as soon as the supervisor stops advertising the durable OS_READY state. The
// supervisor owns QEMU shutdown; this watcher prevents provisioning from
// continuing to mutate the guest after that shutdown has started.
func stageProvisioningWhileRunReady(
	ctx context.Context,
	config supervisor.DaemonConfig,
	stage func(context.Context) (*ProvisioningStage, error),
) (*ProvisioningStage, error) {
	if stage == nil {
		return nil, errors.New("provisioning stage callback is required")
	}
	stageCtx, cancel := context.WithCancel(ctx)
	watcherDone := make(chan struct{})
	watcherErr := make(chan error, 1)
	go func() {
		defer close(watcherDone)
		ticker := time.NewTicker(readinessPollInterval)
		defer ticker.Stop()
		journalRoot := filepath.Join(filepath.Dir(config.QEMU.QMPPath), "journal")
		for {
			select {
			case <-stageCtx.Done():
				return
			case <-ticker.C:
				recovered, err := supervisor.ReadJournal(journalRoot, config.RunID)
				if err != nil {
					watcherErr <- fmt.Errorf("read supervisor state during provisioning: %w", err)
					cancel()
					return
				}
				if recovered.State != supervisor.StateOSReady {
					watcherErr <- fmt.Errorf("supervisor left OS_READY during provisioning (state %s: %s)", recovered.State, recovered.Reason)
					cancel()
					return
				}
			}
		}
	}()
	result, stageErr := stage(stageCtx)
	cancel()
	<-watcherDone
	select {
	case stateErr := <-watcherErr:
		stageErr = errors.Join(stageErr, stateErr)
	default:
	}
	return result, stageErr
}

func stageProvisioningArtifacts(ctx context.Context, inputs Inputs, config supervisor.DaemonConfig, manifest provisioning.Manifest, expected supervisor.OSReadyEvidence) (*ProvisioningStage, error) {
	if manifest.StreamedToolchainProfile == provisioning.CloudNativeSmokeStreamProfile {
		return stageCloudNativeToolchainStream(ctx, inputs, config, manifest, expected)
	}
	runDir := filepath.Dir(config.QEMU.QMPPath)
	if config.GuestReadiness == nil || config.Network.Mode != supervisor.NetworkModeProvisioning {
		return nil, errors.New("provisioning run lacks the managed network or guest readiness configuration")
	}
	fetcher := provisioning.NewFetcher()
	fetcher.Progress = provisioningStorageProgressReporter(ctx, config.RunID, config.ControlSocketPath)
	fetched, err := fetcher.Fetch(ctx, manifest, runDir)
	if err != nil {
		return nil, fmt.Errorf("fetch pinned provisioning artifacts: %w", err)
	}
	runnerDigest, err := digestGuestRunner(inputs.GuestRunnerProgram)
	if err != nil {
		return nil, fmt.Errorf("guest runner prerequisite: %w", err)
	}
	credentials := guestprobe.Credentials{
		Username: config.GuestReadiness.Username, IdentityFile: config.GuestReadiness.IdentityFile,
		KnownHostsFile: config.GuestReadiness.KnownHostsFile, HostKeyAlias: config.GuestReadiness.HostKeyAlias,
	}
	deployment, err := guestprobe.DeployGuestRunner(ctx, guestprobe.RunnerDeploymentRequest{
		SSHProgram: config.GuestReadiness.SSHProgram, SFTPProgram: guestprobe.DefaultSFTPProgram,
		Port: config.Network.SSHHostPort, Credentials: credentials, RunDir: runDir,
		RunnerBinaryPath: inputs.GuestRunnerProgram, RunnerSHA256: runnerDigest, Timeout: 10 * time.Minute,
	})
	if err != nil {
		return nil, fmt.Errorf("deploy pinned guest runner: %w", err)
	}
	session := guestprobe.GuestCommandSession{
		SSHProgram: config.GuestReadiness.SSHProgram, SFTPProgram: guestprobe.DefaultSFTPProgram,
		Port: config.Network.SSHHostPort, Credentials: credentials, RunDir: runDir,
		Deployment: deployment, Timeout: 30 * time.Minute,
	}
	transfer, err := guestprobe.TransferProvisioningArtifacts(ctx, guestprobe.ProvisioningArtifactTransferRequest{
		Session: session, PlanID: fetched.PlanID, Artifacts: fetched.Artifacts,
	})
	if err != nil {
		_ = guestprobe.CleanupDeployedGuestRunner(context.Background(), session)
		return nil, fmt.Errorf("transfer pinned provisioning artifacts: %w", err)
	}
	stage := &ProvisioningStage{
		PlanID: fetched.PlanID, PlanSHA256: fetched.PlanSHA256, Downloads: fetched.Artifacts,
		Transfer: transfer, Packages: append([]provisioning.Package(nil), manifest.Packages...),
	}
	record := provisioningStageRecord{SchemaVersion: 1, RunID: config.RunID, Stage: *stage, GuestRunner: deployment}
	if err := writeProvisioningStageRecord(runDir, record); err != nil {
		_ = guestprobe.CleanupProvisioningArtifacts(context.Background(), session, transfer)
		_ = guestprobe.CleanupDeployedGuestRunner(context.Background(), session)
		return nil, fmt.Errorf("persist provisioning stage evidence: %w", err)
	}
	if len(manifest.Packages) != 0 {
		installation, installErr := guestprobe.InstallProvisioningPackages(ctx, session, config.RunID, manifest, transfer)
		if len(installation.Packages) != 0 {
			stage.Install = &installation
			installRecord := provisioningInstallRecord{
				SchemaVersion: 1, RunID: config.RunID, PlanID: fetched.PlanID,
				PlanSHA256: fetched.PlanSHA256, Result: installation,
			}
			if err := writeProvisioningInstallRecord(runDir, installRecord); err != nil {
				_ = guestprobe.CleanupProvisioningArtifacts(context.Background(), session, transfer)
				_ = guestprobe.CleanupDeployedGuestRunner(context.Background(), session)
				return stage, fmt.Errorf("persist provisioning installation evidence: %w", err)
			}
		}
		if installErr != nil {
			_ = guestprobe.CleanupProvisioningArtifacts(context.Background(), session, transfer)
			_ = guestprobe.CleanupDeployedGuestRunner(context.Background(), session)
			return stage, fmt.Errorf("install pinned guest packages: %w", installErr)
		}
	}
	if config.ValidationReadiness != nil {
		prewarm, prewarmErr := runNativeSmokePrewarm(ctx, config, expected)
		if prewarmErr != nil {
			recordErr := writeNativeSmokePrewarmFailureRecord(runDir, config.RunID, prewarmErr)
			_ = guestprobe.CleanupProvisioningArtifacts(context.Background(), session, transfer)
			_ = guestprobe.CleanupDeployedGuestRunner(context.Background(), session)
			if recordErr != nil {
				return stage, errors.Join(fmt.Errorf("prewarm the pinned Swift module cache in the Cloud guest: %w", prewarmErr), fmt.Errorf("persist private native-smoke failure evidence: %w", recordErr))
			}
			return stage, fmt.Errorf("prewarm the pinned Swift module cache in the Cloud guest: %w", prewarmErr)
		}
		if err := attachNativeSmokePrewarm(runDir, config.RunID, stage, prewarm); err != nil {
			_ = guestprobe.CleanupProvisioningArtifacts(context.Background(), session, transfer)
			_ = guestprobe.CleanupDeployedGuestRunner(context.Background(), session)
			return stage, err
		}
	}
	return stage, nil
}

func stageCloudNativeToolchainStream(ctx context.Context, inputs Inputs, config supervisor.DaemonConfig, manifest provisioning.Manifest, expected supervisor.OSReadyEvidence) (*ProvisioningStage, error) {
	if config.GuestReadiness == nil ||
		(config.Network.Mode != supervisor.NetworkModeProvisioning && config.Network.Mode != supervisor.NetworkModeOfflineValidation) ||
		config.ValidationReadiness == nil {
		return nil, errors.New("streamed Cloud toolchain requires restricted guest SSH readiness and native validation")
	}
	resourceRoot := inputs.ToolchainResourceRoot
	if resourceRoot == "" {
		var err error
		resourceRoot, err = os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("resolve Cloud toolchain streamer root: %w", err)
		}
	}
	if !filepath.IsAbs(resourceRoot) || filepath.Clean(resourceRoot) != resourceRoot {
		return nil, errors.New("Cloud toolchain streamer root must be an absolute clean directory")
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("encode streamed toolchain manifest: %w", err)
	}
	manifestDigest := sha256.Sum256(manifestBytes)
	stage := &ProvisioningStage{PlanID: manifest.PlanID, PlanSHA256: hex.EncodeToString(manifestDigest[:])}
	runDir := filepath.Dir(config.QEMU.QMPPath)
	credentials := guestprobe.Credentials{
		Username: config.GuestReadiness.Username, IdentityFile: config.GuestReadiness.IdentityFile,
		KnownHostsFile: config.GuestReadiness.KnownHostsFile, HostKeyAlias: config.GuestReadiness.HostKeyAlias,
	}
	buildVolumeMode := guestprobe.MacOSBuildVolumeModeSparse
	prepareBeforeReuse := false
	if limits, limitsErr := runtimeconfig.ReadHostLimits(); limitsErr == nil {
		stage.HostMemoryAvailableBytes = limits.AvailableMemoryBytes
		stage.HostMemorySource = limits.Source
		buildVolumeMode, prepareBeforeReuse = planToolchainBuildVolume(limits)
	} else {
		stage.HostMemorySource = "unavailable"
	}
	stage.BuildVolumeMode = buildVolumeMode
	bootstrapBuildVolume := func() error {
		accountBootstrap, bootstrapErr := guestprobe.BootstrapMacOSAccount(ctx, guestprobe.MacOSAccountBootstrapRequest{
			SSHProgram: config.GuestReadiness.SSHProgram, ResourceRoot: resourceRoot,
			Port: config.Network.SSHHostPort, Credentials: macOSAccountBootstrapCredentials(credentials), RunDir: runDir,
			ExpectedOSVersion: expected.GuestOSVersion, ExpectedOSBuild: expected.GuestOSBuild,
			ExpectedArchitecture: expected.GuestArchitecture, BuildVolumeMode: buildVolumeMode, Timeout: 10 * time.Minute,
		})
		if bootstrapErr != nil {
			return bootstrapErr
		}
		stage.FirstBootAccountBootstrap = &accountBootstrap
		return nil
	}
	if prepareBeforeReuse {
		if err := bootstrapBuildVolume(); err != nil {
			return stage, fmt.Errorf("prepare the measured-headroom RAM-backed APFS build volume before native toolchain reuse: %w", err)
		}
	}
	prewarm, prewarmErr := runNativeSmokePrewarm(ctx, config, expected)
	if prewarmErr == nil && prewarm.Evaluation.Passed {
		stage.ExistingToolchainReused = true
		if !prepareBeforeReuse {
			stage.BuildVolumeMode = "existing"
		}
	} else {
		// First-boot SSH setup creates the macemu account before OS_READY and
		// deliberately skips the build volume there. Low-memory Cloud hosts
		// retain reuse-first behavior and prepare storage only if provisioning is
		// actually needed.
		if stage.FirstBootAccountBootstrap == nil {
			if err := bootstrapBuildVolume(); err != nil {
				return stage, fmt.Errorf("bootstrap Cloud guest account and selected APFS build volume: %w", err)
			}
		}
		stream, streamErr := guestprobe.StreamAppleToolchain(ctx, guestprobe.AppleToolchainStreamRequest{
			SSHProgram: config.GuestReadiness.SSHProgram, PythonProgram: "/usr/bin/python3", ResourceRoot: resourceRoot,
			Port: config.Network.SSHHostPort, Credentials: credentials, RunDir: runDir,
			ExpectedOSVersion: expected.GuestOSVersion, ExpectedOSBuild: expected.GuestOSBuild,
			ExpectedArchitecture: expected.GuestArchitecture, BuildVolumeStorage: stage.FirstBootAccountBootstrap.BuildVolumeStorage,
			Timeout: 20 * time.Minute,
		})
		if streamErr != nil {
			if prewarmErr != nil {
				return stage, fmt.Errorf("reuse probe failed (%v), then stream pinned Apple CLT/SDK subsets into the Cloud guest: %w", prewarmErr, streamErr)
			}
			return stage, fmt.Errorf("stream pinned Apple CLT/SDK subsets into the Cloud guest after the existing toolchain failed its native probe: %w", streamErr)
		}
		stage.NativeToolchainStream = &stream
		runtimeEvidence, runtimeErr := guestprobe.VerifyAppleCLTRuntime(ctx, guestprobe.Request{
			SSHProgram: config.GuestReadiness.SSHProgram, Port: config.Network.SSHHostPort,
			Credentials: credentials, RunDir: runDir,
			ExpectedOSVersion: expected.GuestOSVersion, ExpectedOSBuild: expected.GuestOSBuild,
			ExpectedArchitecture: expected.GuestArchitecture, Timeout: 12 * time.Minute,
		})
		if runtimeErr != nil {
			return stage, fmt.Errorf("verify the pinned Apple CLT runtime on the guest build volume: %w", runtimeErr)
		}
		stage.NativeToolchainRuntime = &runtimeEvidence
		if err := writeNativeToolchainStreamRecord(runDir, config.RunID, *stage); err != nil {
			return stage, fmt.Errorf("persist Cloud native toolchain stream evidence: %w", err)
		}
		prewarm, err = runNativeSmokePrewarm(ctx, config, expected)
		if err != nil {
			recordErr := writeNativeSmokePrewarmFailureRecord(runDir, config.RunID, err)
			if recordErr != nil {
				return stage, errors.Join(fmt.Errorf("prewarm the pinned Swift module cache in the Cloud guest: %w", err), fmt.Errorf("persist private native-smoke failure evidence: %w", recordErr))
			}
			return stage, fmt.Errorf("prewarm the pinned Swift module cache in the Cloud guest: %w", err)
		}
	}
	if err := attachNativeSmokePrewarm(runDir, config.RunID, stage, prewarm); err != nil {
		return stage, err
	}
	return stage, nil
}

func macOSAccountBootstrapCredentials(credentials guestprobe.Credentials) guestprobe.Credentials {
	credentials.Username = "root"
	return credentials
}

func runNativeSmokePrewarm(ctx context.Context, config supervisor.DaemonConfig, expected supervisor.OSReadyEvidence) (guestprobe.NativeSmokeResult, error) {
	if config.GuestReadiness == nil || config.ValidationReadiness == nil {
		return guestprobe.NativeSmokeResult{}, errors.New("native-smoke prewarm requires guest and validation readiness configuration")
	}
	runDir := filepath.Dir(config.QEMU.QMPPath)
	credentials := guestprobe.Credentials{
		Username: config.GuestReadiness.Username, IdentityFile: config.GuestReadiness.IdentityFile,
		KnownHostsFile: config.GuestReadiness.KnownHostsFile, HostKeyAlias: config.GuestReadiness.HostKeyAlias,
	}
	prewarmCtx, cancel := context.WithTimeout(ctx, nativeSmokeProvisioningTimeout)
	defer cancel()
	prewarm, err := guestprobe.ProbeNativeSmoke(prewarmCtx, guestprobe.Request{
		SSHProgram: config.GuestReadiness.SSHProgram, Port: config.Network.SSHHostPort,
		Credentials: credentials, RunDir: runDir,
		ExpectedOSVersion: expected.GuestOSVersion, ExpectedOSBuild: expected.GuestOSBuild,
		ExpectedArchitecture: expected.GuestArchitecture, Timeout: nativeSmokeProvisioningTimeout,
	})
	if err != nil {
		return guestprobe.NativeSmokeResult{}, err
	}
	return prewarm, nil
}

func attachNativeSmokePrewarm(runDir, runID string, stage *ProvisioningStage, prewarm guestprobe.NativeSmokeResult) error {
	prewarmEvidence := &nativeSmokePrewarmEvidence{
		SourceSHA256: prewarm.Observation.SourceSHA256, CompilerToolchainID: prewarm.Observation.CompilerToolchainID,
		CompilerVersion: prewarm.Observation.CompilerVersion, SDKIdentity: prewarm.Observation.SDKIdentity,
		SDKPath: prewarm.Observation.SDKPath, CompileTarget: prewarm.Observation.CompileTarget,
		CompileExitCode:  prewarm.Observation.Compile.ExitCode,
		ExecutableSHA256: prewarm.Observation.ExecutableSHA256, Passed: prewarm.Evaluation.Passed,
		ExecutionExitCode: prewarm.Observation.Execution.ExitCode,
		Evaluation:        prewarm.Evaluation,
	}
	if !prewarm.Evaluation.Passed {
		prewarmEvidence.CompilerOutput = prewarm.Observation.CompilerOutput
		prewarmEvidence.ExecutionStdout = prewarm.Observation.ExecutionStdout
		prewarmEvidence.ExecutionStderr = prewarm.Observation.ExecutionStderr
	}
	stage.NativeSmokePrewarm = prewarmEvidence
	if err := writeNativeSmokePrewarmRecord(runDir, runID, *stage.NativeSmokePrewarm); err != nil {
		return fmt.Errorf("persist Cloud guest native-smoke prewarm evidence: %w", err)
	}
	if !prewarm.Evaluation.Passed {
		return errors.New("Cloud guest native-smoke prewarm did not pass the fixed profile assertions")
	}
	evidence, err := supervisor.NativeReadinessEvidenceFromProbe(runDir, prewarm)
	if err != nil {
		return fmt.Errorf("persist native-smoke executable evidence: %w", err)
	}
	stage.NativeReadiness = &evidence
	return nil
}

func provisioningStorageReservationBytes(manifest provisioning.Manifest) (uint64, error) {
	if err := manifest.Validate(); err != nil {
		return 0, err
	}
	var total uint64
	for _, artifact := range manifest.Artifacts {
		if ^uint64(0)-total < artifact.SizeBytes {
			return 0, errors.New("provisioning artifact storage bound overflowed")
		}
		total += artifact.SizeBytes
		if ^uint64(0)-total < artifactAllocationSlack {
			return 0, errors.New("provisioning artifact allocation slack overflowed")
		}
		total += artifactAllocationSlack
	}
	return total, nil
}

func provisioningStorageProgressReporter(ctx context.Context, runID, socketPath string) func(uint64, bool) error {
	return func(allocatedBytes uint64, complete bool) error {
		response, err := supervisor.Control(ctx, socketPath, supervisor.ControlRequest{
			Version: supervisor.ControlProtocolVersion, RunID: runID, Operation: "storage_progress",
			StorageProgress: &supervisor.ControlStorageProgress{
				Component: storage.ComponentDownloadExtractionPeak, AllocatedBytes: allocatedBytes, Complete: complete,
			},
		})
		if err != nil {
			return err
		}
		if response.OperationStatus != "succeeded" {
			return errors.New(response.Error)
		}
		return nil
	}
}

func digestGuestRunner(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("guest runner path must be absolute and clean")
	}
	before, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > 64<<20 || before.Mode().Perm()&0o111 == 0 || before.Mode().Perm()&0o022 != 0 {
		return "", errors.New("guest runner must be an executable regular non-symlink file no larger than 64 MiB")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) || opened.Size() != before.Size() {
		return "", errors.New("guest runner changed while opening")
	}
	hash := sha256.New()
	readBytes, err := io.Copy(hash, io.LimitReader(file, (64<<20)+1))
	if err != nil {
		return "", err
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || after.Size() != before.Size() || readBytes != before.Size() {
		return "", errors.New("guest runner changed while hashing")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func writeProvisioningStageRecord(runDir string, record provisioningStageRecord) error {
	privateDir := filepath.Join(runDir, "private")
	if err := os.Mkdir(privateDir, 0o700); err != nil {
		return fmt.Errorf("create private evidence directory: %w", err)
	}
	if err := requirePrivateRunDirectory(privateDir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	path := filepath.Join(privateDir, "provisioning-stage.json")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	dir, err := os.Open(privateDir)
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if err := errors.Join(syncErr, closeErr); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func writeProvisioningInstallRecord(runDir string, record provisioningInstallRecord) error {
	privateDir := filepath.Join(runDir, "private")
	if err := requirePrivateRunDirectory(privateDir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	path := filepath.Join(privateDir, "provisioning-install.json")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	dir, err := os.Open(privateDir)
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if err := errors.Join(syncErr, closeErr); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func writeNativeSmokePrewarmRecord(runDir, runID string, evidence nativeSmokePrewarmEvidence) error {
	privateDir := filepath.Join(runDir, "private")
	if err := ensurePrivateRunDirectory(privateDir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(nativeSmokePrewarmRecord{SchemaVersion: 1, RunID: runID, Evidence: evidence}, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	path := filepath.Join(privateDir, "native-smoke-prewarm.json")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	dir, err := os.Open(privateDir)
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func writeNativeSmokePrewarmFailureRecord(runDir, runID string, cause error) error {
	if cause == nil {
		return errors.New("native-smoke prewarm failure is missing")
	}
	privateDir := filepath.Join(runDir, "private")
	if err := ensurePrivateRunDirectory(privateDir); err != nil {
		return err
	}
	errorCode := "NATIVE_SMOKE_PREWARM_FAILED"
	var probeFailure *guestprobe.ProbeError
	if errors.As(cause, &probeFailure) && probeFailure.Code != "" {
		errorCode = probeFailure.Code
	}
	detail := cause.Error()
	if len(detail) > maximumNativeSmokePrewarmFailureErrorBytes {
		detail = strings.ToValidUTF8(detail[:maximumNativeSmokePrewarmFailureErrorBytes], "") + "…"
	}
	data, err := json.MarshalIndent(nativeSmokePrewarmFailureRecord{
		SchemaVersion: 1, RunID: runID, ErrorCode: errorCode, Error: detail,
		ObservedAtUTC: time.Now().UTC().Format(time.RFC3339Nano),
	}, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	path := filepath.Join(privateDir, "native-smoke-prewarm-failure.json")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	dir, err := os.Open(privateDir)
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func writeNativeToolchainStreamRecord(runDir, runID string, stage ProvisioningStage) error {
	if stage.NativeToolchainStream == nil || stage.NativeToolchainRuntime == nil || stage.PlanID == "" || len(stage.PlanSHA256) != 64 ||
		strings.ToLower(stage.PlanSHA256) != stage.PlanSHA256 {
		return errors.New("native toolchain stream and runtime evidence are incomplete")
	}
	if _, err := hex.DecodeString(stage.PlanSHA256); err != nil {
		return errors.New("native toolchain stream evidence has an invalid plan digest")
	}
	privateDir := filepath.Join(runDir, "private")
	if err := ensurePrivateRunDirectory(privateDir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(nativeToolchainStreamRecord{
		SchemaVersion: 1, RunID: runID, PlanID: stage.PlanID, PlanSHA256: stage.PlanSHA256,
		AccountBootstrap: stage.FirstBootAccountBootstrap, Stream: *stage.NativeToolchainStream,
		Runtime: *stage.NativeToolchainRuntime,
	}, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	path := filepath.Join(privateDir, "native-toolchain-stream.json")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	dir, err := os.Open(privateDir)
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func requirePrivateRunDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return errors.New("private evidence directory must be a mode-0700 non-symlink directory")
	}
	return nil
}

func ensurePrivateRunDirectory(path string) error {
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create private evidence directory: %w", err)
	}
	return requirePrivateRunDirectory(path)
}

func stopAfterProvisioningFailure(ctx context.Context, result Result, config supervisor.DaemonConfig, cause error, runID, runRoot string) (Result, error) {
	cleanupTimeout := time.Duration(config.QEMU.GracefulStopTimeout + 40*time.Second)
	cleanupCtx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	recovered, err := stopAndRead(cleanupCtx, config, runRoot)
	if err != nil {
		return result, startError("PROVISIONING_STOP_UNCONFIRMED", 4, errors.Join(cause, err))
	}
	result.Recovered = &recovered
	result.ProcessRunning = false
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return result, startError("USER_CANCELLED", 7, errors.New("vm start was cancelled and the provisioning run was stopped"))
		}
		return result, startError("PROVISIONING_TIMEOUT", 6, cause)
	}
	return result, startError("PROVISIONING_FAILED", 4, fmt.Errorf("run %s was stopped after provisioning failed (%s): %w", runID, recovered.Outcome, cause))
}

func recoveredRunPointer(run supervisor.RecoveredRun) *supervisor.RecoveredRun {
	if run.RunID == "" {
		return nil
	}
	return &run
}
