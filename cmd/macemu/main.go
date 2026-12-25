package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zxcv859500/macemu/internal/artifactsexport"
	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/supervisor"
	"github.com/zxcv859500/macemu/internal/vmstart"
)

const cliSchemaVersion = 1

var requestGuestShutdown = guestprobe.RequestShutdown

type cliResponse struct {
	SchemaVersion           int                                       `json:"schema_version"`
	Operation               string                                    `json:"operation"`
	OperationStatus         string                                    `json:"operation_status"`
	ErrorCode               string                                    `json:"error_code,omitempty"`
	ShutdownRequestError    string                                    `json:"shutdown_request_error,omitempty"`
	RunID                   string                                    `json:"run_id,omitempty"`
	ProcessRunning          *bool                                     `json:"process_running,omitempty"`
	SupervisorPID           int                                       `json:"supervisor_pid,omitempty"`
	QEMUStatus              *supervisor.Status                        `json:"qemu_status,omitempty"`
	StopResult              *supervisor.StopResult                    `json:"stop_result,omitempty"`
	ScreenDumpPath          string                                    `json:"screen_dump_path,omitempty"`
	SerialBytesSent         int                                       `json:"serial_bytes_sent,omitempty"`
	OSReady                 *supervisor.OSReadyEvidence               `json:"os_ready,omitempty"`
	ValidationReady         *supervisor.NativeReadinessEvidence       `json:"validation_ready,omitempty"`
	RunState                *supervisor.LifecycleState                `json:"run_state,omitempty"`
	RunOutcome              *supervisor.RunOutcome                    `json:"run_outcome,omitempty"`
	Finalization            string                                    `json:"finalization,omitempty"`
	Result                  *supervisor.FinalRunResult                `json:"result,omitempty"`
	Job                     *supervisor.ControlJobResponse            `json:"job,omitempty"`
	GarbageCollection       *supervisor.GarbageCollectionResult       `json:"garbage_collection,omitempty"`
	AccessProfileCompaction *supervisor.AccessProfileCompactionResult `json:"access_profile_compaction,omitempty"`
	RetainedCompaction      *supervisor.RetainedEACSCompactionResult  `json:"retained_compaction,omitempty"`
	RetainedEACSFinish      *supervisor.RetainedEACSFinishResult      `json:"retained_eacs_finish,omitempty"`
	ArtifactExport          *artifactsexport.Result                   `json:"artifact_export,omitempty"`
	Provisioning            *vmstart.ProvisioningStage                `json:"provisioning,omitempty"`
	NativeValidationStarted bool                                      `json:"native_validation_started,omitempty"`
	QualificationMode       bool                                      `json:"qualification_mode,omitempty"`
	SSHHostPort             int                                       `json:"ssh_host_port,omitempty"`
	QualificationVNCPort    int                                       `json:"qualification_vnc_port,omitempty"`
	SerialLogPath           string                                    `json:"serial_log_path,omitempty"`
	EvidenceBoundary        string                                    `json:"evidence_boundary,omitempty"`
	Error                   string                                    `json:"error,omitempty"`
}

type controlArgs struct {
	operation                           string
	config                              string
	runID                               string
	provisioningManifest                string
	qualification                       bool
	retainForEACS                       bool
	resumeEACSRunID                     string
	forkEACSRunID                       string
	allowCrossBackendEACSFork           bool
	allowCrossBackendEACSResume         bool
	rangeBackedBaseMap                  string
	rangeBackedBaseStrict               bool
	rangeBackedSourcePageCacheBytes     uint64
	rangeBackedDeflateCacheBudgetBytes  uint64
	reclaimSourcePageCache              bool
	seedEACSAuxRunID                    string
	qualificationDisplay                string
	qualificationWriteBudgetBytes       uint64
	qualificationJobArtifactBudgetBytes uint64
	bootstrapHosts                      []string
	qualificationCredentialRef          string
	qualificationHostKeyRef             string
	serialInput                         string
	serialInputSet                      bool
}

func main() {
	os.Exit(mainWithSignals())
}

func mainWithSignals() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, os.Args[1:], os.Stdout)
}

// run emits exactly one versioned JSON object to stdout for every invocation.
func run(ctx context.Context, args []string, stdout io.Writer) int {
	if len(args) > 0 && args[0] == "restore-source-map" {
		return runRestoreSourceMapCLI(ctx, args[1:], stdout)
	}
	if len(args) > 0 && args[0] == "range-map-rechunk" {
		return runRangeMapRechunkCLI(ctx, args[1:], stdout)
	}
	if len(args) > 0 && args[0] == "range-map-pack-local" {
		return runRangeMapPackLocalCLI(ctx, args[1:], stdout)
	}
	if len(args) > 0 && args[0] == "range-map-verify-local" {
		return runRangeMapVerifyLocalCLI(ctx, args[1:], stdout)
	}
	if len(args) > 0 && args[0] == "range-map-compress" {
		return runRangeMapCompressCLI(ctx, args[1:], stdout)
	}
	if len(args) > 0 && args[0] == "range-map-compress-indexes" {
		return runRangeMapCompressIndexesCLI(ctx, args[1:], stdout)
	}
	if len(args) > 0 && args[0] == "deflate-read" {
		return runDeflateReadCLI(ctx, args[1:], stdout)
	}
	if len(args) > 0 && args[0] == "deflate-index" {
		return runDeflateIndexCLI(ctx, args[1:], stdout)
	}
	if len(args) > 0 && args[0] == "deflate-restride" {
		return runDeflateRestrideCLI(args[1:], stdout)
	}
	if len(args) > 0 && args[0] == "udif-read" {
		return runUDIFReadCLI(ctx, args[1:], stdout)
	}
	if len(args) > 0 && args[0] == "image" {
		return runImageCLI(ctx, args, stdout)
	}
	if len(args) > 0 && args[0] == "artifacts" {
		return runArtifactsCLI(args, stdout)
	}
	if len(args) > 0 && args[0] == "gc" {
		return runGarbageCollectionCLI(args, stdout)
	}
	if len(args) > 0 && args[0] == "backend" {
		return runBackendProfile(args, stdout)
	}
	if len(args) > 0 && args[0] == "job" {
		return runJobCLI(ctx, args, stdout)
	}
	parsed, err := parseArgs(args)
	response := cliResponse{SchemaVersion: cliSchemaVersion, OperationStatus: "failed"}
	if parsed.operation != "" {
		response.Operation = parsed.operation
	}
	if err != nil {
		response.Error = err.Error()
		return encodeResponse(stdout, response, 2)
	}
	if parsed.operation == "start" {
		return runVMStart(ctx, parsed, stdout)
	}
	if parsed.operation == "provision" {
		return runVMProvision(ctx, parsed, stdout)
	}
	if parsed.operation == "compact" {
		return runVMCompact(ctx, parsed, stdout)
	}
	if parsed.operation == "finish-eacs" {
		return runVMFinishEACS(ctx, parsed, stdout)
	}

	configPath := parsed.config
	if parsed.runID != "" {
		response.RunID = parsed.runID
		configPath, err = configPathForRun(parsed.runID, os.Getenv("MACEMU_RUN_ROOT"))
		if err != nil {
			response.Error = err.Error()
			response.ErrorCode = runLookupErrorCode(err)
			return encodeResponse(stdout, response, 3)
		}
	}
	config, err := supervisor.ReadDaemonConfig(configPath)
	if err != nil {
		response.Error = err.Error()
		if parsed.runID != "" && errors.Is(err, os.ErrNotExist) {
			response.RunID = parsed.runID
			response.ErrorCode = "RUN_CONFIG_MISSING"
			if recovered, journalErr := supervisor.ReadJournal(filepath.Join(filepath.Dir(configPath), "journal"), parsed.runID); journalErr == nil {
				applyRecoveredRun(&response, recovered)
				if recovered.State == supervisor.StateFinished && recovered.Finalization == "complete" &&
					(parsed.operation == "status" || parsed.operation == "stop") {
					response.OperationStatus = "succeeded"
					response.Error = ""
					response.ErrorCode = ""
					response.ProcessRunning = boolPointer(false)
					return encodeResponse(stdout, response, 0)
				}
			}
			response.Error = "RUN_CONFIG_MISSING: the run directory exists, but its daemon config is unavailable; a finalized journal may still provide the last recorded result"
			return encodeResponse(stdout, response, 3)
		}
		return encodeResponse(stdout, response, 2)
	}
	if parsed.runID != "" && config.RunID != parsed.runID {
		response.Error = "resolved daemon config run_id does not match --run"
		return encodeResponse(stdout, response, 2)
	}
	response.Operation = parsed.operation
	response.RunID = config.RunID
	if parsed.operation == "stop" {
		if recovered, journalErr := readRecoveredRun(config); journalErr == nil &&
			recovered.State != supervisor.StateFinished && recovered.OSReady != nil && config.GuestReadiness != nil {
			requestCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			ready := recovered.OSReady
			requestErr := requestGuestShutdown(requestCtx, guestprobe.Request{
				SSHProgram: config.GuestReadiness.SSHProgram,
				Port:       config.Network.SSHHostPort,
				Credentials: guestprobe.Credentials{
					Username: config.GuestReadiness.Username, IdentityFile: config.GuestReadiness.IdentityFile,
					KnownHostsFile: config.GuestReadiness.KnownHostsFile, HostKeyAlias: config.GuestReadiness.HostKeyAlias,
				},
				RunDir: filepath.Dir(config.QEMU.QMPPath), ExpectedOSVersion: ready.GuestOSVersion,
				ExpectedOSBuild: ready.GuestOSBuild, ExpectedArchitecture: ready.GuestArchitecture,
				Timeout: 15 * time.Second,
			})
			cancel()
			if requestErr != nil {
				response.ShutdownRequestError = requestErr.Error()
			}
		}
	}

	controlOperation := parsed.operation
	if parsed.operation == "input" {
		controlOperation = "serial_write"
	} else if parsed.operation == "interrupt" {
		controlOperation = "serial_interrupt"
	}
	control, controlErr := supervisor.Control(ctx, config.ControlSocketPath, supervisor.ControlRequest{
		Version: supervisor.ControlProtocolVersion, RunID: config.RunID, Operation: controlOperation,
		SerialInput: parsed.serialInput,
	})
	if controlErr != nil {
		if recovered, journalErr := readRecoveredRun(config); journalErr == nil &&
			recovered.State == supervisor.StateFinished && recovered.Finalization == "complete" &&
			(parsed.operation == "status" || parsed.operation == "stop") {
			response.OperationStatus = "succeeded"
			response.ProcessRunning = boolPointer(false)
			applyRecoveredRun(&response, recovered)
			return encodeResponse(stdout, response, 0)
		}
		response.Error = controlErr.Error()
		return encodeResponse(stdout, response, operationErrorCode(ctx, controlErr))
	}
	response.OperationStatus = control.OperationStatus
	response.ProcessRunning = boolPointer(control.ProcessRunning)
	response.QEMUStatus = control.QEMUStatus
	response.ScreenDumpPath = control.ScreenDumpPath
	response.SerialBytesSent = control.SerialBytesSent
	response.StopResult = control.StopResult
	if control.OperationStatus != "succeeded" {
		response.Error = control.Error
		if recovered, journalErr := readRecoveredRun(config); journalErr == nil {
			applyRecoveredRun(&response, recovered)
		}
		return encodeResponse(stdout, response, 4)
	}
	if parsed.operation == "input" || parsed.operation == "interrupt" {
		return encodeResponse(stdout, response, 0)
	}

	recovered, err := readRecoveredRun(config)
	if err != nil {
		response.OperationStatus = "failed"
		response.Error = fmt.Sprintf("read run journal: %v", err)
		return encodeResponse(stdout, response, 4)
	}
	if parsed.operation == "stop" && (recovered.State != supervisor.StateFinished || recovered.Finalization != "complete") {
		recovered, err = finalizeAndWaitRun(config)
		if err != nil {
			response.OperationStatus = "failed"
			response.Error = err.Error()
			applyRecoveredRun(&response, recovered)
			return encodeResponse(stdout, response, 4)
		}
	}
	if parsed.operation == "stop" && (recovered.State != supervisor.StateFinished || recovered.Finalization != "complete") {
		response.OperationStatus = "failed"
		response.Error = "supervisor reported stop success without a complete final run journal"
		applyRecoveredRun(&response, recovered)
		return encodeResponse(stdout, response, 4)
	}
	applyRecoveredRun(&response, recovered)
	return encodeResponse(stdout, response, 0)
}

func runVMCompact(ctx context.Context, parsed controlArgs, stdout io.Writer) int {
	response := cliResponse{
		SchemaVersion: cliSchemaVersion, Operation: "compact", OperationStatus: "failed", RunID: parsed.runID,
	}
	result, err := supervisor.CompactRetainedEACS(ctx, os.Getenv("MACEMU_RUN_ROOT"), parsed.runID, parsed.reclaimSourcePageCache)
	response.RetainedCompaction = &result
	if err != nil {
		response.Error = err.Error()
		return encodeResponse(stdout, response, operationErrorCode(ctx, err))
	}
	response.OperationStatus = "succeeded"
	return encodeResponse(stdout, response, 0)
}

func runVMFinishEACS(ctx context.Context, parsed controlArgs, stdout io.Writer) int {
	response := cliResponse{
		SchemaVersion: cliSchemaVersion, Operation: "finish-eacs", OperationStatus: "failed", RunID: parsed.runID,
	}
	restoreProgram := os.Getenv("MACEMU_RESTORE_PROGRAM")
	if restoreProgram == "" {
		response.Error = "MACEMU_RESTORE_PROGRAM must name the pinned private reims-restore executable"
		return encodeResponse(stdout, response, 2)
	}
	result, err := supervisor.FinishRetainedEACS(ctx, os.Getenv("MACEMU_RUN_ROOT"), parsed.runID, restoreProgram)
	response.RetainedEACSFinish = &result
	if err != nil {
		response.Error = err.Error()
		return encodeResponse(stdout, response, operationErrorCode(ctx, err))
	}
	response.OperationStatus = "succeeded"
	return encodeResponse(stdout, response, 0)
}

func finalizeAndWaitRun(config supervisor.DaemonConfig) (supervisor.RecoveredRun, error) {
	deadline := jobShutdownWait(config)
	if deadline <= 0 {
		deadline = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	if recovered, err := readRecoveredRun(config); err == nil && recovered.State == supervisor.StateFinished && recovered.Finalization == "complete" {
		return recovered, nil
	}
	for {
		control, err := supervisor.Control(ctx, config.ControlSocketPath, supervisor.ControlRequest{
			Version: supervisor.ControlProtocolVersion, RunID: config.RunID, Operation: "finalize",
		})
		if err != nil {
			if recovered, readErr := readRecoveredRun(config); readErr == nil {
				if recovered.State == supervisor.StateFinished && recovered.Finalization == "complete" {
					return recovered, nil
				}
				if recovered.State == supervisor.StateStopping || recovered.State == supervisor.StateFinished {
					if err := ctx.Err(); err != nil {
						return recovered, fmt.Errorf("wait for run finalization after control socket closed: %w", err)
					}
					// The supervisor may close its socket after QEMU exits but before
					// the durable FINISHED journal record is committed. Keep polling
					// the journal within the same bounded stop deadline.
					waitForRunFinalizationTick(ctx)
					continue
				}
				return recovered, fmt.Errorf("request run finalization: %w", err)
			}
			return supervisor.RecoveredRun{}, fmt.Errorf("request run finalization: %w", err)
		}
		if control.OperationStatus == "succeeded" {
			break
		}
		if !control.ProcessRunning {
			recovered, _ := readRecoveredRun(config)
			return recovered, fmt.Errorf("request run finalization: %s", control.Error)
		}
		if err := ctx.Err(); err != nil {
			recovered, _ := readRecoveredRun(config)
			return recovered, fmt.Errorf("request run finalization while QEMU was stopping: %w", err)
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-timer.C:
		}
	}
	for {
		recovered, readErr := readRecoveredRun(config)
		if readErr == nil && recovered.State == supervisor.StateFinished && recovered.Finalization == "complete" {
			return recovered, nil
		}
		if err := ctx.Err(); err != nil {
			return recovered, fmt.Errorf("wait for durable run finalization: %w", err)
		}
		waitForRunFinalizationTick(ctx)
	}
}

func waitForRunFinalizationTick(ctx context.Context) {
	timer := time.NewTimer(25 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func runVMStart(ctx context.Context, parsed controlArgs, stdout io.Writer) int {
	response := cliResponse{
		SchemaVersion: cliSchemaVersion, Operation: "start", OperationStatus: "failed",
	}
	result, err := vmstart.Start(ctx, vmstart.Inputs{
		RuntimePath: parsed.config, ProvisioningManifestPath: parsed.provisioningManifest,
		Qualification: parsed.qualification, QualificationDisplay: parsed.qualificationDisplay,
		RetainForEACS:                       parsed.retainForEACS,
		ResumeEACSRunID:                     parsed.resumeEACSRunID,
		ForkEACSRunID:                       parsed.forkEACSRunID,
		AllowCrossBackendEACSFork:           parsed.allowCrossBackendEACSFork,
		AllowCrossBackendEACSResume:         parsed.allowCrossBackendEACSResume,
		RangeBackedBaseManifestPath:         parsed.rangeBackedBaseMap,
		RangeBackedBaseStrict:               parsed.rangeBackedBaseStrict,
		RangeBackedSourcePageCacheBytes:     parsed.rangeBackedSourcePageCacheBytes,
		RangeBackedDeflateCacheBudgetBytes:  parsed.rangeBackedDeflateCacheBudgetBytes,
		EACSAuxSeedRunID:                    parsed.seedEACSAuxRunID,
		QualificationWriteBudgetBytes:       parsed.qualificationWriteBudgetBytes,
		QualificationJobArtifactBudgetBytes: parsed.qualificationJobArtifactBudgetBytes,
		BootstrapHosts:                      append([]string(nil), parsed.bootstrapHosts...),
		QualificationCredentialRef:          parsed.qualificationCredentialRef,
		QualificationHostKeyRef:             parsed.qualificationHostKeyRef,
		GuestRunnerProgram:                  os.Getenv("MACEMU_GUEST_RUNNER"),
		BackendProfilePath:                  os.Getenv("MACEMU_BACKEND_PROFILE"),
		ImageStoreDir:                       os.Getenv("MACEMU_IMAGE_STORE"), RunRoot: os.Getenv("MACEMU_RUN_ROOT"),
		SecretRoot: os.Getenv("MACEMU_SECRET_ROOT"), SecretIndexPath: os.Getenv("MACEMU_SECRET_INDEX"),
		SupervisorProgram:     os.Getenv("MACEMU_SUPERVISOR_PROGRAM"),
		BuildCacheRoot:        os.Getenv("MACEMU_BUILD_CACHE_ROOT"),
		ToolchainResourceRoot: os.Getenv("MACEMU_TOOLCHAIN_RESOURCE_ROOT"),
	})
	if result.RunID != "" {
		response.RunID = result.RunID
	}
	response.SupervisorPID = result.SupervisorPID
	response.ProcessRunning = boolPointer(result.ProcessRunning)
	response.Provisioning = result.Provisioning
	response.QualificationMode = result.Qualification
	response.SSHHostPort = result.SSHHostPort
	response.QualificationVNCPort = result.QualificationVNCPort
	response.SerialLogPath = result.SerialLogPath
	if result.Qualification {
		response.EvidenceBoundary = "QMP launch only; serial output is diagnostic and does not establish macOS boot, guest identity, authenticated SSH, or native execution."
		if result.Recovered != nil && result.Recovered.OSReady != nil {
			response.EvidenceBoundary = "Unverified candidate reached authenticated OS_READY; this qualification run is non-promotable and does not qualify the image."
		}
		if result.Recovered != nil && result.Recovered.ValidationReady != nil {
			response.EvidenceBoundary = "Unverified candidate reached authenticated OS_READY and passed native-smoke VALIDATION_READY; this non-promotable run does not qualify the image."
		}
	}
	if result.Recovered != nil {
		applyRecoveredRun(&response, *result.Recovered)
	}
	if err != nil {
		response.Error = err.Error()
		var startErr *vmstart.StartError
		if errors.As(err, &startErr) {
			return encodeResponse(stdout, response, startErr.ExitCode)
		}
		return encodeResponse(stdout, response, 4)
	}
	response.OperationStatus = "succeeded"
	return encodeResponse(stdout, response, 0)
}

func runVMProvision(ctx context.Context, parsed controlArgs, stdout io.Writer) int {
	response := cliResponse{
		SchemaVersion: cliSchemaVersion, Operation: "provision", OperationStatus: "failed", RunID: parsed.runID,
	}
	configPath, err := configPathForRun(parsed.runID, os.Getenv("MACEMU_RUN_ROOT"))
	if err != nil {
		response.Error = err.Error()
		response.ErrorCode = runLookupErrorCode(err)
		return encodeResponse(stdout, response, 3)
	}
	config, err := supervisor.ReadDaemonConfig(configPath)
	if err != nil {
		response.Error = err.Error()
		return encodeResponse(stdout, response, 2)
	}
	if config.RunID != parsed.runID {
		response.Error = "resolved daemon config run_id does not match --run"
		return encodeResponse(stdout, response, 2)
	}
	stage, err := vmstart.ProvisionExisting(ctx, config, parsed.provisioningManifest, os.Getenv("MACEMU_TOOLCHAIN_RESOURCE_ROOT"))
	response.Provisioning = stage
	if err != nil {
		response.Error = err.Error()
		return encodeResponse(stdout, response, operationErrorCode(ctx, err))
	}
	response.OperationStatus = "succeeded"
	response.NativeValidationStarted = true
	response.EvidenceBoundary = "The guest toolchain and native compile/run prewarm were verified; the supervisor accepted the independent VALIDATION_READY check. Read vm status for its final result."
	if recovered, err := readRecoveredRun(config); err == nil {
		applyRecoveredRun(&response, recovered)
		response.ProcessRunning = boolPointer(recovered.State != supervisor.StateFinished)
	}
	return encodeResponse(stdout, response, 0)
}

func parseArgs(args []string) (controlArgs, error) {
	parsed := controlArgs{}
	if len(args) < 2 || args[0] != "vm" {
		return parsed, errors.New("usage: macemu vm {start|provision|status|resume|stop|screendump|input|interrupt|compact|finish-eacs} (--config CONFIG | --run RUN_ID) [--qualification] [--retain-for-eacs] [--resume-eacs-run RUN_ID | --fork-eacs-run RUN_ID] [--qualification-allow-cross-backend-eacs-fork | --qualification-allow-cross-backend-eacs-resume] [--range-backed-base-map MANIFEST [--range-backed-base-strict]] [--qualification-display headless|reims|reims-vnc] [--provisioning-manifest MANIFEST] [--qualification-ssh-credential-ref REF --qualification-ssh-host-key-ref REF] [--qualification-write-budget-bytes BYTES] [--qualification-job-artifact-budget-bytes BYTES] [--seed-eacs-aux-run RUN_ID] [--bootstrap-host HOST ...] --json | macemu vm compact --run RUN_ID [--reclaim-source-cache] --json | macemu vm finish-eacs --run RUN_ID --json | macemu job {run|status|cancel} --run RUN_ID [--spec SPEC | --job JOB_ID] --json | macemu artifacts export --run RUN_ID --output ARCHIVE.tar --json | macemu image derive-range-map [options] --json | macemu backend profile {create|verify} [options] --json | macemu restore-source-map [options] --json | macemu range-map-rechunk [options] --json | macemu range-map-pack-local [options] --json | macemu range-map-verify-local [options] --json | macemu range-map-compress [options] --json | macemu range-map-compress-indexes [options] --json | macemu deflate-index [options] | macemu deflate-restride [options] | macemu deflate-read [options]")
	}
	parsed.operation = args[1]
	switch parsed.operation {
	case "start", "provision", "status", "resume", "stop", "screendump", "input", "interrupt", "compact", "finish-eacs":
	default:
		return parsed, fmt.Errorf("unsupported VM operation %q", parsed.operation)
	}
	jsonRequested := false
	for i := 2; i < len(args); i++ {
		switch args[i] {
		case "--config":
			if parsed.config != "" || parsed.runID != "" || i+1 >= len(args) {
				return parsed, errors.New("--config must be provided exactly once with a path")
			}
			i++
			parsed.config = args[i]
		case "--run":
			if parsed.config != "" || parsed.runID != "" || i+1 >= len(args) {
				return parsed, errors.New("--run must be provided exactly once with a run ID")
			}
			i++
			parsed.runID = args[i]
		case "--provisioning-manifest":
			if parsed.provisioningManifest != "" || i+1 >= len(args) {
				return parsed, errors.New("--provisioning-manifest must be provided exactly once with a path")
			}
			i++
			parsed.provisioningManifest = args[i]
		case "--qualification-ssh-credential-ref":
			if parsed.qualificationCredentialRef != "" || i+1 >= len(args) {
				return parsed, errors.New("--qualification-ssh-credential-ref must be provided exactly once with a secret:// reference")
			}
			i++
			parsed.qualificationCredentialRef = args[i]
		case "--qualification-ssh-host-key-ref":
			if parsed.qualificationHostKeyRef != "" || i+1 >= len(args) {
				return parsed, errors.New("--qualification-ssh-host-key-ref must be provided exactly once with a hostkey:// reference")
			}
			i++
			parsed.qualificationHostKeyRef = args[i]
		case "--qualification":
			if parsed.qualification {
				return parsed, errors.New("--qualification may be provided only once")
			}
			parsed.qualification = true
		case "--retain-for-eacs":
			if parsed.retainForEACS {
				return parsed, errors.New("--retain-for-eacs may be provided only once")
			}
			parsed.retainForEACS = true
		case "--resume-eacs-run":
			if parsed.resumeEACSRunID != "" || i+1 >= len(args) {
				return parsed, errors.New("--resume-eacs-run must be provided exactly once with a prior run ID")
			}
			i++
			parsed.resumeEACSRunID = args[i]
		case "--fork-eacs-run":
			if parsed.forkEACSRunID != "" || i+1 >= len(args) {
				return parsed, errors.New("--fork-eacs-run must be provided exactly once with a prior run ID")
			}
			i++
			parsed.forkEACSRunID = args[i]
		case "--qualification-allow-cross-backend-eacs-fork":
			if parsed.allowCrossBackendEACSFork {
				return parsed, errors.New("--qualification-allow-cross-backend-eacs-fork may be provided only once")
			}
			parsed.allowCrossBackendEACSFork = true
		case "--qualification-allow-cross-backend-eacs-resume":
			if parsed.allowCrossBackendEACSResume {
				return parsed, errors.New("--qualification-allow-cross-backend-eacs-resume may be provided only once")
			}
			parsed.allowCrossBackendEACSResume = true
		case "--range-backed-base-map":
			if parsed.rangeBackedBaseMap != "" || i+1 >= len(args) {
				return parsed, errors.New("--range-backed-base-map must be provided exactly once with a manifest path")
			}
			i++
			parsed.rangeBackedBaseMap = args[i]
		case "--range-backed-base-strict":
			if parsed.rangeBackedBaseStrict {
				return parsed, errors.New("--range-backed-base-strict may be provided only once")
			}
			parsed.rangeBackedBaseStrict = true
		case "--range-backed-source-page-cache-bytes":
			if parsed.rangeBackedSourcePageCacheBytes != 0 || i+1 >= len(args) {
				return parsed, errors.New("--range-backed-source-page-cache-bytes must be provided exactly once with a positive byte count")
			}
			i++
			cacheBytes, err := strconv.ParseUint(args[i], 10, 64)
			if err != nil || cacheBytes == 0 || cacheBytes > 16<<30 {
				return parsed, errors.New("--range-backed-source-page-cache-bytes must be a positive base-10 byte count no greater than 17179869184")
			}
			parsed.rangeBackedSourcePageCacheBytes = cacheBytes
		case "--range-backed-deflate-cache-budget-bytes":
			if parsed.rangeBackedDeflateCacheBudgetBytes != 0 || i+1 >= len(args) {
				return parsed, errors.New("--range-backed-deflate-cache-budget-bytes must be provided exactly once with a positive byte count")
			}
			i++
			cacheBytes, err := strconv.ParseUint(args[i], 10, 64)
			if err != nil || cacheBytes == 0 || cacheBytes > 1<<30 {
				return parsed, errors.New("--range-backed-deflate-cache-budget-bytes must be a positive base-10 byte count no greater than 1073741824")
			}
			parsed.rangeBackedDeflateCacheBudgetBytes = cacheBytes
		case "--reclaim-source-cache":
			if parsed.reclaimSourcePageCache {
				return parsed, errors.New("--reclaim-source-cache may be provided only once")
			}
			parsed.reclaimSourcePageCache = true
		case "--seed-eacs-aux-run":
			if parsed.seedEACSAuxRunID != "" || i+1 >= len(args) {
				return parsed, errors.New("--seed-eacs-aux-run must be provided exactly once with a prior run ID")
			}
			i++
			parsed.seedEACSAuxRunID = args[i]
		case "--qualification-display":
			if parsed.qualificationDisplay != "" || i+1 >= len(args) {
				return parsed, errors.New("--qualification-display must be provided exactly once with headless, reims, or reims-vnc")
			}
			i++
			switch args[i] {
			case "headless", "reims", "reims-vnc":
				parsed.qualificationDisplay = args[i]
			default:
				return parsed, errors.New("--qualification-display must be headless, reims, or reims-vnc")
			}
		case "--qualification-write-budget-bytes":
			if parsed.qualificationWriteBudgetBytes != 0 || i+1 >= len(args) {
				return parsed, errors.New("--qualification-write-budget-bytes must be provided exactly once with a positive byte count")
			}
			i++
			budget, err := strconv.ParseUint(args[i], 10, 64)
			if err != nil || budget == 0 {
				return parsed, errors.New("--qualification-write-budget-bytes must be a positive base-10 byte count")
			}
			parsed.qualificationWriteBudgetBytes = budget
		case "--qualification-job-artifact-budget-bytes":
			if parsed.qualificationJobArtifactBudgetBytes != 0 || i+1 >= len(args) {
				return parsed, errors.New("--qualification-job-artifact-budget-bytes must be provided exactly once with a positive byte count")
			}
			i++
			budget, err := strconv.ParseUint(args[i], 10, 64)
			if err != nil || budget == 0 {
				return parsed, errors.New("--qualification-job-artifact-budget-bytes must be a positive base-10 byte count")
			}
			parsed.qualificationJobArtifactBudgetBytes = budget
		case "--bootstrap-host":
			if i+1 >= len(args) {
				return parsed, errors.New("--bootstrap-host requires an exact hostname")
			}
			i++
			parsed.bootstrapHosts = append(parsed.bootstrapHosts, args[i])
		case "--text":
			if parsed.serialInputSet || i+1 >= len(args) {
				return parsed, errors.New("--text must be provided exactly once with serial input")
			}
			i++
			parsed.serialInput = args[i]
			parsed.serialInputSet = true
		case "--json":
			if jsonRequested {
				return parsed, errors.New("--json may be provided only once")
			}
			jsonRequested = true
		default:
			return parsed, fmt.Errorf("unsupported argument %q", args[i])
		}
	}
	if !jsonRequested {
		return parsed, errors.New("--json is required")
	}
	if parsed.reclaimSourcePageCache && parsed.operation != "compact" {
		return parsed, errors.New("--reclaim-source-cache is supported only by vm compact")
	}
	if parsed.operation == "compact" && (parsed.config != "" || parsed.runID == "") {
		return parsed, errors.New("vm compact requires --run and does not accept --config")
	}
	if parsed.operation == "finish-eacs" && (parsed.config != "" || parsed.runID == "") {
		return parsed, errors.New("vm finish-eacs requires --run and does not accept --config")
	}
	if parsed.operation == "start" && parsed.runID != "" {
		return parsed, errors.New("vm start requires --config with a runtime config")
	}
	if parsed.operation == "input" {
		if parsed.runID == "" || parsed.config != "" || !parsed.serialInputSet {
			return parsed, errors.New("vm input requires --run and --text")
		}
		if err := supervisor.ValidateSerialInput(parsed.serialInput); err != nil {
			return parsed, err
		}
	} else if parsed.serialInputSet {
		return parsed, errors.New("--text is supported only by vm input")
	} else if parsed.operation == "interrupt" && (parsed.runID == "" || parsed.config != "") {
		return parsed, errors.New("vm interrupt requires --run and does not accept --config")
	}
	if parsed.provisioningManifest != "" && parsed.operation != "start" && parsed.operation != "provision" {
		return parsed, errors.New("--provisioning-manifest is supported only by vm start or vm provision")
	}
	if parsed.operation == "provision" && (parsed.runID == "" || parsed.config != "" || parsed.provisioningManifest == "") {
		return parsed, errors.New("vm provision requires --run and --provisioning-manifest and does not accept --config")
	}
	if parsed.qualification && parsed.operation != "start" {
		return parsed, errors.New("--qualification is supported only by vm start")
	}
	if (parsed.qualificationCredentialRef != "") != (parsed.qualificationHostKeyRef != "") {
		return parsed, errors.New("qualification guest access requires both SSH credential and host-key references")
	}
	if parsed.qualificationCredentialRef != "" && (!parsed.qualification || parsed.operation != "start") {
		return parsed, errors.New("qualification SSH references require vm start --qualification")
	}
	if parsed.qualification && parsed.provisioningManifest != "" && parsed.qualificationCredentialRef == "" {
		return parsed, errors.New("qualification provisioning requires explicit SSH credential and host-key references")
	}
	if parsed.qualificationDisplay != "" && !parsed.qualification {
		return parsed, errors.New("--qualification-display requires --qualification")
	}
	if parsed.retainForEACS && (!parsed.qualification || parsed.operation != "start") {
		return parsed, errors.New("--retain-for-eacs requires vm start --qualification")
	}
	if parsed.resumeEACSRunID != "" && (!parsed.qualification || !parsed.retainForEACS || parsed.operation != "start" || !validRunID(parsed.resumeEACSRunID)) {
		return parsed, errors.New("--resume-eacs-run requires vm start --qualification --retain-for-eacs and a path-safe prior run ID")
	}
	if parsed.forkEACSRunID != "" && (!parsed.qualification || parsed.retainForEACS || parsed.operation != "start" || !validRunID(parsed.forkEACSRunID)) {
		return parsed, errors.New("--fork-eacs-run requires vm start --qualification, a disposable child, and a path-safe prior run ID")
	}
	if parsed.allowCrossBackendEACSFork && (!parsed.qualification || parsed.forkEACSRunID == "" || parsed.operation != "start") {
		return parsed, errors.New("--qualification-allow-cross-backend-eacs-fork requires vm start --qualification --fork-eacs-run")
	}
	if parsed.allowCrossBackendEACSResume && (!parsed.qualification || !parsed.retainForEACS || parsed.resumeEACSRunID == "" || parsed.operation != "start") {
		return parsed, errors.New("--qualification-allow-cross-backend-eacs-resume requires vm start --qualification --retain-for-eacs --resume-eacs-run")
	}
	if parsed.rangeBackedBaseMap != "" && (!parsed.qualification || !filepath.IsAbs(parsed.rangeBackedBaseMap) || filepath.Clean(parsed.rangeBackedBaseMap) != parsed.rangeBackedBaseMap) {
		return parsed, errors.New("--range-backed-base-map requires --qualification and an absolute clean manifest path")
	}
	if parsed.rangeBackedBaseStrict && parsed.rangeBackedBaseMap == "" {
		return parsed, errors.New("--range-backed-base-strict requires --range-backed-base-map")
	}
	if parsed.rangeBackedSourcePageCacheBytes != 0 && (parsed.rangeBackedBaseMap == "" || !parsed.qualification || parsed.operation != "start") {
		return parsed, errors.New("--range-backed-source-page-cache-bytes requires vm start --qualification --range-backed-base-map")
	}
	if parsed.rangeBackedDeflateCacheBudgetBytes != 0 && (parsed.rangeBackedBaseMap == "" || !parsed.qualification || parsed.operation != "start") {
		return parsed, errors.New("--range-backed-deflate-cache-budget-bytes requires vm start --qualification --range-backed-base-map")
	}
	if parsed.seedEACSAuxRunID != "" && (!parsed.qualification || (!parsed.retainForEACS && parsed.forkEACSRunID == "") || parsed.operation != "start" || !validRunID(parsed.seedEACSAuxRunID)) {
		return parsed, errors.New("--seed-eacs-aux-run requires vm start --qualification with --retain-for-eacs or --fork-eacs-run and a path-safe prior run ID")
	}
	if parsed.seedEACSAuxRunID != "" && parsed.resumeEACSRunID != "" {
		return parsed, errors.New("--seed-eacs-aux-run and --resume-eacs-run are mutually exclusive")
	}
	if parsed.forkEACSRunID != "" && parsed.resumeEACSRunID != "" {
		return parsed, errors.New("--fork-eacs-run cannot be combined with --resume-eacs-run")
	}
	if parsed.qualificationWriteBudgetBytes != 0 && !parsed.qualification {
		return parsed, errors.New("--qualification-write-budget-bytes requires --qualification")
	}
	if parsed.qualificationJobArtifactBudgetBytes != 0 && !parsed.qualification {
		return parsed, errors.New("--qualification-job-artifact-budget-bytes requires --qualification")
	}
	if len(parsed.bootstrapHosts) != 0 && (!parsed.qualification || parsed.operation != "start") {
		return parsed, errors.New("--bootstrap-host requires vm start --qualification")
	}
	if parsed.provisioningManifest != "" && (!filepath.IsAbs(parsed.provisioningManifest) || filepath.Clean(parsed.provisioningManifest) != parsed.provisioningManifest) {
		return parsed, errors.New("--provisioning-manifest must name an absolute clean path")
	}
	if parsed.config == "" && parsed.runID == "" {
		return parsed, errors.New("exactly one of --run or --config is required")
	}
	if parsed.config != "" && !filepath.IsAbs(parsed.config) {
		return parsed, errors.New("--config must name an absolute config path")
	}
	if parsed.runID != "" && !validRunID(parsed.runID) {
		return parsed, errors.New("--run must be a path-safe run ID")
	}
	return parsed, nil
}

func configPathForRun(runID, runRoot string) (string, error) {
	if !validRunID(runID) {
		return "", errors.New("run ID is not path-safe")
	}
	if err := validateRunRoot(runRoot); err != nil {
		return "", err
	}
	runDir := filepath.Join(runRoot, runID)
	runInfo, err := os.Lstat(runDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", errors.New("RUN_DIRECTORY_MISSING: the run root is accessible, but this run directory is absent")
		}
		return "", fmt.Errorf("RUN_DIRECTORY_UNAVAILABLE: inspect run directory: %w", err)
	}
	if !runInfo.IsDir() || runInfo.Mode()&os.ModeSymlink != 0 || runInfo.Mode().Perm()&0o077 != 0 {
		return "", errors.New("RUN_DIRECTORY_INVALID: run directory must be a non-symlink private directory")
	}
	return filepath.Join(runDir, "daemon.json"), nil
}

func validateRunRoot(runRoot string) error {
	if runRoot == "" {
		return errors.New("RUN_ROOT_UNCONFIGURED: MACEMU_RUN_ROOT must name the private run directory root")
	}
	if !filepath.IsAbs(runRoot) {
		return errors.New("RUN_ROOT_INVALID: MACEMU_RUN_ROOT must be an absolute path")
	}
	info, err := os.Lstat(runRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("RUN_ROOT_UNAVAILABLE: the configured run root is absent; this does not establish whether the workspace was lost")
		}
		return fmt.Errorf("RUN_ROOT_UNAVAILABLE: the configured run root cannot be accessed: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return errors.New("RUN_ROOT_INVALID: MACEMU_RUN_ROOT must be a non-symlink private directory")
	}
	return nil
}

func runLookupErrorCode(err error) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	if colon := strings.IndexByte(message, ':'); colon > 0 {
		return message[:colon]
	}
	return "RUN_LOOKUP_FAILED"
}

func validRunID(runID string) bool {
	if runID == "" || len(runID) > 128 || strings.TrimSpace(runID) != runID {
		return false
	}
	for _, char := range runID {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '-' || char == '_' {
			continue
		}
		return false
	}
	return true
}

func readRecoveredRun(config supervisor.DaemonConfig) (supervisor.RecoveredRun, error) {
	journalRoot := filepath.Join(filepath.Dir(config.QEMU.QMPPath), "journal")
	return supervisor.ReadJournal(journalRoot, config.RunID)
}

func applyRecoveredRun(response *cliResponse, recovered supervisor.RecoveredRun) {
	response.RunID = recovered.RunID
	response.RunState = lifecycleStatePointer(recovered.State)
	if recovered.Outcome != "" {
		response.RunOutcome = runOutcomePointer(recovered.Outcome)
	}
	response.Finalization = recovered.Finalization
	response.Result = recovered.Result
	if recovered.OSReady != nil {
		ready := *recovered.OSReady
		response.OSReady = &ready
	}
	if recovered.ValidationReady != nil {
		ready := *recovered.ValidationReady
		response.ValidationReady = &ready
	}
}

func encodeResponse(stdout io.Writer, response cliResponse, exitCode int) int {
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		return 4
	}
	return exitCode
}

func operationErrorCode(ctx context.Context, err error) int {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return 6
	}
	if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		return 7
	}
	return 4
}

func boolPointer(value bool) *bool { return &value }

func lifecycleStatePointer(value supervisor.LifecycleState) *supervisor.LifecycleState {
	return &value
}

func runOutcomePointer(value supervisor.RunOutcome) *supervisor.RunOutcome { return &value }
