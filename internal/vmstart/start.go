// Package vmstart wires the public synchronous vm start operation to strict
// runtime resolution, private inputs, the detached supervisor, and OS_READY.
package vmstart

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/runconfig"
	"github.com/zxcv859500/macemu/internal/runevidence"
	"github.com/zxcv859500/macemu/internal/runtimeconfig"
	"github.com/zxcv859500/macemu/internal/secretrefs"
	"github.com/zxcv859500/macemu/internal/supervisor"
)

const (
	sshPortReservationAddress = "127.0.0.1:0"
	readinessPollInterval     = 250 * time.Millisecond
	bootDeadlineGrace         = 60 * time.Second
)

// Inputs names non-secret configuration for one run. The actual SSH private
// key remains a path resolved from the image manifest's private references.
type Inputs struct {
	RuntimePath        string
	BackendProfilePath string
	ImageStoreDir      string
	RunRoot            string
	SecretRoot         string
	SecretIndexPath    string
	SupervisorProgram  string
}

// Result contains the state observed by vm start. A nil OSReady means the
// configured target was not reached.
type Result struct {
	RunID          string
	ProcessRunning bool
	Recovered      *supervisor.RecoveredRun
	SupervisorPID  int
}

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
	runtime, err := runtimeconfig.ReadFile(inputs.RuntimePath)
	if err != nil {
		return Result{}, startError("RUNTIME_CONFIG_INVALID", 2, err)
	}
	for name, value := range map[string]string{
		"backend profile": inputs.BackendProfilePath,
		"image store":     inputs.ImageStoreDir,
		"run root":        inputs.RunRoot,
		"secret root":     inputs.SecretRoot,
		"secret index":    inputs.SecretIndexPath,
	} {
		if value == "" || !filepath.IsAbs(value) {
			return Result{}, startError("RUN_INPUT_UNAVAILABLE", 3, fmt.Errorf("%s must be configured as an absolute path", name))
		}
	}
	backend, err := runconfig.ReadBackendFile(inputs.BackendProfilePath)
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
	credentials, err := secretrefs.Resolve(manifest, inputs.SecretRoot, inputs.SecretIndexPath)
	if err != nil {
		return Result{}, startError("SSH_TRUST_UNRESOLVED", 3, err)
	}
	var promotionCredentials guestprobe.Credentials
	if runtime.Storage.RetainForPromotion {
		promotionCredentials, err = secretrefs.ResolveCredential(
			manifest, runtime.Storage.PromotionBootstrapCredentialRef, inputs.SecretRoot, inputs.SecretIndexPath,
		)
		if err != nil {
			return Result{}, startError("SSH_TRUST_UNRESOLVED", 3, err)
		}
	}
	supervisorProgram, err := resolveSupervisorProgram(inputs.SupervisorProgram)
	if err != nil {
		return Result{}, startError("SUPERVISOR_UNAVAILABLE", 3, err)
	}
	portListener, err := net.Listen("tcp4", sshPortReservationAddress)
	if err != nil {
		return Result{}, startError("SSH_PORT_UNAVAILABLE", 3, err)
	}
	port := portListener.Addr().(*net.TCPAddr).Port
	if port < 1024 || port > 65535 {
		_ = portListener.Close()
		return Result{}, startError("SSH_PORT_UNAVAILABLE", 3, errors.New("OS did not allocate a valid loopback SSH port"))
	}
	runID, err := newRunID()
	if err != nil {
		_ = portListener.Close()
		return Result{}, startError("RUN_ID_UNAVAILABLE", 4, err)
	}
	resolution, err := runconfig.Resolve(ctx, runconfig.Request{
		Runtime: runtime, RunID: runID, RunRoot: inputs.RunRoot,
		ImageStoreDir: inputs.ImageStoreDir, SecretRoot: filepath.Clean(inputs.SecretRoot),
		SecretIndexPath: filepath.Clean(inputs.SecretIndexPath), SSHHostPort: port,
		GuestSSH: credentials, PromotionBootstrap: promotionCredentials, Backend: backend,
	})
	if err != nil {
		_ = portListener.Close()
		if errors.Is(err, runevidence.ErrWriteFailed) {
			return Result{RunID: runID}, startError("RUN_EVIDENCE_WRITE_FAILED", 4, err)
		}
		return Result{RunID: runID}, startError("RUN_INPUT_UNAVAILABLE", 3, err)
	}
	configPath := filepath.Join(filepath.Dir(resolution.DaemonConfig.QEMU.QMPPath), "daemon.json")
	if err := supervisor.WriteDaemonConfig(configPath, resolution.DaemonConfig); err != nil {
		_ = portListener.Close()
		return Result{RunID: runID}, startError("RUN_CONFIG_WRITE_FAILED", 4, err)
	}
	if err := portListener.Close(); err != nil {
		return Result{RunID: runID}, startError("SSH_PORT_UNAVAILABLE", 3, err)
	}
	bootAndReadiness := time.Duration(runtime.Timeouts.Boot+runtime.Timeouts.Readiness)*time.Second + bootDeadlineGrace
	bootCtx, cancelBoot := context.WithTimeout(ctx, bootAndReadiness)
	defer cancelBoot()
	launch, err := supervisor.Launch(bootCtx, supervisor.LaunchConfig{
		Program: supervisorProgram, ConfigPath: configPath,
		LogPath: filepath.Join(filepath.Dir(configPath), "supervisor.log"),
	})
	result := Result{RunID: runID, ProcessRunning: err == nil, SupervisorPID: launch.PID}
	if err != nil {
		if ctx.Err() != nil {
			return result, stopAfterCallerCancellation(resolution.DaemonConfig, err, runID, inputs.RunRoot)
		}
		if errors.Is(bootCtx.Err(), context.DeadlineExceeded) {
			return result, stopAfterReadinessDeadline(resolution.DaemonConfig, err, runID, inputs.RunRoot)
		}
		if recoveredResult, recoveredErr, ok := recoverTerminalLaunchFailure(resolution.DaemonConfig, result); ok {
			return recoveredResult, recoveredErr
		}
		return result, startError("SUPERVISOR_LAUNCH_FAILED", 4, err)
	}
	recovered, err := waitForReadiness(bootCtx, resolution.DaemonConfig, runtime.Readiness.Profile)
	if err == nil {
		result.Recovered = &recovered
		result.ProcessRunning = recovered.State != supervisor.StateFinished
		return result, nil
	}
	result.Recovered = recoveredRunPointer(recovered)
	if ctx.Err() != nil {
		return result, stopAfterCallerCancellation(resolution.DaemonConfig, err, runID, inputs.RunRoot)
	}
	if errors.Is(bootCtx.Err(), context.DeadlineExceeded) {
		return result, stopAfterReadinessDeadline(resolution.DaemonConfig, err, runID, inputs.RunRoot)
	}
	if recovered.State == supervisor.StateFinished {
		return result, startErrorForOutcome(recovered)
	}
	return result, startError("OS_READY_WAIT_FAILED", 4, err)
}

func waitForOSReady(ctx context.Context, config supervisor.DaemonConfig) (supervisor.RecoveredRun, error) {
	return waitForReadiness(ctx, config, "os-probe")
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

func stopAfterCallerCancellation(config supervisor.DaemonConfig, cause error, runID, runRoot string) error {
	cleanupTimeout := time.Duration(config.QEMU.GracefulStopTimeout + 40*time.Second)
	cleanupCtx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	recovered, stopErr := stopAndRead(cleanupCtx, config, runRoot)
	if stopErr != nil {
		return startError("CANCEL_UNCONFIRMED", 4, errors.Join(cause, stopErr))
	}
	return startError("USER_CANCELLED", 7, fmt.Errorf("vm start cancelled after run %s was stopped (outcome %s)", runID, recovered.Outcome))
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
	if err != nil {
		journalRoot := filepath.Join(runRoot, config.RunID, "journal")
		if recovered, journalErr := supervisor.ReadJournal(journalRoot, config.RunID); journalErr == nil &&
			recovered.State == supervisor.StateFinished && recovered.Finalization == "complete" {
			return recovered, nil
		}
		return supervisor.RecoveredRun{}, err
	}
	if response.OperationStatus != "succeeded" || response.StopResult == nil || !response.StopResult.ProcessExited {
		return supervisor.RecoveredRun{}, errors.New("supervisor did not confirm process exit")
	}
	journalRoot := filepath.Join(runRoot, config.RunID, "journal")
	recovered, err := supervisor.ReadJournal(journalRoot, config.RunID)
	if err != nil {
		return supervisor.RecoveredRun{}, err
	}
	if recovered.State != supervisor.StateFinished || recovered.Finalization != "complete" {
		return supervisor.RecoveredRun{}, errors.New("supervisor stop did not finalize the run journal")
	}
	return recovered, nil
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

func recoveredRunPointer(run supervisor.RecoveredRun) *supervisor.RecoveredRun {
	if run.RunID == "" {
		return nil
	}
	return &run
}
