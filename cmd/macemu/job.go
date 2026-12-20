package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/job"
	"github.com/zxcv859500/macemu/internal/supervisor"
)

const (
	jobPollInterval = 200 * time.Millisecond
	jobControlWait  = 5 * time.Second
)

type jobCLIArgs struct {
	operation string
	runID     string
	specPath  string
	jobID     string
}

func runJobCLI(ctx context.Context, args []string, stdout io.Writer) int {
	parsed, err := parseJobCLIArgs(args)
	response := cliResponse{SchemaVersion: cliSchemaVersion, OperationStatus: "failed"}
	if parsed.operation != "" {
		response.Operation = "job_" + parsed.operation
	}
	if err != nil {
		response.Error = err.Error()
		return encodeResponse(stdout, response, 2)
	}
	response.RunID = parsed.runID
	config, recovered, err := readJobRun(parsed.runID)
	if err != nil {
		response.Error = err.Error()
		return encodeResponse(stdout, response, jobRunInputErrorCode(err))
	}

	switch parsed.operation {
	case "run":
		return runJobAndWait(ctx, parsed, config, recovered, stdout)
	case "status", "cancel":
		return runJobManagement(ctx, parsed, config, recovered, stdout)
	default:
		response.Error = "unsupported job operation"
		return encodeResponse(stdout, response, 2)
	}
}

func parseJobCLIArgs(args []string) (jobCLIArgs, error) {
	parsed := jobCLIArgs{}
	if len(args) < 2 || args[0] != "job" {
		return parsed, errors.New("usage: macemu job run --run RUN_ID --spec SPEC --json | macemu job {status|cancel} --run RUN_ID --job JOB_ID --json")
	}
	parsed.operation = args[1]
	switch parsed.operation {
	case "run", "status", "cancel":
	default:
		return parsed, fmt.Errorf("unsupported job operation %q", parsed.operation)
	}
	jsonRequested := false
	for index := 2; index < len(args); index++ {
		switch args[index] {
		case "--run":
			if parsed.runID != "" || index+1 >= len(args) {
				return parsed, errors.New("--run must be provided exactly once with a run ID")
			}
			index++
			parsed.runID = args[index]
		case "--spec":
			if parsed.specPath != "" || index+1 >= len(args) {
				return parsed, errors.New("--spec must be provided exactly once with a path")
			}
			index++
			parsed.specPath = args[index]
		case "--job":
			if parsed.jobID != "" || index+1 >= len(args) {
				return parsed, errors.New("--job must be provided exactly once with a job ID")
			}
			index++
			parsed.jobID = args[index]
		case "--json":
			if jsonRequested {
				return parsed, errors.New("--json may be provided only once")
			}
			jsonRequested = true
		default:
			return parsed, fmt.Errorf("unsupported argument %q", args[index])
		}
	}
	if !jsonRequested {
		return parsed, errors.New("--json is required")
	}
	if !validRunID(parsed.runID) {
		return parsed, errors.New("--run must be a path-safe run ID")
	}
	if parsed.operation == "run" {
		if parsed.specPath == "" || parsed.jobID != "" {
			return parsed, errors.New("job run requires --spec and does not accept --job")
		}
	} else if parsed.jobID == "" || parsed.specPath != "" || !validCLIJobID(parsed.jobID) {
		return parsed, errors.New("job status/cancel require one valid --job ID and do not accept --spec")
	}
	return parsed, nil
}

func validCLIJobID(value string) bool {
	if !strings.HasPrefix(value, "job-") || len(value) > 128 {
		return false
	}
	for _, char := range value {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-' || char == '_' {
			continue
		}
		return false
	}
	return true
}

func readJobRun(runID string) (supervisor.DaemonConfig, supervisor.RecoveredRun, error) {
	configPath, err := configPathForRun(runID, os.Getenv("MACEMU_RUN_ROOT"))
	if err != nil {
		return supervisor.DaemonConfig{}, supervisor.RecoveredRun{}, fmt.Errorf("job run prerequisite: %w", err)
	}
	config, err := supervisor.ReadDaemonConfig(configPath)
	if err != nil {
		return supervisor.DaemonConfig{}, supervisor.RecoveredRun{}, fmt.Errorf("job run prerequisite: read daemon config: %w", err)
	}
	if config.RunID != runID {
		return supervisor.DaemonConfig{}, supervisor.RecoveredRun{}, errors.New("job run input error: daemon config run_id does not match --run")
	}
	recovered, err := readRecoveredRun(config)
	if err != nil {
		return supervisor.DaemonConfig{}, supervisor.RecoveredRun{}, fmt.Errorf("job run prerequisite: read run journal: %w", err)
	}
	return config, recovered, nil
}

func jobRunInputErrorCode(err error) int {
	if errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), "prerequisite") {
		return 3
	}
	return 2
}

func runJobManagement(ctx context.Context, parsed jobCLIArgs, config supervisor.DaemonConfig, recovered supervisor.RecoveredRun, stdout io.Writer) int {
	response := cliResponse{SchemaVersion: cliSchemaVersion, Operation: "job_" + parsed.operation, OperationStatus: "failed", RunID: parsed.runID}
	control, err := supervisor.Control(ctx, config.ControlSocketPath, supervisor.ControlRequest{
		Version: supervisor.ControlProtocolVersion, RunID: parsed.runID,
		Operation: "job_" + parsed.operation, JobID: parsed.jobID,
	})
	if err != nil || control.OperationStatus != "succeeded" {
		latest := recovered
		if current, readErr := readRecoveredRun(config); readErr == nil {
			latest = current
		}
		if final, ok := finalJobResponse(latest, parsed.jobID); ok {
			response.OperationStatus = "succeeded"
			response.Job = final
			applyRecoveredRun(&response, latest)
			return encodeResponse(stdout, response, 0)
		}
		if err != nil {
			response.Error = err.Error()
			return encodeResponse(stdout, response, operationErrorCode(ctx, err))
		}
		response.Error = control.Error
		return encodeResponse(stdout, response, jobControlErrorCode(control.Error))
	}
	if control.Job == nil {
		response.Error = "supervisor returned no durable job response"
		return encodeResponse(stdout, response, 4)
	}
	if parsed.operation == "cancel" && control.Job.State != string(job.StateCompleted) && control.Job.State != string(job.StateResultUnknown) {
		completed, waitErr := waitForManagedJobCancellation(config, parsed.runID, parsed.jobID)
		if waitErr != nil {
			response.Error = waitErr.Error()
			if current, readErr := readRecoveredRun(config); readErr == nil {
				applyRecoveredRun(&response, current)
			}
			return encodeResponse(stdout, response, 7)
		}
		control.Job = &completed
	}
	response.OperationStatus = "succeeded"
	response.Job = control.Job
	if control.Job.State == string(job.StateCompleted) || control.Job.State == string(job.StateResultUnknown) {
		latest, err := finalizeAndWaitRun(config)
		if err != nil {
			response.OperationStatus = "failed"
			response.Error = err.Error()
			if current, readErr := readRecoveredRun(config); readErr == nil {
				applyRecoveredRun(&response, current)
			}
			return encodeResponse(stdout, response, 4)
		}
		applyRecoveredRun(&response, latest)
		return encodeResponse(stdout, response, 0)
	}
	if latest, err := readRecoveredRun(config); err == nil {
		applyRecoveredRun(&response, latest)
	} else {
		applyRecoveredRun(&response, recovered)
	}
	return encodeResponse(stdout, response, 0)
}

func waitForManagedJobCancellation(config supervisor.DaemonConfig, runID, jobID string) (supervisor.ControlJobResponse, error) {
	wait := jobShutdownWait(config)
	if wait <= 0 {
		wait = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	for {
		if recovered, err := readRecoveredRun(config); err == nil {
			if final, ok := finalJobResponse(recovered, jobID); ok {
				return *final, nil
			}
		}
		pollCtx, pollCancel := context.WithTimeout(ctx, jobControlWait)
		control, err := supervisor.Control(pollCtx, config.ControlSocketPath, supervisor.ControlRequest{
			Version: supervisor.ControlProtocolVersion, RunID: runID, Operation: "job_status", JobID: jobID,
		})
		pollCancel()
		if err == nil && control.OperationStatus == "succeeded" && control.Job != nil {
			if control.Job.State == string(job.StateCompleted) || control.Job.State == string(job.StateResultUnknown) {
				return *control.Job, nil
			}
		} else if err == nil && control.OperationStatus == "failed" && strings.Contains(control.Error, "job not found") {
			return supervisor.ControlJobResponse{}, errors.New(control.Error)
		}
		if ctx.Err() != nil {
			return supervisor.ControlJobResponse{}, errors.New("job cancellation was requested but a terminal result was not confirmed before the bounded shutdown deadline")
		}
		timer := time.NewTimer(jobPollInterval)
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
}

func runJobAndWait(ctx context.Context, parsed jobCLIArgs, config supervisor.DaemonConfig, recovered supervisor.RecoveredRun, stdout io.Writer) int {
	response := cliResponse{SchemaVersion: cliSchemaVersion, Operation: "job_run", OperationStatus: "failed", RunID: parsed.runID}
	spec, err := readJobSpec(parsed.specPath)
	if err != nil {
		response.Error = err.Error()
		return encodeResponse(stdout, response, 2)
	}
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		response.Error = err.Error()
		return encodeResponse(stdout, response, 2)
	}
	if recovered.Result != nil && recovered.Result.JobResult != nil {
		if finalRequestMatches(recovered.Result.JobResult, spec.RequestID, identity.Digest) {
			response.OperationStatus = "succeeded"
			response.Job = controlJobFromResult(*recovered.Result.JobResult)
			applyRecoveredRun(&response, recovered)
			return encodeResponse(stdout, response, runOutcomeExitCode(recovered.Result.Outcome))
		}
		response.Error = "run already contains a different job request"
		return encodeResponse(stdout, response, 2)
	}
	if recovered.State == supervisor.StateFinished {
		response.Error = "run has finished without a matching job result"
		applyRecoveredRun(&response, recovered)
		return encodeResponse(stdout, response, 3)
	}
	if recovered.State != supervisor.StateValidationReady && recovered.State != supervisor.StateJobRunning {
		response.Error = fmt.Sprintf("job run requires VALIDATION_READY; run is %s", recovered.State)
		applyRecoveredRun(&response, recovered)
		return encodeResponse(stdout, response, 3)
	}
	if config.GuestReadiness == nil || config.ValidationReadiness == nil ||
		!supervisor.JobNetworkIsIsolated(config.Network, recovered.ValidationReady) {
		response.Error = "job execution requires the configured native-smoke validation profile, loopback SSH, and disabled guest egress"
		applyRecoveredRun(&response, recovered)
		return encodeResponse(stdout, response, 3)
	}
	runnerPath := os.Getenv("MACEMU_GUEST_RUNNER")
	if runnerPath == "" {
		response.Error = "MACEMU_GUEST_RUNNER must name the pinned darwin/arm64 guest-runner binary"
		return encodeResponse(stdout, response, 3)
	}
	runnerDigest, err := digestRegularFile(runnerPath)
	if err != nil {
		response.Error = fmt.Sprintf("guest runner prerequisite: %v", err)
		return encodeResponse(stdout, response, 3)
	}
	workingDirectory, err := os.Getwd()
	if err != nil {
		response.Error = fmt.Sprintf("resolve source archive directory: %v", err)
		return encodeResponse(stdout, response, 4)
	}
	sourcePath := filepath.Join(workingDirectory, filepath.FromSlash(spec.Source.Archive))
	sourcePath, err = filepath.Abs(sourcePath)
	if err != nil {
		response.Error = fmt.Sprintf("resolve source archive: %v", err)
		return encodeResponse(stdout, response, 2)
	}
	if ctx.Err() != nil {
		response.Error = "job submission was cancelled before dispatch"
		return encodeResponse(stdout, response, operationErrorCode(ctx, ctx.Err()))
	}
	jobRequest := &supervisor.ControlJobRequest{
		SpecJSON: identity.JSON, SourceArchivePath: sourcePath,
		RunnerBinaryPath: runnerPath, RunnerSHA256: runnerDigest,
	}
	control, err := supervisor.Control(ctx, config.ControlSocketPath, supervisor.ControlRequest{
		Version: supervisor.ControlProtocolVersion, RunID: parsed.runID, Operation: "job_run",
		Job: jobRequest,
	})
	if err != nil {
		if ctx.Err() != nil {
			retryCtx, retryCancel := context.WithTimeout(context.Background(), jobControlWait)
			retry, retryErr := supervisor.Control(retryCtx, config.ControlSocketPath, supervisor.ControlRequest{
				Version: supervisor.ControlProtocolVersion, RunID: parsed.runID, Operation: "job_run", Job: jobRequest,
			})
			retryCancel()
			if retryErr == nil && retry.OperationStatus == "succeeded" && retry.Job != nil {
				response.Job = retry.Job
				return waitForJobCompletion(ctx, parsed.runID, config, spec, identity.Digest, *retry.Job, response, stdout)
			}
		}
		response.Error = "job submission response was not confirmed; the private staged source is retained for a same-request retry: " + err.Error()
		return encodeResponse(stdout, response, operationErrorCode(ctx, err))
	}
	if control.OperationStatus != "succeeded" {
		response.Error = control.Error
		if latest, readErr := readRecoveredRun(config); readErr == nil {
			applyRecoveredRun(&response, latest)
		}
		return encodeResponse(stdout, response, jobControlErrorCode(control.Error))
	}
	if control.Job == nil {
		response.Error = "supervisor returned no durable job response"
		return encodeResponse(stdout, response, 4)
	}
	response.Job = control.Job
	if control.Job.State == string(job.StateCompleted) || control.Job.State == string(job.StateResultUnknown) {
		return completeJobCLIResponse(&response, config, *control.Job, spec.RequestID, identity.Digest, stdout)
	}
	return waitForJobCompletion(ctx, parsed.runID, config, spec, identity.Digest, *control.Job, response, stdout)
}

func readJobSpec(path string) (job.Spec, error) {
	if path == "" {
		return job.Spec{}, errors.New("job spec path is required")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return job.Spec{}, fmt.Errorf("resolve job spec path: %w", err)
	}
	info, err := os.Lstat(absolute)
	if err != nil {
		return job.Spec{}, fmt.Errorf("inspect job spec: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return job.Spec{}, errors.New("job spec must be a regular non-symlink file")
	}
	file, err := os.Open(absolute)
	if err != nil {
		return job.Spec{}, fmt.Errorf("open job spec: %w", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil || !os.SameFile(info, openedInfo) {
		if err != nil {
			return job.Spec{}, err
		}
		return job.Spec{}, errors.New("job spec changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil {
		return job.Spec{}, fmt.Errorf("read job spec: %w", err)
	}
	spec, err := job.Decode(data)
	if err != nil {
		return job.Spec{}, err
	}
	return spec, nil
}

func digestRegularFile(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("runner path must be absolute and clean")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", errors.New("runner must be a regular non-symlink file")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil || !os.SameFile(info, openedInfo) {
		if err != nil {
			return "", err
		}
		return "", errors.New("runner changed while opening")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(file, 128<<20+1)); err != nil {
		return "", err
	}
	if info.Size() > 128<<20 {
		return "", errors.New("runner exceeds 128 MiB")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func waitForJobCompletion(ctx context.Context, runID string, config supervisor.DaemonConfig, spec job.Spec, specDigest string, initial supervisor.ControlJobResponse, response cliResponse, stdout io.Writer) int {
	response.Job = &initial
	deadline := time.Now().Add(time.Duration(spec.TimeoutSeconds)*time.Second + jobShutdownWait(config))
	cancelSent := false
	for time.Now().Before(deadline) {
		if ctx.Err() != nil && !cancelSent {
			cancelSent = true
			deadline = time.Now().Add(jobShutdownWait(config))
			cancelCtx, cancel := context.WithTimeout(context.Background(), jobControlWait)
			_, _ = supervisor.Control(cancelCtx, config.ControlSocketPath, supervisor.ControlRequest{
				Version: supervisor.ControlProtocolVersion, RunID: runID, Operation: "job_cancel", JobID: initial.JobID,
			})
			cancel()
		}
		pollCtx := ctx
		if cancelSent {
			pollCtx = context.Background()
		}
		pollCtx, pollCancel := context.WithTimeout(pollCtx, jobControlWait)
		control, err := supervisor.Control(pollCtx, config.ControlSocketPath, supervisor.ControlRequest{
			Version: supervisor.ControlProtocolVersion, RunID: runID, Operation: "job_status", JobID: initial.JobID,
		})
		pollCancel()
		if err == nil && control.OperationStatus == "succeeded" && control.Job != nil {
			response.Job = control.Job
			if control.Job.State == string(job.StateCompleted) || control.Job.State == string(job.StateResultUnknown) {
				return completeJobCLIResponse(&response, config, *control.Job, spec.RequestID, specDigest, stdout)
			}
		} else if err == nil && control.OperationStatus == "failed" && strings.Contains(control.Error, "job not found") {
			response.Error = control.Error
			return encodeResponse(stdout, response, 3)
		}
		if time.Now().After(deadline) {
			break
		}
		delay := jobPollInterval
		if remaining := time.Until(deadline); remaining < delay {
			delay = remaining
		}
		if cancelSent {
			time.Sleep(delay)
		} else {
			timer := time.NewTimer(delay)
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
	}
	if cancelSent {
		response.Error = "cancellation was sent but the final run result was not confirmed before the shutdown deadline"
		return encodeResponse(stdout, response, 7)
	}
	response.Error = "job completion exceeded the bounded wait and no final run result was confirmed"
	return encodeResponse(stdout, response, 4)
}

func completeJobCLIResponse(response *cliResponse, config supervisor.DaemonConfig, jobResponse supervisor.ControlJobResponse, requestID, specDigest string, stdout io.Writer) int {
	response.Job = &jobResponse
	recovered, err := finalizeAndWaitRun(config)
	if err != nil {
		response.Error = "job result is durable but run shutdown/finalization was not confirmed: " + err.Error()
		return encodeResponse(stdout, *response, 4)
	}
	if recovered.Result == nil || recovered.Result.JobResult == nil || recovered.Result.JobResult.JobID != jobResponse.JobID || !finalRequestMatches(recovered.Result.JobResult, requestID, specDigest) {
		response.Error = "final run result job identity does not match the submitted request"
		return encodeResponse(stdout, *response, 4)
	}
	response.OperationStatus = "succeeded"
	response.ProcessRunning = boolPointer(false)
	applyRecoveredRun(response, recovered)
	return encodeResponse(stdout, *response, runOutcomeExitCode(recovered.Result.Outcome))
}

func finalRequestMatches(result *job.JobResultDocument, requestID, specDigest string) bool {
	return result != nil && result.RequestID == requestID && result.JobSpecDigest == specDigest
}

func finalJobResponse(recovered supervisor.RecoveredRun, jobID string) (*supervisor.ControlJobResponse, bool) {
	if recovered.State != supervisor.StateFinished || recovered.Finalization != "complete" || recovered.Result == nil || recovered.Result.JobResult == nil || recovered.Result.JobResult.JobID != jobID {
		return nil, false
	}
	return controlJobFromResult(*recovered.Result.JobResult), true
}

func controlJobFromResult(result job.JobResultDocument) *supervisor.ControlJobResponse {
	state := job.StateCompleted
	if result.Outcome == job.OutcomeResultUnknown {
		state = job.StateResultUnknown
	}
	encoded, _ := json.Marshal(result)
	return &supervisor.ControlJobResponse{JobID: result.JobID, State: string(state), Result: encoded}
}

func jobControlErrorCode(message string) int {
	switch {
	case strings.Contains(message, "not found"), strings.Contains(message, "VALIDATION_READY"), strings.Contains(message, "readiness"), strings.Contains(message, "not configured"), strings.Contains(message, "unavailable"):
		return 3
	case strings.Contains(message, "conflict"), strings.Contains(message, "spec"):
		return 2
	default:
		return 4
	}
}

func runOutcomeExitCode(outcome supervisor.RunOutcome) int {
	switch outcome {
	case supervisor.OutcomePassed:
		return 0
	case supervisor.OutcomeFailed:
		return 5
	case supervisor.OutcomeBlocked:
		return 3
	case supervisor.OutcomeTimedOut:
		return 6
	case supervisor.OutcomeCancelled:
		return 7
	default:
		return 4
	}
}

func jobShutdownWait(config supervisor.DaemonConfig) time.Duration {
	// Match qemuStopBound plus the guest job-tree cleanup allowance. EACS
	// retention also performs an offline QCOW2 compaction before finalizing.
	qemu := config.QEMU
	if qemu.CommandTimeout <= 0 {
		qemu.CommandTimeout = 3 * time.Second
	}
	if qemu.GracefulStopTimeout <= 0 {
		qemu.GracefulStopTimeout = 30 * time.Second
	}
	if qemu.QMPQuitTimeout <= 0 {
		qemu.QMPQuitTimeout = 5 * time.Second
	}
	if qemu.TERMTimeout <= 0 {
		qemu.TERMTimeout = 10 * time.Second
	}
	if qemu.KILLTimeout <= 0 {
		qemu.KILLTimeout = 3 * time.Second
	}
	wait := 3*qemu.CommandTimeout + qemu.GracefulStopTimeout + qemu.QMPQuitTimeout +
		qemu.TERMTimeout + qemu.KILLTimeout + 10*time.Second + 20*time.Second
	if config.VMappleDisks != nil && config.VMappleDisks.RetainForEACS {
		wait += 22 * time.Minute
	}
	return wait
}
