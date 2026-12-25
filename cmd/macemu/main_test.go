package main

import (
	"archive/tar"
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/job"
	"github.com/zxcv859500/macemu/internal/readiness"
	"github.com/zxcv859500/macemu/internal/runtimeconfig"
	"github.com/zxcv859500/macemu/internal/storage"
	"github.com/zxcv859500/macemu/internal/supervisor"
)

func TestRunControlStatusEmitsOneVersionedJSONObject(t *testing.T) {
	config, path, journal := testCLIState(t, false)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: config.ControlSocketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptUnix()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		var request supervisor.ControlRequest
		if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&request); err != nil {
			serverDone <- err
			return
		}
		if request.Version != supervisor.ControlProtocolVersion || request.RunID != config.RunID || request.Operation != "status" {
			serverDone <- os.ErrInvalid
			return
		}
		response := supervisor.ControlResponse{
			Version: supervisor.ControlProtocolVersion, OperationStatus: "succeeded", RunID: config.RunID,
			ProcessRunning: true, QEMUStatus: &supervisor.Status{Status: "prelaunch"},
		}
		serverDone <- json.NewEncoder(conn).Encode(response)
	}()

	var stdout strings.Builder
	code := run(context.Background(), []string{"vm", "status", "--config", path, "--json"}, &stdout)
	if code != 0 {
		t.Fatalf("run exit=%d, output=%s", code, stdout.String())
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("fake control server: %v", err)
	}
	if got := strings.Count(stdout.String(), "\n"); got != 1 {
		t.Fatalf("stdout has %d lines, want exactly one: %q", got, stdout.String())
	}
	var response cliResponse
	if err := json.Unmarshal([]byte(stdout.String()), &response); err != nil {
		t.Fatalf("decode CLI JSON: %v", err)
	}
	if response.SchemaVersion != cliSchemaVersion || response.Operation != "status" || response.OperationStatus != "succeeded" || response.RunID != config.RunID || response.ProcessRunning == nil || !*response.ProcessRunning {
		t.Fatalf("response=%+v, want successful run-scoped status", response)
	}
	if response.RunState == nil || *response.RunState != journal.State || response.QEMUStatus == nil || response.QEMUStatus.Status != "prelaunch" {
		t.Fatalf("response=%+v, want QMP and journal status", response)
	}
}

func TestParseJobCLIArgs(t *testing.T) {
	for _, args := range [][]string{
		{"job", "run", "--run", "run-001", "--spec", "job.json", "--json"},
		{"job", "status", "--run", "run-001", "--job", "job-0123456789abcdef", "--json"},
		{"job", "cancel", "--run", "run-001", "--job", "job-0123456789abcdef", "--json"},
	} {
		if _, err := parseJobCLIArgs(args); err != nil {
			t.Errorf("parseJobCLIArgs(%q): %v", args, err)
		}
	}
	for _, args := range [][]string{
		{"job", "run", "--run", "../escape", "--spec", "job.json", "--json"},
		{"job", "run", "--run", "run-001", "--spec", "job.json"},
		{"job", "status", "--run", "run-001", "--job", "../escape", "--json"},
		{"job", "cancel", "--run", "run-001", "--job", "job-001", "--spec", "job.json", "--json"},
	} {
		if _, err := parseJobCLIArgs(args); err == nil {
			t.Errorf("parseJobCLIArgs(%q) accepted invalid inputs", args)
		}
	}
}

func TestRunJobManagementRoutesStatusAndCancel(t *testing.T) {
	for _, operation := range []string{"status", "cancel"} {
		t.Run(operation, func(t *testing.T) {
			config, path, _ := testCLIState(t, operation == "cancel")
			root := filepath.Dir(filepath.Dir(path))
			t.Setenv("MACEMU_RUN_ROOT", root)
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: config.ControlSocketPath, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			serverDone := make(chan error, 1)
			jobID := "job-0123456789abcdef"
			go func() {
				requestCount := 1
				if operation == "cancel" {
					requestCount = 2
				}
				for index := 0; index < requestCount; index++ {
					conn, err := listener.AcceptUnix()
					if err != nil {
						serverDone <- err
						return
					}
					var request supervisor.ControlRequest
					if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&request); err != nil {
						_ = conn.Close()
						serverDone <- err
						return
					}
					wantOperation := "job_" + operation
					wantState := string(job.StateRunning)
					if index == 1 {
						wantOperation = "job_status"
						wantState = string(job.StateCompleted)
					}
					if request.Operation != wantOperation || request.JobID != jobID || request.RunID != config.RunID {
						_ = conn.Close()
						serverDone <- fmt.Errorf("request %d operation=%q run=%q job=%q; want %q", index, request.Operation, request.RunID, request.JobID, wantOperation)
						return
					}
					err = json.NewEncoder(conn).Encode(supervisor.ControlResponse{
						Version: supervisor.ControlProtocolVersion, OperationStatus: "succeeded", RunID: config.RunID,
						Job: &supervisor.ControlJobResponse{JobID: jobID, State: wantState, Result: json.RawMessage(`{"outcome":"CANCELLED"}`)},
					})
					_ = conn.Close()
					if err != nil {
						serverDone <- err
						return
					}
				}
				serverDone <- nil
			}()

			var stdout strings.Builder
			code := run(context.Background(), []string{"job", operation, "--run", config.RunID, "--job", jobID, "--json"}, &stdout)
			if code != 0 {
				t.Fatalf("run exit=%d, output=%s", code, stdout.String())
			}
			if got := strings.Count(stdout.String(), "\n"); got != 1 {
				t.Fatalf("stdout has %d lines, want exactly one JSON object: %q", got, stdout.String())
			}
			if err := <-serverDone; err != nil {
				t.Fatalf("fake control server: %v", err)
			}
			var response cliResponse
			if err := json.Unmarshal([]byte(stdout.String()), &response); err != nil {
				t.Fatalf("decode CLI JSON: %v", err)
			}
			wantState := string(job.StateRunning)
			if operation == "cancel" {
				wantState = string(job.StateCompleted)
			}
			if response.Operation != "job_"+operation || response.OperationStatus != "succeeded" || response.Job == nil || response.Job.JobID != jobID || response.Job.State != wantState {
				t.Fatalf("response=%+v, want successful run-scoped job %s", response, operation)
			}
		})
	}
}

func TestRunJobManagementRecoversFinalResultWhenSupervisorSocketIsGone(t *testing.T) {
	config, root, journal := testCLIValidationReadyRun(t)
	t.Setenv("MACEMU_RUN_ROOT", root)
	_, spec, identity := writeCLIJobSpec(t, t.TempDir())
	jobID := "job-0123456789abcdef"
	jobResult := testCLIJobResult(config.RunID, jobID, spec, identity.Digest, job.OutcomeInfrastructureError, job.GuestJobIncomplete)
	if err := finishCLIJobJournal(journal, config.RunID, jobResult); err != nil {
		t.Fatal(err)
	}
	for _, operation := range []string{"status", "cancel"} {
		t.Run(operation, func(t *testing.T) {
			var stdout strings.Builder
			code := run(context.Background(), []string{"job", operation, "--run", config.RunID, "--job", jobID, "--json"}, &stdout)
			if code != 0 {
				t.Fatalf("run exit=%d, want idempotent management success despite prior failure: %s", code, stdout.String())
			}
			if got := strings.Count(stdout.String(), "\n"); got != 1 {
				t.Fatalf("stdout has %d lines, want exactly one JSON object: %q", got, stdout.String())
			}
			var response cliResponse
			if err := json.Unmarshal([]byte(stdout.String()), &response); err != nil {
				t.Fatal(err)
			}
			if response.OperationStatus != "succeeded" || response.Operation != "job_"+operation || response.Job == nil || response.Job.JobID != jobID || response.RunOutcome == nil || *response.RunOutcome != supervisor.OutcomeInfrastructureError || response.Finalization != "complete" {
				t.Fatalf("response=%+v, want the final unchanged run result after socket loss", response)
			}
		})
	}
}

func TestJobShutdownWaitCoversDefaultAndConfiguredStopWindows(t *testing.T) {
	if got, want := jobShutdownWait(supervisor.DaemonConfig{}), 87*time.Second; got != want {
		t.Fatalf("default job shutdown wait=%s, want %s", got, want)
	}
	config := supervisor.DaemonConfig{QEMU: supervisor.Config{
		CommandTimeout: 7 * time.Second, GracefulStopTimeout: 40 * time.Second,
		QMPQuitTimeout: 8 * time.Second, TERMTimeout: 11 * time.Second, KILLTimeout: 4 * time.Second,
	}}
	if got, want := jobShutdownWait(config), 114*time.Second; got != want {
		t.Fatalf("configured job shutdown wait=%s, want %s", got, want)
	}
	config.VMappleDisks = &supervisor.VMappleDiskConfig{RetainForEACS: true}
	if got, want := jobShutdownWait(config), 22*time.Minute+114*time.Second; got != want {
		t.Fatalf("retained EACS job shutdown wait=%s, want %s", got, want)
	}
}

func TestFinalizeAndWaitRunRetriesWhileQEMUIsStopping(t *testing.T) {
	config, _, journal := testCLIValidationReadyRun(t)
	t.Cleanup(func() {
		if err := journal.Close(); err != nil {
			t.Errorf("close test run journal: %v", err)
		}
	})
	_, spec, identity := writeCLIJobSpec(t, t.TempDir())
	jobID := "job-0123456789abcdef"
	document := testCLIJobResult(config.RunID, jobID, spec, identity.Digest, job.OutcomeCancelled, job.GuestJobCancelled)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: config.ControlSocketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan error, 1)
	go func() {
		for index := 0; index < 2; index++ {
			conn, err := listener.AcceptUnix()
			if err != nil {
				serverDone <- err
				return
			}
			var request supervisor.ControlRequest
			if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&request); err != nil {
				_ = conn.Close()
				serverDone <- err
				return
			}
			if request.Operation != "finalize" || request.RunID != config.RunID {
				_ = conn.Close()
				serverDone <- fmt.Errorf("request %d operation=%q run=%q; want finalize for %s", index, request.Operation, request.RunID, config.RunID)
				return
			}
			response := supervisor.ControlResponse{Version: supervisor.ControlProtocolVersion, RunID: config.RunID}
			if index == 0 {
				response.OperationStatus = "failed"
				response.ProcessRunning = true
				response.Error = "cannot finalize while QEMU is stopping"
			} else {
				if err := finishCLICancelledJobJournal(journal, document); err != nil {
					_ = conn.Close()
					serverDone <- err
					return
				}
				response.OperationStatus = "succeeded"
				response.ProcessRunning = false
			}
			if err := json.NewEncoder(conn).Encode(response); err != nil {
				_ = conn.Close()
				serverDone <- err
				return
			}
			_ = conn.Close()
		}
		serverDone <- nil
	}()

	recovered, err := finalizeAndWaitRun(config)
	if err != nil || recovered.State != supervisor.StateFinished || recovered.Finalization != "complete" || recovered.Result == nil || recovered.Result.JobResult == nil || recovered.Result.JobResult.JobID != jobID {
		t.Fatalf("finalized run=%+v error=%v; want the terminal job result after QEMU stop retry", recovered, err)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("fake control server: %v", err)
	}
}

func TestFinalizeAndWaitRunWaitsForJournalAfterControlSocketCloses(t *testing.T) {
	config, _, journal := testCLIValidationReadyRun(t)
	t.Cleanup(func() {
		if err := journal.Close(); err != nil {
			t.Errorf("close test run journal: %v", err)
		}
	})
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: config.ControlSocketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptUnix()
		if err != nil {
			serverDone <- err
			return
		}
		var request supervisor.ControlRequest
		if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&request); err != nil {
			_ = conn.Close()
			serverDone <- err
			return
		}
		if request.Operation != "finalize" || request.RunID != config.RunID {
			_ = conn.Close()
			serverDone <- fmt.Errorf("request operation=%q run=%q; want finalize for %s", request.Operation, request.RunID, config.RunID)
			return
		}
		if err := journal.Transition(supervisor.StateStopping, "simulated QEMU stop completed"); err != nil {
			_ = conn.Close()
			serverDone <- err
			return
		}
		_ = conn.Close()
		_ = listener.Close()
		_ = os.Remove(config.ControlSocketPath)
		time.Sleep(50 * time.Millisecond)
		serverDone <- journal.Finish(supervisor.OutcomeCancelled, "simulated control socket closed before journal commit")
	}()

	recovered, err := finalizeAndWaitRun(config)
	if err != nil || recovered.State != supervisor.StateFinished || recovered.Finalization != "complete" || recovered.Outcome != supervisor.OutcomeCancelled {
		t.Fatalf("finalized run=%+v error=%v; want successful journal recovery after control socket closure", recovered, err)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("fake control server: %v", err)
	}
}

func TestRunJobRequiresValidationReadyBeforeStaging(t *testing.T) {
	_, path, _ := testCLIState(t, false)
	root := filepath.Dir(filepath.Dir(path))
	t.Setenv("MACEMU_RUN_ROOT", root)
	specPath, _, _ := writeCLIJobSpec(t, t.TempDir())
	var stdout strings.Builder
	code := run(context.Background(), []string{"job", "run", "--run", "cli-test-run-001", "--spec", specPath, "--json"}, &stdout)
	if code != 3 {
		t.Fatalf("run exit=%d, want prerequisite code 3: %s", code, stdout.String())
	}
	var response cliResponse
	if err := json.Unmarshal([]byte(stdout.String()), &response); err != nil {
		t.Fatal(err)
	}
	if response.OperationStatus != "failed" || !strings.Contains(response.Error, "VALIDATION_READY") {
		t.Fatalf("response=%+v, want a readiness prerequisite", response)
	}
}

func TestRunJobSubmitsAndWaitsForFinalRunResult(t *testing.T) {
	config, root, journal := testCLIValidationReadyRun(t)
	t.Setenv("MACEMU_RUN_ROOT", root)
	sourceDir := t.TempDir()
	t.Chdir(sourceDir)
	specPath, spec, identity := writeCLIJobSpec(t, sourceDir)
	spec.Artifacts = []job.Artifact{{Path: "project/output.bin", Required: true}}
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	updatedSpec, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(specPath, updatedSpec, 0o600); err != nil {
		t.Fatal(err)
	}
	runnerPath := filepath.Join(t.TempDir(), "macemu-guest-runner")
	if err := os.WriteFile(runnerPath, []byte("runner fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MACEMU_GUEST_RUNNER", runnerPath)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: config.ControlSocketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan error, 1)
	jobID := "job-0123456789abcdef"
	jobResult := testCLIJobResult(config.RunID, jobID, spec, identity.Digest, job.OutcomeInfrastructureError, job.GuestJobIncomplete)
	go func() {
		for index := 0; index < 3; index++ {
			conn, err := listener.AcceptUnix()
			if err != nil {
				serverDone <- err
				return
			}
			var request supervisor.ControlRequest
			if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&request); err != nil {
				_ = conn.Close()
				serverDone <- err
				return
			}
			if request.RunID != config.RunID {
				_ = conn.Close()
				serverDone <- fmt.Errorf("request %d run ID %q: %w", index, request.RunID, os.ErrInvalid)
				return
			}
			var response supervisor.ControlResponse
			if index == 0 {
				if request.Operation != "job_run" || request.Job == nil || request.Job.SourceArchivePath != filepath.Join(sourceDir, spec.Source.Archive) {
					_ = conn.Close()
					serverDone <- os.ErrInvalid
					return
				}
				requestSpec, err := job.Decode(request.Job.SpecJSON)
				if err != nil || len(requestSpec.Artifacts) != 1 || requestSpec.Artifacts[0].Path != spec.Artifacts[0].Path {
					_ = conn.Close()
					serverDone <- errors.Join(err, os.ErrInvalid)
					return
				}
				archive, err := os.ReadFile(request.Job.SourceArchivePath)
				if err != nil || string(archive) != "CLI source archive fixture" {
					_ = conn.Close()
					serverDone <- errors.Join(err, os.ErrInvalid)
					return
				}
				response = supervisor.ControlResponse{Version: supervisor.ControlProtocolVersion, OperationStatus: "succeeded", RunID: config.RunID,
					Job: &supervisor.ControlJobResponse{JobID: jobID, State: string(job.StateDispatching)}}
			} else if index == 1 {
				if request.Operation != "job_status" || request.JobID != jobID {
					_ = conn.Close()
					serverDone <- os.ErrInvalid
					return
				}
				encoded, _ := json.Marshal(jobResult)
				response = supervisor.ControlResponse{Version: supervisor.ControlProtocolVersion, OperationStatus: "succeeded", RunID: config.RunID,
					Job: &supervisor.ControlJobResponse{JobID: jobID, State: string(job.StateCompleted), Result: encoded}}
			} else {
				if request.Operation != "finalize" || request.Job != nil || request.JobID != "" {
					_ = conn.Close()
					serverDone <- os.ErrInvalid
					return
				}
				if err := finishCLIJobJournal(journal, config.RunID, jobResult); err != nil {
					_ = conn.Close()
					serverDone <- err
					return
				}
				response = supervisor.ControlResponse{Version: supervisor.ControlProtocolVersion, OperationStatus: "succeeded", RunID: config.RunID}
			}
			if err := json.NewEncoder(conn).Encode(response); err != nil {
				_ = conn.Close()
				serverDone <- err
				return
			}
			_ = conn.Close()
		}
		serverDone <- nil
	}()

	var stdout strings.Builder
	code := run(context.Background(), []string{"job", "run", "--run", config.RunID, "--spec", specPath, "--json"}, &stdout)
	if code != 4 {
		t.Fatalf("run exit=%d, want infrastructure result code 4: %s", code, stdout.String())
	}
	if got := strings.Count(stdout.String(), "\n"); got != 1 {
		t.Fatalf("stdout has %d lines, want exactly one JSON object: %q", got, stdout.String())
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("fake control server: %v", err)
	}
	var response cliResponse
	if err := json.Unmarshal([]byte(stdout.String()), &response); err != nil {
		t.Fatal(err)
	}
	if response.OperationStatus != "succeeded" || response.Job == nil || response.Job.JobID != jobID || response.RunOutcome == nil || *response.RunOutcome != supervisor.OutcomeInfrastructureError || response.Result == nil || response.Result.JobResult == nil {
		t.Fatalf("job run response=%+v, want final nested job result", response)
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(config.QEMU.QMPPath), ".macemu-source-"+spec.RequestID+".archive")); err == nil {
		t.Fatal("CLI source archive staging file remained after the run")
	}
}

func TestArtifactsExportSucceedsForFailedFinalRun(t *testing.T) {
	config, root, journal := testCLIValidationReadyRun(t)
	t.Setenv("MACEMU_RUN_ROOT", root)
	_, spec, identity := writeCLIJobSpec(t, t.TempDir())
	jobResult := testCLIJobResult(config.RunID, "job-0123456789abcdef", spec, identity.Digest, job.OutcomeFailed, job.GuestJobFailed)
	jobResult.PrimaryReasonCode = job.ExecutionReasonCommandFailed
	jobResult.InfrastructureReasons = []string{}
	if err := journal.Transition(supervisor.StateJobRunning, "CLI test failed job accepted"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(supervisor.StateCollecting, "CLI test failed job collected"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(supervisor.StateStopping, "CLI test failed run cleanup"); err != nil {
		t.Fatal(err)
	}
	if err := journal.FinishWithEvidence(supervisor.OutcomeFailed, "guest job failed", supervisor.RunResultEvidence{
		JobResult: &jobResult, PrimaryReasonCode: job.ExecutionReasonCommandFailed,
	}); err != nil {
		t.Fatal(err)
	}
	outputPath := filepath.Join(t.TempDir(), "result.tar")
	var stdout strings.Builder
	code := run(context.Background(), []string{"artifacts", "export", "--run", config.RunID, "--output", outputPath, "--json"}, &stdout)
	if code != 0 {
		t.Fatalf("export exit=%d response=%s", code, stdout.String())
	}
	var response cliResponse
	if err := json.Unmarshal([]byte(stdout.String()), &response); err != nil {
		t.Fatal(err)
	}
	if response.Operation != "artifacts_export" || response.OperationStatus != "succeeded" || response.RunOutcome == nil ||
		*response.RunOutcome != supervisor.OutcomeFailed || response.ArtifactExport == nil || response.ArtifactExport.Path != outputPath {
		t.Fatalf("artifact export response=%+v", response)
	}
	if info, err := os.Stat(outputPath); err != nil || info.Size() == 0 {
		t.Fatalf("archive info=%v err=%v", info, err)
	}
	archiveFile, err := os.Open(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer archiveFile.Close()
	archiveReader := tar.NewReader(archiveFile)
	jobPath := filepath.ToSlash(filepath.Join("jobs", jobResult.JobID))
	want := map[string]bool{
		jobPath + "/job.json": false, jobPath + "/exit.json": false,
		jobPath + "/assertions.json": false, jobPath + "/stdout.log": false,
		jobPath + "/stderr.log": false, jobPath + "/artifacts-manifest.json": false,
	}
	var artifactManifestData []byte
	for {
		header, err := archiveReader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read exported tar: %v", err)
		}
		if _, exists := want[header.Name]; !exists {
			continue
		}
		want[header.Name] = true
		if header.Name == jobPath+"/artifacts-manifest.json" {
			artifactManifestData, err = io.ReadAll(archiveReader)
			if err != nil {
				t.Fatalf("read generated artifact manifest: %v", err)
			}
		}
		if (strings.HasSuffix(header.Name, "/stdout.log") || strings.HasSuffix(header.Name, "/stderr.log")) && header.Size != 0 {
			t.Errorf("pre-dispatch %s size=%d, want empty", header.Name, header.Size)
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("exported failed-run bundle is missing %q", name)
		}
	}
	var artifactManifest job.ArtifactManifest
	if err := json.Unmarshal(artifactManifestData, &artifactManifest); err != nil {
		t.Fatalf("decode generated empty artifact manifest: %v", err)
	}
	if artifactManifest.SchemaVersion != job.ArtifactManifestSchemaVersion || artifactManifest.RunID != config.RunID ||
		artifactManifest.JobID != jobResult.JobID || artifactManifest.Collection.Status != "complete" || len(artifactManifest.Collection.Items) != 0 {
		t.Fatalf("generated empty artifact manifest=%+v", artifactManifest)
	}
}

func TestArtifactsExportUsesFinalJournalWithoutDaemonConfig(t *testing.T) {
	config, root, journal := testCLIValidationReadyRun(t)
	if err := journal.Transition(supervisor.StateStopping, "journal-only artifact export fixture"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(supervisor.OutcomeCancelled, "journal-only artifact export fixture"); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Dir(config.QEMU.QMPPath)
	if err := os.Remove(filepath.Join(runDir, "daemon.json")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MACEMU_RUN_ROOT", root)
	outputPath := filepath.Join(t.TempDir(), "journal-only.tar")
	var stdout strings.Builder
	if code := run(context.Background(), []string{"artifacts", "export", "--run", config.RunID, "--output", outputPath, "--json"}, &stdout); code != 0 {
		t.Fatalf("journal-only export exit=%d response=%s", code, stdout.String())
	}
	var response cliResponse
	if err := json.Unmarshal([]byte(stdout.String()), &response); err != nil {
		t.Fatal(err)
	}
	if response.OperationStatus != "succeeded" || response.ErrorCode != "" || response.RunOutcome == nil ||
		*response.RunOutcome != supervisor.OutcomeCancelled || response.ProcessRunning == nil || *response.ProcessRunning ||
		response.ArtifactExport == nil || response.ArtifactExport.Path != outputPath {
		t.Fatalf("journal-only artifact export response=%+v", response)
	}
	if info, err := os.Stat(outputPath); err != nil || info.Size() == 0 {
		t.Fatalf("journal-only archive info=%v err=%v", info, err)
	}
}

func TestArtifactAndGarbageCollectionReportUnavailableRunRoot(t *testing.T) {
	for _, test := range []struct {
		name string
		root string
		code string
	}{
		{name: "unconfigured", code: "RUN_ROOT_UNCONFIGURED"},
		{name: "absent", root: filepath.Join(t.TempDir(), "run-root"), code: "RUN_ROOT_UNAVAILABLE"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("MACEMU_RUN_ROOT", test.root)
			for _, args := range [][]string{
				{"artifacts", "export", "--run", "run-missing-001", "--output", filepath.Join(t.TempDir(), "result.tar"), "--json"},
				{"gc", "--json"},
			} {
				var stdout strings.Builder
				if code := run(context.Background(), args, &stdout); code != 3 {
					t.Errorf("run %v exit=%d, want prerequisite code 3: %s", args, code, stdout.String())
					continue
				}
				var response cliResponse
				if err := json.Unmarshal([]byte(stdout.String()), &response); err != nil {
					t.Errorf("decode %v: %v", args, err)
					continue
				}
				if response.ErrorCode != test.code || response.OperationStatus != "failed" {
					t.Errorf("response for %v=%+v, want error_code %s", args, response, test.code)
				}
			}
		})
	}
}

func TestParseArtifactsCLIArgs(t *testing.T) {
	parsed, err := parseArtifactsCLIArgs([]string{"artifacts", "export", "--run", "run-001", "--output", "result.tar", "--json"})
	if err != nil || parsed.runID != "run-001" || parsed.output != "result.tar" {
		t.Fatalf("parsed=%+v err=%v", parsed, err)
	}
	for _, args := range [][]string{
		{"artifacts", "export", "--run", "../escape", "--output", "result.tar", "--json"},
		{"artifacts", "export", "--run", "run-001", "--output", "result.tar"},
		{"artifacts", "export", "--run", "run-001", "--run", "run-002", "--output", "result.tar", "--json"},
		{"artifacts", "export", "--run", "run-001", "--output", "result.tar", "--output", "other.tar", "--json"},
	} {
		if _, err := parseArtifactsCLIArgs(args); err == nil {
			t.Fatalf("accepted invalid arguments %v", args)
		}
	}
}

func TestParseGarbageCollectionArgs(t *testing.T) {
	parsed, err := parseGarbageCollectionArgs([]string{"gc", "--json"})
	if err != nil || parsed.delete || parsed.runID != "" {
		t.Fatalf("default gc parse=%+v err=%v", parsed, err)
	}
	parsed, err = parseGarbageCollectionArgs([]string{"gc", "--run", "run-001", "--delete", "--json"})
	if err != nil || !parsed.delete || parsed.runID != "run-001" {
		t.Fatalf("explicit delete parse=%+v err=%v", parsed, err)
	}
	parsed, err = parseGarbageCollectionArgs([]string{"gc", "--run", "run-001", "--delete", "--discard-failed-eacs", "--archive", "/private/evidence/run.tar.gz", "--json"})
	if err != nil || !parsed.delete || !parsed.discardFailedEACS || parsed.runID != "run-001" || parsed.archivePath != "/private/evidence/run.tar.gz" {
		t.Fatalf("explicit failed-EACS delete parse=%+v err=%v", parsed, err)
	}
	parsed, err = parseGarbageCollectionArgs([]string{"gc", "--dry-run", "--discard-failed-eacs", "--json"})
	if err != nil || parsed.delete || !parsed.dryRunGiven || !parsed.discardFailedEACS {
		t.Fatalf("failed-EACS inspection parse=%+v err=%v", parsed, err)
	}
	parsed, err = parseGarbageCollectionArgs([]string{"gc", "--compact-access-profiles", "--json"})
	if err != nil || !parsed.compactProfiles {
		t.Fatalf("access-profile compaction parse=%+v err=%v", parsed, err)
	}
	for _, args := range [][]string{
		{"gc"},
		{"gc", "--delete", "--json"},
		{"gc", "--run", "", "--json"},
		{"gc", "--run", "../escape", "--json"},
		{"gc", "--run", "run-001", "--delete", "--dry-run", "--json"},
		{"gc", "--run", "run-001", "--run", "run-002", "--json"},
		{"gc", "--run", "run-001", "--delete", "--discard-failed-eacs", "--json"},
		{"gc", "--run", "run-001", "--archive", "/private/evidence/run.tar.gz", "--json"},
		{"gc", "--run", "run-001", "--delete", "--discard-failed-eacs", "--archive", "relative.tar.gz", "--json"},
		{"gc", "--discard-failed-eacs", "--json"},
		{"gc", "--dry-run", "--discard-failed-eacs", "--archive", "/private/evidence/run.tar.gz", "--json"},
		{"gc", "--compact-access-profiles", "--dry-run", "--json"},
		{"gc", "--compact-access-profiles", "--run", "run-001", "--json"},
	} {
		if _, err := parseGarbageCollectionArgs(args); err == nil {
			t.Errorf("accepted invalid gc args %v", args)
		}
	}
}

func TestRunGarbageCollectionDefaultsToDryRunAndDeletesOnlySelectedFinalizedRunWithoutConfig(t *testing.T) {
	config, configPath, _ := testCLIState(t, true)
	root := filepath.Dir(filepath.Dir(configPath))
	if err := os.Remove(filepath.Join(filepath.Dir(config.QEMU.QMPPath), "daemon.json")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MACEMU_RUN_ROOT", root)
	var stdout strings.Builder
	if code := run(context.Background(), []string{"gc", "--json"}, &stdout); code != 0 {
		t.Fatalf("gc dry-run exit=%d response=%s", code, stdout.String())
	}
	var dryResponse cliResponse
	if err := json.Unmarshal([]byte(stdout.String()), &dryResponse); err != nil {
		t.Fatal(err)
	}
	if dryResponse.OperationStatus != "succeeded" || dryResponse.GarbageCollection == nil || !dryResponse.GarbageCollection.DryRun ||
		len(dryResponse.GarbageCollection.Runs) != 1 || dryResponse.GarbageCollection.Runs[0].RunID != config.RunID ||
		dryResponse.GarbageCollection.Runs[0].Status != "eligible" {
		t.Fatalf("gc dry-run response=%+v", dryResponse)
	}
	if _, err := os.Stat(filepath.Join(root, config.RunID)); err != nil {
		t.Fatalf("dry-run removed selected run: %v", err)
	}
	stdout.Reset()
	if code := run(context.Background(), []string{"gc", "--run", config.RunID, "--delete", "--json"}, &stdout); code != 0 {
		t.Fatalf("gc explicit delete exit=%d response=%s", code, stdout.String())
	}
	var deleteResponse cliResponse
	if err := json.Unmarshal([]byte(stdout.String()), &deleteResponse); err != nil {
		t.Fatal(err)
	}
	if deleteResponse.OperationStatus != "succeeded" || deleteResponse.GarbageCollection == nil || deleteResponse.GarbageCollection.DryRun ||
		len(deleteResponse.GarbageCollection.Deleted) != 1 || deleteResponse.GarbageCollection.Deleted[0] != config.RunID {
		t.Fatalf("gc delete response=%+v", deleteResponse)
	}
	if _, err := os.Lstat(filepath.Join(root, config.RunID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("selected run still exists after gc: %v", err)
	}
}

func TestRunJobInterruptRequestsCancellationAndWaitsForFinalRunResult(t *testing.T) {
	config, root, journal := testCLIValidationReadyRun(t)
	t.Setenv("MACEMU_RUN_ROOT", root)
	sourceDir := t.TempDir()
	t.Chdir(sourceDir)
	specPath, spec, identity := writeCLIJobSpec(t, sourceDir)
	runnerPath := filepath.Join(t.TempDir(), "macemu-guest-runner")
	if err := os.WriteFile(runnerPath, []byte("runner fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MACEMU_GUEST_RUNNER", runnerPath)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: config.ControlSocketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	jobID := "job-0123456789abcdef"
	jobResult := testCLIJobResult(config.RunID, jobID, spec, identity.Digest, job.OutcomeCancelled, job.GuestJobCancelled)
	jobResult.PrimaryReasonCode = "USER_CANCELLED"
	jobResult.InfrastructureReasons = []string{}
	serverDone := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for index := 0; index < 4; index++ {
			conn, err := listener.AcceptUnix()
			if err != nil {
				serverDone <- err
				return
			}
			var request supervisor.ControlRequest
			if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&request); err != nil {
				_ = conn.Close()
				serverDone <- err
				return
			}
			if request.RunID != config.RunID {
				_ = conn.Close()
				serverDone <- fmt.Errorf("request %d run ID %q: %w", index, request.RunID, os.ErrInvalid)
				return
			}
			response := supervisor.ControlResponse{Version: supervisor.ControlProtocolVersion, OperationStatus: "succeeded", RunID: config.RunID}
			switch index {
			case 0:
				if request.Operation != "job_run" || request.Job == nil {
					_ = conn.Close()
					serverDone <- fmt.Errorf("request %d operation %q job present=%t: %w", index, request.Operation, request.Job != nil, os.ErrInvalid)
					return
				}
				response.Job = &supervisor.ControlJobResponse{JobID: jobID, State: string(job.StateDispatching)}
			case 1:
				if request.Operation != "job_status" || request.JobID != jobID {
					_ = conn.Close()
					serverDone <- fmt.Errorf("request %d operation %q job ID %q: %w", index, request.Operation, request.JobID, os.ErrInvalid)
					return
				}
				response.Job = &supervisor.ControlJobResponse{JobID: jobID, State: string(job.StateRunning)}
			case 2:
				if request.Operation != "job_cancel" || request.JobID != jobID {
					_ = conn.Close()
					serverDone <- fmt.Errorf("request %d operation %q job ID %q: %w", index, request.Operation, request.JobID, os.ErrInvalid)
					return
				}
				response.Job = &supervisor.ControlJobResponse{JobID: jobID, State: string(job.StateRunning)}
			case 3:
				if request.Operation != "job_status" || request.JobID != jobID {
					_ = conn.Close()
					serverDone <- fmt.Errorf("request %d operation %q job ID %q: %w", index, request.Operation, request.JobID, os.ErrInvalid)
					return
				}
				if err := job.RemoveStagedSourceArchive(filepath.Dir(config.QEMU.QMPPath), spec.RequestID); err != nil {
					_ = conn.Close()
					serverDone <- err
					return
				}
				if err := finishCLICancelledJobJournal(journal, jobResult); err != nil {
					_ = conn.Close()
					serverDone <- err
					return
				}
				encoded, _ := json.Marshal(jobResult)
				response.Job = &supervisor.ControlJobResponse{JobID: jobID, State: string(job.StateCompleted), Result: encoded}
			}
			if err := json.NewEncoder(conn).Encode(response); err != nil {
				_ = conn.Close()
				serverDone <- err
				return
			}
			_ = conn.Close()
			if index == 1 {
				// Let the CLI receive a running status before simulating Ctrl-C.
				time.AfterFunc(10*time.Millisecond, cancel)
			}
		}
		serverDone <- nil
	}()

	var stdout strings.Builder
	code := run(ctx, []string{"job", "run", "--run", config.RunID, "--spec", specPath, "--json"}, &stdout)
	if code != 7 {
		t.Fatalf("run exit=%d, want user-cancellation code 7: %s", code, stdout.String())
	}
	if got := strings.Count(stdout.String(), "\n"); got != 1 {
		t.Fatalf("stdout has %d lines, want exactly one JSON object: %q", got, stdout.String())
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("fake control server: %v", err)
	}
	var response cliResponse
	if err := json.Unmarshal([]byte(stdout.String()), &response); err != nil {
		t.Fatal(err)
	}
	if response.OperationStatus != "succeeded" || response.Job == nil || response.Job.JobID != jobID || response.RunOutcome == nil || *response.RunOutcome != supervisor.OutcomeCancelled || response.Result == nil || response.Result.JobResult == nil || response.Result.JobResult.Outcome != job.OutcomeCancelled {
		t.Fatalf("job run response=%+v, want confirmed cancelled final result", response)
	}
}

func TestCompleteJobCLIResponseRejectsMismatchedFinalRequestIdentity(t *testing.T) {
	config, _, journal := testCLIValidationReadyRun(t)
	sourceDir := t.TempDir()
	_, spec, identity := writeCLIJobSpec(t, sourceDir)
	jobID := "job-0123456789abcdef"
	jobResult := testCLIJobResult(config.RunID, jobID, spec, strings.Repeat("0", 64), job.OutcomeInfrastructureError, job.GuestJobIncomplete)
	if err := finishCLIJobJournal(journal, config.RunID, jobResult); err != nil {
		t.Fatal(err)
	}
	response := cliResponse{SchemaVersion: cliSchemaVersion, Operation: "job_run", OperationStatus: "failed", RunID: config.RunID}
	var stdout strings.Builder
	code := completeJobCLIResponse(&response, config, supervisor.ControlJobResponse{JobID: jobID, State: string(job.StateCompleted)}, spec.RequestID, identity.Digest, &stdout)
	if code != 4 {
		t.Fatalf("completion exit=%d, want identity error 4: %s", code, stdout.String())
	}
	if response.OperationStatus != "failed" || !strings.Contains(response.Error, "identity does not match") {
		t.Fatalf("response=%+v, want fail-closed request identity mismatch", response)
	}
}

func TestApplyRecoveredRunIncludesNativeValidationEvidence(t *testing.T) {
	evidence := &supervisor.NativeReadinessEvidence{ExecutableArtifact: "native-smoke-v1"}
	var response cliResponse
	applyRecoveredRun(&response, supervisor.RecoveredRun{RunID: "run-native-result-001", ValidationReady: evidence})
	if response.ValidationReady == nil || response.ValidationReady.ExecutableArtifact != evidence.ExecutableArtifact {
		t.Fatalf("CLI response validation evidence=%+v, want recovered proof", response.ValidationReady)
	}
}

func TestRunControlUsesFinalJournalForIdempotentStatusAndStop(t *testing.T) {
	config, path, _ := testCLIState(t, true)
	privateRoot := filepath.Dir(filepath.Dir(path))
	if err := os.Chmod(privateRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MACEMU_RUN_ROOT", privateRoot)
	for _, operation := range []string{"status", "stop"} {
		t.Run(operation, func(t *testing.T) {
			var stdout strings.Builder
			code := run(context.Background(), []string{"vm", operation, "--run", config.RunID, "--json"}, &stdout)
			if code != 0 {
				t.Fatalf("run exit=%d, output=%s", code, stdout.String())
			}
			var response cliResponse
			if err := json.Unmarshal([]byte(stdout.String()), &response); err != nil {
				t.Fatalf("decode CLI JSON: %v", err)
			}
			if response.OperationStatus != "succeeded" || response.RunState == nil || *response.RunState != supervisor.StateFinished || response.RunOutcome == nil || *response.RunOutcome != supervisor.OutcomeCancelled || response.Finalization != "complete" || response.Result == nil {
				t.Fatalf("response=%+v, want durable cancelled result", response)
			}
		})
	}
}

func TestRunControlResumeAndLiveStop(t *testing.T) {
	for _, test := range []struct {
		name       string
		finished   bool
		qemuStatus *supervisor.Status
		stopResult *supervisor.StopResult
	}{
		{name: "resume", qemuStatus: &supervisor.Status{Status: "running", Running: true}},
		{name: "stop", finished: true, stopResult: &supervisor.StopResult{ProcessExited: true, Method: "test"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			config, path, _ := testCLIState(t, test.finished)
			t.Setenv("MACEMU_RUN_ROOT", filepath.Dir(filepath.Dir(path)))
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: config.ControlSocketPath, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			serverDone := make(chan error, 1)
			go func() {
				conn, err := listener.AcceptUnix()
				if err != nil {
					serverDone <- err
					return
				}
				defer conn.Close()
				var request supervisor.ControlRequest
				if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&request); err != nil {
					serverDone <- err
					return
				}
				if request.Operation != test.name || request.RunID != config.RunID {
					serverDone <- os.ErrInvalid
					return
				}
				response := supervisor.ControlResponse{
					Version: supervisor.ControlProtocolVersion, OperationStatus: "succeeded", RunID: config.RunID,
					ProcessRunning: test.name == "resume", QEMUStatus: test.qemuStatus, StopResult: test.stopResult,
				}
				serverDone <- json.NewEncoder(conn).Encode(response)
			}()

			var stdout strings.Builder
			code := run(context.Background(), []string{"vm", test.name, "--run", config.RunID, "--json"}, &stdout)
			if code != 0 {
				t.Fatalf("run exit=%d, output=%s", code, stdout.String())
			}
			if err := <-serverDone; err != nil {
				t.Fatalf("fake control server: %v", err)
			}
			var response cliResponse
			if err := json.Unmarshal([]byte(stdout.String()), &response); err != nil {
				t.Fatalf("decode CLI JSON: %v", err)
			}
			if response.OperationStatus != "succeeded" || response.Operation != test.name || response.RunID != config.RunID {
				t.Fatalf("response=%+v, want successful %s", response, test.name)
			}
			if test.name == "resume" && (response.QEMUStatus == nil || response.ProcessRunning == nil || !*response.ProcessRunning) {
				t.Fatalf("resume response=%+v, want running QEMU status", response)
			}
			if test.name == "stop" && (response.StopResult == nil || !response.StopResult.ProcessExited || response.RunState == nil || *response.RunState != supervisor.StateFinished) {
				t.Fatalf("stop response=%+v, want final result after process exit", response)
			}
		})
	}
}

func TestRunControlStopFinalizesAfterControlSocketClose(t *testing.T) {
	config, configRoot, journal := testCLIValidationReadyRun(t)
	shutdownMarker := filepath.Join(configRoot, config.RunID, "shutdown-requested")
	previousShutdownRequest := requestGuestShutdown
	requestGuestShutdown = func(_ context.Context, request guestprobe.Request) error {
		if request.Port != config.Network.SSHHostPort || request.Credentials.Username != config.GuestReadiness.Username ||
			request.Credentials.IdentityFile != config.GuestReadiness.IdentityFile ||
			request.Credentials.KnownHostsFile != config.GuestReadiness.KnownHostsFile ||
			request.Credentials.HostKeyAlias != config.GuestReadiness.HostKeyAlias ||
			request.ExpectedOSVersion != "14.6.1" || request.ExpectedOSBuild != "23G93" || request.ExpectedArchitecture != "arm64" {
			return errors.New("stop did not use the recovered guest identity and pinned SSH credentials")
		}
		return os.WriteFile(shutdownMarker, []byte("nohup /sbin/shutdown -h now >/dev/null 2>&1 </dev/null &\n"), 0o600)
	}
	t.Cleanup(func() { requestGuestShutdown = previousShutdownRequest })
	t.Setenv("MACEMU_RUN_ROOT", configRoot)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: config.ControlSocketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan error, 1)
	go func() {
		for index, wantOperation := range []string{"stop", "finalize"} {
			conn, err := listener.AcceptUnix()
			if err != nil {
				serverDone <- err
				return
			}
			var request supervisor.ControlRequest
			if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&request); err != nil {
				_ = conn.Close()
				serverDone <- err
				return
			}
			if request.Operation != wantOperation || request.RunID != config.RunID {
				_ = conn.Close()
				serverDone <- fmt.Errorf("request %d is %q for %q; want %q: %w", index, request.Operation, request.RunID, wantOperation, os.ErrInvalid)
				return
			}
			if wantOperation == "stop" {
				args, err := os.ReadFile(shutdownMarker)
				if err != nil || !strings.Contains(string(args), "nohup /sbin/shutdown -h now") {
					_ = conn.Close()
					serverDone <- fmt.Errorf("guest shutdown was not requested before control stop: %w", err)
					return
				}
			}
			response := supervisor.ControlResponse{Version: supervisor.ControlProtocolVersion, OperationStatus: "succeeded", RunID: config.RunID}
			if wantOperation == "stop" {
				response.StopResult = &supervisor.StopResult{ProcessExited: true, GuestShutdown: true, Method: "test"}
			} else {
				if err := journal.Transition(supervisor.StateStopping, "CLI stop finalization fixture"); err != nil {
					_ = conn.Close()
					serverDone <- err
					return
				}
				if err := journal.Finish(supervisor.OutcomeCancelled, "CLI stop finalization fixture"); err != nil {
					_ = conn.Close()
					serverDone <- err
					return
				}
			}
			if err := json.NewEncoder(conn).Encode(response); err != nil {
				_ = conn.Close()
				serverDone <- err
				return
			}
			_ = conn.Close()
		}
		serverDone <- nil
	}()

	var stdout strings.Builder
	code := run(context.Background(), []string{"vm", "stop", "--run", config.RunID, "--json"}, &stdout)
	if code != 0 {
		t.Fatalf("run exit=%d, want successful finalized stop: %s", code, stdout.String())
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("fake control server: %v", err)
	}
	var response cliResponse
	if err := json.Unmarshal([]byte(stdout.String()), &response); err != nil {
		t.Fatalf("decode CLI response: %v", err)
	}
	if response.OperationStatus != "succeeded" || response.RunState == nil || *response.RunState != supervisor.StateFinished ||
		response.RunOutcome == nil || *response.RunOutcome != supervisor.OutcomeCancelled || response.Finalization != "complete" {
		t.Fatalf("stop response=%+v, want completed cancelled run after finalization", response)
	}
	if response.ShutdownRequestError != "" {
		t.Fatalf("shutdown request error=%q, want successful pinned SSH request", response.ShutdownRequestError)
	}
}

func TestRunRejectsInvalidArgumentsWithJSON(t *testing.T) {
	var stdout strings.Builder
	code := run(context.Background(), []string{"vm", "resume", "--config", "relative.json", "--json"}, &stdout)
	if code != 2 {
		t.Fatalf("run exit=%d, want input-error code 2", code)
	}
	if got := strings.Count(stdout.String(), "\n"); got != 1 {
		t.Fatalf("stdout has %d lines, want exactly one: %q", got, stdout.String())
	}
	var response cliResponse
	if err := json.Unmarshal([]byte(stdout.String()), &response); err != nil {
		t.Fatalf("decode CLI JSON: %v", err)
	}
	if response.SchemaVersion != cliSchemaVersion || response.OperationStatus != "failed" || response.Error == "" {
		t.Fatalf("response=%+v, want versioned input error", response)
	}
}

func TestParseArgsSupportsSynchronousVMStart(t *testing.T) {
	args, err := parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--json"})
	if err != nil {
		t.Fatal(err)
	}
	if args.operation != "start" || args.config != "/private/runtime.json" || args.runID != "" {
		t.Fatalf("parsed args=%+v", args)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--json"})
	if err != nil || !args.qualification {
		t.Fatalf("qualification start args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--retain-for-eacs", "--json"})
	if err != nil || !args.qualification || !args.retainForEACS {
		t.Fatalf("EACS retention start args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--retain-for-eacs", "--resume-eacs-run", "run-eacs-source-001", "--json"})
	if err != nil || args.resumeEACSRunID != "run-eacs-source-001" {
		t.Fatalf("EACS resume start args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--fork-eacs-run", "run-eacs-source-001", "--json"})
	if err != nil || args.forkEACSRunID != "run-eacs-source-001" || args.retainForEACS {
		t.Fatalf("disposable EACS fork start args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--fork-eacs-run", "run-eacs-source-001", "--qualification-allow-cross-backend-eacs-fork", "--json"})
	if err != nil || args.forkEACSRunID != "run-eacs-source-001" || !args.allowCrossBackendEACSFork {
		t.Fatalf("explicit cross-backend EACS qualification fork args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--retain-for-eacs", "--resume-eacs-run", "run-eacs-source-001", "--qualification-allow-cross-backend-eacs-resume", "--json"})
	if err != nil || args.resumeEACSRunID != "run-eacs-source-001" || !args.retainForEACS || !args.allowCrossBackendEACSResume {
		t.Fatalf("retained cross-backend EACS qualification resume args=%+v, err=%v", args, err)
	}
	if _, err := parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--qualification-allow-cross-backend-eacs-fork", "--json"}); err == nil {
		t.Fatal("cross-backend EACS flag without a disposable fork was accepted")
	}
	if _, err := parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--qualification-allow-cross-backend-eacs-resume", "--json"}); err == nil {
		t.Fatal("cross-backend EACS resume flag without a retained resume was accepted")
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--fork-eacs-run", "run-eacs-source-001", "--seed-eacs-aux-run", "run-eacs-seed-002", "--json"})
	if err != nil || args.forkEACSRunID != "run-eacs-source-001" || args.seedEACSAuxRunID != "run-eacs-seed-002" || args.retainForEACS {
		t.Fatalf("disposable EACS fork with independent AUX seed args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--fork-eacs-run", "run-eacs-source-001", "--range-backed-base-map", "/private/map/root-access.map.json", "--json"})
	if err != nil || args.rangeBackedBaseMap != "/private/map/root-access.map.json" {
		t.Fatalf("range-backed EACS fork args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--fork-eacs-run", "run-eacs-source-001", "--range-backed-base-map", "/private/map/root-access.map.json", "--range-backed-base-strict", "--json"})
	if err != nil || args.rangeBackedBaseMap != "/private/map/root-access.map.json" || !args.rangeBackedBaseStrict {
		t.Fatalf("strict range-backed EACS fork args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--range-backed-base-map", "/private/map/root-access.map.json", "--json"})
	if err != nil || args.rangeBackedBaseMap != "/private/map/root-access.map.json" {
		t.Fatalf("first-boot range-backed qualification args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--range-backed-base-map", "/private/map/root-access.map.json", "--range-backed-source-page-cache-bytes", "2147483648", "--json"})
	if err != nil || args.rangeBackedSourcePageCacheBytes != 2<<30 {
		t.Fatalf("2 GiB persistent source-cache args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--range-backed-base-map", "/private/map/root-access.map.json", "--range-backed-deflate-cache-budget-bytes", "134217728", "--json"})
	if err != nil || args.rangeBackedDeflateCacheBudgetBytes != 128<<20 {
		t.Fatalf("128 MiB aggregate Deflate-cache args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--retain-for-eacs", "--seed-eacs-aux-run", "run-eacs-source-001", "--json"})
	if err != nil || args.seedEACSAuxRunID != "run-eacs-source-001" {
		t.Fatalf("EACS AUX seed start args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--qualification-write-budget-bytes", "7516192768", "--json"})
	if err != nil || args.qualificationWriteBudgetBytes != 7516192768 {
		t.Fatalf("qualification budget args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--qualification-job-artifact-budget-bytes", "1048576", "--json"})
	if err != nil || args.qualificationJobArtifactBudgetBytes != 1048576 {
		t.Fatalf("qualification job-artifact budget args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--qualification-display", "headless", "--bootstrap-host", "swscan.apple.com", "--bootstrap-host", "osrecovery.apple.com", "--json"})
	if err != nil || !args.qualification || args.qualificationDisplay != "headless" || !reflect.DeepEqual(args.bootstrapHosts, []string{"swscan.apple.com", "osrecovery.apple.com"}) {
		t.Fatalf("headless bootstrap args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--qualification-display", "reims-vnc", "--json"})
	if err != nil || !args.qualification || args.qualificationDisplay != "reims-vnc" {
		t.Fatalf("REIMS VNC qualification args=%+v, err=%v", args, err)
	}
	if _, err := parseArgs([]string{"vm", "start", "--run", "run-001", "--json"}); err == nil {
		t.Fatal("vm start accepted --run without a runtime config")
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--provisioning-manifest", "/private/provisioning.json", "--json"})
	if err != nil || args.provisioningManifest != "/private/provisioning.json" {
		t.Fatalf("provisioning start args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--provisioning-manifest", "/private/provisioning.json", "--qualification-ssh-credential-ref", "secret://macemu/candidate", "--qualification-ssh-host-key-ref", "hostkey://macemu/candidate", "--json"})
	if err != nil || !args.qualification || args.provisioningManifest != "/private/provisioning.json" || args.qualificationCredentialRef != "secret://macemu/candidate" || args.qualificationHostKeyRef != "hostkey://macemu/candidate" {
		t.Fatalf("candidate provisioning start args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--qualification-ssh-credential-ref", "secret://macemu/candidate", "--qualification-ssh-host-key-ref", "hostkey://macemu/candidate", "--json"})
	if err != nil || !args.qualification || args.provisioningManifest != "" || args.qualificationCredentialRef != "secret://macemu/candidate" || args.qualificationHostKeyRef != "hostkey://macemu/candidate" {
		t.Fatalf("SSH-only offline qualification start args=%+v, err=%v", args, err)
	}
	for _, invalid := range [][]string{
		{"vm", "start", "--config", "/private/runtime.json", "--provisioning-manifest", "provisioning.json", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--provisioning-manifest", "/private/../provisioning.json", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--provisioning-manifest", "/private/provisioning.json", "--provisioning-manifest", "/private/second.json", "--json"},
		{"vm", "status", "--config", "/private/runtime.json", "--provisioning-manifest", "/private/provisioning.json", "--json"},
		{"vm", "status", "--run", "run-001", "--qualification", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification-display", "vga", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--retain-for-eacs", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--resume-eacs-run", "run-eacs-source-001", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--fork-eacs-run", "run-eacs-source-001", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--retain-for-eacs", "--fork-eacs-run", "run-eacs-source-001", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--fork-eacs-run", "../outside", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--fork-eacs-run", "run-eacs-source-001", "--range-backed-base-strict", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--fork-eacs-run", "run-eacs-source-001", "--range-backed-base-map", "/private/map/root-access.map.json", "--range-backed-base-strict", "--range-backed-base-strict", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--fork-eacs-run", "run-eacs-source-001", "--range-backed-base-map", "relative/map.json", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--range-backed-source-page-cache-bytes", "2147483648", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--range-backed-base-map", "/private/map/root-access.map.json", "--range-backed-source-page-cache-bytes", "17179869185", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--range-backed-base-map", "/private/map/root-access.map.json", "--range-backed-source-page-cache-bytes", "2147483648", "--range-backed-source-page-cache-bytes", "1073741824", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--range-backed-deflate-cache-budget-bytes", "134217728", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--range-backed-base-map", "/private/map/root-access.map.json", "--range-backed-deflate-cache-budget-bytes", "1073741825", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--range-backed-base-map", "/private/map/root-access.map.json", "--range-backed-deflate-cache-budget-bytes", "134217728", "--range-backed-deflate-cache-budget-bytes", "268435456", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--retain-for-eacs", "--resume-eacs-run", "../outside", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--seed-eacs-aux-run", "run-eacs-source-001", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--retain-for-eacs", "--seed-eacs-aux-run", "../outside", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--retain-for-eacs", "--resume-eacs-run", "run-eacs-source-001", "--seed-eacs-aux-run", "run-eacs-source-002", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--bootstrap-host", "swscan.apple.com", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--qualification-display", "unknown", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification-write-budget-bytes", "7516192768", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--qualification-write-budget-bytes", "0", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--qualification-write-budget-bytes", "1", "--qualification-write-budget-bytes", "2", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification-job-artifact-budget-bytes", "1048576", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--qualification-job-artifact-budget-bytes", "0", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--qualification-job-artifact-budget-bytes", "1", "--qualification-job-artifact-budget-bytes", "2", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--bootstrap-host", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--provisioning-manifest", "/private/provisioning.json", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification", "--provisioning-manifest", "/private/provisioning.json", "--qualification-ssh-credential-ref", "secret://macemu/candidate", "--json"},
		{"vm", "start", "--config", "/private/runtime.json", "--qualification-ssh-credential-ref", "secret://macemu/candidate", "--qualification-ssh-host-key-ref", "hostkey://macemu/candidate", "--json"},
	} {
		if _, err := parseArgs(invalid); err == nil {
			t.Errorf("parseArgs(%q) accepted invalid provisioning flag use", invalid)
		}
	}
}

func TestParseArgsSupportsProvisioningExistingRun(t *testing.T) {
	args, err := parseArgs([]string{"vm", "provision", "--run", "run-native-001", "--provisioning-manifest", "/private/provisioning.json", "--json"})
	if err != nil {
		t.Fatal(err)
	}
	if args.operation != "provision" || args.runID != "run-native-001" || args.provisioningManifest != "/private/provisioning.json" {
		t.Fatalf("parsed args=%+v", args)
	}
	for _, invalid := range [][]string{
		{"vm", "provision", "--run", "run-native-001", "--json"},
		{"vm", "provision", "--config", "/private/runtime.json", "--provisioning-manifest", "/private/provisioning.json", "--json"},
		{"vm", "provision", "--run", "run-native-001", "--provisioning-manifest", "relative.json", "--json"},
		{"vm", "provision", "--run", "../outside", "--provisioning-manifest", "/private/provisioning.json", "--json"},
		{"vm", "provision", "--run", "run-native-001", "--provisioning-manifest", "/private/provisioning.json", "--qualification", "--json"},
	} {
		if _, err := parseArgs(invalid); err == nil {
			t.Errorf("parseArgs(%q) accepted invalid resumable provisioning arguments", invalid)
		}
	}
}

func TestParseArgsSupportsRetainedEACSCompaction(t *testing.T) {
	args, err := parseArgs([]string{"vm", "compact", "--run", "run-compact-001", "--json"})
	if err != nil || args.operation != "compact" || args.runID != "run-compact-001" || args.reclaimSourcePageCache {
		t.Fatalf("compact args=%+v, err=%v", args, err)
	}
	args, err = parseArgs([]string{"vm", "compact", "--run", "run-compact-001", "--reclaim-source-cache", "--json"})
	if err != nil || !args.reclaimSourcePageCache {
		t.Fatalf("cache reclaim args=%+v, err=%v", args, err)
	}
	for _, invalid := range [][]string{
		{"vm", "compact", "--config", "/private/config.json", "--json"},
		{"vm", "compact", "--run", "run-compact-001", "--qualification", "--json"},
		{"vm", "compact", "--run", "run-compact-001", "--reclaim-source-cache", "--reclaim-source-cache", "--json"},
		{"vm", "start", "--config", "/private/config.json", "--reclaim-source-cache", "--json"},
	} {
		if _, err := parseArgs(invalid); err == nil {
			t.Errorf("parseArgs(%q) accepted invalid compact arguments", invalid)
		}
	}
}

func TestParseArgsSupportsRetainedEACSFinish(t *testing.T) {
	args, err := parseArgs([]string{"vm", "finish-eacs", "--run", "run-eacs-finish-001", "--json"})
	if err != nil || args.operation != "finish-eacs" || args.runID != "run-eacs-finish-001" {
		t.Fatalf("finish-eacs args=%+v, err=%v", args, err)
	}
	for _, invalid := range [][]string{
		{"vm", "finish-eacs", "--config", "/private/config.json", "--json"},
		{"vm", "finish-eacs", "--json"},
		{"vm", "finish-eacs", "--run", "run-eacs-finish-001", "--qualification", "--json"},
		{"vm", "start", "--config", "/private/config.json", "--reclaim-source-cache", "--json"},
	} {
		if _, err := parseArgs(invalid); err == nil {
			t.Errorf("parseArgs(%q) accepted invalid EACS finish arguments", invalid)
		}
	}
}

func TestParseArgsSupportsVMScreenDump(t *testing.T) {
	args, err := parseArgs([]string{"vm", "screendump", "--run", "run-screen-001", "--json"})
	if err != nil {
		t.Fatal(err)
	}
	if args.operation != "screendump" || args.runID != "run-screen-001" {
		t.Fatalf("screen dump args=%+v", args)
	}
}

func TestParseArgsSupportsBoundedVMSerialInput(t *testing.T) {
	args, err := parseArgs([]string{"vm", "input", "--run", "run-serial-001", "--text", "exit\r", "--json"})
	if err != nil {
		t.Fatal(err)
	}
	if args.operation != "input" || args.runID != "run-serial-001" || args.serialInput != "exit\r" {
		t.Fatalf("serial input args=%+v", args)
	}
	for _, invalid := range [][]string{
		{"vm", "input", "--run", "run-serial-001", "--json"},
		{"vm", "input", "--config", "/private/runtime.json", "--text", "exit\r", "--json"},
		{"vm", "input", "--run", "run-serial-001", "--text", "\x1b[2J", "--json"},
		{"vm", "status", "--run", "run-serial-001", "--text", "exit\r", "--json"},
	} {
		if _, err := parseArgs(invalid); err == nil {
			t.Errorf("parseArgs(%q) accepted invalid serial input arguments", invalid)
		}
	}
}

func TestParseArgsSupportsVMSerialInterrupt(t *testing.T) {
	args, err := parseArgs([]string{"vm", "interrupt", "--run", "run-serial-001", "--json"})
	if err != nil {
		t.Fatal(err)
	}
	if args.operation != "interrupt" || args.runID != "run-serial-001" || args.serialInputSet {
		t.Fatalf("serial interrupt args=%+v", args)
	}
	for _, invalid := range [][]string{
		{"vm", "interrupt", "--config", "/private/runtime.json", "--json"},
		{"vm", "interrupt", "--run", "run-serial-001", "--text", "x", "--json"},
	} {
		if _, err := parseArgs(invalid); err == nil {
			t.Errorf("parseArgs(%q) accepted invalid serial interrupt arguments", invalid)
		}
	}
}

func TestRunVMStartReportsMissingPrivateInputsAsPrerequisite(t *testing.T) {
	t.Setenv("MACEMU_BACKEND_PROFILE", "")
	t.Setenv("MACEMU_IMAGE_STORE", "")
	t.Setenv("MACEMU_RUN_ROOT", "")
	t.Setenv("MACEMU_SECRET_ROOT", "")
	t.Setenv("MACEMU_SECRET_INDEX", "")
	path := writeRuntimeConfig(t, "os-probe")
	var stdout strings.Builder
	code := run(context.Background(), []string{"vm", "start", "--config", path, "--json"}, &stdout)
	if code != 3 {
		t.Fatalf("run exit=%d, want unmet-prerequisite code 3: %s", code, stdout.String())
	}
	if got := strings.Count(stdout.String(), "\n"); got != 1 {
		t.Fatalf("stdout has %d lines, want one JSON object: %q", got, stdout.String())
	}
	var response cliResponse
	if err := json.Unmarshal([]byte(stdout.String()), &response); err != nil {
		t.Fatal(err)
	}
	if response.Operation != "start" || response.OperationStatus != "failed" || response.RunID != "" || response.Error == "" {
		t.Fatalf("response=%+v, want structured prerequisite error", response)
	}
}

func TestRunVMStartResolvesNativeSmokeBeforeReportingMissingInputs(t *testing.T) {
	t.Setenv("MACEMU_BACKEND_PROFILE", "")
	t.Setenv("MACEMU_IMAGE_STORE", "")
	t.Setenv("MACEMU_RUN_ROOT", "")
	t.Setenv("MACEMU_SECRET_ROOT", "")
	t.Setenv("MACEMU_SECRET_INDEX", "")
	path := writeRuntimeConfig(t, "native-smoke")
	var stdout strings.Builder
	code := run(context.Background(), []string{"vm", "start", "--config", path, "--json"}, &stdout)
	if code != 3 {
		t.Fatalf("run exit=%d, want unavailable-capability code 3: %s", code, stdout.String())
	}
	var response cliResponse
	if err := json.Unmarshal([]byte(stdout.String()), &response); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(response.Error, "CAPABILITY_UNAVAILABLE") || !strings.Contains(response.Error, "RUN_INPUT_UNAVAILABLE") {
		t.Fatalf("response=%+v, want native-smoke accepted and an ordinary missing-input error", response)
	}
}

func writeRuntimeConfig(t *testing.T, readiness string) string {
	t.Helper()
	config := runtimeconfig.Runtime{
		SchemaVersion: runtimeconfig.SchemaVersion,
		BackendID:     "ambrosia-vmapple-tcg-candidate", ImageID: "image-test-001",
		Resources: runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 1024}, Graphics: "none",
		Network:   runtimeconfig.Network{GuestEgress: "deny", SSHBind: "127.0.0.1"},
		Storage:   runtimeconfig.Storage{ResetPolicy: "fresh-root-and-aux", CopyMode: "qualified-backend-default"},
		Readiness: runtimeconfig.Readiness{Profile: readiness, Version: 1},
		Timeouts:  runtimeconfig.Timeouts{Boot: 10, Readiness: 10, Idle: 10, Shutdown: 10},
	}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "runtime.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunRejectsMissingOrNonPrivateRunRoot(t *testing.T) {
	config, path, _ := testCLIState(t, false)
	for _, test := range []struct {
		name string
		root string
		code string
	}{
		{name: "unconfigured root", code: "RUN_ROOT_UNCONFIGURED"},
		{name: "shared root", root: filepath.Dir(filepath.Dir(path)), code: "RUN_ROOT_INVALID"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.name == "shared root" {
				if err := os.Chmod(test.root, 0o755); err != nil {
					t.Fatal(err)
				}
				t.Setenv("MACEMU_RUN_ROOT", test.root)
			} else {
				t.Setenv("MACEMU_RUN_ROOT", "")
			}
			var stdout strings.Builder
			code := run(context.Background(), []string{"vm", "status", "--run", config.RunID, "--json"}, &stdout)
			if code != 3 {
				t.Fatalf("run exit=%d, want prerequisite code 3: %s", code, stdout.String())
			}
			var response cliResponse
			if err := json.Unmarshal([]byte(stdout.String()), &response); err != nil {
				t.Fatalf("decode CLI JSON: %v", err)
			}
			if response.Error == "" || response.OperationStatus != "failed" || response.ErrorCode != test.code || response.RunID != config.RunID {
				t.Fatalf("response=%+v, want structured prerequisite error", response)
			}
		})
	}
	privateRoot := filepath.Dir(filepath.Dir(path))
	if err := os.Chmod(privateRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MACEMU_RUN_ROOT", privateRoot)
	missingRoot := filepath.Join(t.TempDir(), "unmounted-run-root")
	t.Setenv("MACEMU_RUN_ROOT", missingRoot)
	var missingRootOutput strings.Builder
	if code := run(context.Background(), []string{"vm", "status", "--run", config.RunID, "--json"}, &missingRootOutput); code != 3 {
		t.Fatalf("unavailable run root exit=%d, want prerequisite code 3: %s", code, missingRootOutput.String())
	}
	var missingRootResponse cliResponse
	if err := json.Unmarshal([]byte(missingRootOutput.String()), &missingRootResponse); err != nil {
		t.Fatal(err)
	}
	if missingRootResponse.ErrorCode != "RUN_ROOT_UNAVAILABLE" || !strings.Contains(missingRootResponse.Error, "does not establish whether the workspace was lost") {
		t.Fatalf("unavailable-root response=%+v, want explicit uncertainty without asserting workspace loss", missingRootResponse)
	}
	t.Setenv("MACEMU_RUN_ROOT", privateRoot)
	var missingRunOutput strings.Builder
	if code := run(context.Background(), []string{"vm", "status", "--run", "missing-run-001", "--json"}, &missingRunOutput); code != 3 {
		t.Fatalf("missing run exit=%d, want prerequisite code 3: %s", code, missingRunOutput.String())
	}
	var missingRunResponse cliResponse
	if err := json.Unmarshal([]byte(missingRunOutput.String()), &missingRunResponse); err != nil {
		t.Fatal(err)
	}
	if missingRunResponse.ErrorCode != "RUN_DIRECTORY_MISSING" {
		t.Fatalf("missing-run response=%+v, want accessible-root/missing-run distinction", missingRunResponse)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	var missingConfigOutput strings.Builder
	if code := run(context.Background(), []string{"vm", "status", "--run", config.RunID, "--json"}, &missingConfigOutput); code != 3 {
		t.Fatalf("missing daemon config exit=%d, want prerequisite code 3: %s", code, missingConfigOutput.String())
	}
	var missingConfigResponse cliResponse
	if err := json.Unmarshal([]byte(missingConfigOutput.String()), &missingConfigResponse); err != nil {
		t.Fatal(err)
	}
	if missingConfigResponse.ErrorCode != "RUN_CONFIG_MISSING" {
		t.Fatalf("missing-config response=%+v, want run config distinction", missingConfigResponse)
	}

	var stdout strings.Builder
	if code := run(context.Background(), []string{"vm", "status", "--run", "../escape", "--json"}, &stdout); code != 2 {
		t.Fatalf("unsafe run ID exit=%d, want input error 2: %s", code, stdout.String())
	}
}

func TestRunStatusAndStopCanReadFinalJournalWithoutDaemonConfig(t *testing.T) {
	for _, operation := range []string{"status", "stop"} {
		t.Run(operation, func(t *testing.T) {
			config, path, journal := testCLIState(t, true)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			t.Setenv("MACEMU_RUN_ROOT", filepath.Dir(filepath.Dir(path)))
			var stdout strings.Builder
			if code := run(context.Background(), []string{"vm", operation, "--run", config.RunID, "--json"}, &stdout); code != 0 {
				t.Fatalf("%s exit=%d, want recovered finalized journal: %s", operation, code, stdout.String())
			}
			var response cliResponse
			if err := json.Unmarshal([]byte(stdout.String()), &response); err != nil {
				t.Fatal(err)
			}
			if response.OperationStatus != "succeeded" || response.ErrorCode != "" || response.ProcessRunning == nil || *response.ProcessRunning || response.RunID != config.RunID {
				t.Fatalf("response=%+v, want successful journal-only finalized %s", response, operation)
			}
			if response.RunState == nil || *response.RunState != journal.State || response.Finalization != journal.Finalization || response.RunOutcome == nil || *response.RunOutcome != supervisor.OutcomeCancelled {
				t.Fatalf("response=%+v, want final state, outcome, and finalization from durable journal", response)
			}
		})
	}
}

type cliJournalState struct {
	State        supervisor.LifecycleState
	Finalization string
}

func testCLIState(t *testing.T, finished bool) (supervisor.DaemonConfig, string, cliJournalState) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "runs")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(root, "cli-test-run-001")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	config := supervisor.DaemonConfig{
		Version:            supervisor.DaemonConfigVersion,
		RunID:              "cli-test-run-001",
		Resources:          runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 512},
		IdleTimeoutSeconds: 300,
		ControlSocketPath:  filepath.Join(runDir, "control.sock"),
		Network:            supervisor.NetworkConfig{Mode: supervisor.NetworkModeDisabled},
		Storage: supervisor.StoragePreflightConfig{
			Directory: runDir,
			Budget:    emptyCLIBudget(),
		},
		QEMU: supervisor.Config{
			Program:        "/usr/bin/qemu-system-aarch64",
			Args:           []string{"-S"},
			QMPPath:        filepath.Join(runDir, "qmp.sock"),
			Stdout:         filepath.Join(runDir, "stdout.log"),
			Stderr:         filepath.Join(runDir, "stderr.log"),
			QMPLogPath:     filepath.Join(runDir, "qmp.jsonl"),
			ConnectTimeout: time.Second,
		},
	}
	configPath := filepath.Join(runDir, "daemon.json")
	if err := supervisor.WriteDaemonConfig(configPath, config); err != nil {
		t.Fatal(err)
	}
	journal, err := supervisor.NewJournal(filepath.Join(runDir, "journal"), config.RunID)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []supervisor.LifecycleState{supervisor.StatePreflight, supervisor.StatePreparing} {
		if err := journal.Transition(state, "CLI test setup"); err != nil {
			t.Fatal(err)
		}
	}
	state := cliJournalState{}
	if finished {
		if err := journal.Transition(supervisor.StateStopping, "CLI test setup"); err != nil {
			t.Fatal(err)
		}
		if err := journal.Finish(supervisor.OutcomeCancelled, "CLI test completed"); err != nil {
			t.Fatal(err)
		}
		state = cliJournalState{State: supervisor.StateFinished, Finalization: "complete"}
	} else {
		if err := journal.Transition(supervisor.StateBooting, "CLI test setup"); err != nil {
			t.Fatal(err)
		}
		state = cliJournalState{State: supervisor.StateBooting}
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	return config, configPath, state
}

func emptyCLIBudget() storage.Inputs {
	zero := storage.Bound{Known: true}
	return storage.Inputs{
		BaseImageDataBytes: zero, DownloadExtractionPeakBytes: zero, BuildToolchainBytes: zero,
		RunRootAuxCopyBytes: zero, RunWritableGrowthBytes: zero, SourcePageCacheGrowthBytes: zero, JobSourceArchiveBytes: zero,
		JobSourceExtractedBytes: zero, JobArtifactBytes: zero, RetainedFreeSpaceBytes: zero,
	}
}

func writeCLIJobSpec(t *testing.T, sourceDir string) (string, job.Spec, job.CanonicalIdentity) {
	t.Helper()
	if err := os.MkdirAll(sourceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sourceBytes := []byte("CLI source archive fixture")
	sourcePath := filepath.Join(sourceDir, "source.tar")
	if err := os.WriteFile(sourcePath, sourceBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	sourceDigest := sha256.Sum256(sourceBytes)
	spec := job.Spec{
		SchemaVersion: job.SchemaVersion, RequestID: "request-cli-job-001",
		Profile:          job.Profile{Name: "native-cli", Version: 1},
		Source:           job.Source{Archive: "source.tar", SHA256: hex.EncodeToString(sourceDigest[:])},
		WorkingDirectory: "project",
		Commands:         []job.Command{{Argv: []string{"/usr/bin/true"}, TimeoutSeconds: 30}},
		Environment:      map[string]string{}, SecretRefs: []string{}, Artifacts: []job.Artifact{},
		ArtifactLimitMiB: 64, TimeoutSeconds: 60,
	}
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	specPath := filepath.Join(t.TempDir(), "job.json")
	if err := os.WriteFile(specPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return specPath, spec, identity
}

func testCLIValidationReadyRun(t *testing.T) (supervisor.DaemonConfig, string, *supervisor.Journal) {
	t.Helper()
	privateRoot, err := os.MkdirTemp("", "mc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(privateRoot) })
	root := filepath.Join(privateRoot, "runs")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	runID := "cli-test-run-001"
	runDir := filepath.Join(root, runID)
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	identityFile := filepath.Join(runDir, "id_ed25519")
	knownHostsFile := filepath.Join(runDir, "known_hosts")
	if err := os.WriteFile(identityFile, []byte("synthetic private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	hostKeyAlias := guestprobe.HostKeyAlias("hostkey://macemu/cli-test")
	if err := os.WriteFile(knownHostsFile, []byte(hostKeyAlias+" ssh-ed25519 c3ludGhldGlj\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config := supervisor.DaemonConfig{
		Version: supervisor.DaemonConfigVersion, RunID: runID,
		Resources:          runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 512},
		IdleTimeoutSeconds: 300,
		ControlSocketPath:  filepath.Join(runDir, "control.sock"),
		Network:            supervisor.NetworkConfig{Mode: supervisor.NetworkModeOfflineValidation, SSHHostPort: 10022},
		GuestReadiness: &supervisor.GuestReadinessConfig{
			SSHProgram: guestprobe.DefaultSSHProgram, Username: "builder", IdentityFile: identityFile,
			KnownHostsFile: knownHostsFile, HostKeyAlias: hostKeyAlias, TimeoutSeconds: 10,
		},
		ValidationReadiness: &supervisor.ValidationReadinessConfig{
			Profile: readiness.NativeSmokeV1ID, Version: readiness.NativeSmokeV1Version, TimeoutSeconds: 60,
		},
		VMappleDisks: &supervisor.VMappleDiskConfig{
			ImageStoreDir: filepath.Join(runDir, "images"), ImageID: "image-cli-test-001",
			BackendID: "backend-cli-test-001", QEMUImg: "/usr/bin/qemu-img",
		},
		Storage: supervisor.StoragePreflightConfig{Directory: runDir, Budget: emptyCLIBudget()},
		QEMU: supervisor.Config{
			Program: "/usr/bin/qemu-system-aarch64", Args: []string{"-machine", "vmapple"},
			QMPPath: filepath.Join(runDir, "qmp.sock"), Stdout: filepath.Join(runDir, "stdout.log"),
			Stderr: filepath.Join(runDir, "stderr.log"), QMPLogPath: filepath.Join(runDir, "qmp.jsonl"),
			ConnectTimeout: time.Second, CommandTimeout: time.Second, GracefulStopTimeout: time.Second,
			QMPQuitTimeout: time.Second, TERMTimeout: time.Second, KILLTimeout: time.Second,
		},
	}
	if err := os.Mkdir(config.VMappleDisks.ImageStoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(runDir, "daemon.json")
	if err := supervisor.WriteDaemonConfig(configPath, config); err != nil {
		t.Fatalf("write test daemon config: %v", err)
	}
	journal, err := supervisor.NewJournal(filepath.Join(runDir, "journal"), runID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	for _, state := range []supervisor.LifecycleState{supervisor.StatePreflight, supervisor.StatePreparing, supervisor.StateBooting} {
		if err := journal.Transition(state, "CLI validation-ready fixture"); err != nil {
			t.Fatal(err)
		}
	}
	osReady := supervisor.OSReadyEvidence{
		Authenticated: true, Host: "127.0.0.1", Port: 10022, GuestOSVersion: "14.6.1", GuestOSBuild: "23G93",
		GuestArchitecture: "arm64", BootIdentity: "{ sec = 123, usec = 0 }", FileIOVerified: true,
		IdentityFileSHA256: strings.Repeat("a", 64), KnownHostsSHA256: strings.Repeat("b", 64),
	}
	if err := journal.TransitionWithOSReady("CLI test guest identity and SSH evidence", osReady); err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(supervisor.StateValidatingCapabilities, "CLI test native profile"); err != nil {
		t.Fatal(err)
	}
	profile := readiness.NativeSmokeV1()
	executable := []byte("native-smoke-v1 fixture executable")
	executableDigest := sha256.Sum256(executable)
	executableSHA256 := hex.EncodeToString(executableDigest[:])
	if err := os.WriteFile(filepath.Join(runDir, "native-smoke-v1"), executable, 0o600); err != nil {
		t.Fatal(err)
	}
	exitZero := 0
	observation := readiness.Observation{
		SourceSHA256: profile.SourceSHA256, CompilerVersion: "Apple Swift version test",
		SDKIdentity: readiness.NativeSmokeV1SDKVersion, SDKPath: readiness.NativeSmokeV1SDKPath,
		GuestOSVersion: "14.6.1", GuestOSBuild: "23G93", GuestArchitecture: "arm64",
		CompileTarget: profile.Target, CompilerOutput: "compiler completed\n",
		Compile: readiness.CommandOutcome{ExitCode: &exitZero}, ExecutableArchitecture: "arm64",
		ExecutableSHA256: executableSHA256, Execution: readiness.CommandOutcome{ExitCode: &exitZero},
		ExecutionStdout: profile.SuccessText,
	}
	validation := supervisor.NativeReadinessEvidence{
		Observation: observation, Evaluation: readiness.EvaluateNativeSmokeV1(observation),
		ExecutableArtifact: "native-smoke-v1", ExecutableSizeBytes: int64(len(executable)), ExecutableSHA256: executableSHA256,
	}
	if err := journal.TransitionWithValidationReady("CLI test native-smoke evidence", validation); err != nil {
		t.Fatal(err)
	}
	return config, root, journal
}

func testCLIJobResult(runID, jobID string, spec job.Spec, specDigest string, outcome job.Outcome, guestOutcome job.GuestJobOutcome) job.JobResultDocument {
	now := time.Now().UTC()
	acceptedAt := now.Add(-time.Second)
	startedAt := acceptedAt.Format(time.RFC3339Nano)
	return job.JobResultDocument{
		SchemaVersion: job.JobResultSchemaVersion, RunID: runID, JobID: jobID,
		RequestID: spec.RequestID, JobSpecDigest: specDigest, Profile: spec.Profile, SourceSHA256: spec.Source.SHA256,
		JobTimeoutSeconds: spec.TimeoutSeconds, AcceptedAtUTC: acceptedAt.Format(time.RFC3339Nano),
		StartedAtUTC: &startedAt, CompletedAtUTC: now.Format(time.RFC3339Nano), ElapsedNanos: int64(time.Second),
		Outcome: outcome, PrimaryReasonCode: job.OutcomeReasonInfrastructure, GuestJobOutcome: guestOutcome,
		InfrastructureReasons: []string{job.OutcomeReasonInfrastructure}, Warnings: []string{},
		Commands:   []job.JobCommandResult{{Index: 0, Status: "not_started", TimeoutSeconds: spec.Commands[0].TimeoutSeconds}},
		Assertions: []job.JobAssertionResult{}, ExpectedArtifacts: []job.Artifact{}, CleanupReasonCodes: []string{},
	}
}

func finishCLIJobJournal(journal *supervisor.Journal, runID string, document job.JobResultDocument) error {
	if err := journal.Transition(supervisor.StateJobRunning, "CLI test job accepted"); err != nil {
		return err
	}
	if err := journal.Transition(supervisor.StateCollecting, "CLI test job completed"); err != nil {
		return err
	}
	if err := journal.Transition(supervisor.StateStopping, "CLI test run cleanup"); err != nil {
		return err
	}
	infrastructureError := "fixture does not start a guest"
	return journal.FinishWithEvidence(supervisor.OutcomeInfrastructureError, "fixture does not start a guest", supervisor.RunResultEvidence{
		JobResult: &document, InfrastructureError: &infrastructureError, PrimaryReasonCode: "TEST_INFRASTRUCTURE",
	})
}

func finishCLICancelledJobJournal(journal *supervisor.Journal, document job.JobResultDocument) error {
	if err := journal.Transition(supervisor.StateJobRunning, "CLI cancellation test job accepted"); err != nil {
		return err
	}
	if err := journal.Transition(supervisor.StateCollecting, "CLI cancellation test job ended"); err != nil {
		return err
	}
	if err := journal.Transition(supervisor.StateStopping, "CLI cancellation test run cleanup"); err != nil {
		return err
	}
	return journal.FinishWithEvidence(supervisor.OutcomeCancelled, "user requested cancellation", supervisor.RunResultEvidence{
		JobResult: &document, PrimaryReasonCode: "USER_CANCELLED",
	})
}
