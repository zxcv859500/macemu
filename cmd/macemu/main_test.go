package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	if _, err := parseArgs([]string{"vm", "start", "--run", "run-001", "--json"}); err == nil {
		t.Fatal("vm start accepted --run without a runtime config")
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
	}{
		{name: "missing root"},
		{name: "shared root", root: filepath.Dir(filepath.Dir(path))},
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
			if response.Error == "" || response.OperationStatus != "failed" {
				t.Fatalf("response=%+v, want structured prerequisite error", response)
			}
		})
	}
	privateRoot := filepath.Dir(filepath.Dir(path))
	if err := os.Chmod(privateRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MACEMU_RUN_ROOT", privateRoot)
	var missingRunOutput strings.Builder
	if code := run(context.Background(), []string{"vm", "status", "--run", "missing-run-001", "--json"}, &missingRunOutput); code != 3 {
		t.Fatalf("missing run exit=%d, want prerequisite code 3: %s", code, missingRunOutput.String())
	}

	var stdout strings.Builder
	if code := run(context.Background(), []string{"vm", "status", "--run", "../escape", "--json"}, &stdout); code != 2 {
		t.Fatalf("unsafe run ID exit=%d, want input error 2: %s", code, stdout.String())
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
		Version:           supervisor.DaemonConfigVersion,
		RunID:             "cli-test-run-001",
		Resources:         runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 512},
		ControlSocketPath: filepath.Join(runDir, "control.sock"),
		Network:           supervisor.NetworkConfig{Mode: supervisor.NetworkModeDisabled},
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
		RunRootAuxCopyBytes: zero, RunWritableGrowthBytes: zero, JobSourceArchiveBytes: zero,
		JobSourceExtractedBytes: zero, JobArtifactBytes: zero, RetainedFreeSpaceBytes: zero,
	}
}
