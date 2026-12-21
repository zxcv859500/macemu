package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/storage"
)

func TestControlRequestJSONIsStrictAndDuplicateFree(t *testing.T) {
	valid := `{"version":1,"run_id":"run-control-001","operation":"status"}`
	if _, err := decodeControlRequest([]byte(valid)); err != nil {
		t.Fatalf("decode valid request: %v", err)
	}
	if _, err := decodeControlRequest([]byte(`{"version":1,"run_id":"run-control-001","operation":"native_validation_start"}`)); err != nil {
		t.Fatalf("decode valid native validation request: %v", err)
	}
	for _, test := range []struct {
		name string
		data string
	}{
		{name: "duplicate operation", data: `{"version":1,"run_id":"run-control-001","operation":"status","operation":"stop"}`},
		{name: "unknown field", data: `{"version":1,"run_id":"run-control-001","operation":"status","unexpected":true}`},
		{name: "trailing value", data: valid + ` {}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := decodeControlRequest([]byte(test.data)); err == nil {
				t.Fatal("invalid control JSON was accepted")
			}
		})
	}
}

func TestControlServerDispatchesNativeValidationStart(t *testing.T) {
	process := newHelperProcess(t, "graceful")
	socket := filepath.Join(filepath.Dir(process.conf.QMPPath), "control.sock")
	started := make(chan *NativeReadinessEvidence, 1)
	evidence := validTestNativeReadinessEvidence()
	writeTestNativeReadinessArtifact(t, filepath.Dir(process.conf.QMPPath))
	server, err := NewControlServerWithHandlers(context.Background(), "run-control-001", socket, process, nil, ControlJobHandlers{
		NativeValidationStart: func(ctx context.Context, observed *NativeReadinessEvidence) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			started <- observed
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewControlServerWithHandlers: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Close(ctx); err != nil {
			t.Errorf("close control server: %v", err)
		}
	})
	response, err := Control(context.Background(), socket, ControlRequest{
		Version: controlProtocolVersion, RunID: "run-control-001", Operation: "native_validation_start",
		NativeReadiness: &evidence,
	})
	if err != nil || response.OperationStatus != "succeeded" || !response.ProcessRunning {
		t.Fatalf("native validation start response=%+v error=%v", response, err)
	}
	select {
	case observed := <-started:
		if observed == nil || observed.ExecutableSHA256 != evidence.ExecutableSHA256 {
			t.Fatalf("native validation evidence=%+v; want passed evidence %q", observed, evidence.ExecutableSHA256)
		}
	case <-time.After(time.Second):
		t.Fatal("native validation start handler was not invoked")
	}
}

func TestControlJobRequestValidation(t *testing.T) {
	request := ControlJobRequest{
		SpecJSON: []byte(`{"schema_version":1}`), SourceArchivePath: "/tmp/source.tar",
		RunnerBinaryPath: "/tmp/runner", RunnerSHA256: strings.Repeat("a", 64),
	}
	encoded, err := json.Marshal(ControlRequest{
		Version: controlProtocolVersion, RunID: "run-control-001", Operation: "job_run", Job: &request,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeControlRequest(encoded); err != nil {
		t.Fatalf("decode valid job request: %v", err)
	}
	for _, test := range []struct {
		name    string
		request ControlRequest
	}{
		{name: "missing job payload", request: ControlRequest{Version: controlProtocolVersion, RunID: "run-control-001", Operation: "job_run"}},
		{name: "relative source path", request: ControlRequest{Version: controlProtocolVersion, RunID: "run-control-001", Operation: "job_run", Job: &ControlJobRequest{SpecJSON: request.SpecJSON, SourceArchivePath: "source.tar", RunnerBinaryPath: request.RunnerBinaryPath, RunnerSHA256: request.RunnerSHA256}}},
		{name: "invalid runner digest", request: ControlRequest{Version: controlProtocolVersion, RunID: "run-control-001", Operation: "job_run", Job: &ControlJobRequest{SpecJSON: request.SpecJSON, SourceArchivePath: request.SourceArchivePath, RunnerBinaryPath: request.RunnerBinaryPath, RunnerSHA256: "bad"}}},
		{name: "unsafe job id", request: ControlRequest{Version: controlProtocolVersion, RunID: "run-control-001", Operation: "job_cancel", JobID: "../job"}},
		{name: "finalize with job id", request: ControlRequest{Version: controlProtocolVersion, RunID: "run-control-001", Operation: "finalize", JobID: "job-0123456789abcdef"}},
		{name: "missing storage progress", request: ControlRequest{Version: controlProtocolVersion, RunID: "run-control-001", Operation: "storage_progress"}},
		{name: "wrong storage component", request: ControlRequest{Version: controlProtocolVersion, RunID: "run-control-001", Operation: "storage_progress", StorageProgress: &ControlStorageProgress{Component: storage.ComponentRunWritableGrowth}}},
		{name: "serial input on status", request: ControlRequest{Version: controlProtocolVersion, RunID: "run-control-001", Operation: "status", SerialInput: "unexpected"}},
		{name: "serial escape byte", request: ControlRequest{Version: controlProtocolVersion, RunID: "run-control-001", Operation: "serial_write", SerialInput: "\x1b[2J"}},
		{name: "empty serial input", request: ControlRequest{Version: controlProtocolVersion, RunID: "run-control-001", Operation: "serial_write"}},
		{name: "serial interrupt payload", request: ControlRequest{Version: controlProtocolVersion, RunID: "run-control-001", Operation: "serial_interrupt", SerialInput: "x"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			data, err := json.Marshal(test.request)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeControlRequest(data); err == nil {
				t.Fatal("invalid job control request was accepted")
			}
		})
	}
}

func TestControlServerWritesBoundedSerialInput(t *testing.T) {
	process := newHelperProcess(t, "graceful")
	dir := filepath.Dir(process.conf.QMPPath)
	serial, err := newSerialCapture(filepath.Join(dir, "serial.log"), serialSocketPath(process.conf.QMPPath), 8192)
	if err != nil {
		t.Fatalf("newSerialCapture: %v", err)
	}
	process.serial = serial
	guest, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: serialSocketPath(process.conf.QMPPath), Net: "unix"})
	if err != nil {
		t.Fatalf("connect simulated QEMU serial endpoint: %v", err)
	}
	t.Cleanup(func() { _ = guest.Close() })
	connectDeadline := time.Now().Add(time.Second)
	for {
		serial.mu.Lock()
		connected := serial.conn != nil
		serial.mu.Unlock()
		if connected {
			break
		}
		if time.Now().After(connectDeadline) {
			t.Fatal("serial capture did not accept the simulated QEMU connection")
		}
		time.Sleep(time.Millisecond)
	}
	server, err := NewControlServer(context.Background(), "run-control-001", filepath.Join(dir, "control.sock"), process)
	if err != nil {
		t.Fatalf("NewControlServer: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Close(ctx); err != nil {
			t.Errorf("close control server: %v", err)
		}
	})
	input := "mount -P 1\r"
	response, err := Control(context.Background(), server.SocketPath(), ControlRequest{
		Version: controlProtocolVersion, RunID: "run-control-001", Operation: "serial_write", SerialInput: input,
	})
	if err != nil || response.OperationStatus != "succeeded" || response.SerialBytesSent != len(input) || !response.ProcessRunning {
		t.Fatalf("serial write response=%+v error=%v", response, err)
	}
	if err := guest.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(input))
	if _, err := io.ReadFull(guest, got); err != nil || string(got) != input {
		t.Fatalf("guest serial input=%q error=%v, want %q", got, err, input)
	}
	response, err = Control(context.Background(), server.SocketPath(), ControlRequest{
		Version: controlProtocolVersion, RunID: "run-control-001", Operation: "serial_interrupt",
	})
	if err != nil || response.OperationStatus != "succeeded" || response.SerialBytesSent != 1 || !response.ProcessRunning {
		t.Fatalf("serial interrupt response=%+v error=%v", response, err)
	}
	interrupt := []byte{0}
	if _, err := io.ReadFull(guest, interrupt); err != nil || interrupt[0] != 0x03 {
		t.Fatalf("guest interrupt byte=%#x error=%v, want ETX", interrupt[0], err)
	}
}

func TestControlServerDispatchesStorageProgress(t *testing.T) {
	process := newHelperProcess(t, "graceful")
	socket := filepath.Join(filepath.Dir(process.conf.QMPPath), "control.sock")
	updates := make(chan ControlStorageProgress, 2)
	server, err := NewControlServerWithHandlers(context.Background(), "run-control-001", socket, process, nil, ControlJobHandlers{
		StorageProgress: func(ctx context.Context, progress ControlStorageProgress) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			updates <- progress
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewControlServerWithHandlers: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Close(ctx); err != nil {
			t.Errorf("close control server: %v", err)
		}
	})
	for _, progress := range []ControlStorageProgress{
		{Component: storage.ComponentDownloadExtractionPeak, AllocatedBytes: 4096},
		{Component: storage.ComponentDownloadExtractionPeak, AllocatedBytes: 8192, Complete: true},
	} {
		response, err := Control(context.Background(), socket, ControlRequest{
			Version: controlProtocolVersion, RunID: "run-control-001", Operation: "storage_progress", StorageProgress: &progress,
		})
		if err != nil || response.OperationStatus != "succeeded" || !response.ProcessRunning {
			t.Fatalf("storage progress response=%+v error=%v", response, err)
		}
		select {
		case got := <-updates:
			if got != progress {
				t.Fatalf("storage progress callback=%+v, want %+v", got, progress)
			}
		case <-time.After(time.Second):
			t.Fatal("storage progress callback was not invoked")
		}
	}
}

func newControlServer(t *testing.T, mode string) (*ControlServer, *Process) {
	t.Helper()
	process := newHelperProcess(t, mode)
	socket := filepath.Join(filepath.Dir(process.conf.QMPPath), "control.sock")
	server, err := NewControlServer(context.Background(), "run-control-001", socket, process)
	if err != nil {
		t.Fatalf("NewControlServer: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Close(ctx); err != nil {
			t.Errorf("close control server: %v", err)
		}
	})
	return server, process
}

func TestControlServerStatusDisconnectAndIdempotentStop(t *testing.T) {
	server, process := newControlServer(t, "graceful")
	info, err := os.Stat(server.SocketPath())
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("control socket info=%v error=%v, want mode 600", info, err)
	}
	response, err := Control(context.Background(), server.SocketPath(), ControlRequest{
		Version: controlProtocolVersion, RunID: "run-control-001", Operation: "status",
	})
	if err != nil || response.OperationStatus != "succeeded" || !response.ProcessRunning || response.QEMUStatus == nil || response.QEMUStatus.Status != "prelaunch" {
		t.Fatalf("status response=%+v error=%v", response, err)
	}

	// A client that disconnects without a request must not cancel the run.
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: server.SocketPath(), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	time.Sleep(20 * time.Millisecond)
	if process.exited() {
		t.Fatal("client disconnect stopped the owned process")
	}

	request := ControlRequest{Version: controlProtocolVersion, RunID: "run-control-001", Operation: "stop"}
	response, err = Control(context.Background(), server.SocketPath(), request)
	if err != nil || response.OperationStatus != "succeeded" || response.ProcessRunning || response.StopResult == nil || !response.StopResult.GuestShutdown {
		t.Fatalf("stop response=%+v error=%v, want observed guest shutdown", response, err)
	}
	second, err := Control(context.Background(), server.SocketPath(), request)
	if err != nil || second.OperationStatus != "succeeded" || second.StopResult == nil || *second.StopResult != *response.StopResult {
		t.Fatalf("second stop response=%+v error=%v, want same final result", second, err)
	}
}

func TestControlServerFinalizeRequiresStoppedProcessAndRemovesSocket(t *testing.T) {
	process := newHelperProcess(t, "graceful")
	socket := filepath.Join(filepath.Dir(process.conf.QMPPath), "control.sock")
	finalized := make(chan struct{}, 1)
	server, err := NewControlServerWithHandlers(context.Background(), "run-control-001", socket, process, nil, ControlJobHandlers{
		Finalize: func(ctx context.Context) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			finalized <- struct{}{}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewControlServerWithHandlers: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Close(ctx); err != nil {
			t.Errorf("close control server: %v", err)
		}
	})

	request := ControlRequest{Version: controlProtocolVersion, RunID: "run-control-001", Operation: "finalize"}
	response, err := Control(context.Background(), socket, request)
	if err != nil || response.OperationStatus != "failed" || process.exited() {
		t.Fatalf("premature finalize response=%+v error=%v exited=%t", response, err, process.exited())
	}
	stopped, err := Control(context.Background(), socket, ControlRequest{Version: controlProtocolVersion, RunID: "run-control-001", Operation: "stop"})
	if err != nil || stopped.OperationStatus != "succeeded" || stopped.ProcessRunning {
		t.Fatalf("stop response=%+v error=%v", stopped, err)
	}
	response, err = Control(context.Background(), socket, request)
	if err != nil || response.OperationStatus != "succeeded" || response.ProcessRunning {
		t.Fatalf("finalize response=%+v error=%v", response, err)
	}
	select {
	case <-finalized:
	default:
		t.Fatal("finalization handler was not called")
	}
	select {
	case <-server.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("control server did not stop after successful finalization")
	}
	if _, err := os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("control socket remains after finalization: %v", err)
	}
}

func TestControlServerDispatchesJobHandlers(t *testing.T) {
	process := newHelperProcess(t, "graceful")
	socket := filepath.Join(filepath.Dir(process.conf.QMPPath), "control.sock")
	resultJSON := json.RawMessage(`{"outcome":"PASSED"}`)
	handlers := ControlJobHandlers{
		Run: func(ctx context.Context, request ControlJobRequest) (ControlJobResponse, error) {
			if ctx.Err() != nil || string(request.SpecJSON) != `{"schema_version":1}` {
				return ControlJobResponse{}, fmt.Errorf("unexpected job run inputs or context: %v", ctx.Err())
			}
			return ControlJobResponse{JobID: "job-0123456789abcdef0123456789abcdef", State: "accepted"}, nil
		},
		Status: func(ctx context.Context, jobID string) (ControlJobResponse, error) {
			if ctx.Err() != nil || jobID != "job-0123456789abcdef0123456789abcdef" {
				return ControlJobResponse{}, fmt.Errorf("unexpected job status input: %q", jobID)
			}
			return ControlJobResponse{JobID: jobID, State: "completed", Result: resultJSON}, nil
		},
		Cancel: func(ctx context.Context, jobID string) (ControlJobResponse, error) {
			if ctx.Err() != nil || jobID != "job-0123456789abcdef0123456789abcdef" {
				return ControlJobResponse{}, fmt.Errorf("unexpected job cancel input: %q", jobID)
			}
			return ControlJobResponse{JobID: jobID, State: "cancelled"}, nil
		},
	}
	server, err := NewControlServerWithHandlers(context.Background(), "run-control-001", socket, process, nil, handlers)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Close(ctx); err != nil {
			t.Errorf("close control server: %v", err)
		}
	})

	jobRequest := ControlJobRequest{
		SpecJSON: []byte(`{"schema_version":1}`), SourceArchivePath: "/tmp/source.tar",
		RunnerBinaryPath: "/tmp/runner", RunnerSHA256: strings.Repeat("a", 64),
	}
	response, err := Control(context.Background(), socket, ControlRequest{
		Version: controlProtocolVersion, RunID: "run-control-001", Operation: "job_run", Job: &jobRequest,
	})
	if err != nil || response.OperationStatus != "succeeded" || response.Job == nil || response.Job.JobID == "" || response.Job.State != "accepted" {
		t.Fatalf("job run response=%+v error=%v", response, err)
	}
	jobID := response.Job.JobID
	response, err = Control(context.Background(), socket, ControlRequest{
		Version: controlProtocolVersion, RunID: "run-control-001", Operation: "job_status", JobID: jobID,
	})
	if err != nil || response.OperationStatus != "succeeded" || response.Job == nil || response.Job.State != "completed" || string(response.Job.Result) != string(resultJSON) {
		t.Fatalf("job status response=%+v error=%v", response, err)
	}
	response, err = Control(context.Background(), socket, ControlRequest{
		Version: controlProtocolVersion, RunID: "run-control-001", Operation: "job_cancel", JobID: jobID,
	})
	if err != nil || response.OperationStatus != "succeeded" || response.Job == nil || response.Job.State != "cancelled" {
		t.Fatalf("job cancel response=%+v error=%v", response, err)
	}
}

func TestControlServerJobHandlerUsesSupervisorLifetimeAfterDisconnect(t *testing.T) {
	process := newHelperProcess(t, "graceful")
	socket := filepath.Join(filepath.Dir(process.conf.QMPPath), "control.sock")
	started := make(chan struct{})
	completed := make(chan error, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseHandler := func() { releaseOnce.Do(func() { close(release) }) }
	handlers := ControlJobHandlers{Run: func(ctx context.Context, _ ControlJobRequest) (ControlJobResponse, error) {
		close(started)
		<-release
		if ctx.Err() != nil {
			completed <- ctx.Err()
			return ControlJobResponse{}, ctx.Err()
		}
		completed <- nil
		return ControlJobResponse{JobID: "job-0123456789abcdef0123456789abcdef", State: "accepted"}, nil
	}}
	server, err := NewControlServerWithHandlers(context.Background(), "run-control-001", socket, process, nil, handlers)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		releaseHandler()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Close(ctx); err != nil {
			t.Errorf("close control server: %v", err)
		}
	})
	jobRequest := ControlJobRequest{
		SpecJSON: []byte(`{"schema_version":1}`), SourceArchivePath: "/tmp/source.tar",
		RunnerBinaryPath: "/tmp/runner", RunnerSHA256: strings.Repeat("a", 64),
	}
	data, err := json.Marshal(ControlRequest{
		Version: controlProtocolVersion, RunID: "run-control-001", Operation: "job_run", Job: &jobRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(append(data, '\n')); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("job handler was not invoked")
	}
	releaseHandler()
	select {
	case err := <-completed:
		if err != nil {
			t.Fatalf("client disconnect cancelled supervisor-owned job: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("job handler did not complete")
	}
}

func TestControlServerResumeAndIdempotentResume(t *testing.T) {
	server, process := newControlServer(t, "qmp-quit")
	request := ControlRequest{Version: controlProtocolVersion, RunID: "run-control-001", Operation: "resume"}

	response, err := Control(context.Background(), server.SocketPath(), request)
	if err != nil || response.OperationStatus != "succeeded" || !response.ProcessRunning || response.QEMUStatus == nil || !response.QEMUStatus.Running || response.QEMUStatus.Status != "running" {
		t.Fatalf("resume response=%+v error=%v", response, err)
	}

	second, err := Control(context.Background(), server.SocketPath(), request)
	if err != nil || second.OperationStatus != "succeeded" || second.QEMUStatus == nil || !second.QEMUStatus.Running {
		t.Fatalf("second resume response=%+v error=%v, want idempotent success", second, err)
	}
	if process.exited() {
		t.Fatal("resume stopped the owned process")
	}

	stop, err := Control(context.Background(), server.SocketPath(), ControlRequest{Version: controlProtocolVersion, RunID: "run-control-001", Operation: "stop"})
	if err != nil || stop.OperationStatus != "succeeded" || stop.ProcessRunning {
		t.Fatalf("stop after resume response=%+v error=%v", stop, err)
	}
	failed, err := Control(context.Background(), server.SocketPath(), request)
	if err != nil || failed.OperationStatus != "failed" || !strings.Contains(failed.Error, "cannot resume") {
		t.Fatalf("resume after stop response=%+v error=%v, want a controlled failure", failed, err)
	}
}

func TestControlServerScreenDumpReturnsPrivateArtifact(t *testing.T) {
	server, process := newControlServer(t, "screendump")
	response, err := Control(context.Background(), server.SocketPath(), ControlRequest{
		Version: controlProtocolVersion, RunID: "run-control-001", Operation: "screendump",
	})
	if err != nil || response.OperationStatus != "succeeded" || !response.ProcessRunning || response.ScreenDumpPath == "" {
		t.Fatalf("screen dump response=%+v error=%v", response, err)
	}
	if filepath.Dir(response.ScreenDumpPath) != filepath.Dir(process.conf.QMPPath) {
		t.Fatalf("screen dump path %q is outside the private run directory", response.ScreenDumpPath)
	}
	if _, err := os.Stat(response.ScreenDumpPath); err != nil {
		t.Fatalf("screen dump artifact was not created: %v", err)
	}
}

func TestControlServerSerializesResumeWithStop(t *testing.T) {
	server, process := newControlServer(t, "qmp-quit")
	process.conf.GracefulStopTimeout = 20 * time.Millisecond
	start := make(chan struct{})
	resumeCh := make(chan ControlResponse, 1)
	resumeErrCh := make(chan error, 1)
	stopCh := make(chan ControlResponse, 1)
	stopErrCh := make(chan error, 1)
	go func() {
		<-start
		response, err := Control(context.Background(), server.SocketPath(), ControlRequest{
			Version: controlProtocolVersion, RunID: "run-control-001", Operation: "resume",
		})
		resumeCh <- response
		resumeErrCh <- err
	}()
	go func() {
		<-start
		response, err := Control(context.Background(), server.SocketPath(), ControlRequest{
			Version: controlProtocolVersion, RunID: "run-control-001", Operation: "stop",
		})
		stopCh <- response
		stopErrCh <- err
	}()
	close(start)

	resume, resumeErr := <-resumeCh, <-resumeErrCh
	stop, stopErr := <-stopCh, <-stopErrCh
	if stopErr != nil || stop.OperationStatus != "succeeded" || stop.ProcessRunning || !process.exited() {
		t.Fatalf("stop response=%+v error=%v, process exited=%v", stop, stopErr, process.exited())
	}
	if resumeErr != nil || (resume.OperationStatus != "succeeded" &&
		(resume.OperationStatus != "failed" || !strings.Contains(resume.Error, "cannot resume"))) {
		t.Fatalf("resume response=%+v error=%v, want success before stop or controlled rejection after stop", resume, resumeErr)
	}
}

func TestControlServerRejectsInvalidOperationAndRunIdentity(t *testing.T) {
	server, process := newControlServer(t, "qmp-quit")
	response, err := Control(context.Background(), server.SocketPath(), ControlRequest{
		Version: controlProtocolVersion, RunID: "run-control-001", Operation: "launch-arbitrary-command",
	})
	if err != nil || response.OperationStatus != "failed" || !strings.Contains(response.Error, "unsupported control operation") {
		t.Fatalf("invalid-operation response=%+v error=%v", response, err)
	}
	if process.exited() {
		t.Fatal("invalid request affected the owned process")
	}
	response, err = Control(context.Background(), server.SocketPath(), ControlRequest{
		Version: controlProtocolVersion, RunID: "different-run", Operation: "status",
	})
	if err == nil || !strings.Contains(err.Error(), "identity or version mismatch") {
		t.Fatalf("mismatched-run error=%v response=%+v", err, response)
	}
	if process.exited() {
		t.Fatal("mismatched run ID affected the owned process")
	}
}

func TestControlServerCloseStopsProcessAndRemovesSocket(t *testing.T) {
	server, process := newControlServer(t, "qmp-quit")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !process.exited() {
		t.Fatal("closing control server did not stop its owned process")
	}
	if _, err := os.Lstat(server.SocketPath()); !os.IsNotExist(err) {
		t.Fatalf("control socket still exists after shutdown: %v", err)
	}
}

func TestControlRejectsUnsupportedClientVersion(t *testing.T) {
	server, process := newControlServer(t, "qmp-quit")
	_, err := Control(context.Background(), server.SocketPath(), ControlRequest{
		Version: controlProtocolVersion + 1, RunID: "run-control-001", Operation: "status",
	})
	if err == nil || !strings.Contains(err.Error(), "version must be") {
		t.Fatalf("Control error=%v, want unsupported client version", err)
	}
	if process.exited() {
		t.Fatal("unsupported client version affected the owned process")
	}
}

func TestControlStopTimeoutCoversGracefulShutdownBudget(t *testing.T) {
	if got := controlTimeoutForOperation("stop"); got <= 10*time.Minute {
		t.Fatalf("stop control timeout=%s, want more than the 10-minute guest shutdown budget", got)
	}
	if got := controlTimeoutForOperation("status"); got != controlRequestTimeout {
		t.Fatalf("status control timeout=%s, want ordinary timeout %s", got, controlRequestTimeout)
	}
}

func TestControlServerBoundsRequestSize(t *testing.T) {
	server, process := newControlServer(t, "qmp-quit")
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: server.SocketPath(), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprint(conn, strings.Repeat("x", maxControlMessageBytes+1)); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var response ControlResponse
	if err := json.NewDecoder(conn).Decode(&response); err != nil {
		t.Fatalf("decode bounded error response: %v", err)
	}
	_ = conn.Close()
	if response.OperationStatus != "failed" || !strings.Contains(response.Error, "exceeds size limit") {
		t.Fatalf("oversized request response=%+v", response)
	}
	if process.exited() {
		t.Fatal("oversized request affected the owned process")
	}
}

func TestControlResponseIsVersionedJSON(t *testing.T) {
	encoded, err := json.Marshal(ControlResponse{
		Version: controlProtocolVersion, OperationStatus: "succeeded", RunID: "run-control-001",
		StopResult: &StopResult{ProcessExited: true, SerialDiscardedBytes: 7},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"operation_status":"succeeded"`) ||
		!strings.Contains(string(encoded), `"process_exited":true`) ||
		!strings.Contains(string(encoded), `"serial_discarded_bytes":7`) {
		t.Fatalf("response fields are not stable JSON contract: %s", encoded)
	}
}
