package supervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestControlRequestJSONIsStrictAndDuplicateFree(t *testing.T) {
	valid := `{"version":1,"run_id":"run-control-001","operation":"status"}`
	if _, err := decodeControlRequest([]byte(valid)); err != nil {
		t.Fatalf("decode valid request: %v", err)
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
