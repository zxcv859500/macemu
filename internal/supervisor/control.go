package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/zxcv859500/macemu/internal/storage"
)

// ControlProtocolVersion is the run-scoped Unix-socket request/response version.
const ControlProtocolVersion = 1

const controlProtocolVersion = ControlProtocolVersion
const maxControlMessageBytes = 2 << 20
const controlRequestTimeout = 60 * time.Second
const controlStopRequestTimeout = 12 * time.Minute
const maxControlConnections = 16

func controlTimeoutForOperation(operation string) time.Duration {
	if operation == "stop" {
		return controlStopRequestTimeout
	}
	return controlRequestTimeout
}

// ControlRequest is one versioned, run-scoped local management request.
type ControlRequest struct {
	Version         int                      `json:"version"`
	RunID           string                   `json:"run_id"`
	Operation       string                   `json:"operation"`
	SerialInput     string                   `json:"serial_input,omitempty"`
	Job             *ControlJobRequest       `json:"job,omitempty"`
	JobID           string                   `json:"job_id,omitempty"`
	StorageProgress *ControlStorageProgress  `json:"storage_progress,omitempty"`
	NativeReadiness *NativeReadinessEvidence `json:"native_readiness,omitempty"`
}

// ControlStorageProgress reports the conservative allocation high-water owned by a bounded
// storage phase. Download progress is reported by vm start while the supervisor owns the run.
type ControlStorageProgress struct {
	Component      storage.Component `json:"component"`
	AllocatedBytes uint64            `json:"allocated_bytes"`
	Complete       bool              `json:"complete,omitempty"`
}

// ControlResponse keeps management-operation status separate from QEMU state.
type ControlResponse struct {
	Version         int                 `json:"version"`
	OperationStatus string              `json:"operation_status"`
	RunID           string              `json:"run_id"`
	ProcessRunning  bool                `json:"process_running"`
	QEMUStatus      *Status             `json:"qemu_status,omitempty"`
	ScreenDumpPath  string              `json:"screen_dump_path,omitempty"`
	SerialBytesSent int                 `json:"serial_bytes_sent,omitempty"`
	StopResult      *StopResult         `json:"stop_result,omitempty"`
	Job             *ControlJobResponse `json:"job,omitempty"`
	Error           string              `json:"error,omitempty"`
}

// ControlServer transfers ownership of process to a private Unix-socket
// management loop. Closing the loop stops the owned process within its bounds.
type ControlServer struct {
	runID    string
	path     string
	process  *Process
	stop     func() (StopResult, error)
	jobs     ControlJobHandlers
	listener *net.UnixListener
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	sem      chan struct{}
	workers  sync.WaitGroup
	resultMu sync.Mutex
	final    StopResult
}

// NewControlServer starts a private, versioned status/stop socket for one run.
// Parent is the supervisor process lifetime, not a client request lifetime. A
// disconnected client does not stop the QEMU process.
func NewControlServer(parent context.Context, runID, socketPath string, process *Process) (*ControlServer, error) {
	return NewControlServerWithStopHandler(parent, runID, socketPath, process, nil)
}

// NewControlServerWithStopHandler installs a run-level journal hook around
// stop requests. The handler must preserve idempotence for repeated requests.
func NewControlServerWithStopHandler(parent context.Context, runID, socketPath string, process *Process, stop func() (StopResult, error)) (*ControlServer, error) {
	return NewControlServerWithHandlers(parent, runID, socketPath, process, stop, ControlJobHandlers{})
}

// NewControlServerWithHandlers installs run-scoped job callbacks in addition
// to the existing status, resume, and stop operations. Job callbacks use the
// supervisor lifetime context, not the individual client's connection.
func NewControlServerWithHandlers(parent context.Context, runID, socketPath string, process *Process, stop func() (StopResult, error), jobs ControlJobHandlers) (*ControlServer, error) {
	if parent == nil {
		return nil, errors.New("supervisor control: nil context")
	}
	if !validRunID(runID) {
		return nil, fmt.Errorf("supervisor control: invalid run ID %q", runID)
	}
	if socketPath == "" || process == nil {
		return nil, errors.New("supervisor control: socket path and process are required")
	}
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("supervisor control: create socket directory: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("supervisor control: inspect socket directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("supervisor control: socket directory must be private and not a symlink: %s", dir)
	}
	if _, err := os.Lstat(socketPath); err == nil {
		return nil, fmt.Errorf("supervisor control: socket path already exists: %s", socketPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("supervisor control: inspect socket path: %w", err)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("supervisor control: listen: %w", err)
	}
	listener.SetUnlinkOnClose(true)
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("supervisor control: set socket mode: %w", err)
	}
	ctx, cancel := context.WithCancel(parent)
	s := &ControlServer{
		runID: runID, path: socketPath, process: process, listener: listener,
		stop: stop, jobs: jobs, ctx: ctx, cancel: cancel, done: make(chan struct{}), sem: make(chan struct{}, maxControlConnections),
	}
	go s.serve()
	return s, nil
}

// SocketPath returns the management socket path.
func (s *ControlServer) SocketPath() string { return s.path }

// Done is closed after the control loop has stopped and process cleanup ended.
func (s *ControlServer) Done() <-chan struct{} { return s.done }

// Close stops accepting clients, waits for handlers, then stops the owned QEMU
// process. A short caller deadline does not cancel the bounded cleanup itself.
func (s *ControlServer) Close(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.cancel()
	select {
	case <-s.done:
		s.resultMu.Lock()
		defer s.resultMu.Unlock()
		if !s.final.ProcessExited {
			return fmt.Errorf("supervisor control: owned process exit was not confirmed: %s", s.final.Reason)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *ControlServer) serve() {
	defer close(s.done)
	defer s.cancel()
	defer func() {
		result := s.process.Stop(context.Background())
		s.resultMu.Lock()
		s.final = result
		s.resultMu.Unlock()
	}()
	stopListener := context.AfterFunc(s.ctx, func() { _ = s.listener.Close() })
	defer stopListener()
	for {
		conn, err := s.listener.AcceptUnix()
		if err != nil {
			if s.ctx.Err() != nil {
				break
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Temporary() {
				continue
			}
			s.cancel()
			break
		}
		select {
		case s.sem <- struct{}{}:
			s.workers.Add(1)
			go func() {
				defer s.workers.Done()
				defer func() { <-s.sem }()
				s.handle(conn)
			}()
		default:
			_ = writeControlResponse(conn, ControlResponse{
				Version: controlProtocolVersion, OperationStatus: "failed", RunID: s.runID,
				Error: "too many concurrent control requests",
			})
			_ = conn.Close()
		}
	}
	s.workers.Wait()
}

func (s *ControlServer) handle(conn *net.UnixConn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(controlRequestTimeout))
	stopClose := context.AfterFunc(s.ctx, func() { _ = conn.Close() })
	defer stopClose()
	request, err := readControlRequest(conn)
	if err != nil {
		_ = writeControlResponse(conn, ControlResponse{
			Version: controlProtocolVersion, OperationStatus: "failed", RunID: s.runID,
			Error: err.Error(),
		})
		return
	}
	if err := conn.SetDeadline(time.Now().Add(controlTimeoutForOperation(request.Operation))); err != nil {
		_ = writeControlResponse(conn, ControlResponse{
			Version: controlProtocolVersion, OperationStatus: "failed", RunID: s.runID,
			Error: fmt.Sprintf("set control response deadline: %v", err),
		})
		return
	}
	response := s.dispatch(request)
	_ = writeControlResponse(conn, response)
	if request.Operation == "finalize" && response.OperationStatus == "succeeded" {
		s.cancel()
	}
}

func (s *ControlServer) dispatch(request ControlRequest) ControlResponse {
	response := ControlResponse{Version: controlProtocolVersion, RunID: s.runID}
	if request.Version != controlProtocolVersion {
		response.OperationStatus = "failed"
		response.Error = "unsupported control protocol version"
		return response
	}
	if request.RunID != s.runID {
		response.OperationStatus = "failed"
		response.Error = "request run_id does not match this supervisor"
		return response
	}
	switch request.Operation {
	case "status":
		if s.process.exited() {
			result := s.process.Stop(context.Background())
			response.OperationStatus = "succeeded"
			response.StopResult = &result
			return response
		}
		ctx, cancel := context.WithTimeout(s.ctx, s.process.conf.CommandTimeout)
		defer cancel()
		status, err := s.process.Status(ctx)
		if err != nil {
			if s.process.exited() {
				result := s.process.Stop(context.Background())
				response.OperationStatus = "succeeded"
				response.StopResult = &result
				return response
			}
			response.OperationStatus = "failed"
			response.Error = err.Error()
			response.ProcessRunning = true
			return response
		}
		response.OperationStatus = "succeeded"
		response.ProcessRunning = true
		response.QEMUStatus = &status
		return response
	case "stop":
		var result StopResult
		var err error
		if s.stop != nil {
			result, err = s.stop()
		} else {
			result = s.process.Stop(context.Background())
		}
		response.StopResult = &result
		response.ProcessRunning = !result.ProcessExited
		if err != nil {
			response.OperationStatus = "failed"
			response.Error = err.Error()
			return response
		}
		if result.ProcessExited {
			response.OperationStatus = "succeeded"
		} else {
			response.OperationStatus = "failed"
			response.Error = "owned process exit was not confirmed"
		}
		return response
	case "job_run":
		if s.jobs.Run == nil {
			response.OperationStatus = "failed"
			response.Error = "job operations are unavailable for this run"
			return response
		}
		result, err := s.jobs.Run(s.ctx, *request.Job)
		return controlJobResponse(response, result, err)
	case "job_status":
		if s.jobs.Status == nil {
			response.OperationStatus = "failed"
			response.Error = "job status is unavailable for this run"
			return response
		}
		result, err := s.jobs.Status(s.ctx, request.JobID)
		return controlJobResponse(response, result, err)
	case "job_cancel":
		if s.jobs.Cancel == nil {
			response.OperationStatus = "failed"
			response.Error = "job cancellation is unavailable for this run"
			return response
		}
		result, err := s.jobs.Cancel(s.ctx, request.JobID)
		return controlJobResponse(response, result, err)
	case "storage_progress":
		if s.jobs.StorageProgress == nil {
			response.OperationStatus = "failed"
			response.Error = "storage progress reporting is unavailable for this run"
			return response
		}
		if err := s.jobs.StorageProgress(s.ctx, *request.StorageProgress); err != nil {
			response.OperationStatus = "failed"
			response.Error = err.Error()
			response.ProcessRunning = !s.process.exited()
			return response
		}
		response.OperationStatus = "succeeded"
		response.ProcessRunning = !s.process.exited()
		return response
	case "native_validation_start":
		if s.jobs.NativeValidationStart == nil {
			response.OperationStatus = "failed"
			response.Error = "native validation cannot be started for this run"
			return response
		}
		if err := s.jobs.NativeValidationStart(s.ctx, request.NativeReadiness); err != nil {
			response.OperationStatus = "failed"
			response.Error = err.Error()
			return response
		}
		response.OperationStatus = "succeeded"
		response.ProcessRunning = !s.process.exited()
		return response
	case "finalize":
		if !s.process.exited() {
			response.OperationStatus = "failed"
			response.ProcessRunning = true
			response.Error = "cannot finalize a run while QEMU is still running"
			return response
		}
		if s.jobs.Finalize == nil {
			response.OperationStatus = "failed"
			response.Error = "run finalization is unavailable"
			return response
		}
		if err := s.jobs.Finalize(s.ctx); err != nil {
			response.OperationStatus = "failed"
			response.Error = err.Error()
			return response
		}
		response.OperationStatus = "succeeded"
		response.ProcessRunning = false
		return response
	case "resume":
		ctx, cancel := context.WithTimeout(s.ctx, s.process.conf.CommandTimeout)
		defer cancel()
		status, err := s.process.Resume(ctx)
		if err != nil {
			response.OperationStatus = "failed"
			response.Error = err.Error()
			response.ProcessRunning = !s.process.exited()
			return response
		}
		response.OperationStatus = "succeeded"
		response.ProcessRunning = true
		response.QEMUStatus = &status
		return response
	case "screendump":
		ctx, cancel := context.WithTimeout(s.ctx, s.process.conf.CommandTimeout)
		defer cancel()
		path, err := s.process.ScreenDump(ctx)
		if err != nil {
			response.OperationStatus = "failed"
			response.Error = err.Error()
			response.ProcessRunning = !s.process.exited()
			return response
		}
		response.OperationStatus = "succeeded"
		response.ProcessRunning = true
		response.ScreenDumpPath = path
		return response
	case "serial_write":
		ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
		defer cancel()
		sent, err := s.process.WriteSerial(ctx, []byte(request.SerialInput))
		if err != nil {
			response.OperationStatus = "failed"
			response.Error = err.Error()
			response.ProcessRunning = !s.process.exited()
			return response
		}
		response.OperationStatus = "succeeded"
		response.ProcessRunning = !s.process.exited()
		response.SerialBytesSent = sent
		return response
	case "serial_interrupt":
		ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
		defer cancel()
		sent, err := s.process.InterruptSerial(ctx)
		if err != nil {
			response.OperationStatus = "failed"
			response.Error = err.Error()
			response.ProcessRunning = !s.process.exited()
			return response
		}
		response.OperationStatus = "succeeded"
		response.ProcessRunning = !s.process.exited()
		response.SerialBytesSent = sent
		return response
	default:
		response.OperationStatus = "failed"
		response.Error = "unsupported control operation"
		return response
	}
}

func readControlRequest(conn *net.UnixConn) (ControlRequest, error) {
	data, err := io.ReadAll(io.LimitReader(conn, maxControlMessageBytes+1))
	if err != nil {
		return ControlRequest{}, fmt.Errorf("read control request: %w", err)
	}
	if len(data) > maxControlMessageBytes {
		return ControlRequest{}, errors.New("control request exceeds size limit")
	}
	return decodeControlRequest(data)
}

func decodeControlRequest(data []byte) (ControlRequest, error) {
	if len(data) > maxControlMessageBytes {
		return ControlRequest{}, errors.New("control request exceeds size limit")
	}
	if err := rejectDuplicateControlKeys(data); err != nil {
		return ControlRequest{}, fmt.Errorf("decode control request: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var request ControlRequest
	if err := decoder.Decode(&request); err != nil {
		return ControlRequest{}, fmt.Errorf("decode control request: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return ControlRequest{}, errors.New("control request contains a trailing JSON value")
		}
		return ControlRequest{}, fmt.Errorf("control request contains trailing data: %w", err)
	}
	if err := validateControlRequest(request); err != nil {
		return ControlRequest{}, err
	}
	return request, nil
}

func validateControlRequest(request ControlRequest) error {
	if !validRunID(request.RunID) {
		return errors.New("control request has invalid run_id")
	}
	if request.Operation != "native_validation_start" && request.NativeReadiness != nil {
		return errors.New("control request native readiness is valid only for native_validation_start")
	}
	switch request.Operation {
	case "serial_write":
		if request.Job != nil || request.JobID != "" || request.StorageProgress != nil {
			return errors.New("control request serial_write accepts serial input only")
		}
		return validateSerialInput(request.SerialInput)
	case "serial_interrupt":
		if request.Job != nil || request.JobID != "" || request.StorageProgress != nil || request.SerialInput != "" {
			return errors.New("control request serial_interrupt accepts no payload")
		}
		return nil
	case "job_run":
		if request.Job == nil || request.JobID != "" || request.StorageProgress != nil || request.SerialInput != "" {
			return errors.New("control request job_run requires job inputs only")
		}
		return request.Job.validate()
	case "job_status", "job_cancel":
		if request.Job != nil || request.StorageProgress != nil || request.SerialInput != "" || !validControlJobID(request.JobID) {
			return errors.New("control request job operation requires a valid job_id only")
		}
	case "storage_progress":
		if request.Job != nil || request.JobID != "" || request.StorageProgress == nil || request.SerialInput != "" {
			return errors.New("control request storage_progress requires storage progress only")
		}
		if request.StorageProgress.Component != storage.ComponentDownloadExtractionPeak {
			return errors.New("control request storage_progress supports download allocation only")
		}
	case "native_validation_start":
		if request.Job != nil || request.JobID != "" || request.StorageProgress != nil || request.SerialInput != "" {
			return errors.New("control request native_validation_start accepts native readiness evidence only")
		}
		if request.NativeReadiness != nil {
			if err := request.NativeReadiness.ValidatePassed(); err != nil {
				return fmt.Errorf("control request native readiness evidence is invalid: %w", err)
			}
		}
	case "finalize":
		if request.Job != nil || request.JobID != "" || request.StorageProgress != nil || request.SerialInput != "" {
			return errors.New("control request finalize does not accept job fields")
		}
	default:
		if request.Job != nil || request.JobID != "" || request.StorageProgress != nil || request.SerialInput != "" {
			return errors.New("control request job fields are not valid for this operation")
		}
	}
	return nil
}

const maxSerialInputBytes = 4096

func validateSerialInput(input string) error {
	return ValidateSerialInput(input)
}

// ValidateSerialInput accepts a single bounded terminal write without escape
// sequences or non-ASCII bytes, so callers cannot inject terminal controls.
func ValidateSerialInput(input string) error {
	if len(input) == 0 || len(input) > maxSerialInputBytes {
		return fmt.Errorf("serial input must contain 1 to %d bytes", maxSerialInputBytes)
	}
	for _, b := range []byte(input) {
		if b == '\r' || b == '\n' || b == '\t' || b >= 0x20 && b <= 0x7e {
			continue
		}
		return errors.New("serial input must contain printable ASCII, CR, LF, or TAB only")
	}
	return nil
}

func controlJobResponse(response ControlResponse, result ControlJobResponse, err error) ControlResponse {
	if err != nil {
		response.OperationStatus = "failed"
		response.Error = err.Error()
		return response
	}
	if !validControlJobID(result.JobID) || result.State == "" || len(result.Result) > 1<<20 || len(result.Result) != 0 && !json.Valid(result.Result) {
		response.OperationStatus = "failed"
		response.Error = "job handler returned an invalid response"
		return response
	}
	response.OperationStatus = "succeeded"
	response.Job = &result
	return response
}

func writeControlResponse(conn *net.UnixConn, response ControlResponse) error {
	data, err := json.Marshal(response)
	if err != nil {
		return fmt.Errorf("encode control response: %w", err)
	}
	if len(data) > maxControlMessageBytes {
		data, err = json.Marshal(ControlResponse{
			Version: controlProtocolVersion, OperationStatus: "failed", RunID: response.RunID,
			Error: "control response exceeds size limit",
		})
		if err != nil {
			return fmt.Errorf("encode bounded control error: %w", err)
		}
	}
	data = append(data, '\n')
	if _, err := conn.Write(data); err != nil {
		return fmt.Errorf("write control response: %w", err)
	}
	return nil
}

// Control sends one request to a private run supervisor. A client disconnect
// does not cancel a stop operation already dispatched to the server.
func Control(ctx context.Context, socketPath string, request ControlRequest) (ControlResponse, error) {
	if ctx == nil {
		return ControlResponse{}, errors.New("supervisor control: nil context")
	}
	if socketPath == "" || !validRunID(request.RunID) {
		return ControlResponse{}, errors.New("supervisor control: socket path and valid run ID are required")
	}
	if request.Version != controlProtocolVersion {
		return ControlResponse{}, fmt.Errorf("supervisor control: version must be %d", controlProtocolVersion)
	}
	if err := validateControlRequest(request); err != nil {
		return ControlResponse{}, err
	}
	data, err := json.Marshal(request)
	if err != nil {
		return ControlResponse{}, fmt.Errorf("supervisor control: encode request: %w", err)
	}
	if len(data) > maxControlMessageBytes {
		return ControlResponse{}, errors.New("supervisor control: request exceeds size limit")
	}
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return ControlResponse{}, fmt.Errorf("supervisor control: connect: %w", err)
	}
	defer conn.Close()
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()
	deadline := time.Now().Add(controlTimeoutForOperation(request.Operation))
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return ControlResponse{}, fmt.Errorf("supervisor control: set deadline: %w", err)
	}
	data = append(data, '\n')
	if _, err := conn.Write(data); err != nil {
		return ControlResponse{}, fmt.Errorf("supervisor control: write request: %w", err)
	}
	if unix, ok := conn.(*net.UnixConn); ok {
		if err := unix.CloseWrite(); err != nil {
			return ControlResponse{}, fmt.Errorf("supervisor control: finish request: %w", err)
		}
	}
	decoder := json.NewDecoder(io.LimitReader(conn, maxControlMessageBytes+1))
	var response ControlResponse
	if err := decoder.Decode(&response); err != nil {
		return ControlResponse{}, fmt.Errorf("supervisor control: decode response: %w", err)
	}
	if response.Version != controlProtocolVersion || response.RunID != request.RunID {
		return ControlResponse{}, errors.New("supervisor control: response identity or version mismatch")
	}
	return response, nil
}

func rejectDuplicateControlKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var scan func() error
	scan = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := make(map[string]struct{})
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok {
					return errors.New("invalid object key")
				}
				if _, exists := seen[key]; exists {
					return fmt.Errorf("duplicate object key %q", key)
				}
				seen[key] = struct{}{}
				if err := scan(); err != nil {
					return err
				}
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim('}') {
				return errors.New("invalid JSON object")
			}
		case '[':
			for decoder.More() {
				if err := scan(); err != nil {
					return err
				}
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim(']') {
				return errors.New("invalid JSON array")
			}
		default:
			return errors.New("unexpected JSON delimiter")
		}
		return nil
	}
	if err := scan(); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}
