package guestprotocol

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Handshake emits a single versioned JSON record that binds the copied runner
// to the fresh host-generated nonce supplied on its fixed remote command line.
func Handshake(w io.Writer, nonce string) error {
	if !hexValue(nonce, 64) {
		return errors.New("guest protocol: invalid handshake nonce")
	}
	return json.NewEncoder(w).Encode(struct {
		ProtocolVersion int    `json:"protocol_version"`
		Nonce           string `json:"nonce"`
	}{Version, nonce})
}

// Serve accepts exactly one argv-only command, waits for the supervisor's
// durable-ack commit byte, and returns bounded framed output and exit evidence.
func Serve(parent context.Context, root string, stdin io.Reader, stdout io.Writer) error {
	if parent == nil || stdin == nil || stdout == nil {
		return errors.New("guest protocol: context and streams are required")
	}
	if _, err := io.WriteString(stdout, Preamble); err != nil {
		return err
	}
	reader := bufio.NewReaderSize(stdin, 4096)
	request, err := ReadRequest(reader)
	if err != nil {
		_ = writeJSONFrame(stdout, FrameError, map[string]string{"reason_code": "GUEST_RUNNER_PROTOCOL_ERROR"})
		return err
	}
	rootPath, err := validateRoot(root)
	if err != nil {
		_ = writeJSONFrame(stdout, FrameError, map[string]string{"reason_code": "GUEST_RUNNER_ROOT_INVALID"})
		return err
	}
	workDir, executable, err := resolveCommand(rootPath, request)
	if err != nil {
		_ = writeJSONFrame(stdout, FrameError, map[string]string{"reason_code": "GUEST_RUNNER_PATH_INVALID"})
		return err
	}
	ack, _ := json.Marshal(request.Ack())
	if err := WriteFrame(stdout, FrameAck, ack); err != nil {
		return err
	}
	var secretValues map[string][]byte
	controlByte, err := reader.ReadByte()
	if err != nil {
		return err
	}
	if controlByte == FrameSecrets {
		if len(request.SecretRefs) == 0 {
			_ = writeJSONFrame(stdout, FrameError, map[string]string{"reason_code": "GUEST_RUNNER_PROTOCOL_ERROR"})
			return errors.New("guest protocol: unexpected secret frame")
		}
		_, payload, frameErr := ReadFramePayload(reader, controlByte)
		if frameErr != nil {
			_ = writeJSONFrame(stdout, FrameError, map[string]string{"reason_code": "GUEST_RUNNER_PROTOCOL_ERROR"})
			return frameErr
		}
		secretValues, err = DecodeSecretValues(payload, request)
		clear(payload)
		if err != nil {
			_ = writeJSONFrame(stdout, FrameError, map[string]string{"reason_code": "GUEST_RUNNER_SECRET_DELIVERY_FAILED"})
			return err
		}
		controlByte, err = reader.ReadByte()
		if err != nil {
			wipeSecretValues(secretValues)
			return err
		}
	}
	defer wipeSecretValues(secretValues)
	if controlByte == ControlAbort {
		result := request.Result("aborted")
		return writeJSONFrame(stdout, FrameResult, result)
	}
	if controlByte != ControlCommit || len(secretValues) != len(request.SecretRefs) {
		_ = writeJSONFrame(stdout, FrameError, map[string]string{"reason_code": "GUEST_RUNNER_CONTROL_INVALID"})
		return errors.New("guest protocol: expected a complete secret frame and commit or abort")
	}
	if len(request.SecretRefs) == 0 && len(secretValues) != 0 {
		_ = writeJSONFrame(stdout, FrameError, map[string]string{"reason_code": "GUEST_RUNNER_PROTOCOL_ERROR"})
		return errors.New("guest protocol: secret values were supplied without references")
	}
	return runCommand(parent, rootPath, workDir, executable, request, secretValues, reader, stdout)
}

func runCommand(parent context.Context, root, workDir, executable string, request Request, secretValues map[string][]byte, stdin io.Reader, stdout io.Writer) error {
	return runCommandWithHeartbeat(parent, root, workDir, executable, request, secretValues, stdin, stdout, 15*time.Second)
}

func runCommandWithHeartbeat(parent context.Context, root, workDir, executable string, request Request, secretValues map[string][]byte, stdin io.Reader, stdout io.Writer, heartbeatInterval time.Duration) error {
	tempDir, err := os.MkdirTemp(root, ".macemu-tmp-")
	if err != nil {
		return writeJSONFrame(stdout, FrameError, map[string]string{"reason_code": "GUEST_RUNNER_TEMP_UNAVAILABLE"})
	}
	defer os.RemoveAll(tempDir)
	if err := os.Chmod(tempDir, 0o700); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(request.TimeoutSeconds)*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, executable, request.Argv[1:]...)
	command.Args = append([]string(nil), request.Argv...)
	command.Dir = workDir
	environment := map[string]string{
		"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": root,
		"TMPDIR": tempDir, "LC_ALL": "C", "LANG": "en_US.UTF-8",
	}
	clearEnvironment := func() {
		for key := range environment {
			delete(environment, key)
		}
	}
	defer clearEnvironment()
	for key, value := range request.Environment {
		environment[key] = value
	}
	for name, reference := range request.SecretEnvironment {
		value, ok := secretValues[reference]
		if !ok {
			return writeJSONFrame(stdout, FrameError, map[string]string{"reason_code": "GUEST_RUNNER_SECRET_DELIVERY_FAILED"})
		}
		environment[name] = string(value)
	}
	keys := make([]string, 0, len(environment))
	for key := range environment {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	command.Env = make([]string, 0, len(keys))
	for _, key := range keys {
		command.Env = append(command.Env, key+"="+environment[key])
	}
	clearEnvironment()
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error {
		if command.Process == nil {
			return os.ErrProcessDone
		}
		pid := command.Process.Pid
		err := syscall.Kill(-pid, syscall.SIGTERM)
		if err != nil && !errors.Is(err, syscall.ESRCH) {
			return err
		}
		time.AfterFunc(2*time.Second, func() { _ = syscall.Kill(-pid, syscall.SIGKILL) })
		return nil
	}
	command.WaitDelay = 3 * time.Second
	output := &outputMux{writer: stdout, limit: MaxOutputBytes}
	command.Stdout = streamWriter{mux: output, frame: FrameStdout}
	command.Stderr = streamWriter{mux: output, frame: FrameStderr}
	if err := command.Start(); err != nil {
		command.Env = nil
		result := request.Result("start_failed")
		result.ReasonCode = commandStartFailureReason(err)
		if frameErr := writeJSONFrame(stdout, FrameResult, result); frameErr != nil {
			return frameErr
		}
		return nil
	}
	command.Env = nil
	controlDone := make(chan struct{})
	go func() {
		defer close(controlDone)
		_, _ = readControl(bufio.NewReader(stdin), ctx)
		cancel()
	}()
	heartbeatStop := make(chan struct{})
	heartbeatDone := make(chan struct{})
	go func() {
		defer close(heartbeatDone)
		ticker := time.NewTicker(heartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-heartbeatStop:
				return
			case <-ticker.C:
				if err := output.heartbeat(); err != nil {
					return
				}
			}
		}
	}()
	waitErr := command.Wait()
	close(heartbeatStop)
	<-heartbeatDone
	commandContextErr := ctx.Err()
	cancel()
	<-controlDone
	result := request.Result("exited")
	result.CapturedBytes = output.captured
	result.DiscardedBytes = output.discarded
	if commandContextErr != nil {
		if errors.Is(commandContextErr, context.DeadlineExceeded) {
			result.Status = "timed_out"
		} else {
			result.Status = "cancelled"
		}
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			if status, ok := exitErr.Sys().(syscall.WaitStatus); ok {
				if status.Signaled() {
					result.Signal = protocolSignalName(status.Signal())
					if result.Status == "exited" {
						result.Status = "signaled"
					}
				} else {
					code := status.ExitStatus()
					result.ExitCode = &code
				}
			}
		} else {
			result.Status = "result_unknown"
			result.ReasonCode = "GUEST_RUNNER_WAIT_FAILED"
		}
	} else {
		zero := 0
		result.ExitCode = &zero
	}
	if output.err != nil {
		result.Status = "result_unknown"
		result.ReasonCode = "GUEST_RUNNER_OUTPUT_FAILED"
	}
	if err := writeJSONFrame(stdout, FrameResult, result); err != nil {
		return fmt.Errorf("guest protocol: write result: %w", err)
	}
	return nil
}

func protocolSignalName(signal syscall.Signal) string {
	switch signal {
	case syscall.SIGHUP:
		return "SIGHUP"
	case syscall.SIGINT:
		return "SIGINT"
	case syscall.SIGQUIT:
		return "SIGQUIT"
	case syscall.SIGILL:
		return "SIGILL"
	case syscall.SIGTRAP:
		return "SIGTRAP"
	case syscall.SIGABRT:
		return "SIGABRT"
	case syscall.SIGBUS:
		return "SIGBUS"
	case syscall.SIGFPE:
		return "SIGFPE"
	case syscall.SIGKILL:
		return "SIGKILL"
	case syscall.SIGUSR1:
		return "SIGUSR1"
	case syscall.SIGSEGV:
		return "SIGSEGV"
	case syscall.SIGUSR2:
		return "SIGUSR2"
	case syscall.SIGPIPE:
		return "SIGPIPE"
	case syscall.SIGALRM:
		return "SIGALRM"
	case syscall.SIGTERM:
		return "SIGTERM"
	case syscall.SIGCHLD:
		return "SIGCHLD"
	case syscall.SIGCONT:
		return "SIGCONT"
	case syscall.SIGSTOP:
		return "SIGSTOP"
	case syscall.SIGTSTP:
		return "SIGTSTP"
	case syscall.SIGTTIN:
		return "SIGTTIN"
	case syscall.SIGTTOU:
		return "SIGTTOU"
	case syscall.SIGURG:
		return "SIGURG"
	case syscall.SIGXCPU:
		return "SIGXCPU"
	case syscall.SIGXFSZ:
		return "SIGXFSZ"
	case syscall.SIGVTALRM:
		return "SIGVTALRM"
	case syscall.SIGPROF:
		return "SIGPROF"
	case syscall.SIGWINCH:
		return "SIGWINCH"
	case syscall.SIGSYS:
		return "SIGSYS"
	default:
		return fmt.Sprintf("SIG%d", int(signal))
	}
}

func commandStartFailureReason(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "GUEST_COMMAND_NOT_FOUND"
	case errors.Is(err, os.ErrPermission):
		return "GUEST_COMMAND_PERMISSION_DENIED"
	case errors.Is(err, syscall.ENOEXEC):
		return "GUEST_COMMAND_INVALID_EXECUTABLE"
	default:
		return "GUEST_COMMAND_START_FAILED"
	}
}

type outputMux struct {
	mu        sync.Mutex
	writer    io.Writer
	limit     int64
	captured  int64
	discarded int64
	err       error
}

func (m *outputMux) heartbeat() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	if err := WriteFrame(m.writer, FrameStderr, nil); err != nil {
		m.err = err
		return err
	}
	return nil
}

type streamWriter struct {
	mux   *outputMux
	frame byte
}

func (w streamWriter) Write(data []byte) (int, error) {
	w.mux.mu.Lock()
	defer w.mux.mu.Unlock()
	if w.mux.err != nil {
		return 0, w.mux.err
	}
	remaining := w.mux.limit - w.mux.captured
	keep := int64(len(data))
	if keep > remaining {
		keep = remaining
	}
	for offset := int64(0); offset < keep; {
		count := keep - offset
		if count > MaxFrameBytes {
			count = MaxFrameBytes
		}
		if err := WriteFrame(w.mux.writer, w.frame, data[offset:offset+count]); err != nil {
			w.mux.err = err
			return 0, err
		}
		offset += count
	}
	w.mux.captured += keep
	w.mux.discarded += int64(len(data)) - keep
	return len(data), nil
}

func validateRoot(root string) (string, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return "", errors.New("guest protocol: job root must be an absolute clean path")
	}
	info, err := os.Lstat(root)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("guest protocol: job root must be a private real directory")
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	return resolved, nil
}

func resolveCommand(root string, request Request) (string, string, error) {
	workCandidate := filepath.Join(root, filepath.FromSlash(request.WorkingDirectory))
	workDir, err := filepath.EvalSymlinks(workCandidate)
	if err != nil {
		return "", "", err
	}
	if !within(root, workDir) {
		return "", "", errors.New("working directory escapes job root")
	}
	name := request.Argv[0]
	if filepath.IsAbs(name) {
		if filepath.Clean(name) != name {
			return "", "", errors.New("absolute executable path is not clean")
		}
		return workDir, name, nil
	}
	if strings.Contains(name, "\\") {
		return "", "", errors.New("relative executable path contains a backslash")
	}
	for index, part := range strings.Split(filepath.ToSlash(name), "/") {
		if part == "" || part == ".." || part == "." && index != 0 {
			return "", "", errors.New("relative executable path is unsafe")
		}
	}
	name = strings.TrimPrefix(name, "."+string(filepath.Separator))
	executable, err := filepath.EvalSymlinks(filepath.Join(workDir, filepath.FromSlash(name)))
	if err != nil {
		return "", "", err
	}
	if !within(root, executable) {
		return "", "", errors.New("relative executable escapes job root")
	}
	info, err := os.Stat(executable)
	if err != nil {
		return "", "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", "", errors.New("relative executable is not an executable regular file")
	}
	return workDir, executable, nil
}

func within(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func readControl(reader *bufio.Reader, ctx context.Context) (byte, error) {
	result := make(chan struct {
		value byte
		err   error
	}, 1)
	go func() {
		value, err := reader.ReadByte()
		result <- struct {
			value byte
			err   error
		}{value, err}
	}()
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case response := <-result:
		if response.err != nil {
			return 0, response.err
		}
		return response.value, nil
	}
}

func writeJSONFrame(w io.Writer, frame byte, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return WriteFrame(w, frame, data)
}
