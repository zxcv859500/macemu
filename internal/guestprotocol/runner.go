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
	control, err := readControl(reader, parent)
	if err != nil {
		return err
	}
	if control == ControlAbort {
		result := request.Result("aborted")
		return writeJSONFrame(stdout, FrameResult, result)
	}
	if control != ControlCommit {
		_ = writeJSONFrame(stdout, FrameError, map[string]string{"reason_code": "GUEST_RUNNER_CONTROL_INVALID"})
		return errors.New("guest protocol: expected commit or abort")
	}
	return runCommand(parent, rootPath, workDir, executable, request, reader, stdout)
}

func runCommand(parent context.Context, root, workDir, executable string, request Request, stdin io.Reader, stdout io.Writer) error {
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
	command.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + root, "TMPDIR=" + tempDir, "LC_ALL=C", "LANG=en_US.UTF-8"}
	for key, value := range request.Environment {
		command.Env = append(command.Env, key+"="+value)
	}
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
		result := request.Result("start_failed")
		result.ReasonCode = "GUEST_COMMAND_START_FAILED"
		if frameErr := writeJSONFrame(stdout, FrameResult, result); frameErr != nil {
			return frameErr
		}
		return nil
	}
	controlDone := make(chan struct{})
	go func() {
		defer close(controlDone)
		control, readErr := readControl(bufio.NewReader(stdin), ctx)
		if readErr != nil || control != ControlCancel {
			cancel()
		}
	}()
	waitErr := command.Wait()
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
					result.Signal = status.Signal().String()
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

type outputMux struct {
	mu        sync.Mutex
	writer    io.Writer
	limit     int64
	captured  int64
	discarded int64
	err       error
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
