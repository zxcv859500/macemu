package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

type helperRequest struct {
	Execute   string                     `json:"execute"`
	Arguments map[string]json.RawMessage `json:"arguments"`
	ID        uint64                     `json:"id"`
}

func runQEMUProcessTestHelper(args []string) error {
	if hasTestArgument(args, "macemu-detached-child=1") {
		select {}
	}
	if !hasTestArgument(args, "macemu-qemu-helper=1") {
		return nil
	}
	qmpPath := testArgumentValue(args, "macemu-qmp=")
	if qmpPath == "" {
		return fmt.Errorf("missing macemu-qmp test argument")
	}
	if pidPath := testArgumentValue(args, "macemu-child-pidfile="); pidPath != "" {
		child := exec.Command(args[0], "macemu-detached-child=1")
		child.Env = append([]string(nil), os.Environ()...)
		child.Stdout, child.Stderr = io.Discard, io.Discard
		child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := child.Start(); err != nil {
			return fmt.Errorf("start detached child: %w", err)
		}
		pid := child.Process.Pid
		if err := child.Process.Release(); err != nil {
			return fmt.Errorf("release detached child process handle: %w", err)
		}
		if err := os.WriteFile(pidPath, []byte(fmt.Sprintf("%d\n", pid)), 0o600); err != nil {
			return fmt.Errorf("write detached child PID: %w", err)
		}
	}
	listener, err := net.Listen("unix", qmpPath)
	if err != nil {
		return fmt.Errorf("listen on helper QMP socket: %w", err)
	}
	defer listener.Close()
	_, err = listener.Accept()
	if err != nil {
		return fmt.Errorf("accept helper QMP connection: %w", err)
	}
	return nil
}

func hasTestArgument(args []string, wanted string) bool {
	for _, arg := range args {
		if arg == wanted {
			return true
		}
	}
	return false
}

func testArgumentValue(args []string, prefix string) string {
	for _, arg := range args {
		if strings.HasPrefix(arg, prefix) {
			return strings.TrimPrefix(arg, prefix)
		}
	}
	return ""
}

// This protocol shim validates only the controller; it is not a guest emulator.
func TestQEMUHelperProcess(t *testing.T) {
	if os.Getenv("MACEMU_QEMU_HELPER") != "1" {
		return
	}
	qmpPath := os.Getenv("MACEMU_QMP_PATH")
	listener, err := net.Listen("unix", qmpPath)
	if err != nil {
		t.Fatalf("listen QMP socket: %v", err)
	}
	defer os.Remove(qmpPath)
	defer listener.Close()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatalf("accept QMP client: %v", err)
	}
	if os.Getenv("MACEMU_QEMU_HELPER_MODE") == "output-spam" {
		_, _ = fmt.Fprint(os.Stdout, strings.Repeat("o", 2048))
		_, _ = fmt.Fprint(os.Stderr, strings.Repeat("e", 2048))
	}
	if os.Getenv("MACEMU_QEMU_HELPER_MODE") == "env-check" {
		workingDir, err := os.Getwd()
		if err != nil {
			t.Fatalf("get helper working directory: %v", err)
		}
		report := map[string]any{
			"api_key_present":      os.Getenv("OPENAI_API_KEY") != "",
			"github_token_present": os.Getenv("GITHUB_TOKEN") != "",
			"cloud_token_present":  os.Getenv("CODEX_CLOUD_TOKEN") != "",
			"ssh_agent_present":    os.Getenv("SSH_AUTH_SOCK") != "",
			"private_home":         os.Getenv("HOME") == filepath.Dir(os.Getenv("MACEMU_QMP_PATH")),
			"private_tmp":          os.Getenv("TMPDIR") == filepath.Dir(os.Getenv("MACEMU_QMP_PATH")),
			"private_cwd":          workingDir == filepath.Dir(os.Getenv("MACEMU_QMP_PATH")),
			"library_path":         os.Getenv("LD_LIBRARY_PATH"),
		}
		encoded, err := json.Marshal(report)
		if err != nil {
			t.Fatalf("encode environment report: %v", err)
		}
		if err := os.WriteFile(os.Getenv("MACEMU_QEMU_HELPER_ENV_REPORT"), encoded, 0o600); err != nil {
			t.Fatalf("write environment report: %v", err)
		}
	}
	if socket := os.Getenv("MACEMU_SERIAL_SOCKET"); socket != "" {
		serial, err := net.Dial("unix", socket)
		if err != nil {
			t.Fatalf("connect serial chardev: %v", err)
		}
		if os.Getenv("MACEMU_QEMU_HELPER_MODE") == "serial-spam" {
			if _, err := serial.Write([]byte(strings.Repeat("s", 2048))); err != nil {
				t.Fatalf("write serial chardev: %v", err)
			}
		}
		_ = serial.Close()
	}
	defer conn.Close()
	decoder := json.NewDecoder(bufio.NewReader(conn))
	encoder := json.NewEncoder(conn)
	if err := encoder.Encode(map[string]any{"QMP": map[string]any{
		"version":      map[string]any{"qemu": map[string]int{"major": 11, "minor": 1, "micro": 50}, "package": "test-shim"},
		"capabilities": []string{},
	}}); err != nil {
		t.Fatalf("send QMP greeting: %v", err)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM)
	defer signal.Stop(signals)
	running := false
	for {
		select {
		case <-signals: // Deliberately ignore TERM in the kill-escalation case.
		default:
		}
		var request helperRequest
		if err := decoder.Decode(&request); err != nil {
			return
		}
		switch request.Execute {
		case "qmp_capabilities", "system_powerdown", "quit", "cont":
			if err := encoder.Encode(map[string]any{"return": map[string]any{}, "id": request.ID}); err != nil {
				return
			}
			mode := os.Getenv("MACEMU_QEMU_HELPER_MODE")
			if request.Execute == "cont" {
				running = true
				if mode == "guest-shutdown-before-stop" {
					_ = encoder.Encode(map[string]any{"event": "SHUTDOWN", "data": map[string]any{"guest": true, "reason": "guest-shutdown"}})
					return
				}
			}
			if request.Execute == "qmp_capabilities" && mode == "qmp-event-spam" {
				for i := 0; i < 32; i++ {
					if err := encoder.Encode(map[string]any{"event": "SPAM", "data": map[string]any{"index": i}}); err != nil {
						return
					}
				}
			}
			if request.Execute == "qmp_capabilities" && mode == "guest-crashloaded" {
				if err := encoder.Encode(map[string]any{"event": "GUEST_CRASHLOADED", "data": map[string]any{"action": "run"}}); err != nil {
					return
				}
			}
			if request.Execute == "system_powerdown" && (mode == "graceful" || mode == "graceful-delay" || mode == "guest-false" || mode == "host-shutdown" || mode == "guest-shutdown-exit-failure" || mode == "guest-crashloaded") {
				reason := "guest-shutdown"
				guest := mode != "guest-false"
				if mode == "host-shutdown" || mode == "guest-crashloaded" {
					guest = false
					reason = "host-qmp-quit"
				}
				_ = encoder.Encode(map[string]any{"event": "SHUTDOWN", "data": map[string]any{"guest": guest, "reason": reason}})
				if mode == "guest-shutdown-exit-failure" {
					_ = os.Remove(qmpPath)
					os.Exit(1)
				}
				if mode == "graceful-delay" {
					time.Sleep(300 * time.Millisecond)
				}
				return
			}
			if request.Execute == "quit" && mode != "ignore-quit" {
				return
			}
		case "screendump":
			var filename string
			if err := json.Unmarshal(request.Arguments["filename"], &filename); err != nil || filename == "" {
				return
			}
			var format string
			if err := json.Unmarshal(request.Arguments["format"], &format); err != nil || format == "" {
				return
			}
			if os.Getenv("MACEMU_QEMU_HELPER_MODE") == "screendump-no-png" && format == "png" {
				if err := os.WriteFile(filename, []byte("partial-png"), 0o600); err != nil {
					return
				}
				if err := encoder.Encode(map[string]any{"error": map[string]string{"class": "GenericError", "desc": "Enable PNG support with libpng for screendump"}, "id": request.ID}); err != nil {
					return
				}
				continue
			}
			if err := os.WriteFile(filename, []byte("test-"+format), 0o600); err != nil {
				return
			}
			if err := encoder.Encode(map[string]any{"return": map[string]any{}, "id": request.ID}); err != nil {
				return
			}
		case "query-status":
			status, isRunning := "prelaunch", false
			if os.Getenv("MACEMU_QEMU_HELPER_MODE") == "shutdown-state" {
				status = "shutdown"
			}
			if running {
				status, isRunning = "running", true
			}
			if err := encoder.Encode(map[string]any{"return": map[string]any{"status": status, "running": isRunning}, "id": request.ID}); err != nil {
				return
			}
		default:
			_ = encoder.Encode(map[string]any{"error": map[string]string{"class": "CommandNotFound", "desc": "unsupported"}, "id": request.ID})
		}
	}
}

func TestProcessResumeRejectsNonResumableState(t *testing.T) {
	process := newHelperProcess(t, "shutdown-state")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	status, err := process.Resume(ctx)
	if err == nil || status.Status != "shutdown" {
		t.Fatalf("Resume status=%+v error=%v, want shutdown state rejection", status, err)
	}
	if strings.Contains(readFile(process.conf.QMPLogPath), `"execute":"cont"`) {
		t.Fatal("Resume sent cont for a QEMU shutdown state")
	}
}

func TestProcessScreenDumpUsesOwnedQMPAndPrivatePath(t *testing.T) {
	process := newHelperProcess(t, "screendump")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	path, err := process.ScreenDump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(path) != filepath.Dir(process.conf.QMPPath) || filepath.Ext(path) != ".png" {
		t.Fatalf("screen dump path %q is outside the private run directory or not PNG", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() == 0 {
		t.Fatalf("screen dump mode=%s size=%d, want a nonempty mode-0600 regular file", info.Mode(), info.Size())
	}
	if trace := readFile(process.conf.QMPLogPath); !strings.Contains(trace, `"execute":"screendump"`) || !strings.Contains(trace, `"format":"png"`) {
		t.Fatalf("QMP screen dump request was not logged: %s", trace)
	}
}

func TestProcessScreenDumpFallsBackToPPMWithoutLibpng(t *testing.T) {
	process := newHelperProcess(t, "screendump-no-png")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	path, err := process.ScreenDump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(path) != filepath.Dir(process.conf.QMPPath) || filepath.Ext(path) != ".ppm" {
		t.Fatalf("screen dump path %q is outside the private run directory or not PPM", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() == 0 {
		t.Fatalf("screen dump mode=%s size=%d, want a nonempty mode-0600 regular file", info.Mode(), info.Size())
	}
	trace := readFile(process.conf.QMPLogPath)
	if !strings.Contains(trace, `"execute":"screendump"`) || !strings.Contains(trace, `"format":"png"`) || !strings.Contains(trace, `"format":"ppm"`) {
		t.Fatalf("QMP screen dump did not try PNG then PPM: %s", trace)
	}
	if matches, err := filepath.Glob(filepath.Join(filepath.Dir(path), "*.png")); err != nil || len(matches) != 0 {
		t.Fatalf("failed PNG screen capture files=%v err=%v; want no partial PNG", matches, err)
	}
}

func newHelperProcess(t *testing.T, mode string) *Process {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "qmp.sock")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	quitTimeout := 2 * time.Second
	outputLimit := int64(64 << 20)
	qmpLogLimit := int64(64 << 20)
	serialLimit := int64(64 << 20)
	serialPath := ""
	if mode == "ignore-quit" {
		quitTimeout = 80 * time.Millisecond
	}
	if mode == "output-spam" {
		outputLimit = 128
	}
	if mode == "qmp-event-spam" {
		qmpLogLimit = 1024
	}
	serialEnv := ""
	envReport := ""
	var qemuEnv []string
	if mode == "serial-spam" {
		serialLimit = 128
		serialPath = filepath.Join(dir, "serial.log")
		serialEnv = "MACEMU_SERIAL_SOCKET=" + serialSocketPath(socket)
	}
	if mode == "env-check" {
		envReport = filepath.Join(dir, "env-report.json")
		qemuEnv = []string{"LD_LIBRARY_PATH=/reviewed/runtime/lib"}
	}
	helperProgram := writeQEMUHelperProgram(t, dir, socket, mode, serialEnv, envReport)
	p, err := Start(ctx, Config{
		Program: helperProgram,
		Env:     qemuEnv,
		QMPPath: socket, Stdout: filepath.Join(dir, "stdout.log"), Stderr: filepath.Join(dir, "stderr.log"), QMPLogPath: filepath.Join(dir, "qmp.jsonl"),
		SerialPath: serialPath, SerialMaxBytes: serialLimit,
		ConnectTimeout: time.Second, CommandTimeout: 300 * time.Millisecond,
		GracefulStopTimeout: 2 * time.Second, QMPQuitTimeout: quitTimeout,
		TERMTimeout: 80 * time.Millisecond, KILLTimeout: time.Second,
		QEMUOutputMaxBytes: outputLimit, QMPLogMaxBytes: qmpLogLimit,
	})
	if err != nil {
		t.Fatalf("Start helper: %v\nstdout=%s\nstderr=%s", err, readFile(filepath.Join(dir, "stdout.log")), readFile(filepath.Join(dir, "stderr.log")))
	}
	t.Cleanup(func() {
		if !p.exited() {
			p.Stop(context.Background())
		}
	})
	return p
}

func writeQEMUHelperProgram(t *testing.T, dir, qmpPath, mode, serialSocket, envReport string) string {
	t.Helper()
	path := filepath.Join(dir, "qemu-shim")
	var script strings.Builder
	fmt.Fprintf(&script, "#!/bin/sh\nexport MACEMU_QEMU_HELPER=%s\n", shellQuote("1"))
	fmt.Fprintf(&script, "export MACEMU_QMP_PATH=%s\n", shellQuote(qmpPath))
	fmt.Fprintf(&script, "export MACEMU_QEMU_HELPER_MODE=%s\n", shellQuote(mode))
	if serialSocket != "" {
		fmt.Fprintf(&script, "export MACEMU_SERIAL_SOCKET=%s\n", shellQuote(strings.TrimPrefix(serialSocket, "MACEMU_SERIAL_SOCKET=")))
	}
	if envReport != "" {
		fmt.Fprintf(&script, "export MACEMU_QEMU_HELPER_ENV_REPORT=%s\n", shellQuote(envReport))
	}
	fmt.Fprintf(&script, "exec %s -test.run=^TestQEMUHelperProcess$\n", shellQuote(os.Args[0]))
	if err := os.WriteFile(path, []byte(script.String()), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func TestStartStatusAndOwnedProcessGroup(t *testing.T) {
	p := newHelperProcess(t, "graceful")
	if p.PID() <= 0 || p.ProcessGroupID() != p.PID() {
		t.Fatalf("PID=%d process group=%d, want a dedicated group", p.PID(), p.ProcessGroupID())
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	status, err := p.Status(ctx)
	if err != nil || status.Status != "prelaunch" || status.Running {
		t.Fatalf("Status=%+v error=%v, want prelaunch/stopped", status, err)
	}
	info, err := os.Stat(p.conf.Stdout)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("stdout log info=%v error=%v, want mode 600", info, err)
	}
	if trace := readFile(p.conf.QMPLogPath); !strings.Contains(trace, `"execute":"query-status"`) || !strings.Contains(trace, `"status":"prelaunch"`) {
		t.Fatalf("QMP log missing query/status records: %s", trace)
	}
}

func TestStopObservesGuestShutdownAndIsIdempotent(t *testing.T) {
	p := newHelperProcess(t, "graceful")
	result := p.Stop(context.Background())
	if result.Method != "guest-powerdown" || result.Forced || !result.GuestShutdown || result.ExitCode != 0 {
		t.Fatalf("Stop result=%+v, want observed guest shutdown and exit 0", result)
	}
	trace := readFile(p.conf.QMPLogPath)
	if !strings.Contains(trace, `"execute":"system_powerdown"`) || !strings.Contains(trace, `"name":"SHUTDOWN"`) {
		t.Fatalf("QMP log missing shutdown request/event: %s", trace)
	}
	if second := p.Stop(context.Background()); second != result {
		t.Fatalf("second Stop=%+v, want cached result %+v", second, result)
	}
}

func TestStopRecordsGuestShutdownThatPrecedesSupervisorStop(t *testing.T) {
	p := newHelperProcess(t, "guest-shutdown-before-stop")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	_, _ = p.Resume(ctx)
	cancel()
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		t.Fatal("QEMU helper did not exit after its guest shutdown event")
	}
	result := p.Stop(context.Background())
	if result.Method != "guest-shutdown" || result.Forced || !result.ProcessExited || !result.GuestShutdown || result.ExitCode != 0 {
		t.Fatalf("Stop result=%+v, want orderly guest shutdown before supervisor stop", result)
	}
}

func TestQMPLogCapturesGuestDiagnosticEvents(t *testing.T) {
	p := newHelperProcess(t, "guest-crashloaded")
	result := p.Stop(context.Background())
	if result.GuestShutdown {
		t.Fatalf("Stop result=%+v, want diagnostic event without guest shutdown evidence", result)
	}
	trace := readFile(p.conf.QMPLogPath)
	if !strings.Contains(trace, `"name":"GUEST_CRASHLOADED"`) || !strings.Contains(trace, `"name":"SHUTDOWN"`) {
		t.Fatalf("QMP log must preserve guest diagnostics and shutdown: %s", trace)
	}
}

func TestStopPreservesGuestShutdownButReportsNonzeroQEMUExit(t *testing.T) {
	p := newHelperProcess(t, "guest-shutdown-exit-failure")
	result := p.Stop(context.Background())
	if result.Method != "guest-powerdown" || result.Forced || !result.GuestShutdown || !result.ProcessExited || result.ExitCode != 1 {
		t.Fatalf("Stop result=%+v, want guest shutdown evidence with QEMU exit status 1", result)
	}
	if !strings.Contains(result.Reason, "QEMU process exited with status 1") {
		t.Fatalf("Stop reason=%q, want explicit nonzero QEMU exit diagnostic", result.Reason)
	}
}

func TestStopDoesNotCallUnconfirmedShutdownClean(t *testing.T) {
	p := newHelperProcess(t, "guest-false")
	result := p.Stop(context.Background())
	if result.Method != "powerdown-exit-unconfirmed" || result.Forced || result.GuestShutdown || !result.ProcessExited || !strings.Contains(result.Reason, "without an observed SHUTDOWN") {
		t.Fatalf("Stop result=%+v, want unconfirmed exit without clean-shutdown claim", result)
	}
}

func TestStopDoesNotTreatHostShutdownAsGuestShutdown(t *testing.T) {
	p := newHelperProcess(t, "host-shutdown")
	result := p.Stop(context.Background())
	if result.Method != "powerdown-exit-unconfirmed" || result.Forced || result.GuestShutdown || !result.ProcessExited {
		t.Fatalf("Stop result=%+v, want host shutdown event to remain unconfirmed", result)
	}
}

func TestStopReportsQMPQuitAsForced(t *testing.T) {
	p := newHelperProcess(t, "qmp-quit")
	result := p.Stop(context.Background())
	if result.Method != "qmp-quit" || !result.Forced || result.GuestShutdown || result.ExitCode != 0 {
		t.Fatalf("Stop result=%+v, want forced QMP quit without clean shutdown", result)
	}
}

func TestStopEscalatesToOwnedProcessGroupKill(t *testing.T) {
	p := newHelperProcess(t, "ignore-quit")
	result := p.Stop(context.Background())
	if result.Method != "process-kill" || !result.Forced || result.GuestShutdown || result.ExitCode != -1 || result.ExitSignal != int(syscall.SIGKILL) {
		t.Fatalf("Stop result=%+v, want forced KILL signal without guest shutdown", result)
	}
	if !strings.Contains(result.Reason, "signal 9") {
		t.Fatalf("Stop reason=%q, want the signal number in the termination detail", result.Reason)
	}
}

func TestQEMUOutputCaptureIsBoundedAndCountsDiscardedBytes(t *testing.T) {
	p := newHelperProcess(t, "output-spam")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := p.Stop(ctx)
	if !result.OutputTruncated || result.OutputDiscardedBytes == 0 || result.OutputStdoutBytes+result.OutputStderrBytes != 128 {
		t.Fatalf("output result=%+v, want 128 stored bytes and truncation accounting", result)
	}
	for _, path := range []string{p.conf.Stdout, p.conf.Stderr} {
		info, err := os.Stat(path)
		if err != nil || info.Size() > 128 {
			t.Fatalf("output log %s size=%v error=%v, want <=128", path, info, err)
		}
	}
}

func TestQEMUEnvironmentDoesNotInheritHostSecrets(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "must-not-enter-qemu")
	t.Setenv("GITHUB_TOKEN", "must-not-enter-qemu")
	t.Setenv("CODEX_CLOUD_TOKEN", "must-not-enter-qemu")
	t.Setenv("SSH_AUTH_SOCK", "/host/private/agent.sock")
	p := newHelperProcess(t, "env-check")
	result := p.Stop(context.Background())
	if !result.ProcessExited {
		t.Fatalf("helper did not exit: %+v", result)
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(p.conf.QMPPath), "env-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		APIKeyPresent   bool   `json:"api_key_present"`
		GitHubToken     bool   `json:"github_token_present"`
		CloudToken      bool   `json:"cloud_token_present"`
		SSHAgentPresent bool   `json:"ssh_agent_present"`
		PrivateHome     bool   `json:"private_home"`
		PrivateTmp      bool   `json:"private_tmp"`
		PrivateCWD      bool   `json:"private_cwd"`
		LibraryPath     string `json:"library_path"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.APIKeyPresent || report.GitHubToken || report.CloudToken || report.SSHAgentPresent ||
		!report.PrivateHome || !report.PrivateTmp || !report.PrivateCWD || report.LibraryPath != "/reviewed/runtime/lib" {
		t.Fatalf("child environment was not isolated as configured: %+v", report)
	}
}

func TestStartRejectsNonAllowlistedEnvironmentEntries(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, item := range []string{
		"OPENAI_API_KEY=secret", "GITHUB_TOKEN=secret", "CODEX_CLOUD_TOKEN=secret",
		"SSH_AUTH_SOCK=/private/agent.sock", "HOME=/host/home", "PATH=/tmp", "MACEMU_CUSTOM=value", "not-an-assignment",
	} {
		_, err := Start(context.Background(), Config{
			Program: os.Args[0], Env: []string{item}, QMPPath: filepath.Join(dir, "qmp.sock"),
			Stdout: filepath.Join(dir, "stdout.log"), Stderr: filepath.Join(dir, "stderr.log"), QMPLogPath: filepath.Join(dir, "qmp.jsonl"),
		})
		if err == nil || !strings.Contains(err.Error(), "environment") {
			t.Errorf("Start Env=%q error=%v, want allowlist rejection", item, err)
		}
	}
}

func TestStartRejectsRelativeExecutableAndExternalWorkingDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	base := Config{
		QMPPath: filepath.Join(dir, "qmp.sock"), Stdout: filepath.Join(dir, "stdout.log"),
		Stderr: filepath.Join(dir, "stderr.log"), QMPLogPath: filepath.Join(dir, "qmp.jsonl"),
	}
	base.Program = "qemu-system-aarch64"
	if _, err := Start(context.Background(), base); err == nil || !strings.Contains(err.Error(), "must be absolute") {
		t.Fatalf("relative program error=%v, want absolute path rejection", err)
	}
	base.Program = os.Args[0]
	base.Dir = t.TempDir()
	if _, err := Start(context.Background(), base); err == nil || !strings.Contains(err.Error(), "inside the private run directory") {
		t.Fatalf("external working directory error=%v, want private path rejection", err)
	}
}

func TestQEMUSerialCaptureIsBoundedAndCountsDiscardedBytes(t *testing.T) {
	p := newHelperProcess(t, "serial-spam")
	socket := serialSocketPath(p.conf.QMPPath)
	socketInfo, err := os.Stat(socket)
	if err != nil || socketInfo.Mode().Perm() != 0o600 {
		t.Fatalf("serial socket info=%v error=%v, want mode 600", socketInfo, err)
	}
	result := p.Stop(context.Background())
	if !result.SerialTruncated || result.SerialBytes != 128 || result.SerialDiscardedBytes != 2048-128 {
		t.Fatalf("serial result=%+v, want 128 stored bytes and 1920 discarded", result)
	}
	info, err := os.Stat(p.conf.SerialPath)
	if err != nil || info.Size() != 128 || info.Mode().Perm() != 0o600 {
		t.Fatalf("serial log info=%v error=%v, want 128 bytes and mode 600", info, err)
	}
	if _, err := os.Lstat(socket); !os.IsNotExist(err) {
		t.Fatalf("serial socket still exists after process cleanup: err=%v", err)
	}
}

func TestSerialQEMUArgsUseEscapedClientSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), `serial,run\\capture.sock`)
	args := serialQEMUArgs(path)
	want := []string{
		"-chardev", "socket,id=macemu_serial,path=" + escapeQEMUKeyval(path) + ",server=off",
		"-serial", "chardev:macemu_serial",
	}
	if strings.Join(args, "\x00") != strings.Join(want, "\x00") || !strings.Contains(args[1], `serial\,run\\\\capture.sock`) {
		t.Fatalf("serial QEMU args=%q, want escaped client socket %q", args, want)
	}
}

func TestQMPLogCaptureIsBoundedAndRecordsTruncation(t *testing.T) {
	p := newHelperProcess(t, "qmp-event-spam")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := p.Stop(ctx)
	if !result.QMPLogTruncated || result.QMPLogDiscardedBytes == 0 {
		t.Fatalf("QMP result=%+v, want truncation accounting", result)
	}
	info, err := os.Stat(p.conf.QMPLogPath)
	if err != nil || info.Size() > 1024 {
		t.Fatalf("QMP log size=%v error=%v, want <=1024", info, err)
	}
	trace := readFile(p.conf.QMPLogPath)
	if !strings.Contains(trace, `"kind":"truncated"`) || !strings.Contains(trace, `"discarded_record_bytes"`) {
		t.Fatalf("QMP log lacks truncation marker: %s", trace)
	}
}

func TestStopWithCancelledContextStillCleansUp(t *testing.T) {
	p := newHelperProcess(t, "qmp-quit")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := p.Stop(ctx)
	if result.Method != "qmp-quit" || !result.Forced || result.GuestShutdown || !strings.Contains(result.Reason, context.Canceled.Error()) {
		t.Fatalf("Stop result=%+v, want bounded forced cleanup with cancellation reason", result)
	}
}

func TestStartRejectsExistingQMPPath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "occupied")
	if err := os.WriteFile(socket, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Start(context.Background(), Config{Program: os.Args[0], QMPPath: socket, Stdout: filepath.Join(dir, "out"), Stderr: filepath.Join(dir, "err"), QMPLogPath: filepath.Join(dir, "qmp.jsonl")})
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("Start error=%v, want existing socket path rejection", err)
	}
}

func TestStartRequiresPrivateQMPDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := Start(context.Background(), Config{
		Program: os.Args[0], QMPPath: filepath.Join(dir, "qmp.sock"),
		Stdout: filepath.Join(dir, "out"), Stderr: filepath.Join(dir, "err"), QMPLogPath: filepath.Join(dir, "qmp.jsonl"),
	})
	if err == nil || !strings.Contains(err.Error(), "private directory") {
		t.Fatalf("Start error=%v, want private QMP directory validation", err)
	}
}

func TestStartTimeoutTerminatesOwnedHelper(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	helperProgram := writeQEMUHelperProgram(t, dir, filepath.Join(dir, "other.sock"), "graceful", "", "")
	_, err := Start(ctx, Config{
		Program: helperProgram,
		QMPPath: filepath.Join(dir, "never.sock"), Stdout: filepath.Join(dir, "stdout.log"), Stderr: filepath.Join(dir, "stderr.log"), QMPLogPath: filepath.Join(dir, "qmp.jsonl"),
		ConnectTimeout: 50 * time.Millisecond, TERMTimeout: 100 * time.Millisecond, KILLTimeout: time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "connect to QEMU QMP") {
		t.Fatalf("Start error=%v, want QMP startup failure", err)
	}
}

func TestStartLeavesUnverifiedDetachedChildVisible(t *testing.T) {
	dir := filepath.Join(shortTempDir(t), "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	qmpPath := filepath.Join(dir, "never.sock")
	childPIDPath := filepath.Join(dir, "child.pid")
	t.Cleanup(func() {
		pidBytes, err := os.ReadFile(childPIDPath)
		if err != nil {
			return
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
		if err == nil && pid > 0 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			_ = waitProcessGone(pid, 5*time.Second)
		}
	})
	_, err := Start(context.Background(), Config{
		Program: os.Args[0],
		Args: []string{
			"macemu-qemu-helper=1",
			"macemu-qmp=" + filepath.Join(dir, "helper.sock"),
			"macemu-child-pidfile=" + childPIDPath,
		},
		QMPPath: qmpPath, Stdout: filepath.Join(dir, "stdout.log"), Stderr: filepath.Join(dir, "stderr.log"), QMPLogPath: filepath.Join(dir, "qmp.jsonl"),
		ConnectTimeout: 1200 * time.Millisecond, QMPQuitTimeout: 150 * time.Millisecond,
		TERMTimeout: 100 * time.Millisecond, KILLTimeout: time.Second,
	})
	if !errors.Is(err, ErrQEMUStartupCleanupUnverified) {
		t.Fatalf("Start error=%v, want unverified startup cleanup", err)
	}
	pidBytes, readErr := os.ReadFile(childPIDPath)
	if readErr != nil {
		t.Fatalf("read detached child PID: %v (Start error: %v)", readErr, err)
	}
	pid, parseErr := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
	if parseErr != nil || pid <= 0 {
		t.Fatalf("detached child PID=%q parse error=%v", pidBytes, parseErr)
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("detached child %d is no longer live after startup cleanup: %v", pid, err)
	}
}

func readFile(path string) string {
	data, _ := os.ReadFile(path)
	return string(data)
}
