package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type helperRequest struct {
	Execute string `json:"execute"`
	ID      uint64 `json:"id"`
}

// This protocol shim validates only the controller; it is not a guest emulator.
func TestQEMUHelperProcess(t *testing.T) {
	if os.Getenv("MACEMU_QEMU_HELPER") != "1" {
		return
	}
	listener, err := net.Listen("unix", os.Getenv("MACEMU_QMP_PATH"))
	if err != nil {
		t.Fatalf("listen QMP socket: %v", err)
	}
	defer listener.Close()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatalf("accept QMP client: %v", err)
	}
	if os.Getenv("MACEMU_QEMU_HELPER_MODE") == "output-spam" {
		_, _ = fmt.Fprint(os.Stdout, strings.Repeat("o", 2048))
		_, _ = fmt.Fprint(os.Stderr, strings.Repeat("e", 2048))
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
		case "qmp_capabilities", "system_powerdown", "quit":
			if err := encoder.Encode(map[string]any{"return": map[string]any{}, "id": request.ID}); err != nil {
				return
			}
			mode := os.Getenv("MACEMU_QEMU_HELPER_MODE")
			if request.Execute == "qmp_capabilities" && mode == "qmp-event-spam" {
				for i := 0; i < 32; i++ {
					if err := encoder.Encode(map[string]any{"event": "SPAM", "data": map[string]any{"index": i}}); err != nil {
						return
					}
				}
			}
			if request.Execute == "system_powerdown" && (mode == "graceful" || mode == "guest-false" || mode == "host-shutdown") {
				reason := "guest-shutdown"
				if mode == "host-shutdown" {
					reason = "host-qmp-quit"
				}
				_ = encoder.Encode(map[string]any{"event": "SHUTDOWN", "data": map[string]any{"guest": mode != "guest-false", "reason": reason}})
				return
			}
			if request.Execute == "quit" && mode != "ignore-quit" {
				return
			}
		case "query-status":
			if err := encoder.Encode(map[string]any{"return": map[string]any{"status": "prelaunch", "running": false}, "id": request.ID}); err != nil {
				return
			}
		default:
			_ = encoder.Encode(map[string]any{"error": map[string]string{"class": "CommandNotFound", "desc": "unsupported"}, "id": request.ID})
		}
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
	if mode == "ignore-quit" {
		quitTimeout = 80 * time.Millisecond
	}
	if mode == "output-spam" {
		outputLimit = 128
	}
	if mode == "qmp-event-spam" {
		qmpLogLimit = 1024
	}
	p, err := Start(ctx, Config{
		Program: os.Args[0], Args: []string{"-test.run=^TestQEMUHelperProcess$"},
		Env:     []string{"MACEMU_QEMU_HELPER=1", "MACEMU_QMP_PATH=" + socket, "MACEMU_QEMU_HELPER_MODE=" + mode},
		QMPPath: socket, Stdout: filepath.Join(dir, "stdout.log"), Stderr: filepath.Join(dir, "stderr.log"), QMPLogPath: filepath.Join(dir, "qmp.jsonl"),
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
	if result.Method != "process-kill" || !result.Forced || result.GuestShutdown || result.ExitCode != -1 {
		t.Fatalf("Stop result=%+v, want forced KILL without guest shutdown", result)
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
	_, err := Start(ctx, Config{
		Program: os.Args[0], Args: []string{"-test.run=^TestQEMUHelperProcess$"},
		Env:     []string{"MACEMU_QEMU_HELPER=1", "MACEMU_QMP_PATH=" + filepath.Join(dir, "other.sock"), "MACEMU_QEMU_HELPER_MODE=graceful"},
		QMPPath: filepath.Join(dir, "never.sock"), Stdout: filepath.Join(dir, "stdout.log"), Stderr: filepath.Join(dir, "stderr.log"), QMPLogPath: filepath.Join(dir, "qmp.jsonl"),
		ConnectTimeout: 50 * time.Millisecond, TERMTimeout: 100 * time.Millisecond, KILLTimeout: time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "connect to QEMU QMP") {
		t.Fatalf("Start error=%v, want QMP startup failure", err)
	}
}

func readFile(path string) string {
	data, _ := os.ReadFile(path)
	return string(data)
}
