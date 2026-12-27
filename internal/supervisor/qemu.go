// Package supervisor owns a QEMU process group and its QMP connection. It
// reports observed guest shutdown separately from forced process termination.
package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/zxcv859500/macemu/internal/qmp"
)

// ErrQEMUStartupCleanupUnverified means QEMU failed before startup completed,
// and the supervisor could not prove that the run-owned process tree is gone.
// Callers must leave the run journal unfinished so recovery can block admission.
var ErrQEMUStartupCleanupUnverified = errors.New("supervisor: QEMU startup cleanup is unverified")

// Config describes one owned QEMU process. QMPPath must be unique to this run.
type Config struct {
	Program string
	Args    []string
	// ProcessContainment optionally wraps Linux QEMU in an unprivileged PID
	// namespace so the namespace init's exit tears down every remaining guest
	// helper, including descendants detached from QEMU's process group.
	ProcessContainment string `json:"process_containment,omitempty"`
	// Dir must be the private run directory or a subdirectory of it.
	Dir string
	// Env contains only reviewed, non-secret variables from the QEMU allowlist.
	Env     []string
	QMPPath string
	Stdout  string
	Stderr  string
	// QMPLogPath receives private JSONL request, reply, greeting, and event records.
	QMPLogPath string
	// SerialPath optionally adds a QEMU serial port backed by a private file.
	SerialPath string
	// SerialMaxBytes bounds the serial log. Bytes past the limit are drained and counted.
	SerialMaxBytes int64
	// QEMUOutputMaxBytes bounds stdout and stderr capture together.
	QEMUOutputMaxBytes int64
	// QMPLogMaxBytes bounds the structured QMP JSONL capture.
	QMPLogMaxBytes int64

	ConnectTimeout      time.Duration
	CommandTimeout      time.Duration
	GracefulStopTimeout time.Duration
	QMPQuitTimeout      time.Duration
	TERMTimeout         time.Duration
	KILLTimeout         time.Duration
}

// Status is QEMU's query-status response.
type Status struct {
	Status     string `json:"status"`
	Running    bool   `json:"running"`
	Singlestep bool   `json:"singlestep"`
}

// StopResult distinguishes an observed guest shutdown from QMP quit or OS
// process-group signals. QMP quit is always reported as forced termination.
type StopResult struct {
	PID                  int    `json:"pid"`
	ProcessGroup         int    `json:"process_group"`
	ExitCode             int    `json:"exit_code"`
	ExitSignal           int    `json:"exit_signal,omitempty"`
	ProcessExited        bool   `json:"process_exited"`
	GuestShutdown        bool   `json:"guest_shutdown"`
	Forced               bool   `json:"forced"`
	Method               string `json:"method"`
	Reason               string `json:"reason,omitempty"`
	ControlLogError      string `json:"control_log_error,omitempty"`
	OutputLogError       string `json:"output_log_error,omitempty"`
	OutputStdoutBytes    int64  `json:"output_stdout_bytes"`
	OutputStderrBytes    int64  `json:"output_stderr_bytes"`
	OutputDiscardedBytes int64  `json:"output_discarded_bytes"`
	OutputTruncated      bool   `json:"output_truncated"`
	SerialBytes          int64  `json:"serial_bytes"`
	SerialDiscardedBytes int64  `json:"serial_discarded_bytes"`
	SerialTruncated      bool   `json:"serial_truncated"`
	SerialLogError       string `json:"serial_log_error,omitempty"`
	QMPLogDiscardedBytes int64  `json:"qmp_log_discarded_bytes"`
	QMPLogTruncated      bool   `json:"qmp_log_truncated"`
}

// Process owns one QEMU child, its process group, and its QMP connection.
type Process struct {
	cmd             *exec.Cmd
	qmp             *qmp.Client
	conf            Config
	pgid            int
	qmpLog          *os.File
	output          *outputCapture
	serial          *serialCapture
	qmpLogLimit     int64
	qmpLogBytes     int64
	qmpLogDiscarded int64
	qmpLogTruncated bool

	done                   chan struct{}
	eventDone              chan struct{}
	descendantRecorderDone <-chan struct{}
	waitMu                 sync.Mutex
	waitErr                error
	logMu                  sync.Mutex
	logErr                 error
	commandMu              sync.Mutex
	releaseProcessThread   func()

	eventMu       sync.Mutex
	guestShutdown bool

	stopMu        sync.Mutex
	stopped       bool
	result        StopResult
	phaseObserver func(string, time.Time, time.Duration)
}

// Start launches QEMU with private stdout/stderr logs, creates a dedicated
// process group, and waits for QMP greeting and capabilities negotiation.
// Returning successfully proves a live QEMU control endpoint, not guest boot.
func Start(ctx context.Context, conf Config) (*Process, error) {
	return startWithPhaseObserver(ctx, conf, nil)
}

func startWithPhaseObserver(ctx context.Context, conf Config, observe func(string, time.Time, time.Duration)) (*Process, error) {
	if ctx == nil {
		return nil, errors.New("supervisor: nil context")
	}
	if conf.Program == "" || conf.QMPPath == "" || conf.Stdout == "" || conf.Stderr == "" || conf.QMPLogPath == "" {
		return nil, errors.New("supervisor: program, QMP path, stdout, stderr and QMP log paths are required")
	}
	if !filepath.IsAbs(conf.Program) {
		return nil, errors.New("supervisor: QEMU program path must be absolute")
	}
	if err := checkQEMUProcessContainment(ctx, conf.ProcessContainment); err != nil {
		return nil, fmt.Errorf("supervisor: QEMU process containment preflight: %w", err)
	}
	for _, path := range []string{conf.QMPPath, conf.Stdout, conf.Stderr, conf.QMPLogPath} {
		if !filepath.IsAbs(path) {
			return nil, fmt.Errorf("supervisor: output path must be absolute: %s", path)
		}
	}
	if conf.SerialPath != "" && !filepath.IsAbs(conf.SerialPath) {
		return nil, fmt.Errorf("supervisor: serial output path must be absolute: %s", conf.SerialPath)
	}
	conf = defaults(conf)
	if conf.QMPLogMaxBytes < 1024 {
		return nil, errors.New("supervisor: QMP log limit must be at least 1024 bytes")
	}
	privateRunDir, err := filepath.Abs(filepath.Dir(conf.QMPPath))
	if err != nil {
		return nil, fmt.Errorf("supervisor: resolve private run directory: %w", err)
	}
	workingDir := privateRunDir
	if conf.Dir != "" {
		if !filepath.IsAbs(conf.Dir) {
			return nil, errors.New("supervisor: QEMU working directory must be absolute")
		}
		workingDir, err = filepath.Abs(conf.Dir)
		if err != nil {
			return nil, fmt.Errorf("supervisor: resolve QEMU working directory: %w", err)
		}
		relative, relErr := filepath.Rel(privateRunDir, workingDir)
		if relErr != nil || relative == ".." || filepath.IsAbs(relative) || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return nil, errors.New("supervisor: QEMU working directory must be inside the private run directory")
		}
	}
	qemuEnv, err := qemuEnvironment(conf.Env, privateRunDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(privateRunDir, 0o700); err != nil {
		return nil, fmt.Errorf("make QMP socket directory: %w", err)
	}
	if err := requirePrivateDirectory(privateRunDir); err != nil {
		return nil, err
	}
	if workingDir != privateRunDir {
		if err := os.MkdirAll(workingDir, 0o700); err != nil {
			return nil, fmt.Errorf("make private QEMU working directory: %w", err)
		}
		if err := requirePrivateDirectory(workingDir); err != nil {
			return nil, err
		}
	}
	if err := validateDistinctPaths(conf); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(conf.QMPPath); err == nil {
		return nil, fmt.Errorf("QMP path already exists: %s", conf.QMPPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect QMP path: %w", err)
	}
	stdout, err := createLog(conf.Stdout)
	if err != nil {
		return nil, fmt.Errorf("create stdout log: %w", err)
	}
	stderr, err := createLog(conf.Stderr)
	if err != nil {
		_ = stdout.Close()
		return nil, fmt.Errorf("create stderr log: %w", err)
	}
	qmpLog, err := createLog(conf.QMPLogPath)
	if err != nil {
		_ = stdout.Close()
		_ = stderr.Close()
		return nil, fmt.Errorf("create QMP log: %w", err)
	}
	output := newOutputCapture(stdout, stderr, conf.QEMUOutputMaxBytes)
	var serial *serialCapture
	if conf.SerialPath != "" {
		serial, err = newSerialCapture(conf.SerialPath, serialSocketPath(conf.QMPPath), conf.SerialMaxBytes)
		if err != nil {
			_ = output.close()
			_ = qmpLog.Close()
			return nil, fmt.Errorf("create serial log: %w", err)
		}
		conf.Args = append(append([]string(nil), conf.Args...), serialQEMUArgs(serialSocketPath(conf.QMPPath))...)
	}

	cmd, err := qemuCommand(conf.Program, conf.Args, conf.ProcessContainment)
	if err != nil {
		_ = output.close()
		if serial != nil {
			_ = serial.close()
		}
		_ = qmpLog.Close()
		return nil, fmt.Errorf("prepare QEMU process containment: %w", err)
	}
	cmd.Dir = workingDir
	cmd.Env = qemuEnv
	cmd.Stdout, cmd.Stderr = output.writers()
	cmd.SysProcAttr = qemuProcessSysProcAttrForContainment(conf.ProcessContainment)
	releaseProcessThread, err := startQEMUProcess(cmd)
	if err != nil {
		_ = output.close()
		if serial != nil {
			_ = serial.close()
		}
		_ = qmpLog.Close()
		return nil, fmt.Errorf("start QEMU: %w", err)
	}
	identitySupported, err := persistQEMUProcessIdentity(privateRunDir, cmd, conf.QMPPath)
	if err != nil {
		killErr := cmd.Process.Kill()
		waitErr := cmd.Wait()
		releaseProcessThread()
		_ = output.close()
		if serial != nil {
			_ = serial.close()
		}
		_ = qmpLog.Close()
		cleanupErr := fmt.Errorf("%w: QEMU identity could not be recorded: %v", ErrQEMUStartupCleanupUnverified, err)
		return nil, errors.Join(fmt.Errorf("record QEMU process identity: %w", err), cleanupErr, killErr, waitErr)
	}

	var descendantRecorderDone chan struct{}
	if identitySupported {
		descendantRecorderDone = make(chan struct{})
	}
	p := &Process{
		cmd:                    cmd,
		releaseProcessThread:   releaseProcessThread,
		conf:                   conf,
		qmpLog:                 qmpLog,
		output:                 output,
		serial:                 serial,
		qmpLogLimit:            conf.QMPLogMaxBytes,
		pgid:                   cmd.Process.Pid,
		done:                   make(chan struct{}),
		eventDone:              make(chan struct{}),
		descendantRecorderDone: descendantRecorderDone,
		phaseObserver:          observe,
	}
	if identitySupported {
		startQEMUDescendantRecorder(privateRunDir, conf.QMPPath, p.done, descendantRecorderDone)
	}
	go p.wait()
	if observe != nil {
		started := time.Now()
		effectiveTimeout := conf.ConnectTimeout
		if parentDeadline, ok := ctx.Deadline(); ok {
			remaining := time.Until(parentDeadline)
			if remaining < effectiveTimeout {
				effectiveTimeout = remaining
			}
		}
		observe("qmp_connect", started, effectiveTimeout)
	}
	client, err := dialUntilReady(ctx, conf.QMPPath, conf.ConnectTimeout, p.done)
	if err != nil {
		cleanupErr := p.cleanupFailedStartup()
		_ = qmpLog.Close()
		return nil, errors.Join(fmt.Errorf("connect to QEMU QMP: %w", err), cleanupErr)
	}
	p.qmp = client
	p.writeQMPLog("session", map[string]any{"state": "connected", "greeting": client.Greeting()})
	if logErr := p.controlLogError(); logErr != nil {
		_ = client.Close()
		cleanupErr := p.cleanupFailedStartup()
		p.closeQMPLog()
		return nil, errors.Join(fmt.Errorf("establish QMP capture: %w", logErr), cleanupErr)
	}
	go p.readEvents()
	if p.exited() {
		_ = client.Close()
		<-p.eventDone
		cleanupErr := p.cleanupFailedStartup()
		p.closeQMPLog()
		return nil, errors.Join(fmt.Errorf("QEMU exited during QMP startup: %w", p.waitError()), cleanupErr)
	}
	return p, nil
}

func (p *Process) cleanupFailedStartup() error {
	p.terminateOwned()
	if !p.exited() {
		<-p.done
	}
	if p.descendantRecorderDone != nil {
		<-p.descendantRecorderDone
	}
	if err := waitForQEMUProcessGroupAndDescendantsExit(
		filepath.Dir(p.conf.QMPPath), p.conf.QMPPath, p.ProcessGroupID(), p.conf.QMPQuitTimeout,
	); err != nil {
		return fmt.Errorf("%w: %v", ErrQEMUStartupCleanupUnverified, err)
	}
	return nil
}

func requirePrivateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect QMP socket directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("directory must be a non-symlink private directory (mode 0700 or stricter), got %s: %s", info.Mode(), path)
	}
	return nil
}

func validateDistinctPaths(c Config) error {
	paths := []string{c.QMPPath, c.Stdout, c.Stderr, c.QMPLogPath}
	if c.SerialPath != "" {
		paths = append(paths, c.SerialPath)
		paths = append(paths, serialSocketPath(c.QMPPath))
	}
	seen := make(map[string]string, len(paths))
	for _, path := range paths {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return fmt.Errorf("resolve output path %q: %w", path, err)
		}
		absolute = filepath.Clean(absolute)
		if previous, ok := seen[absolute]; ok {
			return fmt.Errorf("output paths %q and %q must be distinct", previous, path)
		}
		seen[absolute] = path
	}
	return nil
}

func defaults(c Config) Config {
	if c.ConnectTimeout <= 0 {
		c.ConnectTimeout = 10 * time.Second
	}
	if c.CommandTimeout <= 0 {
		c.CommandTimeout = 3 * time.Second
	}
	if c.GracefulStopTimeout <= 0 {
		c.GracefulStopTimeout = 30 * time.Second
	}
	if c.QMPQuitTimeout <= 0 {
		c.QMPQuitTimeout = 5 * time.Second
	}
	if c.TERMTimeout <= 0 {
		c.TERMTimeout = 10 * time.Second
	}
	if c.KILLTimeout <= 0 {
		c.KILLTimeout = 3 * time.Second
	}
	if c.QEMUOutputMaxBytes <= 0 {
		c.QEMUOutputMaxBytes = 64 << 20
	}
	if c.QMPLogMaxBytes <= 0 {
		c.QMPLogMaxBytes = 64 << 20
	}
	if c.SerialMaxBytes <= 0 {
		c.SerialMaxBytes = 64 << 20
	}
	return c
}

func createLog(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
}

func dialUntilReady(ctx context.Context, socket string, timeout time.Duration, exited <-chan struct{}) (*qmp.Client, error) {
	deadline, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	timer := time.NewTicker(25 * time.Millisecond)
	defer timer.Stop()
	var last error
	for {
		client, err := qmp.Dial(deadline, socket)
		if err == nil {
			return client, nil
		}
		last = err
		select {
		case <-exited:
			return nil, fmt.Errorf("process exited before QMP became ready: %w", last)
		case <-deadline.Done():
			return nil, fmt.Errorf("QMP did not become ready before deadline: %w", last)
		case <-timer.C:
		}
	}
}

func (p *Process) wait() {
	err := p.cmd.Wait()
	if p.releaseProcessThread != nil {
		p.releaseProcessThread()
	}
	_ = p.output.close()
	if p.serial != nil {
		_ = p.serial.close()
	}
	p.waitMu.Lock()
	p.waitErr = err
	p.waitMu.Unlock()
	close(p.done)
}

func (p *Process) waitError() error {
	p.waitMu.Lock()
	defer p.waitMu.Unlock()
	return p.waitErr
}

// PID is the owned QEMU process ID.
func (p *Process) PID() int { return p.cmd.Process.Pid }

func closeQEMUDescendantRecorder(done []chan<- struct{}) {
	if len(done) > 0 && done[0] != nil {
		close(done[0])
	}
}

// ProcessGroupID is the dedicated process-group ID created for this QEMU run.
func (p *Process) ProcessGroupID() int { return p.pgid }

// WriteSerial injects bounded terminal input into this run's connected QEMU
// serial chardev. The input is never included in supervisor or QMP logs.
func (p *Process) WriteSerial(ctx context.Context, input []byte) (int, error) {
	if ctx == nil {
		return 0, errors.New("supervisor: nil context")
	}
	p.stopMu.Lock()
	defer p.stopMu.Unlock()
	if p.stopped || p.exited() {
		return 0, errors.New("supervisor: cannot write serial input to a stopped or exited QEMU process")
	}
	if p.serial == nil {
		return 0, errors.New("supervisor: serial input is unavailable for this run")
	}
	return p.serial.write(ctx, input)
}

// InterruptSerial sends exactly one ETX byte to stop the foreground serial
// command without broadening the accepted input for WriteSerial.
func (p *Process) InterruptSerial(ctx context.Context) (int, error) {
	if ctx == nil {
		return 0, errors.New("supervisor: nil context")
	}
	p.stopMu.Lock()
	defer p.stopMu.Unlock()
	if p.stopped || p.exited() {
		return 0, errors.New("supervisor: cannot interrupt serial input on a stopped or exited QEMU process")
	}
	if p.serial == nil {
		return 0, errors.New("supervisor: serial input is unavailable for this run")
	}
	return p.serial.interrupt(ctx)
}

// Status queries QEMU; process creation alone is not a readiness claim.
func (p *Process) Status(ctx context.Context) (Status, error) {
	if ctx == nil {
		return Status{}, errors.New("supervisor: nil context")
	}
	data, err := p.execute(ctx, "query-status", nil)
	if err != nil {
		return Status{}, err
	}
	return decodeQEMUStatus(data)
}

// ScreenDump asks QEMU to capture its primary display in the private run
// directory. It prefers PNG and falls back to QEMU's built-in PPM writer when
// the binary was built without libpng. The supervisor owns the sole QMP
// connection, so display clients must request captures through run control.
func (p *Process) ScreenDump(ctx context.Context) (string, error) {
	if ctx == nil {
		return "", errors.New("supervisor: nil context")
	}
	p.stopMu.Lock()
	defer p.stopMu.Unlock()
	if p.stopped || p.exited() {
		return "", errors.New("supervisor: cannot capture a stopped or exited QEMU process")
	}
	base := "screen-" + time.Now().UTC().Format("20060102T150405.000000000Z")
	p.commandMu.Lock()
	defer p.commandMu.Unlock()
	if p.stopped || p.exited() {
		return "", errors.New("supervisor: QEMU stopped before screen capture")
	}
	for _, format := range []string{"png", "ppm"} {
		path := filepath.Join(filepath.Dir(p.conf.QMPPath), base+"."+format)
		if _, err := os.Lstat(path); err == nil {
			return "", fmt.Errorf("supervisor: screen capture path already exists: %s", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("supervisor: inspect screen capture path: %w", err)
		}
		_, err := p.executeLocked(ctx, "screendump", map[string]string{"filename": path, "format": format})
		if err != nil {
			if format == "png" && strings.Contains(err.Error(), "Enable PNG support with libpng for screendump") {
				if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
					return "", fmt.Errorf("supervisor: remove incomplete PNG screen capture: %w", removeErr)
				}
				continue
			}
			return "", fmt.Errorf("supervisor: QMP screendump: %w", err)
		}
		info, err := os.Lstat(path)
		if err != nil {
			return "", fmt.Errorf("supervisor: inspect QMP screen capture: %w", err)
		}
		if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 64<<20 {
			return "", fmt.Errorf("supervisor: QMP screen capture is not a bounded regular file: mode=%s size=%d", info.Mode(), info.Size())
		}
		if err := os.Chmod(path, 0o600); err != nil {
			return "", fmt.Errorf("supervisor: make QMP screen capture private: %w", err)
		}
		return path, nil
	}
	return "", errors.New("supervisor: QEMU screen capture format fallback exhausted")
}

// Resume continues a paused guest. It is idempotent while QEMU is running and
// serialized against stop so a resume cannot race process shutdown.
func (p *Process) Resume(ctx context.Context) (Status, error) {
	if ctx == nil {
		return Status{}, errors.New("supervisor: nil context")
	}
	p.stopMu.Lock()
	defer p.stopMu.Unlock()
	if p.stopped || p.exited() {
		return Status{}, errors.New("supervisor: cannot resume a stopped or exited QEMU process")
	}
	p.commandMu.Lock()
	defer p.commandMu.Unlock()
	status, err := p.statusLocked(ctx)
	if err != nil {
		return Status{}, err
	}
	if status.Running {
		return status, nil
	}
	if status.Status != "prelaunch" && status.Status != "paused" {
		return status, fmt.Errorf("supervisor: cannot resume QEMU from status %q", status.Status)
	}
	if _, err := p.executeLocked(ctx, "cont", nil); err != nil {
		return Status{}, err
	}
	status, err = p.statusLocked(ctx)
	if err != nil {
		return Status{}, err
	}
	if !status.Running {
		return status, errors.New("supervisor: QEMU accepted cont but remains paused")
	}
	return status, nil
}

func (p *Process) statusLocked(ctx context.Context) (Status, error) {
	data, err := p.executeLocked(ctx, "query-status", nil)
	if err != nil {
		return Status{}, err
	}
	return decodeQEMUStatus(data)
}

func decodeQEMUStatus(data json.RawMessage) (Status, error) {
	var status Status
	if err := json.Unmarshal(data, &status); err != nil {
		return Status{}, fmt.Errorf("decode QMP status: %w", err)
	}
	return status, nil
}

func (p *Process) readEvents() {
	defer close(p.eventDone)
	for {
		select {
		case event := <-p.qmp.Events():
			p.recordEvent(event)
		case <-p.qmp.Done():
			p.drainEvents()
			return
		case <-p.done:
			// QEMU closes its QMP connection on process exit. Wait for the
			// transport reader to publish all preceding events before deciding
			// whether SHUTDOWN(guest=true) was observed.
			<-p.qmp.Done()
			p.drainEvents()
			return
		}
	}
}

func (p *Process) drainEvents() {
	for {
		select {
		case event := <-p.qmp.Events():
			p.recordEvent(event)
		default:
			return
		}
	}
}

func (p *Process) recordEvent(event qmp.Event) {
	if event.Name == "SHUTDOWN" {
		var data struct {
			Guest  bool   `json:"guest"`
			Reason string `json:"reason"`
		}
		if json.Unmarshal(event.Data, &data) == nil && data.Guest && data.Reason == "guest-shutdown" {
			p.eventMu.Lock()
			p.guestShutdown = true
			p.eventMu.Unlock()
		}
	}
	// Preserve all QMP lifecycle and guest diagnostic events. SHUTDOWN is the
	// only event that currently affects lifecycle evidence, but dropping other
	// events hid VMapple's GUEST_CRASHLOADED signal during Cloud boot analysis.
	p.writeQMPLog("event", map[string]any{"name": event.Name, "data": event.Data, "timestamp": event.Timestamp})
}

// Stop is idempotent. It requests guest powerdown, then escalates through QMP
// quit, TERM, and KILL for this run's process group within bounded intervals.
// A QMP quit or signal never counts as a clean guest shutdown.
func (p *Process) Stop(ctx context.Context) StopResult {
	p.stopMu.Lock()
	defer p.stopMu.Unlock()
	if p.stopped {
		return p.result
	}
	recordPhase := func(name string, timeout time.Duration) {
		if p.phaseObserver != nil {
			p.phaseObserver(name, time.Now(), timeout)
		}
	}
	recordPhase("qemu_shutdown", qemuStopBound(p.conf))
	if ctx == nil {
		ctx = context.Background()
	}
	if p.conf.QMPPath != "" {
		recordLinuxDescendantSnapshot(filepath.Dir(p.conf.QMPPath), p.conf.QMPPath)
	}
	result := StopResult{PID: p.PID(), ProcessGroup: p.pgid, ExitCode: -1}
	if !p.exited() {
		recordPhase("guest_powerdown_request", p.conf.CommandTimeout)
		commandCtx, cancel := context.WithTimeout(ctx, p.conf.CommandTimeout)
		_, powerErr := p.execute(commandCtx, "system_powerdown", nil)
		cancel()
		if powerErr != nil {
			result.Reason = "guest powerdown request failed: " + powerErr.Error()
		}
		recordPhase("graceful_shutdown", p.conf.GracefulStopTimeout)
		gracefulExit := powerErr == nil && p.waitFor(ctx, p.conf.GracefulStopTimeout)
		if gracefulExit {
			result.Method = "powerdown-exit-unconfirmed"
		} else if p.exited() {
			result.Method = "exited-during-stop"
		} else {
			result.Forced = true
			if ctx.Err() != nil && result.Reason == "" {
				result.Reason = "stop context ended before graceful shutdown: " + ctx.Err().Error()
			}
			recordPhase("qmp_quit_request", p.conf.CommandTimeout)
			quitCtx, quitCancel := context.WithTimeout(context.Background(), p.conf.CommandTimeout)
			_, quitErr := p.execute(quitCtx, "quit", nil)
			quitCancel()
			if quitErr != nil && result.Reason == "" {
				result.Reason = "QMP quit request failed: " + quitErr.Error()
			}
			recordPhase("qmp_quit_wait", p.conf.QMPQuitTimeout)
			if p.waitFor(context.Background(), p.conf.QMPQuitTimeout) {
				if quitErr == nil {
					result.Method = "qmp-quit"
				} else {
					result.Method = "qmp-quit-unconfirmed"
				}
			} else {
				result.Method = "process-term"
				if err := p.signalOwnedGroup(syscall.SIGTERM); err != nil {
					result.Reason = joinReason(result.Reason, "TERM process-group signal failed: "+err.Error())
				}
				recordPhase("process_term_wait", p.conf.TERMTimeout)
				if !p.waitFor(context.Background(), p.conf.TERMTimeout) {
					result.Method = "process-kill"
					if err := p.signalOwnedGroup(syscall.SIGKILL); err != nil {
						result.Reason = joinReason(result.Reason, "KILL process-group signal failed: "+err.Error())
					}
					recordPhase("process_kill_wait", p.conf.KILLTimeout)
					if !p.waitFor(context.Background(), p.conf.KILLTimeout) {
						result.Reason = joinReason(result.Reason, "owned QEMU process remained alive after KILL deadline")
					}
				}
			}
		}
	} else {
		result.Method = "already-exited"
	}

	// Process exit closes QMP. Give the reader time to drain final events so
	// the result does not lose a guest shutdown that raced with process exit.
	if p.exited() {
		recordPhase("qmp_event_drain", p.conf.CommandTimeout)
		select {
		case <-p.eventDone:
		case <-time.After(p.conf.CommandTimeout):
			_ = p.qmp.Close()
			<-p.eventDone
		}
		_ = p.qmp.Close()
		p.finalizeQMPLog()
		p.closeQMPLog()
	}
	if state := p.cmd.ProcessState; state != nil {
		result.ExitCode = state.ExitCode()
		if status, ok := state.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			result.ExitSignal = int(status.Signal())
		}
	}
	p.eventMu.Lock()
	result.GuestShutdown = p.guestShutdown
	p.eventMu.Unlock()
	result.ProcessExited = p.exited()
	if result.Method == "already-exited" && result.ProcessExited && result.ExitCode == 0 && result.GuestShutdown {
		result.Method = "guest-shutdown"
	}
	if result.ProcessExited && result.ExitCode != 0 {
		result.Reason = joinReason(result.Reason, fmt.Sprintf("QEMU process exited with status %d", result.ExitCode))
	}
	if result.ProcessExited && result.ExitSignal != 0 {
		signal := syscall.Signal(result.ExitSignal)
		result.Reason = joinReason(result.Reason, fmt.Sprintf("QEMU process exited after signal %d (%s)", result.ExitSignal, signal))
	}
	if result.ProcessExited && p.descendantRecorderDone != nil {
		<-p.descendantRecorderDone
	}
	outputStats := p.output.stats()
	result.OutputStdoutBytes = outputStats.StdoutBytes
	result.OutputStderrBytes = outputStats.StderrBytes
	result.OutputDiscardedBytes = outputStats.DiscardedBytes
	result.OutputTruncated = outputStats.Truncated
	if outputStats.Error != nil {
		result.OutputLogError = outputStats.Error.Error()
		result.Reason = joinReason(result.Reason, "QEMU output capture failed: "+outputStats.Error.Error())
	}
	if p.serial != nil {
		serialStats := p.serial.stats()
		result.SerialBytes = serialStats.Bytes
		result.SerialDiscardedBytes = serialStats.DiscardedBytes
		result.SerialTruncated = serialStats.Truncated
		if serialStats.Error != nil {
			result.SerialLogError = serialStats.Error.Error()
			result.Reason = joinReason(result.Reason, "QEMU serial capture failed: "+serialStats.Error.Error())
		}
	}
	if result.Method == "powerdown-exit-unconfirmed" {
		if result.GuestShutdown {
			result.Method = "guest-powerdown"
		} else {
			result.Reason = joinReason(result.Reason, "QEMU exited without an observed SHUTDOWN guest=true event")
		}
	}
	p.logMu.Lock()
	result.QMPLogTruncated = p.qmpLogTruncated
	result.QMPLogDiscardedBytes = p.qmpLogDiscarded
	if p.logErr != nil {
		result.ControlLogError = p.logErr.Error()
		result.Reason = joinReason(result.Reason, "QMP control log failed: "+p.logErr.Error())
	}
	p.logMu.Unlock()
	p.result, p.stopped = result, result.ProcessExited
	return result
}

func (p *Process) execute(ctx context.Context, command string, arguments any) (json.RawMessage, error) {
	p.commandMu.Lock()
	defer p.commandMu.Unlock()
	return p.executeLocked(ctx, command, arguments)
}

func (p *Process) executeLocked(ctx context.Context, command string, arguments any) (json.RawMessage, error) {
	p.writeQMPLog("request", map[string]any{"execute": command, "arguments": arguments})
	response, err := p.qmp.Execute(ctx, command, arguments)
	entry := map[string]any{"execute": command, "return": response}
	if err != nil {
		entry["error"] = err.Error()
	}
	p.writeQMPLog("response", entry)
	return response, err
}

func (p *Process) writeQMPLog(kind string, payload any) {
	entry := map[string]any{"observed_at": time.Now().UTC().Format(time.RFC3339Nano), "kind": kind, "record": payload}
	encoded, err := json.Marshal(entry)
	if err == nil {
		encoded = append(encoded, '\n')
		p.logMu.Lock()
		defer p.logMu.Unlock()
		if p.logErr == nil {
			if p.qmpLog == nil {
				p.logErr = errors.New("QMP log is closed")
				return
			}
			if p.qmpLogTruncated {
				p.qmpLogDiscarded += int64(len(encoded))
				return
			}
			const truncationReserve = 512
			if p.qmpLogBytes+int64(len(encoded))+truncationReserve > p.qmpLogLimit {
				p.qmpLogTruncated = true
				p.qmpLogDiscarded += int64(len(encoded))
				return
			}
			var written int
			written, err = p.qmpLog.Write(encoded)
			if err == nil {
				if written != len(encoded) {
					err = errors.New("short QMP log write")
				} else {
					err = p.qmpLog.Sync()
				}
			}
			p.logErr = err
			if err == nil {
				p.qmpLogBytes += int64(written)
			}
		}
		return
	}
	p.logMu.Lock()
	if p.logErr == nil {
		p.logErr = err
	}
	p.logMu.Unlock()
}

func (p *Process) finalizeQMPLog() {
	p.commandMu.Lock()
	defer p.commandMu.Unlock()
	p.logMu.Lock()
	defer p.logMu.Unlock()
	if !p.qmpLogTruncated || p.logErr != nil || p.qmpLog == nil {
		return
	}
	entry := map[string]any{
		"observed_at": time.Now().UTC().Format(time.RFC3339Nano),
		"kind":        "truncated",
		"record":      map[string]any{"discarded_record_bytes": p.qmpLogDiscarded},
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		p.logErr = err
		return
	}
	encoded = append(encoded, '\n')
	if p.qmpLogBytes+int64(len(encoded)) > p.qmpLogLimit {
		p.logErr = errors.New("QMP truncation marker exceeds configured log limit")
		return
	}
	n, err := p.qmpLog.Write(encoded)
	if err == nil && n != len(encoded) {
		err = errors.New("short QMP truncation-marker write")
	}
	if err == nil {
		err = p.qmpLog.Sync()
	}
	if err != nil {
		p.logErr = err
		return
	}
	p.qmpLogBytes += int64(n)
}

func (p *Process) closeQMPLog() {
	p.commandMu.Lock()
	defer p.commandMu.Unlock()
	p.logMu.Lock()
	defer p.logMu.Unlock()
	if p.qmpLog == nil {
		return
	}
	if err := p.qmpLog.Sync(); err != nil && p.logErr == nil {
		p.logErr = err
	}
	if err := p.qmpLog.Close(); err != nil && p.logErr == nil {
		p.logErr = err
	}
	p.qmpLog = nil
}

func (p *Process) controlLogError() error {
	p.logMu.Lock()
	defer p.logMu.Unlock()
	return p.logErr
}

func joinReason(existing, next string) string {
	if existing == "" {
		return next
	}
	return existing + "; " + next
}

func (p *Process) signalOwnedGroup(signal syscall.Signal) error {
	if p.exited() {
		return errors.New("owned QEMU process has already exited")
	}
	pgid, err := syscall.Getpgid(p.PID())
	if err != nil {
		return fmt.Errorf("verify owned process group: %w", err)
	}
	if pgid != p.pgid || pgid != p.PID() {
		return fmt.Errorf("refusing to signal unexpected process group %d (expected %d)", pgid, p.pgid)
	}
	if err := syscall.Kill(-p.pgid, signal); err != nil {
		return err
	}
	return nil
}

func (p *Process) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (p *Process) waitFor(ctx context.Context, timeout time.Duration) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-p.done:
		return true
	case <-ctx.Done():
		return p.exited()
	case <-timer.C:
		return p.exited()
	}
}

func (p *Process) terminateOwned() {
	if p.exited() {
		return
	}
	if p.conf.QMPPath != "" {
		recordLinuxDescendantSnapshot(filepath.Dir(p.conf.QMPPath), p.conf.QMPPath)
	}
	if err := p.signalOwnedGroup(syscall.SIGTERM); err != nil {
		_ = p.cmd.Process.Kill()
	}
	if !p.waitFor(context.Background(), p.conf.TERMTimeout) {
		if err := p.signalOwnedGroup(syscall.SIGKILL); err != nil {
			_ = p.cmd.Process.Kill()
		}
		_ = p.waitFor(context.Background(), p.conf.KILLTimeout)
	}
	if p.exited() && p.descendantRecorderDone != nil {
		<-p.descendantRecorderDone
	}
}
