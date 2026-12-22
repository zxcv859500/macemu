package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

const (
	defaultLaunchTimeout = 20 * time.Second
	launchProbeTimeout   = 350 * time.Millisecond
	launchPollInterval   = 100 * time.Millisecond
)

// LaunchConfig describes the executable and private files for one detached
// supervisor. LogPath must be a new file in the private run directory.
type LaunchConfig struct {
	Program        string
	ConfigPath     string
	LogPath        string
	StartupTimeout time.Duration
	CleanupTimeout time.Duration
	BuildCacheRoot string
}

// LaunchResult reports the supervisor PID after its private control socket
// answers a QMP status request. It does not report guest boot readiness.
type LaunchResult struct {
	PID int
}

type launchWait struct {
	err error
}

// Launch starts a new session with private stdio, then waits for a run-scoped
// control status response. After it returns successfully, caller cancellation
// does not stop the supervisor.
func Launch(ctx context.Context, config LaunchConfig) (LaunchResult, error) {
	if ctx == nil {
		return LaunchResult{}, errors.New("supervisor launcher: nil context")
	}
	if !filepath.IsAbs(config.Program) {
		return LaunchResult{}, errors.New("supervisor launcher: executable path must be absolute")
	}
	if !filepath.IsAbs(config.ConfigPath) || !filepath.IsAbs(config.LogPath) {
		return LaunchResult{}, errors.New("supervisor launcher: config and log paths must be absolute")
	}
	if config.StartupTimeout <= 0 {
		config.StartupTimeout = defaultLaunchTimeout
	}
	daemonConfig, err := ReadDaemonConfig(config.ConfigPath)
	if err != nil {
		return LaunchResult{}, err
	}
	runDir := filepath.Clean(filepath.Dir(daemonConfig.QEMU.QMPPath))
	if filepath.Clean(filepath.Dir(config.ConfigPath)) != runDir || filepath.Clean(filepath.Dir(config.LogPath)) != runDir {
		return LaunchResult{}, errors.New("supervisor launcher: config and launcher log must be in the private run directory")
	}
	if err := requirePrivateDirectory(runDir); err != nil {
		return LaunchResult{}, err
	}
	if config.CleanupTimeout <= 0 {
		config.CleanupTimeout = qemuStopBound(daemonConfig.QEMU) + 5*time.Second
	}
	for _, candidate := range []string{config.ConfigPath, daemonConfig.ControlSocketPath, daemonConfig.QEMU.QMPPath,
		daemonConfig.QEMU.Stdout, daemonConfig.QEMU.Stderr, daemonConfig.QEMU.QMPLogPath, daemonConfig.QEMU.SerialPath,
	} {
		if candidate == "" {
			continue
		}
		if filepath.Clean(candidate) == filepath.Clean(config.LogPath) {
			return LaunchResult{}, fmt.Errorf("supervisor launcher: log path conflicts with run input or output: %s", candidate)
		}
	}
	if info, err := os.Lstat(config.LogPath); err == nil {
		return LaunchResult{}, fmt.Errorf("supervisor launcher: log path already exists: %s", info.Name())
	} else if !errors.Is(err, os.ErrNotExist) {
		return LaunchResult{}, fmt.Errorf("supervisor launcher: inspect log path: %w", err)
	}
	logFile, err := os.OpenFile(config.LogPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return LaunchResult{}, fmt.Errorf("supervisor launcher: create private log: %w", err)
	}
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		_ = logFile.Close()
		return LaunchResult{}, fmt.Errorf("supervisor launcher: open null stdin: %w", err)
	}
	strictRangeBackedSource := daemonConfig.VMappleDisks != nil && daemonConfig.VMappleDisks.RangeBackedBaseStrict
	daemonEnv, err := daemonEnvironment(runDir, daemonConfig.Network.Mode, strictRangeBackedSource, config.BuildCacheRoot)
	if err != nil {
		_ = devNull.Close()
		_ = logFile.Close()
		return LaunchResult{}, err
	}
	cmd := exec.Command(config.Program, "--config", config.ConfigPath)
	cmd.Dir = runDir
	cmd.Env = daemonEnv
	cmd.Stdin = devNull
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		_ = devNull.Close()
		_ = logFile.Close()
		return LaunchResult{}, fmt.Errorf("supervisor launcher: start daemon: %w", err)
	}
	_ = devNull.Close()
	_ = logFile.Close()
	waited := make(chan launchWait, 1)
	go func() { waited <- launchWait{err: cmd.Wait()} }()

	startupCtx, cancel := context.WithTimeout(ctx, config.StartupTimeout)
	defer cancel()
	ticker := time.NewTicker(launchPollInterval)
	defer ticker.Stop()
	for {
		probeCtx, probeCancel := context.WithTimeout(startupCtx, launchProbeTimeout)
		response, probeErr := Control(probeCtx, daemonConfig.ControlSocketPath, ControlRequest{
			Version: controlProtocolVersion, RunID: daemonConfig.RunID, Operation: "status",
		})
		probeCancel()
		if probeErr == nil && response.OperationStatus == "succeeded" && response.ProcessRunning && response.QEMUStatus != nil {
			return LaunchResult{PID: cmd.Process.Pid}, nil
		}
		if probeErr == nil && response.RunID == daemonConfig.RunID && !response.ProcessRunning && response.StopResult != nil {
			cleanupErr := stopLaunchedDaemon(cmd, waited, config.CleanupTimeout)
			return LaunchResult{}, errors.Join(errors.New("supervisor launcher: QEMU stopped before startup readiness"), cleanupErr)
		}
		select {
		case result := <-waited:
			return LaunchResult{}, daemonExitError(result.err, config.LogPath)
		default:
		}
		select {
		case <-startupCtx.Done():
			cleanupErr := stopLaunchedDaemon(cmd, waited, config.CleanupTimeout)
			return LaunchResult{}, errors.Join(fmt.Errorf("supervisor launcher: startup did not become ready: %w", startupCtx.Err()), cleanupErr)
		case result := <-waited:
			return LaunchResult{}, daemonExitError(result.err, config.LogPath)
		case <-ticker.C:
		}
	}
}

// stopLaunchedDaemon sends a signal only to the exact daemon PID. It does not
// KILL the daemon on timeout because QEMU is a separately owned process group;
// killing the owner could orphan that child. An unconfirmed exit is reported.
func stopLaunchedDaemon(cmd *exec.Cmd, waited <-chan launchWait, timeout time.Duration) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("supervisor launcher: signal daemon PID %d: %w", cmd.Process.Pid, err)
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-waited:
		return nil
	case <-timer.C:
		return fmt.Errorf("supervisor launcher: daemon PID %d exit is unconfirmed; left it running to avoid orphaning QEMU", cmd.Process.Pid)
	}
}

func daemonExitError(waitErr error, logPath string) error {
	if waitErr == nil {
		return fmt.Errorf("supervisor launcher: daemon exited with status 0 before readiness; log: %s", logPath)
	}
	return fmt.Errorf("supervisor launcher: daemon exited before readiness: %w; log: %s", waitErr, logPath)
}
