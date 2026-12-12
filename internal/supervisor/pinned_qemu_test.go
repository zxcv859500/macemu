package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/runevidence"
	"github.com/zxcv859500/macemu/internal/runtimeconfig"
)

// This opt-in integration starts the pinned QEMU with blank flash and -S. It
// verifies process supervision and QMP only; it never executes guest code.
func TestLaunchPinnedQEMUWithRestrictedEnvironment(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("pinned Cloud QEMU probe is Linux-only")
	}
	qemu := os.Getenv("MACEMU_QEMU_BINARY")
	firmware := os.Getenv("MACEMU_AMBROSIA_FIRMWARE")
	dataDir := os.Getenv("MACEMU_QEMU_DATA_DIR")
	runtimeLibDir := os.Getenv("MACEMU_QEMU_RUNTIME_LIB_DIR")
	supervisorBinary := os.Getenv("MACEMU_SUPERVISOR_BINARY")
	expectedQEMU := os.Getenv("MACEMU_QEMU_EXPECTED_SHA256")
	expectedFirmware := os.Getenv("MACEMU_AMBROSIA_EXPECTED_SHA256")
	if qemu == "" || firmware == "" || dataDir == "" || supervisorBinary == "" || expectedQEMU == "" || expectedFirmware == "" {
		t.Skip("set the pinned QEMU, Ambrosia, supervisor binary, data-dir, and expected SHA-256 variables for this no-guest probe")
	}
	limits, err := runtimeconfig.ReadHostLimits()
	if err != nil {
		t.Skipf("current host limits cannot be measured: %v", err)
	}
	if err := runtimeconfig.ValidateHostResources(runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 1024}, limits); err != nil {
		t.Skipf("current host cannot admit the 1 GiB QEMU probe: %v", err)
	}
	for _, path := range []string{qemu, firmware, dataDir, supervisorBinary} {
		if !filepath.IsAbs(path) {
			t.Fatalf("integration path must be absolute: %s", path)
		}
	}
	if runtimeLibDir != "" && (!filepath.IsAbs(runtimeLibDir) || strings.ContainsRune(runtimeLibDir, os.PathListSeparator)) {
		t.Fatalf("runtime library directory must be one absolute path: %s", runtimeLibDir)
	}
	qemuHash, err := fileSHA256(qemu)
	if err != nil {
		t.Fatal(err)
	}
	if qemuHash != expectedQEMU {
		t.Fatalf("QEMU SHA-256=%s, expected %s", qemuHash, expectedQEMU)
	}
	firmwareHash, err := fileSHA256(firmware)
	if err != nil {
		t.Fatal(err)
	}
	if firmwareHash != expectedFirmware {
		t.Fatalf("Ambrosia firmware SHA-256=%s, expected %s", firmwareHash, expectedFirmware)
	}
	t.Logf("QEMU SHA-256: %s", qemuHash)
	t.Logf("Ambrosia firmware SHA-256: %s", firmwareHash)

	hostHome := filepath.Join(t.TempDir(), "host-home")
	hostTemp := filepath.Join(t.TempDir(), "host-tmp")
	t.Setenv("OPENAI_API_KEY", "macemu-supervisor-probe-secret")
	t.Setenv("GITHUB_TOKEN", "macemu-supervisor-probe-secret")
	t.Setenv("CODEX_CLOUD_TOKEN", "macemu-supervisor-probe-secret")
	t.Setenv("SSH_AUTH_SOCK", "/tmp/macemu-supervisor-probe-agent.sock")
	t.Setenv("HOME", hostHome)
	t.Setenv("TMPDIR", hostTemp)

	runParent := t.TempDir()
	if err := os.Chmod(runParent, 0o700); err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(runParent, "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	qmpPath := filepath.Join(runDir, "qmp.sock")
	auxPath := filepath.Join(runDir, "aux.raw")
	rootPath := filepath.Join(runDir, "root.raw")
	createSupervisorBlankPflash(t, auxPath)
	createSupervisorBlankPflash(t, rootPath)
	serialPath := filepath.Join(runDir, "serial.log")
	args := []string{
		"-L", dataDir,
		"-machine", "vmapple,uuid=1,graphics=off",
		"-accel", "tcg",
		"-bios", firmware,
		"-drive", fmt.Sprintf("file=%s,if=pflash,format=raw", auxPath),
		"-drive", fmt.Sprintf("file=%s,if=pflash,format=raw", rootPath),
		"-display", "none",
		"-monitor", "none",
		"-S",
		"-qmp", fmt.Sprintf("unix:%s,server=on,wait=off", qmpPath),
	}
	config := DaemonConfig{
		Version:            daemonConfigVersion,
		RunID:              fmt.Sprintf("run-pinned-qemu-%d", os.Getpid()),
		Resources:          runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 1024},
		IdleTimeoutSeconds: maxDaemonIdleTimeoutSeconds,
		ControlSocketPath:  filepath.Join(runDir, "control.sock"),
		Network:            NetworkConfig{Mode: NetworkModeDisabled},
		Storage: StoragePreflightConfig{
			Directory: runDir,
			Budget:    emptyStorageBudget(),
		},
		QEMU: Config{
			Program:             qemu,
			Args:                args,
			QMPPath:             qmpPath,
			Stdout:              filepath.Join(runDir, "qemu.stdout"),
			Stderr:              filepath.Join(runDir, "qemu.stderr"),
			QMPLogPath:          filepath.Join(runDir, "qmp.jsonl"),
			SerialPath:          serialPath,
			ConnectTimeout:      15 * time.Second,
			CommandTimeout:      2 * time.Second,
			GracefulStopTimeout: 2 * time.Second,
			QMPQuitTimeout:      2 * time.Second,
			TERMTimeout:         2 * time.Second,
			KILLTimeout:         2 * time.Second,
		},
	}
	if runtimeLibDir != "" {
		config.QEMU.Env = []string{"LD_LIBRARY_PATH=" + runtimeLibDir}
	}
	configPath := filepath.Join(runDir, "daemon.json")
	if err := WriteDaemonConfig(configPath, config); err != nil {
		t.Fatal(err)
	}
	launchCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	result, err := Launch(launchCtx, LaunchConfig{
		Program: supervisorBinary, ConfigPath: configPath, LogPath: filepath.Join(runDir, "supervisor.log"),
		StartupTimeout: 30 * time.Second,
	})
	if err != nil {
		cancel()
		t.Fatalf("Launch pinned QEMU: %v; supervisor=%s; qemu stdout=%s; qemu stderr=%s",
			err, readFile(filepath.Join(runDir, "supervisor.log")), readFile(config.QEMU.Stdout), readFile(config.QEMU.Stderr))
	}
	journalRoot := filepath.Join(runDir, "journal")
	active, err := ReadJournal(journalRoot, config.RunID)
	if err != nil || active.State != StateBooting || active.Finalization != "in_progress" {
		t.Fatalf("active lifecycle journal=%+v error=%v, want BOOTING/in_progress", active, err)
	}
	preflightBytes, err := os.ReadFile(filepath.Join(runDir, "host-preflight.json"))
	if err != nil {
		t.Fatal(err)
	}
	preflight, err := runevidence.ParseHostPreflight(preflightBytes)
	if err != nil || preflight.Status != "passed" || preflight.Resources.Status != "passed" || preflight.Storage.Status != "passed" {
		t.Fatalf("pinned-QEMU host preflight=%+v err=%v, want measured passed admission", preflight, err)
	}
	daemon, err := os.FindProcess(result.PID)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = daemon.Signal(syscall.SIGTERM)
		_ = waitProcessGone(result.PID, 25*time.Second)
	}()

	status, err := Control(launchCtx, config.ControlSocketPath, ControlRequest{
		Version: controlProtocolVersion, RunID: config.RunID, Operation: "status",
	})
	if err != nil || status.OperationStatus != "succeeded" || status.QEMUStatus == nil || status.QEMUStatus.Status != "prelaunch" || status.QEMUStatus.Running {
		t.Fatalf("pinned QEMU status=%+v error=%v, want prelaunch and paused", status, err)
	}
	t.Logf("QMP status: %s (running=%t)", status.QEMUStatus.Status, status.QEMUStatus.Running)
	qemuPID, err := waitForPinnedQEMUPID(qemu, qmpPath, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if group, err := syscall.Getpgid(qemuPID); err != nil || group != qemuPID {
		t.Fatalf("QEMU process group=%d error=%v, want PID-matching group %d", group, err, qemuPID)
	}
	environ, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", qemuPID))
	if err != nil {
		t.Fatalf("read pinned QEMU environment: %v", err)
	}
	for _, secret := range []string{"OPENAI_API_KEY=", "GITHUB_TOKEN=", "CODEX_CLOUD_TOKEN=", "SSH_AUTH_SOCK="} {
		if strings.Contains(string(environ), secret) {
			t.Errorf("pinned QEMU inherited %s", strings.TrimSuffix(secret, "="))
		}
	}
	if !strings.Contains(string(environ), "HOME="+runDir+"\x00") || !strings.Contains(string(environ), "TMPDIR="+runDir+"\x00") {
		t.Fatalf("pinned QEMU did not receive private HOME/TMPDIR: %q", environ)
	}
	cwd, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", qemuPID))
	if err != nil || cwd != runDir {
		t.Fatalf("pinned QEMU cwd=%q error=%v, want private run directory %s", cwd, err, runDir)
	}
	serialInfo, err := os.Stat(serialPath)
	if err != nil || serialInfo.Mode().Perm() != 0o600 {
		t.Fatalf("serial log info=%v error=%v, want mode 600", serialInfo, err)
	}
	if _, err := os.Stat(serialSocketPath(qmpPath)); err != nil {
		t.Fatalf("QEMU did not connect to the real serial chardev listener: %v", err)
	}

	stopped, err := Control(launchCtx, config.ControlSocketPath, ControlRequest{
		Version: controlProtocolVersion, RunID: config.RunID, Operation: "stop",
	})
	if err != nil || stopped.OperationStatus != "succeeded" || stopped.StopResult == nil || !stopped.StopResult.ProcessExited {
		t.Fatalf("pinned QEMU stop=%+v error=%v, want confirmed process exit", stopped, err)
	}
	t.Logf("QEMU stop: method=%s forced=%t process_exited=%t guest_shutdown=%t serial_bytes=%d",
		stopped.StopResult.Method, stopped.StopResult.Forced, stopped.StopResult.ProcessExited,
		stopped.StopResult.GuestShutdown, stopped.StopResult.SerialBytes)
	if stopped.StopResult.GuestShutdown {
		t.Fatal("paused blank-flash QEMU was incorrectly reported as a guest shutdown")
	}
	if stopped.StopResult.SerialLogError != "" {
		t.Fatalf("serial capture reported an error: %s", stopped.StopResult.SerialLogError)
	}
	stoppedJournal, err := ReadJournal(journalRoot, config.RunID)
	if err != nil || stoppedJournal.State != StateStopping || stoppedJournal.Finalization != "in_progress" || stoppedJournal.Result != nil {
		t.Fatalf("journal after pinned-QEMU control stop=%+v error=%v, want STOPPING until finalization", stoppedJournal, err)
	}
	if _, err := os.Lstat(serialSocketPath(qmpPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("serial socket remains after stop: %v", err)
	}
	for _, path := range []string{config.QEMU.Stdout, config.QEMU.Stderr, config.QEMU.QMPLogPath, serialPath} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("private QEMU log %s info=%v error=%v", path, info, err)
		}
	}
	finalized, err := Control(launchCtx, config.ControlSocketPath, ControlRequest{
		Version: controlProtocolVersion, RunID: config.RunID, Operation: "finalize",
	})
	if err != nil || finalized.OperationStatus != "succeeded" {
		t.Fatalf("pinned-QEMU finalization response=%+v error=%v", finalized, err)
	}
	if err := waitProcessGone(result.PID, 25*time.Second); err != nil {
		t.Fatal(err)
	}
	completed, err := ReadJournal(journalRoot, config.RunID)
	if err != nil || completed.State != StateFinished || completed.Outcome != OutcomeCancelled ||
		completed.Finalization != "complete" || completed.Result == nil ||
		!strings.Contains(completed.Result.TerminationReason, "method=qmp-quit forced=true process_exited=true guest_shutdown=false") {
		t.Fatalf("completed lifecycle journal=%+v error=%v, want finalized forced-QMP-quit result", completed, err)
	}
}

// This optional probe confirms QMP resume with the pinned QEMU while only a
// blank flash and firmware are present; it does not run a macOS guest.
func TestPinnedQEMUControlResumeFromPrelaunch(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("pinned Cloud QEMU probe is Linux-only")
	}
	qemu := os.Getenv("MACEMU_QEMU_BINARY")
	firmware := os.Getenv("MACEMU_AMBROSIA_FIRMWARE")
	dataDir := os.Getenv("MACEMU_QEMU_DATA_DIR")
	runtimeLibDir := os.Getenv("MACEMU_QEMU_RUNTIME_LIB_DIR")
	expectedQEMU := os.Getenv("MACEMU_QEMU_EXPECTED_SHA256")
	expectedFirmware := os.Getenv("MACEMU_AMBROSIA_EXPECTED_SHA256")
	if qemu == "" || firmware == "" || dataDir == "" || expectedQEMU == "" || expectedFirmware == "" {
		t.Skip("set pinned QEMU, Ambrosia, data-dir, and expected SHA-256 variables for this blank-flash resume probe")
	}
	for _, path := range []string{qemu, firmware, dataDir} {
		if !filepath.IsAbs(path) {
			t.Fatalf("integration path must be absolute: %s", path)
		}
	}
	qemuHash, err := fileSHA256(qemu)
	if err != nil {
		t.Fatal(err)
	}
	if qemuHash != expectedQEMU {
		t.Fatalf("QEMU SHA-256=%s, expected %s", qemuHash, expectedQEMU)
	}
	firmwareHash, err := fileSHA256(firmware)
	if err != nil {
		t.Fatal(err)
	}
	if firmwareHash != expectedFirmware {
		t.Fatalf("Ambrosia firmware SHA-256=%s, expected %s", firmwareHash, expectedFirmware)
	}

	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	auxPath := filepath.Join(runDir, "aux.raw")
	rootPath := filepath.Join(runDir, "root.raw")
	createSupervisorBlankPflash(t, auxPath)
	createSupervisorBlankPflash(t, rootPath)
	qmpPath := filepath.Join(runDir, "qmp.sock")
	processCtx, cancelProcess := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelProcess()
	var qemuEnv []string
	if runtimeLibDir != "" {
		if !filepath.IsAbs(runtimeLibDir) || strings.ContainsRune(runtimeLibDir, os.PathListSeparator) {
			t.Fatalf("runtime library directory must be one absolute path: %s", runtimeLibDir)
		}
		qemuEnv = []string{"LD_LIBRARY_PATH=" + runtimeLibDir}
	}
	process, err := Start(processCtx, Config{
		Program: qemu,
		Env:     qemuEnv,
		Args: []string{
			"-L", dataDir,
			"-machine", "vmapple,uuid=1,graphics=off",
			"-accel", "tcg", "-m", "1G", "-smp", "1", "-nic", "none",
			"-bios", firmware,
			"-drive", fmt.Sprintf("file=%s,if=pflash,format=raw", auxPath),
			"-drive", fmt.Sprintf("file=%s,if=pflash,format=raw", rootPath),
			"-display", "none", "-monitor", "none", "-S",
			"-qmp", fmt.Sprintf("unix:%s,server=on,wait=off", qmpPath),
		},
		QMPPath: qmpPath, Stdout: filepath.Join(runDir, "qemu.stdout"),
		Stderr: filepath.Join(runDir, "qemu.stderr"), QMPLogPath: filepath.Join(runDir, "qmp.jsonl"),
		ConnectTimeout: 15 * time.Second, CommandTimeout: 2 * time.Second,
		GracefulStopTimeout: 100 * time.Millisecond, QMPQuitTimeout: time.Second,
		TERMTimeout: time.Second, KILLTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("Start pinned QEMU: %v; stdout=%s; stderr=%s", err,
			readFile(filepath.Join(runDir, "qemu.stdout")), readFile(filepath.Join(runDir, "qemu.stderr")))
	}
	identity, identityStatus, err := inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil || identityStatus != qemuProcessActive || identity.PID != process.PID() || identity.ProcessGroup != process.ProcessGroupID() {
		process.Stop(context.Background())
		t.Fatalf("pinned QEMU process identity=%+v status=%q error=%v", identity, identityStatus, err)
	}
	server, err := NewControlServer(processCtx, "run-pinned-resume-001", filepath.Join(runDir, "control.sock"), process)
	if err != nil {
		process.Stop(context.Background())
		t.Fatalf("NewControlServer: %v", err)
	}
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		if err := server.Close(cleanupCtx); err != nil {
			t.Errorf("close pinned QEMU control server: %v", err)
		}
	}()

	resume, err := Control(processCtx, server.SocketPath(), ControlRequest{
		Version: controlProtocolVersion, RunID: "run-pinned-resume-001", Operation: "resume",
	})
	if err != nil || resume.OperationStatus != "succeeded" || resume.QEMUStatus == nil || !resume.QEMUStatus.Running {
		t.Fatalf("pinned QEMU resume=%+v error=%v, want running status", resume, err)
	}
	t.Logf("pinned QEMU resumed from prelaunch: status=%s running=%t", resume.QEMUStatus.Status, resume.QEMUStatus.Running)

	stop, err := Control(processCtx, server.SocketPath(), ControlRequest{
		Version: controlProtocolVersion, RunID: "run-pinned-resume-001", Operation: "stop",
	})
	if err != nil || stop.OperationStatus != "succeeded" || stop.StopResult == nil || !stop.StopResult.ProcessExited {
		t.Fatalf("pinned QEMU stop after resume=%+v error=%v, want confirmed process exit", stop, err)
	}
	_, identityStatus, err = inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil || identityStatus != qemuProcessGone {
		t.Fatalf("stopped pinned QEMU identity status=%q error=%v, want gone", identityStatus, err)
	}
}

func createSupervisorBlankPflash(t *testing.T, path string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("create blank pflash: %v", err)
	}
	if err := file.Truncate(1 << 20); err != nil {
		_ = file.Close()
		t.Fatalf("size blank pflash: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close blank pflash: %v", err)
	}
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		_ = file.Close()
		return "", err
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func waitForPinnedQEMUPID(binaryPath, qmpPath string, timeout time.Duration) (int, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		entries, err := os.ReadDir("/proc")
		if err == nil {
			for _, entry := range entries {
				pid, parseErr := strconv.Atoi(entry.Name())
				if parseErr != nil || pid <= 0 {
					continue
				}
				cmdline, readErr := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
				if readErr != nil {
					continue
				}
				arguments := strings.Split(string(cmdline), "\x00")
				if len(arguments) > 1 && arguments[0] == binaryPath && strings.Contains(string(cmdline), qmpPath) {
					return pid, nil
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	return 0, fmt.Errorf("pinned QEMU process for socket %s was not found within %s", qmpPath, timeout)
}
