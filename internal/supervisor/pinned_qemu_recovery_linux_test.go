//go:build linux

package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// This optional probe verifies recovery against the pinned QEMU process and
// QMP endpoint. It uses blank flash under -S and executes no guest code.
func TestPinnedQEMUOrphanRecovery(t *testing.T) {
	qemu := os.Getenv("MACEMU_QEMU_BINARY")
	firmware := os.Getenv("MACEMU_AMBROSIA_FIRMWARE")
	dataDir := os.Getenv("MACEMU_QEMU_DATA_DIR")
	runtimeLibDir := os.Getenv("MACEMU_QEMU_RUNTIME_LIB_DIR")
	expectedQEMU := os.Getenv("MACEMU_QEMU_EXPECTED_SHA256")
	expectedFirmware := os.Getenv("MACEMU_AMBROSIA_EXPECTED_SHA256")
	if qemu == "" || firmware == "" || dataDir == "" || expectedQEMU == "" || expectedFirmware == "" {
		t.Skip("set pinned QEMU, Ambrosia, data-dir, and expected SHA-256 variables for this orphan-recovery probe")
	}
	for _, path := range []string{qemu, firmware, dataDir} {
		if !filepath.IsAbs(path) {
			t.Fatalf("integration path must be absolute: %s", path)
		}
	}
	if got, err := fileSHA256(qemu); err != nil || got != expectedQEMU {
		t.Fatalf("QEMU SHA-256=%s error=%v; want %s", got, err, expectedQEMU)
	}
	if got, err := fileSHA256(firmware); err != nil || got != expectedFirmware {
		t.Fatalf("Ambrosia SHA-256=%s error=%v; want %s", got, err, expectedFirmware)
	}

	runDir := newRecoveryRunDir(t)
	config := DaemonConfig{RunID: "run-pinned-orphan-recovery-001"}
	auxPath := filepath.Join(runDir, "aux.raw")
	rootPath := filepath.Join(runDir, "root.raw")
	createSupervisorBlankPflash(t, auxPath)
	createSupervisorBlankPflash(t, rootPath)
	qmpPath := filepath.Join(runDir, "qmp.sock")
	config.QEMU = Config{QMPPath: qmpPath}
	createRecoveryJournal(t, runDir, config.RunID, StateBooting)
	var qemuEnv []string
	if runtimeLibDir != "" {
		if !filepath.IsAbs(runtimeLibDir) || strings.ContainsRune(runtimeLibDir, os.PathListSeparator) {
			t.Fatalf("runtime library directory must be one absolute path: %s", runtimeLibDir)
		}
		qemuEnv = []string{"LD_LIBRARY_PATH=" + runtimeLibDir}
	}
	startCtx, cancelStart := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelStart()
	process, err := Start(startCtx, Config{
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
		ConnectTimeout: 15 * time.Second, CommandTimeout: 2 * time.Second, QMPQuitTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("start pinned QEMU: %v; stdout=%s; stderr=%s", err,
			readFile(filepath.Join(runDir, "qemu.stdout")), readFile(filepath.Join(runDir, "qemu.stderr")))
	}
	// Model the prior supervisor disappearing while QEMU remains alive: close
	// only the old controller connection before recovery dials the run socket.
	if err := process.qmp.Close(); err != nil {
		_ = process.Stop(context.Background())
		t.Fatalf("close prior QMP controller connection: %v", err)
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		result := process.Stop(cleanupCtx)
		if !result.ProcessExited {
			t.Errorf("pinned QEMU remained alive after recovery probe: %+v", result)
		}
	}()

	recovered, err := recoverExistingRun(context.Background(), config)
	if err != nil {
		t.Fatalf("recover pinned QEMU orphan: %v; stdout=%s; stderr=%s", err,
			readFile(filepath.Join(runDir, "qemu.stdout")), readFile(filepath.Join(runDir, "qemu.stderr")))
	}
	if recovered.Finalization != "complete" || recovered.Outcome != OutcomeHostInterrupted || recovered.Result == nil ||
		recovered.Result.Cleanup.StopResult == nil || recovered.Result.Cleanup.StopResult.Method != "qmp-quit" || !recovered.Result.Cleanup.StopResult.ProcessExited {
		t.Fatalf("pinned QEMU recovery result=%+v; want finalized forced HOST_INTERRUPTED", recovered)
	}
	if _, status, err := inspectQEMUProcessIdentity(runDir, qmpPath); err != nil || status != qemuProcessGone {
		t.Fatalf("pinned QEMU after recovery status=%q error=%v; want gone", status, err)
	}
}

func TestPinnedQEMUParentDeathSignal(t *testing.T) {
	qemu := os.Getenv("MACEMU_QEMU_BINARY")
	firmware := os.Getenv("MACEMU_AMBROSIA_FIRMWARE")
	dataDir := os.Getenv("MACEMU_QEMU_DATA_DIR")
	expectedQEMU := os.Getenv("MACEMU_QEMU_EXPECTED_SHA256")
	expectedFirmware := os.Getenv("MACEMU_AMBROSIA_EXPECTED_SHA256")
	if qemu == "" || firmware == "" || dataDir == "" || expectedQEMU == "" || expectedFirmware == "" {
		t.Skip("set pinned QEMU, Ambrosia, data-dir, and expected SHA-256 variables for this parent-death probe")
	}
	for _, path := range []string{qemu, firmware, dataDir} {
		if !filepath.IsAbs(path) {
			t.Fatalf("integration path must be absolute: %s", path)
		}
	}
	if got, err := fileSHA256(qemu); err != nil || got != expectedQEMU {
		t.Fatalf("QEMU SHA-256=%s error=%v; want %s", got, err, expectedQEMU)
	}
	if got, err := fileSHA256(firmware); err != nil || got != expectedFirmware {
		t.Fatalf("Ambrosia SHA-256=%s error=%v; want %s", got, err, expectedFirmware)
	}

	runDir := newRecoveryRunDir(t)
	config := DaemonConfig{
		RunID: "run-pinned-parent-death-001", ControlSocketPath: filepath.Join(runDir, "control.sock"),
		QEMU: Config{QMPPath: filepath.Join(runDir, "qmp.sock"), QMPQuitTimeout: 2 * time.Second},
	}
	createRecoveryJournal(t, runDir, config.RunID, StateBooting)
	auxPath, rootPath := filepath.Join(runDir, "aux.raw"), filepath.Join(runDir, "root.raw")
	createSupervisorBlankPflash(t, auxPath)
	createSupervisorBlankPflash(t, rootPath)
	pidPath := filepath.Join(runDir, "qemu.pid")
	parent := exec.Command(os.Args[0], "-test.run=^TestPinnedQEMUParentDeathHelper$")
	parent.Env = append(os.Environ(),
		"MACEMU_PINNED_QEMU_PARENT=1",
		"MACEMU_QEMU_PARENT_DEATH_RUN_DIR="+runDir,
		"MACEMU_QEMU_PARENT_DEATH_PID_PATH="+pidPath,
		"MACEMU_QEMU_PARENT_DEATH_AUX="+auxPath,
		"MACEMU_QEMU_PARENT_DEATH_ROOT="+rootPath,
	)
	parent.Stdout, parent.Stderr = io.Discard, io.Discard
	parent.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := parent.Start(); err != nil {
		t.Fatalf("start pinned QEMU parent helper: %v", err)
	}
	parentExited := false
	defer func() {
		if !parentExited {
			_ = parent.Process.Kill()
			_ = parent.Wait()
		}
		if _, status, err := inspectQEMUProcessIdentity(runDir, config.QEMU.QMPPath); err == nil && status == qemuProcessActive {
			_, _ = recoverExistingRun(context.Background(), config)
		}
	}()

	var pid int
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(pidPath); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
		}
		if pid > 0 {
			if _, status, err := inspectQEMUProcessIdentity(runDir, config.QEMU.QMPPath); err == nil && status == qemuProcessActive {
				break
			}
		}
		if signalErr := syscall.Kill(parent.Process.Pid, 0); errors.Is(signalErr, syscall.ESRCH) {
			_ = parent.Wait()
			parentExited = true
			t.Fatalf("pinned QEMU parent helper exited before reporting a live QEMU: %s", readFile(filepath.Join(runDir, "qemu.stderr")))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pid <= 0 {
		t.Fatalf("pinned QEMU parent helper did not report a PID; stderr=%s", readFile(filepath.Join(runDir, "qemu.stderr")))
	}
	identity, status, err := inspectQEMUProcessIdentity(runDir, config.QEMU.QMPPath)
	if err != nil || status != qemuProcessActive || identity.PID != pid {
		t.Fatalf("pinned QEMU before parent exit identity=%+v status=%q error=%v", identity, status, err)
	}
	if err := parent.Process.Kill(); err != nil {
		t.Fatalf("kill pinned QEMU parent helper: %v", err)
	}
	if err := parent.Wait(); err == nil {
		t.Fatal("pinned QEMU parent helper unexpectedly exited successfully")
	}
	parentExited = true

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, status, err := inspectQEMUProcessIdentity(runDir, config.QEMU.QMPPath)
		if err == nil && status == qemuProcessGone {
			break
		}
		if err != nil {
			t.Fatalf("inspect pinned QEMU after supervisor exit: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, status, err = inspectQEMUProcessIdentity(runDir, config.QEMU.QMPPath)
	if err != nil || status != qemuProcessGone {
		t.Fatalf("pinned QEMU remained active after supervisor death: status=%q error=%v stdout=%s stderr=%s", status, err, readFile(filepath.Join(runDir, "qemu.stdout")), readFile(filepath.Join(runDir, "qemu.stderr")))
	}

	recovered, err := recoverExistingRun(context.Background(), config)
	if err != nil {
		t.Fatalf("recover run after pinned QEMU parent death: %v", err)
	}
	if recovered.Finalization != "complete" || recovered.Outcome != OutcomeHostInterrupted || recovered.Result == nil {
		t.Fatalf("parent-death recovery result=%+v; want finalized HOST_INTERRUPTED", recovered)
	}
	if recovered.Result.Cleanup.GuestShutdown != nil && *recovered.Result.Cleanup.GuestShutdown {
		t.Fatalf("parent-death recovery inferred clean guest shutdown: %+v", recovered.Result.Cleanup)
	}
	if recovered.Result.Cleanup.PortCleanupVerified == nil || !*recovered.Result.Cleanup.PortCleanupVerified {
		t.Fatalf("parent-death recovery did not verify stale socket cleanup: %+v", recovered.Result.Cleanup)
	}
	for _, path := range []string{config.QEMU.QMPPath, config.ControlSocketPath} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stale run socket %q remains after parent-death recovery: %v", filepath.Base(path), err)
		}
	}
}

func TestPinnedQEMUParentDeathHelper(t *testing.T) {
	if os.Getenv("MACEMU_PINNED_QEMU_PARENT") != "1" {
		return
	}
	runDir := os.Getenv("MACEMU_QEMU_PARENT_DEATH_RUN_DIR")
	qmpPath := filepath.Join(runDir, "qmp.sock")
	var qemuEnv []string
	if runtimeLibDir := os.Getenv("MACEMU_QEMU_RUNTIME_LIB_DIR"); runtimeLibDir != "" {
		qemuEnv = []string{"LD_LIBRARY_PATH=" + runtimeLibDir}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	process, err := Start(ctx, Config{
		Program: os.Getenv("MACEMU_QEMU_BINARY"),
		Env:     qemuEnv,
		Args: []string{
			"-L", os.Getenv("MACEMU_QEMU_DATA_DIR"),
			"-machine", "vmapple,uuid=1,graphics=off", "-accel", "tcg", "-m", "1G", "-smp", "1", "-nic", "none",
			"-bios", os.Getenv("MACEMU_AMBROSIA_FIRMWARE"),
			"-drive", fmt.Sprintf("file=%s,if=pflash,format=raw", os.Getenv("MACEMU_QEMU_PARENT_DEATH_AUX")),
			"-drive", fmt.Sprintf("file=%s,if=pflash,format=raw", os.Getenv("MACEMU_QEMU_PARENT_DEATH_ROOT")),
			"-display", "none", "-monitor", "none", "-S",
			"-qmp", fmt.Sprintf("unix:%s,server=on,wait=off", qmpPath),
		},
		QMPPath: qmpPath, Stdout: filepath.Join(runDir, "qemu.stdout"),
		Stderr: filepath.Join(runDir, "qemu.stderr"), QMPLogPath: filepath.Join(runDir, "qmp.jsonl"),
		ConnectTimeout: 15 * time.Second,
	})
	if err != nil {
		t.Fatalf("start pinned QEMU under parent helper: %v", err)
	}
	if err := os.WriteFile(os.Getenv("MACEMU_QEMU_PARENT_DEATH_PID_PATH"), []byte(strconv.Itoa(process.PID())), 0o600); err != nil {
		_ = process.Stop(context.Background())
		t.Fatal(err)
	}
	select {}
}
