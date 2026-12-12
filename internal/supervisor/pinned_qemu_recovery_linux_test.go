//go:build linux

package supervisor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
