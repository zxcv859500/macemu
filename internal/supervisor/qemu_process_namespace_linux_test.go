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
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const (
	pidNamespaceHelperEnv = "MACEMU_PID_NAMESPACE_TEST_HELPER"
	pidNamespaceRunDirEnv = "MACEMU_PID_NAMESPACE_TEST_RUN_DIR"
	pidNamespacePIDEnv    = "MACEMU_PID_NAMESPACE_TEST_PID_FILE"
	pidNamespaceScriptEnv = "MACEMU_PID_NAMESPACE_TEST_SCRIPT"
	pidNamespaceSetSIDEnv = "MACEMU_PID_NAMESPACE_TEST_SETSID"
	pidNamespaceSleepEnv  = "MACEMU_PID_NAMESPACE_TEST_SLEEP"
)

func TestLinuxPIDNamespaceCommandUsesKillChildGuard(t *testing.T) {
	unshare, err := trustedLinuxCommand("unshare")
	if err != nil {
		t.Skipf("util-linux unshare unavailable: %v", err)
	}
	program := "/usr/bin/qemu-system-aarch64"
	args := []string{"-S", "-qmp", "unix:/tmp/run/qmp.sock,server=on"}
	command, err := qemuCommand(program, args, QEMUProcessContainmentLinuxPIDNamespace)
	if err != nil {
		t.Fatal(err)
	}
	want := append(linuxPIDNamespaceArgs(program), args...)
	if command.Path != unshare || !reflect.DeepEqual(command.Args[1:], want) {
		t.Fatalf("namespace command = %q %q; want %q %q", command.Path, command.Args[1:], unshare, want)
	}
	if err := checkQEMUProcessContainment(context.Background(), QEMUProcessContainmentLinuxPIDNamespace); err != nil {
		t.Skipf("Linux PID namespace unavailable in this host: %v", err)
	}
	attributes := qemuProcessSysProcAttrForContainment(QEMUProcessContainmentLinuxPIDNamespace)
	if attributes == nil || !attributes.Setpgid || attributes.Pdeathsig != syscall.SIGKILL {
		t.Fatalf("namespace process attributes = %+v; want process group and SIGKILL on supervisor death", attributes)
	}
}

func TestLinuxPIDNamespaceKillsDetachedDescendantWhenWrapperExits(t *testing.T) {
	if err := checkQEMUProcessContainment(context.Background(), QEMUProcessContainmentLinuxPIDNamespace); err != nil {
		t.Skipf("Linux PID namespace unavailable in this host: %v", err)
	}
	setChildSubreaperForNamespaceTest(t)

	runDir := t.TempDir()
	qmpPath := filepath.Join(runDir, "qmp.sock")
	pidFile := filepath.Join(runDir, "descendant.pid")
	scriptPath := filepath.Join(runDir, "namespace-init.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\n\"$2\" /bin/sh -c 'echo $$ > \"$1\"; exec \"$2\" 300' helper \"$1\" \"$3\" &\nwait\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		t.Skipf("sleep unavailable: %v", err)
	}
	markerPath := filepath.Join(runDir, "macemu-pidns-descendant")
	if err := os.Symlink(sleepPath, markerPath); err != nil {
		t.Fatal(err)
	}
	setsidPath, err := exec.LookPath("setsid")
	if err != nil {
		t.Skipf("setsid unavailable: %v", err)
	}

	command, err := qemuCommand("/bin/sh", []string{scriptPath, pidFile, setsidPath, markerPath}, QEMUProcessContainmentLinuxPIDNamespace)
	if err != nil {
		t.Fatal(err)
	}
	command.Dir = runDir
	command.SysProcAttr = qemuProcessSysProcAttrForContainment(QEMUProcessContainmentLinuxPIDNamespace)
	if err := command.Start(); err != nil {
		t.Fatalf("start namespace wrapper: %v", err)
	}
	identityRecorded, err := persistQEMUProcessIdentity(runDir, command, qmpPath)
	if err != nil || !identityRecorded {
		t.Fatalf("record namespace wrapper identity: supported=%v error=%v", identityRecorded, err)
	}
	var descendant linuxProcessInstance
	defer func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
		if descendant.pid > 0 && descendant.startTimeTicks > 0 {
			_ = syscall.Kill(descendant.pid, syscall.SIGKILL)
			_ = reapLinuxNamespaceChild(descendant.pid)
		}
	}()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		pidText, pidErr := os.ReadFile(pidFile)
		if pidErr == nil {
			pidInNamespace, parseErr := strconv.Atoi(strings.TrimSpace(string(pidText)))
			if parseErr == nil {
				descendant, _ = findLinuxPIDNamespaceProcess(pidInNamespace, markerPath)
				if descendant.startTimeTicks != 0 {
					break
				}
			}
		}
		if err := syscall.Kill(command.Process.Pid, 0); errors.Is(err, syscall.ESRCH) {
			t.Fatal("namespace wrapper exited before starting detached descendant")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if descendant.startTimeTicks == 0 {
		t.Fatal("namespace detached descendant did not become visible in /proc")
	}
	if stat, err := readLinuxProcessStat(descendant.pid); err != nil || stat.processGroup == command.Process.Pid {
		t.Fatalf("descendant process group = %d; want a group separate from unshare %d (error %v)", stat.processGroup, command.Process.Pid, err)
	}
	identity, status, err := inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil || status != qemuProcessActive {
		t.Fatalf("namespace wrapper before termination: identity=%+v status=%q error=%v", identity, status, err)
	}

	if err := command.Process.Kill(); err != nil {
		t.Fatalf("kill namespace wrapper: %v", err)
	}
	if err := command.Wait(); err == nil {
		t.Fatal("namespace wrapper unexpectedly exited successfully")
	}

	if err := waitForLinuxProcessGone(command.Process.Pid, identity.StartTimeTicks, 5*time.Second); err != nil {
		t.Fatalf("unshare wrapper after termination: %v", err)
	}
	if err := waitForLinuxProcessGone(descendant.pid, descendant.startTimeTicks, 5*time.Second); err != nil {
		t.Fatalf("detached namespace descendant after wrapper exit: %v", err)
	}
	if err := reapLinuxNamespaceChild(descendant.pid); err != nil {
		t.Fatalf("reap detached namespace descendant: %v", err)
	}
	if _, status, err := inspectQEMUProcessIdentity(runDir, qmpPath); err != nil || status != qemuProcessGone {
		t.Fatalf("namespace wrapper recovery status=%q error=%v; want gone", status, err)
	}
}

func TestLinuxPIDNamespaceParentDeathRecoversInterruptedJournal(t *testing.T) {
	if err := checkQEMUProcessContainment(context.Background(), QEMUProcessContainmentLinuxPIDNamespace); err != nil {
		t.Skipf("Linux PID namespace unavailable in this host: %v", err)
	}
	setChildSubreaperForNamespaceTest(t)
	root, err := os.MkdirTemp("/tmp", "mr-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	config, configPath := launchTestDaemonConfigAtRoot(t, root, "run-pidns-parent-death-001", "graceful")
	runDir := filepath.Dir(config.QEMU.QMPPath)
	qmpPath := config.QEMU.QMPPath
	config.QEMU.ProcessContainment = QEMUProcessContainmentLinuxPIDNamespace
	config.QEMU.QMPQuitTimeout = 5 * time.Second
	if err := WriteDaemonConfig(configPath, config); err != nil {
		t.Fatalf("write namespace run config: %v", err)
	}
	createRecoveryJournal(t, runDir, config.RunID, StateBooting)
	createInactiveRecoverySocket(t, config.ControlSocketPath)
	pidFile := filepath.Join(runDir, "descendant.pid")
	scriptPath := filepath.Join(runDir, "namespace-init.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\n\"$2\" /bin/sh -c 'echo $$ > \"$1\"; exec \"$2\" 300' helper \"$1\" \"$3\" &\nwait\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		t.Skipf("sleep unavailable: %v", err)
	}
	markerPath := filepath.Join(runDir, "macemu-pidns-parent-death-descendant")
	if err := os.Symlink(sleepPath, markerPath); err != nil {
		t.Fatal(err)
	}
	setsidPath, err := exec.LookPath("setsid")
	if err != nil {
		t.Skipf("setsid unavailable: %v", err)
	}
	testBinary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	supervisor := exec.Command(testBinary, "-test.run=^TestLinuxPIDNamespaceSupervisorHelper$")
	supervisor.Env = append(os.Environ(),
		pidNamespaceHelperEnv+"=1",
		pidNamespaceRunDirEnv+"="+runDir,
		pidNamespacePIDEnv+"="+pidFile,
		pidNamespaceScriptEnv+"="+scriptPath,
		pidNamespaceSetSIDEnv+"="+setsidPath,
		pidNamespaceSleepEnv+"="+markerPath,
	)
	supervisor.Stdout, supervisor.Stderr = io.Discard, io.Discard
	if err := supervisor.Start(); err != nil {
		t.Fatalf("start namespace supervisor fixture: %v", err)
	}
	supervisorExited := false
	var identity qemuProcessIdentity
	var descendant linuxProcessInstance
	defer func() {
		if !supervisorExited {
			_ = supervisor.Process.Kill()
			_ = supervisor.Wait()
		}
		if identity.PID > 0 {
			_ = waitForLinuxProcessGone(identity.PID, identity.StartTimeTicks, 5*time.Second)
			_ = reapLinuxNamespaceChild(identity.PID)
		}
		if descendant.pid > 0 && descendant.startTimeTicks > 0 {
			_ = syscall.Kill(descendant.pid, syscall.SIGKILL)
			_ = waitForLinuxProcessGone(descendant.pid, descendant.startTimeTicks, 5*time.Second)
			_ = reapLinuxNamespaceChild(descendant.pid)
		}
	}()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if identity.PID == 0 {
			identity, _, _ = inspectQEMUProcessIdentity(runDir, qmpPath)
		}
		pidText, pidErr := os.ReadFile(pidFile)
		if pidErr == nil {
			pidInNamespace, parseErr := strconv.Atoi(strings.TrimSpace(string(pidText)))
			if parseErr == nil {
				descendant, _ = findLinuxPIDNamespaceProcess(pidInNamespace, markerPath)
			}
		}
		if identity.PID > 0 && descendant.startTimeTicks > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if identity.PID == 0 || descendant.startTimeTicks == 0 {
		t.Fatal("namespace supervisor did not persist its wrapper identity and detached descendant")
	}
	if _, status, err := inspectQEMUProcessIdentity(runDir, qmpPath); err != nil || status != qemuProcessActive {
		t.Fatalf("namespace process before supervisor death: status=%q error=%v", status, err)
	}
	if err := supervisor.Process.Kill(); err != nil {
		t.Fatalf("kill namespace supervisor fixture: %v", err)
	}
	if err := supervisor.Wait(); err == nil {
		t.Fatal("namespace supervisor fixture unexpectedly exited successfully")
	}
	supervisorExited = true
	if err := waitForLinuxProcessGone(identity.PID, identity.StartTimeTicks, 5*time.Second); err != nil {
		t.Fatalf("unshare wrapper after supervisor death: %v", err)
	}
	if err := waitForLinuxProcessGone(descendant.pid, descendant.startTimeTicks, 5*time.Second); err != nil {
		t.Fatalf("detached descendant after supervisor death: %v", err)
	}
	if err := reapLinuxNamespaceChild(identity.PID); err != nil {
		t.Fatalf("reap unshare wrapper: %v", err)
	}
	if err := reapLinuxNamespaceChild(descendant.pid); err != nil {
		t.Fatalf("reap detached namespace descendant: %v", err)
	}
	if _, status, err := inspectQEMUProcessIdentity(runDir, qmpPath); err != nil || status != qemuProcessGone {
		t.Fatalf("namespace identity after supervisor death status=%q error=%v; want gone", status, err)
	}

	lock, err := acquireActiveRunRootLock(root)
	if err != nil {
		t.Fatalf("acquire run-root recovery lock: %v", err)
	}
	recovered, recoveryErr := recoverRunRoot(context.Background(), root, config.RunID)
	lockErr := lock.Close()
	if recoveryErr != nil || lockErr != nil {
		t.Fatalf("recover run root after namespace supervisor death: recovery error=%v lock close error=%v", recoveryErr, lockErr)
	}
	if recovered == nil || recovered.wasFinalized || recovered.run.Finalization != "complete" ||
		recovered.run.Outcome != OutcomeHostInterrupted || recovered.run.Result == nil {
		t.Fatalf("namespace parent-death startup recovery=%+v; want newly finalized HOST_INTERRUPTED", recovered)
	}
	cleanup := recovered.run.Result.Cleanup
	if cleanup.QEMUProcessExited == nil || !*cleanup.QEMUProcessExited ||
		cleanup.GuestShutdown == nil || *cleanup.GuestShutdown ||
		cleanup.ProcessCleanupVerified == nil || !*cleanup.ProcessCleanupVerified ||
		cleanup.PortCleanupVerified == nil || !*cleanup.PortCleanupVerified {
		t.Fatalf("namespace parent-death cleanup evidence=%+v; want exited process, unconfirmed guest shutdown, and verified process/socket cleanup", cleanup)
	}
	for _, path := range []string{config.QEMU.QMPPath, config.ControlSocketPath} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stale run socket %q remains after namespace recovery: %v", filepath.Base(path), err)
		}
	}
	journal, err := ReadJournal(filepath.Join(runDir, "journal"), config.RunID)
	if err != nil || journal.Finalization != "complete" || journal.Outcome != OutcomeHostInterrupted {
		t.Fatalf("namespace recovery journal=%+v error=%v; want complete HOST_INTERRUPTED", journal, err)
	}
}

func TestLinuxPIDNamespaceSupervisorHelper(t *testing.T) {
	if os.Getenv(pidNamespaceHelperEnv) != "1" {
		return
	}
	runDir := os.Getenv(pidNamespaceRunDirEnv)
	qmpPath := filepath.Join(runDir, "qmp.sock")
	command, err := qemuCommand("/bin/sh", []string{
		os.Getenv(pidNamespaceScriptEnv), os.Getenv(pidNamespacePIDEnv),
		os.Getenv(pidNamespaceSetSIDEnv), os.Getenv(pidNamespaceSleepEnv),
	}, QEMUProcessContainmentLinuxPIDNamespace)
	if err != nil {
		t.Fatal(err)
	}
	command.Dir = runDir
	command.SysProcAttr = qemuProcessSysProcAttrForContainment(QEMUProcessContainmentLinuxPIDNamespace)
	if _, err := startQEMUProcess(command); err != nil {
		t.Fatal(err)
	}
	if _, err := persistQEMUProcessIdentity(runDir, command, qmpPath); err != nil {
		t.Fatal(err)
	}
	select {}
}

func TestStartAndStopThroughLinuxPIDNamespace(t *testing.T) {
	if err := checkQEMUProcessContainment(context.Background(), QEMUProcessContainmentLinuxPIDNamespace); err != nil {
		t.Skipf("Linux PID namespace unavailable in this host: %v", err)
	}
	dir := t.TempDir()
	qmpPath := filepath.Join(dir, "qmp.sock")
	program := writeQEMUHelperProgram(t, dir, qmpPath, "graceful", "", "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	process, err := Start(ctx, Config{
		Program: program, ProcessContainment: QEMUProcessContainmentLinuxPIDNamespace,
		QMPPath: qmpPath, Stdout: filepath.Join(dir, "stdout.log"), Stderr: filepath.Join(dir, "stderr.log"),
		QMPLogPath: filepath.Join(dir, "qmp.jsonl"), ConnectTimeout: time.Second,
		CommandTimeout: 300 * time.Millisecond, GracefulStopTimeout: 5 * time.Second,
		QMPQuitTimeout: time.Second, TERMTimeout: time.Second, KILLTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("Start with Linux PID namespace: %v", err)
	}
	identity, status, err := inspectQEMUProcessIdentity(dir, qmpPath)
	if err != nil || status != qemuProcessActive || identity.PID != process.PID() || identity.Executable != process.cmd.Path {
		process.Stop(context.Background())
		t.Fatalf("namespace process identity=%+v status=%q error=%v", identity, status, err)
	}
	if !strings.Contains(filepath.Base(identity.Executable), "unshare") {
		process.Stop(context.Background())
		t.Fatalf("process identity executable=%q; want unshare wrapper", identity.Executable)
	}
	result := process.Stop(context.Background())
	if !result.ProcessExited || result.Forced || result.Method != "guest-powerdown" || result.ExitCode != 0 {
		t.Fatalf("contained QEMU stop result=%+v", result)
	}
	if _, status, err := inspectQEMUProcessIdentity(dir, qmpPath); err != nil || status != qemuProcessGone {
		t.Fatalf("namespace identity after graceful stop status=%q error=%v; want gone", status, err)
	}
}

func findLinuxPIDNamespaceProcess(pidInNamespace int, marker string) (linuxProcessInstance, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return linuxProcessInstance{}, err
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		status, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "status"))
		if err != nil {
			continue
		}
		var namespacePID int
		for _, line := range strings.Split(string(status), "\n") {
			if !strings.HasPrefix(line, "NSpid:") {
				continue
			}
			values := strings.Fields(strings.TrimPrefix(line, "NSpid:"))
			if len(values) == 0 {
				break
			}
			namespacePID, err = strconv.Atoi(values[len(values)-1])
			break
		}
		if err != nil || namespacePID != pidInNamespace {
			continue
		}
		commandLine, err := readLinuxProcessCommandLine(pid)
		if err != nil || !containsString(commandLine, marker) {
			continue
		}
		stat, err := readLinuxProcessStat(pid)
		if err != nil || stat.state == "Z" || stat.state == "X" {
			continue
		}
		return linuxProcessInstance{pid: pid, startTimeTicks: stat.startTimeTicks}, nil
	}
	return linuxProcessInstance{}, fmt.Errorf("namespace PID %d with marker %q is not visible", pidInNamespace, marker)
}

func waitForLinuxProcessGone(pid int, startTime uint64, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		stat, err := readLinuxProcessStat(pid)
		if errors.Is(err, os.ErrNotExist) || (err == nil && (stat.startTimeTicks != startTime || stat.state == "Z" || stat.state == "X")) {
			return nil
		}
		if err != nil {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("process %d with start time %d remained alive", pid, startTime)
}

func containsString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func setChildSubreaperForNamespaceTest(t *testing.T) {
	t.Helper()
	const prGetChildSubreaper = 37
	const prSetChildSubreaper = 36
	var previous int32
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prGetChildSubreaper, uintptr(unsafe.Pointer(&previous)), 0, 0, 0, 0)
	if errno != 0 {
		t.Fatalf("read child-subreaper state: %v", errno)
	}
	_, _, errno = syscall.Syscall6(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0, 0, 0, 0)
	if errno != 0 {
		t.Fatalf("enable child-subreaper state: %v", errno)
	}
	t.Cleanup(func() {
		_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetChildSubreaper, uintptr(previous), 0, 0, 0, 0)
		if errno != 0 {
			t.Errorf("restore child-subreaper state: %v", errno)
		}
	})
}

func reapLinuxNamespaceChild(pid int) error {
	var status syscall.WaitStatus
	waited, err := syscall.Wait4(pid, &status, syscall.WNOHANG, nil)
	if errors.Is(err, syscall.ECHILD) {
		return nil
	}
	if err != nil {
		return err
	}
	if waited == 0 {
		return fmt.Errorf("process %d was not ready to reap", pid)
	}
	return nil
}
