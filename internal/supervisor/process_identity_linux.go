//go:build linux

package supervisor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const qemuProcessIdentityVersion = 1

type qemuProcessIdentity struct {
	Version         int    `json:"version"`
	PID             int    `json:"pid"`
	ProcessGroup    int    `json:"process_group"`
	StartTimeTicks  uint64 `json:"start_time_ticks"`
	BootID          string `json:"boot_id"`
	Executable      string `json:"executable"`
	ArgumentsSHA256 string `json:"arguments_sha256"`
	QMPPath         string `json:"qmp_path"`
}

type qemuProcessIdentityStatus string

const (
	qemuProcessActive      qemuProcessIdentityStatus = "active"
	qemuProcessGone        qemuProcessIdentityStatus = "gone"
	qemuProcessMismatch    qemuProcessIdentityStatus = "identity_mismatch"
	qemuProcessUnsupported qemuProcessIdentityStatus = "unsupported"
)

const qemuProcessIdentityFilename = "qemu-process.json"
const maxLinuxIdentitySize = 16 << 10

func qemuProcessSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
}

func startQEMUProcess(cmd *exec.Cmd) (func(), error) {
	started := make(chan error, 1)
	release := make(chan struct{})
	go func() {
		// Linux sends Pdeathsig when the creating OS thread exits, so pin this
		// thread until QEMU has been reaped to match the supervisor's lifetime.
		runtime.LockOSThread()
		err := cmd.Start()
		started <- err
		if err == nil {
			<-release
		}
		runtime.UnlockOSThread()
	}()
	if err := <-started; err != nil {
		return nil, err
	}
	var once sync.Once
	return func() { once.Do(func() { close(release) }) }, nil
}

func persistQEMUProcessIdentity(runDir string, cmd *exec.Cmd, qmpPath string) (bool, error) {
	if cmd == nil || cmd.Process == nil || runDir == "" {
		return false, errors.New("supervisor: QEMU process identity inputs are incomplete")
	}
	if err := requirePrivateDirectory(runDir); err != nil {
		return false, fmt.Errorf("supervisor: QEMU process identity run directory: %w", err)
	}
	if !filepath.IsAbs(qmpPath) || filepath.Clean(qmpPath) != qmpPath {
		return false, errors.New("supervisor: QEMU process identity QMP path must be absolute and clean")
	}
	if !qmpPathWithinRunDir(runDir, qmpPath) {
		return false, errors.New("supervisor: QEMU process identity QMP path must be within the run directory")
	}
	if isScriptExecutable(cmd.Path) {
		// Test shims and local wrappers can exec a different program. They cannot
		// provide a stable process identity for later orphan inspection.
		return false, nil
	}
	identity, err := captureQEMUProcessIdentity(cmd.Process.Pid, cmd.Process.Pid, cmd.Path, cmd.Args, qmpPath)
	if err != nil {
		return false, err
	}
	encoded, err := json.Marshal(identity)
	if err != nil {
		return false, fmt.Errorf("encode process identity: %w", err)
	}
	path := filepath.Join(runDir, qemuProcessIdentityFilename)
	if _, err := os.Lstat(path); err == nil {
		return false, errors.New("QEMU process identity file already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("inspect process identity path: %w", err)
	}
	temp, err := os.CreateTemp(runDir, ".qemu-process-identity-*")
	if err != nil {
		return false, fmt.Errorf("create process identity temporary file: %w", err)
	}
	tempPath := temp.Name()
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = os.Remove(tempPath)
		}
	}()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return false, fmt.Errorf("secure process identity temporary file: %w", err)
	}
	if _, err := temp.Write(encoded); err != nil {
		_ = temp.Close()
		return false, fmt.Errorf("write process identity: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return false, fmt.Errorf("sync process identity: %w", err)
	}
	if err := temp.Close(); err != nil {
		return false, fmt.Errorf("close process identity: %w", err)
	}
	if err := os.Link(tempPath, path); err != nil {
		return false, fmt.Errorf("commit process identity without replacement: %w", err)
	}
	if err := os.Remove(tempPath); err != nil {
		_ = os.Remove(path)
		return false, fmt.Errorf("remove process identity temporary file: %w", err)
	}
	removeTemp = false
	if err := syncDirectory(runDir); err != nil {
		_ = os.Remove(path)
		return false, fmt.Errorf("sync process identity directory: %w", err)
	}
	return true, nil
}

func isScriptExecutable(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	var prefix [2]byte
	_, err = io.ReadFull(file, prefix[:])
	return err == nil && prefix == [2]byte{'#', '!'}
}

func captureQEMUProcessIdentity(pid, expectedProcessGroup int, executable string, args []string, qmpPath string) (qemuProcessIdentity, error) {
	if pid <= 0 || expectedProcessGroup <= 0 || executable == "" || len(args) == 0 || !filepath.IsAbs(qmpPath) || filepath.Clean(qmpPath) != qmpPath {
		return qemuProcessIdentity{}, errors.New("supervisor: invalid QEMU process identity input")
	}
	stat, err := readLinuxProcessStat(pid)
	if err != nil {
		return qemuProcessIdentity{}, err
	}
	if stat.processGroup != expectedProcessGroup {
		return qemuProcessIdentity{}, fmt.Errorf("supervisor: QEMU process group is %d, expected %d", stat.processGroup, expectedProcessGroup)
	}
	bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return qemuProcessIdentity{}, fmt.Errorf("read Linux boot ID: %w", err)
	}
	bootIDText := strings.TrimSpace(string(bootID))
	if bootIDText == "" {
		return qemuProcessIdentity{}, errors.New("supervisor: Linux boot ID is empty")
	}
	executablePath, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return qemuProcessIdentity{}, fmt.Errorf("resolve QEMU executable: %w", err)
	}
	actualExecutable, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return qemuProcessIdentity{}, fmt.Errorf("read QEMU executable identity: %w", err)
	}
	if actualExecutable != executablePath {
		return qemuProcessIdentity{}, errors.New("supervisor: launched executable does not match the process executable")
	}
	actualArgs, err := readLinuxProcessCommandLine(pid)
	if err != nil {
		return qemuProcessIdentity{}, fmt.Errorf("read QEMU argument identity: %w", err)
	}
	if argumentsDigest(actualArgs) != argumentsDigest(args) {
		return qemuProcessIdentity{}, errors.New("supervisor: launched arguments do not match the process command line")
	}
	return qemuProcessIdentity{
		Version: qemuProcessIdentityVersion, PID: pid, ProcessGroup: expectedProcessGroup,
		StartTimeTicks: stat.startTimeTicks, BootID: bootIDText, Executable: executablePath,
		ArgumentsSHA256: argumentsDigest(actualArgs), QMPPath: qmpPath,
	}, nil
}

func readLinuxProcessCommandLine(pid int) ([]string, error) {
	return readLinuxProcessCommandLineWith(func() ([]byte, error) {
		return os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	})
}

func readLinuxProcessCommandLineWith(read func() ([]byte, error)) ([]string, error) {
	if read == nil {
		return nil, errors.New("supervisor: Linux process command-line reader is required")
	}
	deadline := time.Now().Add(250 * time.Millisecond)
	for {
		commandLine, err := read()
		if err != nil {
			return nil, err
		}
		args, err := splitLinuxCommandLine(commandLine)
		if err == nil {
			return args, nil
		}
		if !time.Now().Before(deadline) {
			return nil, err
		}
		time.Sleep(time.Millisecond)
	}
}

func inspectQEMUProcessIdentity(runDir, qmpPath string) (qemuProcessIdentity, qemuProcessIdentityStatus, error) {
	if err := requirePrivateDirectory(runDir); err != nil {
		return qemuProcessIdentity{}, "", err
	}
	if !filepath.IsAbs(qmpPath) || filepath.Clean(qmpPath) != qmpPath {
		return qemuProcessIdentity{}, "", errors.New("supervisor: expected QMP path must be absolute and clean")
	}
	if !qmpPathWithinRunDir(runDir, qmpPath) {
		return qemuProcessIdentity{}, "", errors.New("supervisor: expected QMP path must be within the run directory")
	}
	identity, err := readLinuxQEMUProcessIdentity(runDir)
	if err != nil {
		return qemuProcessIdentity{}, "", fmt.Errorf("read QEMU process identity: %w", err)
	}
	if identity.Version != qemuProcessIdentityVersion || identity.PID <= 0 || identity.ProcessGroup != identity.PID ||
		identity.StartTimeTicks == 0 || identity.BootID == "" || identity.Executable == "" ||
		!validSHA256Hex(identity.ArgumentsSHA256) || identity.QMPPath != qmpPath {
		return qemuProcessIdentity{}, "", errors.New("supervisor: QEMU process identity record is invalid or belongs to another run")
	}
	bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return identity, "", fmt.Errorf("read Linux boot ID: %w", err)
	}
	if strings.TrimSpace(string(bootID)) != identity.BootID {
		return identity, qemuProcessGone, nil
	}
	stat, err := readLinuxProcessStat(identity.PID)
	if errors.Is(err, os.ErrNotExist) {
		return identity, qemuProcessGone, nil
	}
	if err != nil {
		return identity, "", err
	}
	if stat.state == "Z" || stat.state == "X" {
		return identity, qemuProcessGone, nil
	}
	if stat.processGroup != identity.ProcessGroup || stat.startTimeTicks != identity.StartTimeTicks {
		return identity, qemuProcessMismatch, nil
	}
	executable, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", identity.PID))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return identity, qemuProcessGone, nil
		}
		return identity, "", fmt.Errorf("read process executable: %w", err)
	}
	if executable != identity.Executable {
		return identity, qemuProcessMismatch, nil
	}
	args, err := readLinuxProcessCommandLine(identity.PID)
	if err != nil {
		status, recheckErr := classifyProcessAfterCommandLineError(identity, err, readLinuxProcessStat)
		return identity, status, recheckErr
	}
	if argumentsDigest(args) != identity.ArgumentsSHA256 {
		return identity, qemuProcessMismatch, nil
	}
	return identity, qemuProcessActive, nil
}

func recordedQEMUProcessIdentityQMPPath(runDir string) (string, error) {
	if !filepath.IsAbs(runDir) || filepath.Clean(runDir) != runDir {
		return "", errors.New("supervisor: invalid QEMU process identity run directory")
	}
	identity, err := readLinuxQEMUProcessIdentity(runDir)
	if err != nil {
		return "", err
	}
	if identity.Version != qemuProcessIdentityVersion || identity.PID <= 0 || identity.ProcessGroup != identity.PID ||
		identity.StartTimeTicks == 0 || identity.BootID == "" || identity.Executable == "" ||
		!validSHA256Hex(identity.ArgumentsSHA256) || !filepath.IsAbs(identity.QMPPath) ||
		filepath.Clean(identity.QMPPath) != identity.QMPPath || !qmpPathWithinRunDir(runDir, identity.QMPPath) {
		return "", errors.New("supervisor: QEMU process identity record is invalid or not bound to its run directory")
	}
	return identity.QMPPath, nil
}

func readLinuxQEMUProcessIdentity(runDir string) (qemuProcessIdentity, error) {
	if err := requirePrivateDirectory(runDir); err != nil {
		return qemuProcessIdentity{}, err
	}
	path := filepath.Join(runDir, qemuProcessIdentityFilename)
	info, err := os.Lstat(path)
	if err != nil {
		return qemuProcessIdentity{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 ||
		info.Size() <= 0 || info.Size() > maxLinuxIdentitySize {
		return qemuProcessIdentity{}, errors.New("supervisor: QEMU process identity must be a bounded private regular file")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Getuid()) {
		return qemuProcessIdentity{}, errors.New("supervisor: QEMU process identity file is not owned by this user")
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return qemuProcessIdentity{}, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || opened.Mode().Perm()&0o077 != 0 ||
		!os.SameFile(info, opened) || opened.Size() <= 0 || opened.Size() > maxLinuxIdentitySize {
		if err != nil {
			return qemuProcessIdentity{}, err
		}
		return qemuProcessIdentity{}, errors.New("supervisor: QEMU process identity changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxLinuxIdentitySize+1))
	if err != nil {
		return qemuProcessIdentity{}, err
	}
	if len(data) == 0 || len(data) > maxLinuxIdentitySize || int64(len(data)) != opened.Size() {
		return qemuProcessIdentity{}, errors.New("supervisor: QEMU process identity size changed while reading")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var identity qemuProcessIdentity
	if err := decoder.Decode(&identity); err != nil {
		return qemuProcessIdentity{}, fmt.Errorf("decode QEMU process identity: %w", err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return qemuProcessIdentity{}, errors.New("supervisor: QEMU process identity contains trailing data")
	}
	return identity, nil
}

func classifyProcessAfterCommandLineError(identity qemuProcessIdentity, commandLineErr error, readStat func(int) (linuxProcessStat, error)) (qemuProcessIdentityStatus, error) {
	stat, err := readStat(identity.PID)
	if errors.Is(err, os.ErrNotExist) {
		return qemuProcessGone, nil
	}
	if err != nil {
		return "", errors.Join(
			fmt.Errorf("read process arguments: %w", commandLineErr),
			fmt.Errorf("recheck process after argument read: %w", err),
		)
	}
	if stat.state == "Z" || stat.state == "X" {
		return qemuProcessGone, nil
	}
	if stat.processGroup != identity.ProcessGroup || stat.startTimeTicks != identity.StartTimeTicks {
		return qemuProcessMismatch, nil
	}
	return "", fmt.Errorf("read process arguments: %w", commandLineErr)
}

type linuxProcessStat struct {
	parentPID      int
	state          string
	processGroup   int
	startTimeTicks uint64
}

func readLinuxProcessStat(pid int) (linuxProcessStat, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return linuxProcessStat{}, err
	}
	return parseLinuxProcessStat(data)
}

func parseLinuxProcessStat(data []byte) (linuxProcessStat, error) {
	closeParen := bytes.LastIndexByte(data, ')')
	if closeParen < 0 || closeParen+1 >= len(data) {
		return linuxProcessStat{}, errors.New("supervisor: malformed Linux process stat")
	}
	fields := strings.Fields(string(data[closeParen+1:]))
	if len(fields) <= 19 {
		return linuxProcessStat{}, errors.New("supervisor: incomplete Linux process stat")
	}
	parentPID, err := strconv.Atoi(fields[1])
	if err != nil || parentPID < 0 {
		return linuxProcessStat{}, errors.New("supervisor: invalid Linux parent process ID")
	}
	processGroup, err := strconv.Atoi(fields[2])
	if err != nil || processGroup < 0 {
		return linuxProcessStat{}, errors.New("supervisor: invalid Linux process group")
	}
	startTime, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || startTime == 0 {
		return linuxProcessStat{}, errors.New("supervisor: invalid Linux process start time")
	}
	return linuxProcessStat{parentPID: parentPID, state: fields[0], processGroup: processGroup, startTimeTicks: startTime}, nil
}

func splitLinuxCommandLine(data []byte) ([]string, error) {
	if len(data) == 0 || data[len(data)-1] != 0 {
		return nil, errors.New("supervisor: malformed Linux process command line")
	}
	fields := strings.Split(string(data[:len(data)-1]), "\x00")
	if len(fields) == 0 {
		return nil, errors.New("supervisor: empty Linux process command line")
	}
	for _, field := range fields {
		if field == "" {
			return nil, errors.New("supervisor: empty Linux process argument")
		}
	}
	return fields, nil
}

func argumentsDigest(args []string) string {
	hash := sha256.New()
	for _, arg := range args {
		_, _ = io.WriteString(hash, arg)
		_, _ = hash.Write([]byte{0})
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func qmpPathWithinRunDir(runDir, qmpPath string) bool {
	relative, err := filepath.Rel(runDir, qmpPath)
	return err == nil && relative != ".." && !filepath.IsAbs(relative) && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}
