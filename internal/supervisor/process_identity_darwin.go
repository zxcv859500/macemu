//go:build darwin

package supervisor

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	qemuProcessIdentityVersion = 1
	maxDarwinIdentitySize      = 16 << 10
)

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

type darwinProcessInfo struct {
	processGroup   int
	startTimeTicks uint64
	state          string
	command        string
}

func qemuProcessSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

func startQEMUProcess(cmd *exec.Cmd) (func(), error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return func() {}, nil
}

func persistQEMUProcessIdentity(runDir string, cmd *exec.Cmd, qmpPath string) (bool, error) {
	if cmd == nil || cmd.Process == nil || !filepath.IsAbs(runDir) || filepath.Clean(runDir) != runDir {
		return false, errors.New("supervisor: QEMU process identity inputs are incomplete")
	}
	if err := requirePrivateDirectory(runDir); err != nil {
		return false, fmt.Errorf("supervisor: QEMU process identity run directory: %w", err)
	}
	if !filepath.IsAbs(qmpPath) || filepath.Clean(qmpPath) != qmpPath || !darwinQMPPathWithinRunDir(runDir, qmpPath) {
		return false, errors.New("supervisor: QEMU process identity QMP path must be inside the run directory")
	}
	if darwinScriptExecutable(cmd.Path) {
		// A shell wrapper may replace itself with another executable after Start.
		// It cannot provide a stable process identity for orphan recovery.
		return false, nil
	}
	bootID, err := darwinBootID()
	if err != nil {
		return false, fmt.Errorf("read Darwin boot identity: %w", err)
	}
	process, err := captureDarwinProcessInfo(cmd.Process.Pid, cmd.Process.Pid, cmd.Path, cmd.Args)
	if err != nil {
		return false, fmt.Errorf("capture QEMU process identity: %w", err)
	}
	identity := qemuProcessIdentity{
		Version: qemuProcessIdentityVersion, PID: cmd.Process.Pid,
		ProcessGroup: cmd.Process.Pid, StartTimeTicks: process.startTimeTicks,
		BootID: bootID, Executable: cmd.Path,
		ArgumentsSHA256: darwinArgumentsDigest(strings.Join(cmd.Args, " ")),
		QMPPath:         qmpPath,
	}
	encoded, err := json.Marshal(identity)
	if err != nil {
		return false, fmt.Errorf("encode QEMU process identity: %w", err)
	}
	path := filepath.Join(runDir, qemuProcessIdentityFilename)
	if _, err := os.Lstat(path); err == nil {
		return false, errors.New("QEMU process identity file already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("inspect process identity path: %w", err)
	}
	if err := createDarwinIdentityFile(runDir, path, encoded); err != nil {
		return false, fmt.Errorf("persist QEMU process identity: %w", err)
	}
	if err := recordDarwinDescendantIdentities(runDir, identity, nil); err != nil {
		_ = os.Remove(filepath.Join(runDir, darwinDescendantRecordFilename))
		_ = os.Remove(path)
		_ = syncDirectory(runDir)
		return false, fmt.Errorf("initialize Darwin QEMU descendant record: %w", err)
	}
	return true, nil
}

func inspectQEMUProcessIdentity(runDir, qmpPath string) (qemuProcessIdentity, qemuProcessIdentityStatus, error) {
	if !filepath.IsAbs(runDir) || filepath.Clean(runDir) != runDir ||
		!filepath.IsAbs(qmpPath) || filepath.Clean(qmpPath) != qmpPath || !darwinQMPPathWithinRunDir(runDir, qmpPath) {
		return qemuProcessIdentity{}, "", errors.New("supervisor: invalid Darwin process identity paths")
	}
	if err := requirePrivateDirectory(runDir); err != nil {
		return qemuProcessIdentity{}, "", err
	}
	identity, err := readDarwinProcessIdentity(filepath.Join(runDir, qemuProcessIdentityFilename))
	if err != nil {
		return qemuProcessIdentity{}, "", err
	}
	if identity.Version != qemuProcessIdentityVersion || identity.PID <= 0 || identity.ProcessGroup != identity.PID ||
		identity.StartTimeTicks == 0 || identity.BootID == "" || identity.Executable == "" ||
		!filepath.IsAbs(identity.Executable) || identity.ArgumentsSHA256 == "" || identity.QMPPath != qmpPath ||
		!darwinQMPPathWithinRunDir(runDir, identity.QMPPath) {
		return identity, "", errors.New("supervisor: Darwin process identity record is invalid or belongs to a different run")
	}
	currentBootID, err := darwinBootID()
	if err != nil {
		return identity, "", fmt.Errorf("read Darwin boot identity: %w", err)
	}
	if currentBootID != identity.BootID {
		return identity, qemuProcessGone, nil
	}
	process, err := readDarwinProcessInfo(identity.PID)
	if errors.Is(err, os.ErrNotExist) {
		return identity, qemuProcessGone, nil
	}
	if err != nil {
		return identity, "", err
	}
	if strings.HasPrefix(process.state, "Z") {
		return identity, qemuProcessGone, nil
	}
	if process.processGroup != identity.ProcessGroup || process.startTimeTicks != identity.StartTimeTicks ||
		!darwinCommandMatchesIdentity(process.command, identity) {
		return identity, qemuProcessMismatch, nil
	}
	return identity, qemuProcessActive, nil
}

func recordedQEMUProcessIdentityQMPPath(runDir string) (string, error) {
	if !filepath.IsAbs(runDir) || filepath.Clean(runDir) != runDir {
		return "", errors.New("supervisor: invalid Darwin QEMU process identity run directory")
	}
	if err := requirePrivateDirectory(runDir); err != nil {
		return "", err
	}
	identity, err := readDarwinProcessIdentity(filepath.Join(runDir, qemuProcessIdentityFilename))
	if err != nil {
		return "", err
	}
	if identity.Version != qemuProcessIdentityVersion || identity.PID <= 0 || identity.ProcessGroup != identity.PID ||
		identity.StartTimeTicks == 0 || identity.BootID == "" || identity.Executable == "" ||
		!validSHA256Hex(identity.ArgumentsSHA256) || !filepath.IsAbs(identity.QMPPath) ||
		filepath.Clean(identity.QMPPath) != identity.QMPPath || !darwinQMPPathWithinRunDir(runDir, identity.QMPPath) {
		return "", errors.New("supervisor: Darwin QEMU process identity is invalid or not bound to its run directory")
	}
	return identity.QMPPath, nil
}

func captureDarwinProcessInfo(pid, expectedProcessGroup int, executable string, args []string) (darwinProcessInfo, error) {
	if pid <= 0 || expectedProcessGroup <= 0 || executable == "" || len(args) == 0 {
		return darwinProcessInfo{}, errors.New("supervisor: invalid Darwin process identity input")
	}
	deadline := time.Now().Add(250 * time.Millisecond)
	var lastErr error
	for {
		process, err := readDarwinProcessInfo(pid)
		if err == nil && process.processGroup == expectedProcessGroup &&
			process.command == strings.Join(args, " ") && process.startTimeTicks > 0 {
			return process, nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			lastErr = err
		} else if err == nil {
			lastErr = errors.New("Darwin process command or process group did not match the launched QEMU")
		}
		if !time.Now().Before(deadline) {
			if lastErr == nil {
				lastErr = errors.New("Darwin process exited before identity capture")
			}
			return darwinProcessInfo{}, lastErr
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func readDarwinProcessInfo(pid int) (darwinProcessInfo, error) {
	if pid <= 0 {
		return darwinProcessInfo{}, errors.New("supervisor: invalid Darwin process ID")
	}
	command := exec.Command("/bin/ps", "-ww", "-p", strconv.Itoa(pid), "-o", "pgid=,stat=,command=")
	command.Env = darwinCommandEnvironment()
	output, err := command.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && len(output) == 0 && len(exitErr.Stderr) == 0 {
			return darwinProcessInfo{}, os.ErrNotExist
		}
		return darwinProcessInfo{}, fmt.Errorf("inspect Darwin process %d with ps: %w", pid, err)
	}
	if len(bytes.TrimSpace(output)) == 0 {
		return darwinProcessInfo{}, os.ErrNotExist
	}
	process, err := parseDarwinProcessInfo(output)
	if err != nil {
		return darwinProcessInfo{}, err
	}
	process.startTimeTicks, err = readDarwinProcessStartTime(pid)
	if err != nil {
		return darwinProcessInfo{}, err
	}
	return process, nil
}

func parseDarwinProcessInfo(output []byte) (darwinProcessInfo, error) {
	fields := strings.Fields(string(output))
	if len(fields) < 3 {
		return darwinProcessInfo{}, errors.New("supervisor: malformed Darwin ps process record")
	}
	processGroup, err := strconv.Atoi(fields[0])
	if err != nil || processGroup <= 0 {
		return darwinProcessInfo{}, errors.New("supervisor: invalid Darwin process group")
	}
	state := fields[1]
	command := strings.Join(fields[2:], " ")
	if state == "" || command == "" {
		return darwinProcessInfo{}, errors.New("supervisor: incomplete Darwin process record")
	}
	return darwinProcessInfo{
		processGroup: processGroup, state: state, command: command,
	}, nil
}

func readDarwinProcessStartTime(pid int) (uint64, error) {
	// kern.proc.pid returns kinfo_proc, whose first field is extern_proc's
	// timeval start time. Reading this kernel timestamp avoids ps's one-second
	// lstart precision when distinguishing a reused PID.
	data, err := syscall.Sysctl("kern.proc.pid." + strconv.Itoa(pid))
	if err != nil {
		if errors.Is(err, syscall.ESRCH) || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.EINVAL) {
			return 0, os.ErrNotExist
		}
		return 0, fmt.Errorf("read Darwin process %d start time: %w", pid, err)
	}
	if len(data) < 12 {
		return 0, errors.New("supervisor: Darwin kernel process record is truncated")
	}
	seconds := binary.LittleEndian.Uint64([]byte(data[:8]))
	microseconds := binary.LittleEndian.Uint32([]byte(data[8:12]))
	if seconds == 0 || microseconds >= 1_000_000 || seconds > (^uint64(0)-uint64(microseconds))/1_000_000 {
		return 0, errors.New("supervisor: invalid Darwin kernel process start time")
	}
	return seconds*1_000_000 + uint64(microseconds), nil
}

func readDarwinProcessIdentity(path string) (qemuProcessIdentity, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return qemuProcessIdentity{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 ||
		info.Size() < 0 || info.Size() > maxDarwinIdentitySize {
		return qemuProcessIdentity{}, errors.New("supervisor: Darwin process identity must be a bounded private regular file")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Getuid()) {
		return qemuProcessIdentity{}, errors.New("supervisor: Darwin process identity file is not owned by this user")
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return qemuProcessIdentity{}, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || opened.Mode().Perm()&0o077 != 0 ||
		!os.SameFile(info, opened) || opened.Size() > maxDarwinIdentitySize {
		if err != nil {
			return qemuProcessIdentity{}, err
		}
		return qemuProcessIdentity{}, errors.New("supervisor: Darwin process identity changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxDarwinIdentitySize+1))
	if err != nil {
		return qemuProcessIdentity{}, err
	}
	if len(data) > maxDarwinIdentitySize || int64(len(data)) != opened.Size() {
		return qemuProcessIdentity{}, errors.New("supervisor: Darwin process identity size changed while reading")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var identity qemuProcessIdentity
	if err := decoder.Decode(&identity); err != nil {
		return qemuProcessIdentity{}, fmt.Errorf("decode Darwin process identity: %w", err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return qemuProcessIdentity{}, errors.New("supervisor: Darwin process identity contains trailing data")
	}
	return identity, nil
}

func createDarwinIdentityFile(runDir, path string, data []byte) error {
	temp, err := os.CreateTemp(runDir, ".qemu-process-identity-*")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Link(tempPath, path); err != nil {
		return err
	}
	if err := os.Remove(tempPath); err != nil {
		_ = os.Remove(path)
		return err
	}
	return syncDirectory(runDir)
}

func darwinBootID() (string, error) {
	command := exec.Command("/usr/sbin/sysctl", "-n", "kern.boottime")
	command.Env = darwinCommandEnvironment()
	output, err := command.Output()
	if err != nil {
		return "", fmt.Errorf("read kern.boottime: %w", err)
	}
	marker := []byte("sec =")
	index := bytes.Index(output, marker)
	if index < 0 {
		return "", errors.New("supervisor: malformed kern.boottime value")
	}
	fields := strings.Fields(string(output[index+len(marker):]))
	if len(fields) == 0 {
		return "", errors.New("supervisor: kern.boottime has no seconds value")
	}
	seconds, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || seconds <= 0 {
		return "", errors.New("supervisor: invalid kern.boottime seconds")
	}
	return strconv.FormatInt(seconds, 10), nil
}

func darwinArgumentsDigest(command string) string {
	digest := sha256.Sum256([]byte(command))
	return hex.EncodeToString(digest[:])
}

func darwinCommandMatchesIdentity(command string, identity qemuProcessIdentity) bool {
	return (command == identity.Executable || strings.HasPrefix(command, identity.Executable+" ")) &&
		darwinArgumentsDigest(command) == identity.ArgumentsSHA256
}

func darwinQMPPathWithinRunDir(runDir, qmpPath string) bool {
	relative, err := filepath.Rel(runDir, qmpPath)
	return err == nil && relative != ".." && !filepath.IsAbs(relative) &&
		!strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func darwinScriptExecutable(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	var prefix [2]byte
	_, err = io.ReadFull(file, prefix[:])
	return err == nil && prefix == [2]byte{'#', '!'}
}

func darwinCommandEnvironment() []string {
	environment := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "LC_ALL=") || strings.HasPrefix(entry, "LANG=") {
			continue
		}
		environment = append(environment, entry)
	}
	return append(environment, "LC_ALL=C")
}
