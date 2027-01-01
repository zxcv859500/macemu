package guestprobe

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	macOSAccountBootstrapTimeout               = 10 * time.Minute
	macOSAccountBootstrapRetryCount            = 1
	macOSAccountBootstrapReconnectTimeout      = 2 * time.Minute
	macOSAccountBootstrapReconnectInterval     = 2 * time.Second
	macOSAccountBootstrapReconnectProbeTimeout = 5 * time.Second
	macOSAccountBootstrapToken                 = "MACEMU_FIRST_BOOT_ACCOUNT_V1_OK"
	macOSAccountBootstrapName                  = "macemu"
	macOSAccountScriptSHA256                   = "db27a76d86aa582cc4a2f972dd839884d91f40271fcb85f810ab3ee94e45a5ad"
	macOSBuildVolumeScriptSHA256               = "85ea03b585cae6faf6caacceb3e4bf6b5f7c85e59b49805732a615df6f20def7"
	MacOSBuildVolumeModeRAM                    = "ram"
	MacOSBuildVolumeModeSparse                 = "sparse"
)

// MacOSAccountBootstrapRequest binds the first-account setup operation to the
// root SSH identity and the exact in-repository account/build-volume scripts.
type MacOSAccountBootstrapRequest struct {
	SSHProgram           string
	ResourceRoot         string
	Port                 int
	Credentials          Credentials
	RunDir               string
	ExpectedOSVersion    string
	ExpectedOSBuild      string
	ExpectedArchitecture string
	BuildVolumeMode      string
	Timeout              time.Duration
}

// MacOSAccountBootstrapResult contains guest account, SSH, and build-volume
// state. It never includes key bytes or host credential paths.
type MacOSAccountBootstrapResult struct {
	Username                       string `json:"username"`
	UID                            int    `json:"uid"`
	Created                        bool   `json:"created"`
	AccountKind                    string `json:"account_kind"`
	RemoteLogin                    bool   `json:"remote_login"`
	SSHServiceReady                bool   `json:"ssh_service_ready"`
	ManagedAccountSSHAuthenticated bool   `json:"managed_account_ssh_authenticated"`
	BuildVolume                    string `json:"build_volume"`
	BuildVolumeMaxBytes            uint64 `json:"build_volume_max_bytes"`
	BuildVolumeStorage             string `json:"build_volume_storage"`
}

// BootstrapMacOSAccount creates or verifies the macemu admin account,
// installs the public half of the existing root bootstrap key, prepares the
// guest's selected APFS build volume, and verifies SSH login as the managed
// account. The SystemConfiguration Remote Login flag is reported separately. The scripts
// and public key are streamed in one bounded tar archive over strict SSH; no
// key file or package is materialized on the Cloud host.
func BootstrapMacOSAccount(ctx context.Context, request MacOSAccountBootstrapRequest) (MacOSAccountBootstrapResult, error) {
	if ctx == nil || ctx.Err() != nil {
		if ctx == nil {
			return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_INVALID", errors.New("context is required"))
		}
		return MacOSAccountBootstrapResult{}, ctx.Err()
	}
	if request.Credentials.Username != "root" {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_INVALID", errors.New("first-account bootstrap requires the pinned root SSH identity"))
	}
	if request.Timeout <= 0 || request.Timeout > macOSAccountBootstrapTimeout {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_INVALID", fmt.Errorf("bootstrap timeout must be between 1ns and %s", macOSAccountBootstrapTimeout))
	}
	buildVolumeMode, err := normalizeMacOSBuildVolumeMode(request.BuildVolumeMode)
	if err != nil {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_INVALID", err)
	}
	request.BuildVolumeMode = buildVolumeMode
	sshRequest := Request{
		SSHProgram: request.SSHProgram, Port: request.Port, Credentials: request.Credentials,
		RunDir: request.RunDir, ExpectedOSVersion: request.ExpectedOSVersion,
		ExpectedOSBuild: request.ExpectedOSBuild, ExpectedArchitecture: request.ExpectedArchitecture,
		Timeout: min(request.Timeout, maximumSSHTimeout),
	}
	if err := validateRequest(sshRequest); err != nil {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_INVALID", err)
	}
	root, err := filepath.Abs(request.ResourceRoot)
	if err != nil || filepath.Clean(root) != root {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_INVALID", errors.New("bootstrap resource root must be an absolute clean directory"))
	}
	rootInfo, err := os.Lstat(root)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_INVALID", errors.New("bootstrap resource root is missing or unsafe"))
	}
	accountScript, buildVolumeScript, err := validateAppleStreamerResources(
		root, "scripts/bootstrap-macos-account.sh", macOSAccountScriptSHA256,
		"scripts/bootstrap-macos-toolchain-ramdisk.sh", macOSBuildVolumeScriptSHA256,
	)
	if err != nil {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_INVALID", errors.New("pinned account bootstrap scripts are unavailable or changed"))
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_INVALID", errors.New("ssh-keygen is unavailable"))
	}
	keygen, err = filepath.EvalSymlinks(keygen)
	if err != nil {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_INVALID", errors.New("ssh-keygen path cannot be resolved"))
	}
	keygen, err = filepath.Abs(keygen)
	if err != nil || requireRegularExecutable(keygen) != nil {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_INVALID", errors.New("ssh-keygen is unavailable or unsafe"))
	}
	if _, err := secureFileSHA256(request.Credentials.IdentityFile); err != nil {
		return MacOSAccountBootstrapResult{}, probeError("SSH_CREDENTIAL_UNAVAILABLE", errors.New("inspect root bootstrap key"))
	}
	keyCommand := exec.CommandContext(ctx, keygen, "-y", "-P", "", "-f", request.Credentials.IdentityFile)
	keyCommand.Dir = request.RunDir
	keyCommand.Env = []string{"HOME=" + request.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	publicKey := &boundedBuffer{limit: 16 << 10}
	keyStderr := &boundedBuffer{limit: 4096}
	keyCommand.Stdout = publicKey
	keyCommand.Stderr = keyStderr
	if err := keyCommand.Run(); err != nil || publicKey.Overflow || keyStderr.Overflow {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_INVALID", errors.New("root bootstrap public key could not be derived noninteractively"))
	}
	publicKeyBytes, err := validateBootstrapPublicKey(publicKey.String())
	if err != nil {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_INVALID", err)
	}
	var nonceBytes [16]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_INVALID", errors.New("create private bootstrap workspace identity"))
	}
	workspace := "/Library/MacEmu/macemu-account-" + hex.EncodeToString(nonceBytes[:])
	remoteCommand := macOSAccountBootstrapRemoteCommand(workspace, request.BuildVolumeMode)
	operation, cancel := context.WithTimeout(ctx, request.Timeout)
	defer cancel()
	var consumerStdout, consumerStderr *boundedBuffer
	var consumerErr, producerErr error
	for attempt := 0; ; attempt++ {
		consumer := exec.CommandContext(operation, request.SSHProgram, sshCommandArgs(sshRequest, remoteCommand)...)
		consumer.Dir = request.RunDir
		consumer.Env = []string{"HOME=" + request.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
		consumerStdin, pipeErr := consumer.StdinPipe()
		if pipeErr != nil {
			return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_FAILED", errors.New("open authenticated guest bootstrap stream"))
		}
		consumerStdout = &boundedBuffer{limit: 8192}
		consumerStderr = &boundedBuffer{limit: 64 << 10}
		consumer.Stdout = consumerStdout
		consumer.Stderr = consumerStderr
		if err := consumer.Start(); err != nil {
			_ = consumerStdin.Close()
			return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_FAILED", errors.New("start authenticated guest bootstrap"))
		}
		producerDone := make(chan error, 1)
		go func() {
			writeErr := writeMacOSAccountBootstrapArchive(consumerStdin, accountScript, buildVolumeScript, publicKeyBytes)
			closeErr := consumerStdin.Close()
			producerDone <- errors.Join(writeErr, closeErr)
		}()
		consumerErr = consumer.Wait()
		if consumerErr != nil {
			_ = consumerStdin.Close()
		}
		producerErr = <-producerDone

		if ctx.Err() != nil || operation.Err() != nil || attempt >= macOSAccountBootstrapRetryCount || !isSSHExitStatus(consumerErr, 255) {
			break
		}
		// A guest can briefly drop SSH while first-boot APFS and software-update
		// work is running. Account and build-volume setup are idempotent, so wait
		// for the pinned root connection to recover and replay the bounded stream
		// once instead of immediately abandoning an OS_READY guest.
		if err := waitForPinnedRootSSH(operation, sshRequest); err != nil {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_FAILED", err)
	}
	if errors.Is(operation.Err(), context.DeadlineExceeded) {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_FAILED", context.DeadlineExceeded)
	}
	if producerErr != nil || consumerErr != nil || consumerStdout.Overflow || consumerStderr.Overflow {
		var exitErr *exec.ExitError
		if errors.As(consumerErr, &exitErr) {
			message := fmt.Sprintf("guest bootstrap SSH command exited with status %d", exitErr.ExitCode())
			if detail := macOSAccountBootstrapDiagnostic(consumerStderr.String()); detail != "" {
				message += ": " + detail
			}
			return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_FAILED", errors.New(message))
		}
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_FAILED", errors.New("guest account or build-volume bootstrap command failed"))
	}
	result, err := parseMacOSAccountBootstrapOutput(consumerStdout.String())
	if err != nil {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_FAILED", err)
	}
	wantStorage := "guest-root-apfs-sparse-image"
	if request.BuildVolumeMode == MacOSBuildVolumeModeRAM {
		wantStorage = "guest-ram-apfs"
	}
	if result.BuildVolumeStorage != wantStorage {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_FAILED", errors.New("guest did not create the requested build-volume storage mode"))
	}
	if err := verifyManagedMacOSAccountSSH(operation, sshRequest, result.UID); err != nil {
		return MacOSAccountBootstrapResult{}, probeError("MACOS_ACCOUNT_BOOTSTRAP_FAILED", err)
	}
	result.ManagedAccountSSHAuthenticated = true
	result.SSHServiceReady = true
	return result, nil
}

func isSSHExitStatus(err error, status int) bool {
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr) && exitErr.ExitCode() == status
}

func waitForPinnedRootSSH(ctx context.Context, request Request) error {
	if ctx == nil || ctx.Err() != nil {
		return errors.New("guest SSH recovery context is unavailable")
	}
	deadline := time.NewTimer(macOSAccountBootstrapReconnectTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(macOSAccountBootstrapReconnectInterval)
	defer ticker.Stop()
	for {
		probeCtx, cancel := context.WithTimeout(ctx, macOSAccountBootstrapReconnectProbeTimeout)
		probeRequest := request
		probeRequest.Timeout = macOSAccountBootstrapReconnectProbeTimeout
		command := exec.CommandContext(probeCtx, request.SSHProgram, sshCommandArgs(probeRequest, "/usr/bin/id -u")...)
		command.Dir = request.RunDir
		command.Env = []string{"HOME=" + request.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
		stdout := &boundedBuffer{limit: 64}
		stderr := &boundedBuffer{limit: 4096}
		command.Stdout = stdout
		command.Stderr = stderr
		err := command.Run()
		cancel()
		if err == nil && !stdout.Overflow && !stderr.Overflow && strings.TrimSpace(stdout.String()) == "0" {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("pinned root SSH did not recover within the bootstrap retry window")
		case <-ticker.C:
		}
	}
}

func normalizeMacOSBuildVolumeMode(mode string) (string, error) {
	if mode == "" {
		return MacOSBuildVolumeModeSparse, nil
	}
	if mode != MacOSBuildVolumeModeRAM && mode != MacOSBuildVolumeModeSparse {
		return "", errors.New("build-volume mode must be ram or sparse")
	}
	return mode, nil
}

func verifyManagedMacOSAccountSSH(ctx context.Context, request Request, expectedUID int) error {
	if ctx == nil || ctx.Err() != nil || expectedUID < 500 {
		return errors.New("managed macemu SSH verification inputs are invalid")
	}
	request.Credentials.Username = macOSAccountBootstrapName
	request.Timeout = min(request.Timeout, 30*time.Second)
	command := exec.CommandContext(ctx, request.SSHProgram, sshCommandArgs(request, "/usr/bin/id -u")...)
	command.Dir = request.RunDir
	command.Env = []string{"HOME=" + request.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	stdout := &boundedBuffer{limit: 64}
	stderr := &boundedBuffer{limit: 4096}
	command.Stdout = stdout
	command.Stderr = stderr
	if err := command.Run(); err != nil || stdout.Overflow || stderr.Overflow {
		return errors.New("authenticate managed macemu account over pinned SSH")
	}
	uid, err := strconv.Atoi(strings.TrimSpace(stdout.String()))
	if err != nil || uid != expectedUID {
		return errors.New("managed macemu SSH login returned an unexpected UID")
	}
	return nil
}

// macOSAccountBootstrapDiagnostic exposes only fixed, human-readable failure
// messages emitted by the pinned guest scripts. SSH diagnostics and other
// remote stderr may contain connection details, so do not copy them into run
// results.
func macOSAccountBootstrapDiagnostic(stderr string) string {
	for _, line := range strings.Split(stderr, "\n") {
		line = strings.TrimSpace(line)
		if len(line) > 384 || strings.ContainsAny(line, "\r\x00") {
			continue
		}
		if strings.HasPrefix(line, "macemu account bootstrap: ") || strings.HasPrefix(line, "macemu toolchain build volume: ") {
			return line
		}
	}
	return ""
}

func validateBootstrapPublicKey(value string) ([]byte, error) {
	line := strings.TrimSuffix(value, "\n")
	if line == "" || strings.ContainsAny(line, "\r\n\x00") {
		return nil, errors.New("root bootstrap public key output is malformed")
	}
	fields := strings.Fields(line)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "ssh-") && !strings.HasPrefix(fields[0], "ecdsa-sha2-") {
		return nil, errors.New("root bootstrap public key output is not an SSH key")
	}
	if _, err := base64.StdEncoding.DecodeString(fields[1]); err != nil {
		return nil, errors.New("root bootstrap public key output has an invalid key encoding")
	}
	return []byte(line + "\n"), nil
}

func writeMacOSAccountBootstrapArchive(destination io.Writer, accountScriptPath, buildVolumeScriptPath string, publicKey []byte) error {
	accountScript, err := os.ReadFile(accountScriptPath)
	if err != nil {
		return errors.New("read pinned account bootstrap script")
	}
	buildVolumeScript, err := os.ReadFile(buildVolumeScriptPath)
	if err != nil {
		return errors.New("read pinned build-volume bootstrap script")
	}
	gzipWriter := gzip.NewWriter(destination)
	tarWriter := tar.NewWriter(gzipWriter)
	files := []struct {
		name string
		data []byte
		mode int64
	}{
		{name: "bootstrap-macos-account.sh", data: accountScript, mode: 0o700},
		{name: "bootstrap-macos-toolchain-ramdisk.sh", data: buildVolumeScript, mode: 0o700},
		{name: "macemu-bootstrap.pub", data: publicKey, mode: 0o600},
	}
	for _, file := range files {
		header := &tar.Header{
			Name: file.name, Mode: file.mode, Size: int64(len(file.data)), Typeflag: tar.TypeReg,
			ModTime: time.Unix(0, 0), Format: tar.FormatUSTAR,
		}
		if err := tarWriter.WriteHeader(header); err != nil {
			_ = tarWriter.Close()
			_ = gzipWriter.Close()
			return errors.New("write account bootstrap archive header")
		}
		if _, err := tarWriter.Write(file.data); err != nil {
			_ = tarWriter.Close()
			_ = gzipWriter.Close()
			return errors.New("write account bootstrap archive data")
		}
	}
	if err := tarWriter.Close(); err != nil {
		_ = gzipWriter.Close()
		return errors.New("finish account bootstrap archive")
	}
	if err := gzipWriter.Close(); err != nil {
		return errors.New("finish compressed account bootstrap archive")
	}
	return nil
}

func macOSAccountBootstrapRemoteCommand(workspace, buildVolumeMode string) string {
	quotedWorkspace := shellQuote(workspace)
	quotedBuildVolumeMode := shellQuote(buildVolumeMode)
	return "set -eu; work=" + quotedWorkspace +
		"; /bin/mkdir -m 0700 \"$work\"; trap '/bin/rm -rf \"$work\"' EXIT" +
		"; /usr/bin/tar -xzf - -C \"$work\"" +
		"; /bin/test -x \"$work/bootstrap-macos-account.sh\"" +
		"; /bin/test -x \"$work/bootstrap-macos-toolchain-ramdisk.sh\"" +
		"; /bin/test -s \"$work/macemu-bootstrap.pub\"" +
		"; /bin/bash \"$work/bootstrap-macos-account.sh\" macemu 'MacEmu Cloud' \"$work/macemu-bootstrap.pub\" admin " + quotedBuildVolumeMode +
		"; /usr/bin/printf '%s\\n' " + shellQuote(macOSAccountBootstrapToken)
}

func parseMacOSAccountBootstrapOutput(output string) (MacOSAccountBootstrapResult, error) {
	var result MacOSAccountBootstrapResult
	fields := make(map[string]string)
	lastLine := ""
	for _, line := range strings.Split(strings.TrimRight(output, "\n"), "\n") {
		lastLine = line
		if key, value, ok := strings.Cut(line, "="); ok {
			fields[key] = value
		}
		if line == "Remote Login: On" {
			result.RemoteLogin = true
		}
		if line == "SSH service: pending host verification" {
			fields["ssh_service"] = "pending-host-verification"
		}
	}
	uid, err := strconv.Atoi(fields["uid"])
	if err != nil || uid < 500 || lastLine != macOSAccountBootstrapToken || fields["account"] != macOSAccountBootstrapName ||
		(fields["created"] != "yes" && fields["created"] != "no") || fields["account_kind"] != "admin" ||
		fields["volume"] != appleToolchainBuildVolume || fields["owner"] != macOSAccountBootstrapName ||
		fields["max_bytes"] != "2147483648" ||
		(fields["storage"] != "guest-root-apfs-sparse-image" && fields["storage"] != "guest-ram-apfs") ||
		fields["ssh_service"] != "pending-host-verification" {
		return MacOSAccountBootstrapResult{}, errors.New("guest did not report the complete first-account, SSH-service, and build-volume bootstrap")
	}
	result.Username, result.UID = macOSAccountBootstrapName, uid
	result.Created = fields["created"] == "yes"
	result.AccountKind = fields["account_kind"]
	result.BuildVolume = fields["volume"]
	result.BuildVolumeMaxBytes = 2147483648
	result.BuildVolumeStorage = fields["storage"]
	return result, nil
}
