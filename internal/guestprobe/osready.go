// Package guestprobe performs authenticated, loopback-only checks that prove
// the guest reached the SPEC's OS_READY gate.
package guestprobe

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultSSHProgram = "/usr/bin/ssh"
	maximumSSHTimeout = 15 * time.Minute
	maximumOutputSize = 16 << 10
)

// Credentials contains only references to host-side authentication material.
// Private key contents are never copied into the VM, command environment, or
// returned observation.
type Credentials struct {
	Username       string
	IdentityFile   string
	KnownHostsFile string
	HostKeyAlias   string
}

// Request binds one loopback SSH port to the exact guest identity in the image
// manifest and to a private run directory.
type Request struct {
	SSHProgram           string
	Port                 int
	Credentials          Credentials
	RunDir               string
	ExpectedOSVersion    string
	ExpectedOSBuild      string
	ExpectedArchitecture string
	Timeout              time.Duration
}

// Observation is emitted only after SSH host-key verification, public-key
// authentication, guest identity checks, and a guest file create/read pass.
type Observation struct {
	Authenticated      bool   `json:"authenticated"`
	Host               string `json:"host"`
	Port               int    `json:"port"`
	GuestOSVersion     string `json:"guest_os_version"`
	GuestOSBuild       string `json:"guest_os_build"`
	GuestArchitecture  string `json:"guest_architecture"`
	BootIdentity       string `json:"boot_identity"`
	FileIOVerified     bool   `json:"file_io_verified"`
	IdentityFileSHA256 string `json:"identity_file_sha256"`
	KnownHostsSHA256   string `json:"known_hosts_sha256"`
}

// ProbeError has a stable machine-readable reason code while keeping key
// material, remote command output, and arbitrary SSH diagnostics out of errors.
type ProbeError struct {
	Code              string
	Err               error
	privateDiagnostic string
}

func (e *ProbeError) Error() string {
	if e == nil {
		return "guest probe failed"
	}
	if e.Err == nil {
		return e.Code
	}
	return e.Code + ": " + e.Err.Error()
}

func (e *ProbeError) Unwrap() error { return e.Err }

// PrivateDiagnostic may contain bounded transport stderr and is only for
// mode-0600 records under a private run directory. It must not be returned by
// Error or serialized into public job results.
func (e *ProbeError) PrivateDiagnostic() string {
	if e == nil {
		return ""
	}
	return e.privateDiagnostic
}

// ReasonCode exposes only the stable diagnostic identifier to job records.
// The wrapped error remains private because it may contain transport details.
func (e *ProbeError) ReasonCode() string {
	if e == nil {
		return ""
	}
	return e.Code
}

// Probe verifies the guest through a pinned known_hosts file and an explicit
// public-key identity. It never consults user SSH config or an SSH agent.
func Probe(ctx context.Context, request Request) (Observation, error) {
	if ctx == nil {
		return Observation{}, probeError("SSH_PROBE_INVALID", errors.New("nil context"))
	}
	if err := validateRequest(request); err != nil {
		return Observation{}, probeError(probeValidationCode(err), err)
	}
	identitySHA, err := secureFileSHA256(request.Credentials.IdentityFile)
	if err != nil {
		return Observation{}, probeError("SSH_CREDENTIAL_UNAVAILABLE", fmt.Errorf("inspect private key: %w", err))
	}
	knownHostsSHA, err := secureFileSHA256(request.Credentials.KnownHostsFile)
	if err != nil {
		return Observation{}, probeError("SSH_HOST_KEY_UNAVAILABLE", fmt.Errorf("inspect pinned host keys: %w", err))
	}
	nonce, err := probeNonce()
	if err != nil {
		return Observation{}, probeError("SSH_PROBE_FAILED", fmt.Errorf("create probe nonce: %w", err))
	}
	probeCtx, cancel := context.WithTimeout(ctx, request.Timeout)
	defer cancel()
	stdout := &boundedBuffer{limit: maximumOutputSize}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	cmd := exec.CommandContext(probeCtx, request.SSHProgram, commandArgs(request, nonce)...)
	cmd.Dir = request.RunDir
	cmd.Env = []string{"HOME=" + request.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return Observation{}, classifySSHFailure(ctx, probeCtx, err, stderr.String())
	}
	if stdout.Overflow || stderr.Overflow {
		return Observation{}, probeError("SSH_OUTPUT_TOO_LARGE", errors.New("guest probe output exceeded its limit"))
	}
	values := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
	if len(values) != 4 || strings.Contains(stdout.String(), "\x00") {
		return Observation{}, probeError("OS_PROBE_FAILED", errors.New("guest probe returned a malformed response"))
	}
	for index := range values {
		values[index] = strings.TrimSpace(values[index])
		if values[index] == "" {
			return Observation{}, probeError("OS_PROBE_FAILED", errors.New("guest probe omitted an identity value"))
		}
	}
	if values[0] != request.ExpectedOSVersion || values[1] != request.ExpectedOSBuild || values[2] != request.ExpectedArchitecture {
		return Observation{}, probeError("GUEST_IDENTITY_MISMATCH", fmt.Errorf("observed %s (%s) %s; expected %s (%s) %s", values[0], values[1], values[2], request.ExpectedOSVersion, request.ExpectedOSBuild, request.ExpectedArchitecture))
	}
	return Observation{
		Authenticated: true, Host: "127.0.0.1", Port: request.Port,
		GuestOSVersion: values[0], GuestOSBuild: values[1], GuestArchitecture: values[2], BootIdentity: values[3],
		FileIOVerified: true, IdentityFileSHA256: identitySHA, KnownHostsSHA256: knownHostsSHA,
	}, nil
}

func probeValidationCode(err error) string {
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "ssh program") {
		return "SSH_CLIENT_UNAVAILABLE"
	}
	if strings.Contains(message, "pinned host-key file must not be empty") {
		return "SSH_HOST_KEY_UNAVAILABLE"
	}
	if strings.Contains(message, "identity") || strings.Contains(message, "known-host") || strings.Contains(message, "private ssh input") {
		return "SSH_CREDENTIAL_UNAVAILABLE"
	}
	return "SSH_PROBE_INVALID"
}

func validateRequest(request Request) error {
	if !filepath.IsAbs(request.SSHProgram) || !filepath.IsAbs(request.RunDir) || !filepath.IsAbs(request.Credentials.IdentityFile) || !filepath.IsAbs(request.Credentials.KnownHostsFile) {
		return errors.New("SSH, run, identity, and known-host paths must be absolute")
	}
	if !validHostKeyAlias(request.Credentials.HostKeyAlias) {
		return errors.New("SSH host-key alias is invalid")
	}
	if request.Port < 1024 || request.Port > 65535 {
		return errors.New("loopback SSH port must be between 1024 and 65535")
	}
	if request.Timeout <= 0 || request.Timeout > maximumSSHTimeout {
		return fmt.Errorf("SSH timeout must be between 1ns and %s", maximumSSHTimeout)
	}
	if request.ExpectedOSVersion == "" || request.ExpectedOSBuild == "" || request.ExpectedArchitecture != "arm64" {
		return errors.New("expected guest version, build, and arm64 architecture are required")
	}
	if err := ValidateInputs(request.SSHProgram, request.Credentials); err != nil {
		return err
	}
	if err := requirePrivateDirectory(request.RunDir); err != nil {
		return fmt.Errorf("run directory: %w", err)
	}
	return nil
}

// ValidateInputs checks the OpenSSH executable and private credential files
// before a daemon starts a VM. Probe repeats the checks immediately before use.
func ValidateInputs(sshProgram string, credentials Credentials) error {
	if err := ValidateIdentityInputs(sshProgram, credentials); err != nil {
		return err
	}
	info, err := os.Lstat(credentials.KnownHostsFile)
	if err != nil {
		return fmt.Errorf("inspect private SSH input: %w", err)
	}
	if info.Size() == 0 {
		return errors.New("pinned host-key file must not be empty")
	}
	if _, err := secureFileSHA256(credentials.KnownHostsFile); err != nil {
		return fmt.Errorf("validate private SSH input: %w", err)
	}
	return nil
}

// ValidateIdentityInputs checks the SSH client and private client identity
// without requiring a host-key pin to exist yet. It is only for the narrowly
// scoped first-boot enrollment path, which obtains the pin from guest serial
// evidence before making an SSH connection.
func ValidateIdentityInputs(sshProgram string, credentials Credentials) error {
	if !filepath.IsAbs(sshProgram) || !filepath.IsAbs(credentials.IdentityFile) || !filepath.IsAbs(credentials.KnownHostsFile) {
		return errors.New("SSH, identity, and known-host paths must be absolute")
	}
	if !validHostKeyAlias(credentials.HostKeyAlias) {
		return errors.New("SSH host-key alias is invalid")
	}
	if !validUsername(credentials.Username) {
		return errors.New("SSH username is invalid")
	}
	if err := requireRegularExecutable(sshProgram); err != nil {
		return fmt.Errorf("SSH program: %w", err)
	}
	if _, err := secureFileSHA256(credentials.IdentityFile); err != nil {
		return fmt.Errorf("validate private SSH identity: %w", err)
	}
	return nil
}

func commandArgs(request Request, nonce string) []string {
	return sshCommandArgs(request, osProbeScript(nonce))
}

func sshCommandArgs(request Request, remoteCommand string) []string {
	connectTimeout := int((request.Timeout + time.Second - 1) / time.Second)
	if connectTimeout < 1 {
		connectTimeout = 1
	}
	return []string{
		"-F", "/dev/null", "-T",
		"-o", "BatchMode=yes",
		"-o", "IdentitiesOnly=yes",
		"-o", "IdentityAgent=none",
		// OpenSSH otherwise appends its standard ~/.ssh identities even when
		// an explicit -i is present. Suppress those defaults before adding the
		// one identity resolved for this VM.
		"-o", "IdentityFile=none",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "PreferredAuthentications=publickey",
		"-o", "ForwardAgent=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "HostKeyAlias=" + request.Credentials.HostKeyAlias,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "UserKnownHostsFile=" + request.Credentials.KnownHostsFile,
		"-o", "CheckHostIP=no",
		"-o", "LogLevel=ERROR",
		"-o", fmt.Sprintf("ConnectTimeout=%d", connectTimeout),
		// Keep client-to-guest traffic flowing during long, CPU-bound guest
		// commands whose stdout and stderr are otherwise silent.
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=4",
		"-i", request.Credentials.IdentityFile,
		"-p", fmt.Sprintf("%d", request.Port),
		request.Credentials.Username + "@127.0.0.1",
		remoteCommand,
	}
}

func validHostKeyAlias(value string) bool {
	const prefix = "macemu-hk-"
	if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, prefix))
	return err == nil
}

// HostKeyAlias derives a stable OpenSSH known_hosts name for an enrollment
// reference. It keeps guest host-key verification independent of the ephemeral
// loopback forwarding port selected for a run.
func HostKeyAlias(reference string) string {
	digest := sha256.Sum256([]byte(reference))
	return "macemu-hk-" + hex.EncodeToString(digest[:])
}

func osProbeScript(nonce string) string {
	return "set -eu\n" +
		"export LC_ALL=C\n" +
		"version=$(/usr/bin/sw_vers -productVersion)\n" +
		"build=$(/usr/bin/sw_vers -buildVersion)\n" +
		"arch=$(/usr/bin/uname -m)\n" +
		"boot=$(/usr/sbin/sysctl -n kern.boottime)\n" +
		"probe_path=\"$HOME/.macemu-os-ready-" + nonce + "\"\n" +
		"trap '/bin/rm -f \"$probe_path\"' 0\n" +
		"printf '%s' '" + nonce + "' > \"$probe_path\"\n" +
		"readback=$(/bin/cat \"$probe_path\")\n" +
		"[ \"$readback\" = '" + nonce + "' ]\n" +
		"/bin/rm -f \"$probe_path\"\n" +
		"trap - 0\n" +
		"printf '%s\\n' \"$version\" \"$build\" \"$arch\" \"$boot\"\n"
}

func classifySSHFailure(parent, probe context.Context, err error, stderr string) *ProbeError {
	message := strings.ToLower(stderr)
	switch {
	case errors.Is(parent.Err(), context.Canceled):
		return probeError("OS_READY_CANCELLED", context.Canceled)
	case errors.Is(probe.Err(), context.DeadlineExceeded):
		return probeError("OS_READY_TIMEOUT", context.DeadlineExceeded)
	case strings.Contains(message, "host key verification failed"), strings.Contains(message, "remote host identification has changed"):
		return probeError("SSH_HOST_KEY_REJECTED", errors.New("OpenSSH rejected the guest host key"))
	case strings.Contains(message, "permission denied"):
		return probeError("SSH_AUTHENTICATION_FAILED", errors.New("public-key authentication was rejected"))
	case strings.Contains(message, "connection refused"), strings.Contains(message, "connection timed out"), strings.Contains(message, "no route to host"):
		return probeError("SSH_UNAVAILABLE", errors.New("loopback SSH forwarding is not reachable"))
	case strings.Contains(message, "no such file"), strings.Contains(message, "bad owner or permissions"), strings.Contains(message, "invalid format"):
		return probeError("SSH_CREDENTIAL_UNAVAILABLE", errors.New("OpenSSH could not use the configured identity or host-key file"))
	default:
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return probeError("SSH_CONNECTION_FAILED", fmt.Errorf("OpenSSH exited with status %d", exitErr.ExitCode()))
		}
		return probeError("SSH_CLIENT_UNAVAILABLE", errors.New("could not execute the OpenSSH client"))
	}
}

func secureFileSHA256(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("file must be regular, private, and not a symlink")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !os.SameFile(info, opened) {
		return "", errors.New("file changed while opening")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func requireRegularExecutable(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return errors.New("must be an executable regular non-symlink file")
	}
	return nil
}

func requirePrivateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return errors.New("must be a private non-symlink directory")
	}
	return nil
}

func validUsername(value string) bool {
	if value == "" || len(value) > 64 || !((value[0] >= 'A' && value[0] <= 'Z') || (value[0] >= 'a' && value[0] <= 'z') || value[0] == '_') {
		return false
	}
	for _, char := range value[1:] {
		if (char >= 'A' && char <= 'Z') || (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '_' || char == '-' {
			continue
		}
		return false
	}
	return true
}

func probeNonce() (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(nonce[:]), nil
}

func probeError(code string, err error) *ProbeError {
	return &ProbeError{Code: code, Err: err}
}

type boundedBuffer struct {
	buffer   bytes.Buffer
	limit    int
	Overflow bool
}

func (b *boundedBuffer) Write(data []byte) (int, error) {
	if b.limit < 0 {
		return 0, errors.New("negative output limit")
	}
	remaining := b.limit - b.buffer.Len()
	if remaining < len(data) {
		b.Overflow = true
		if remaining > 0 {
			_, _ = b.buffer.Write(data[:remaining])
		}
		return len(data), nil
	}
	return b.buffer.Write(data)
}

func (b *boundedBuffer) String() string { return b.buffer.String() }
