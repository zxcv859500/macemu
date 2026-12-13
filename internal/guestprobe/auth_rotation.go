package guestprobe

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const DefaultSSHKeygenProgram = "/usr/bin/ssh-keygen"

const (
	maximumAuthRotationTimeout = maximumGuestCommandSessionTimeout
	maximumAuthRotationConnect = 10 * time.Second
	maximumPublicKeyBytes      = 16 << 10
)

// AuthRotationRequest names the already-enrolled baseline bootstrap identity
// and the private run directory where a fresh client identity is created.
type AuthRotationRequest struct {
	SSHProgram       string
	SSHKeygenProgram string
	RunID            string
	Port             int
	Bootstrap        Credentials
	RunDir           string
	Timeout          time.Duration
}

// PerRunAuthRotation contains the credentials to use after the bootstrap key
// has been removed from this guest clone. Cleanup removes the host-side private
// key and its temporary directory; callers must defer Cleanup after success.
type PerRunAuthRotation struct {
	Credentials              Credentials
	BootstrapPublicKeySHA256 string
	PerRunPublicKeySHA256    string
	KnownHostsSHA256         string
	evidence                 AuthRotationEvidence
	evidencePath             string
	privateDirectory         string
	runDirectory             string
	cleanupOnce              sync.Once
	cleanupError             error
}

// RotateToPerRunCredentials installs a fresh Ed25519 key in one guest clone,
// verifies it before revoking the bootstrap authorization, then verifies that
// the run key still works and the bootstrap key no longer does.
func RotateToPerRunCredentials(ctx context.Context, request AuthRotationRequest) (result *PerRunAuthRotation, resultErr error) {
	if ctx == nil || ctx.Err() != nil {
		if ctx == nil {
			return nil, probeError("GUEST_AUTH_ROTATION_INVALID", errors.New("nil context"))
		}
		return nil, ctx.Err()
	}
	if request.SSHProgram == "" {
		request.SSHProgram = DefaultSSHProgram
	}
	if request.SSHKeygenProgram == "" {
		request.SSHKeygenProgram = DefaultSSHKeygenProgram
	}
	if err := validateAuthRotationRequest(request); err != nil {
		return nil, probeError("GUEST_AUTH_ROTATION_INVALID", err)
	}
	rotationCtx, cancel := context.WithTimeout(ctx, request.Timeout)
	defer cancel()

	knownHostsSHA, err := secureFileSHA256(request.Bootstrap.KnownHostsFile)
	if err != nil {
		return nil, probeError("SSH_HOST_KEY_UNAVAILABLE", errors.New("could not verify pinned guest host key"))
	}
	bootstrapPublic, err := readSSHIdentityPublicKey(rotationCtx, request)
	if err != nil {
		return nil, err
	}
	bootstrapSHA := publicKeySHA256(bootstrapPublic)

	privateDirectory, err := os.MkdirTemp(request.RunDir, ".guest-auth-")
	if err != nil {
		return nil, probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("could not create a private per-run key directory"))
	}
	if err := os.Chmod(privateDirectory, 0o700); err != nil {
		_ = os.RemoveAll(privateDirectory)
		return nil, probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("could not protect the per-run key directory"))
	}
	rotation := &PerRunAuthRotation{
		Credentials: Credentials{
			Username: request.Bootstrap.Username, KnownHostsFile: request.Bootstrap.KnownHostsFile,
			HostKeyAlias: request.Bootstrap.HostKeyAlias,
		},
		BootstrapPublicKeySHA256: bootstrapSHA, KnownHostsSHA256: knownHostsSHA,
		privateDirectory: privateDirectory, runDirectory: request.RunDir,
	}
	removeOnError := true
	defer func() {
		if removeOnError {
			resultErr = errors.Join(resultErr, rotation.Cleanup())
		}
	}()

	identityPath := filepath.Join(privateDirectory, "id_ed25519")
	if err := createPerRunIdentity(rotationCtx, request, identityPath); err != nil {
		return nil, err
	}
	perRunPublic, err := readGeneratedPublicKey(identityPath + ".pub")
	if err != nil {
		return nil, probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("generated per-run public key is invalid"))
	}
	rotation.Credentials.IdentityFile = identityPath
	rotation.PerRunPublicKeySHA256 = publicKeySHA256(perRunPublic)
	if err := ValidateInputs(request.SSHProgram, rotation.Credentials); err != nil {
		return nil, probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("generated per-run SSH identity is not private and usable"))
	}

	installCommand := installPerRunPublicKeyCommand(bootstrapPublic, perRunPublic)
	if _, err := runAuthRotationSSH(rotationCtx, request, request.Bootstrap, installCommand); err != nil {
		return nil, wrapAuthRotationSSHError("could not install the per-run public key with the bootstrap identity", err)
	}
	if err := verifyPerRunSSH(rotationCtx, request, rotation.Credentials); err != nil {
		return nil, err
	}
	revokeCommand := revokeBootstrapPublicKeyCommand(bootstrapPublic, perRunPublic)
	if _, err := runAuthRotationSSH(rotationCtx, request, rotation.Credentials, revokeCommand); err != nil {
		return nil, wrapAuthRotationSSHError("could not remove bootstrap authorization from the run clone", err)
	}
	if err := verifyPerRunSSH(rotationCtx, request, rotation.Credentials); err != nil {
		return nil, err
	}
	if _, err := runAuthRotationSSH(rotationCtx, request, request.Bootstrap, "printf '%s\\n' MACEMU_BOOTSTRAP_AUTH_MUST_BE_REVOKED"); err == nil {
		return nil, probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("bootstrap identity remains authorized after key rotation"))
	} else if !hasProbeErrorCode(err, "SSH_AUTHENTICATION_FAILED") {
		return nil, wrapAuthRotationSSHError("could not verify bootstrap authorization was revoked", err)
	}

	finalKnownHostsSHA, err := secureFileSHA256(request.Bootstrap.KnownHostsFile)
	if err != nil || finalKnownHostsSHA != knownHostsSHA {
		return nil, probeError("SSH_HOST_KEY_REJECTED", errors.New("guest host-key enrollment changed during authentication rotation"))
	}
	rotation.evidence = AuthRotationEvidence{
		SchemaVersion: 1, RunID: request.RunID, GuestHostKeySHA256: knownHostsSHA,
		BootstrapPublicKeySHA256: bootstrapSHA, PerRunPublicKeySHA256: rotation.PerRunPublicKeySHA256,
		PerRunAuthorizationInstalled: true, PerRunAuthorizationVerified: true,
		BootstrapAuthorizationRemoved: true, BootstrapAuthorizationRejected: true,
		KnownHostsUnchanged: true,
	}
	auditPath := filepath.Join(request.RunDir, "auth-rotation.json")
	if err := writeAuthRotationEvidence(auditPath, rotation.evidence, false); err != nil {
		return nil, probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("could not persist private authentication-rotation evidence"))
	}
	rotation.evidencePath = auditPath
	removeOnError = false
	return rotation, nil
}

// Cleanup removes the run-only private client identity. It is safe to call
// more than once and refuses to remove anything outside the original run dir.
func (rotation *PerRunAuthRotation) Cleanup() error {
	if rotation == nil {
		return nil
	}
	rotation.cleanupOnce.Do(func() {
		relative, err := filepath.Rel(filepath.Clean(rotation.runDirectory), filepath.Clean(rotation.privateDirectory))
		if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			rotation.cleanupError = errors.New("per-run identity directory is outside the run directory")
			return
		}
		info, err := os.Lstat(rotation.privateDirectory)
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		if err != nil {
			rotation.cleanupError = errors.New("could not inspect the per-run identity directory")
			return
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
			rotation.cleanupError = errors.New("per-run identity directory is not a private directory")
			return
		}
		if err := os.RemoveAll(rotation.privateDirectory); err != nil {
			rotation.cleanupError = errors.New("could not remove the per-run private identity")
			return
		}
		if rotation.evidencePath != "" {
			rotation.evidence.PrivateIdentityRemoved = true
			if err := writeAuthRotationEvidence(rotation.evidencePath, rotation.evidence, true); err != nil {
				rotation.cleanupError = errors.New("could not persist per-run private identity cleanup evidence")
			}
		}
	})
	return rotation.cleanupError
}

func validateAuthRotationRequest(request AuthRotationRequest) error {
	if !filepath.IsAbs(request.SSHProgram) || !filepath.IsAbs(request.SSHKeygenProgram) || !filepath.IsAbs(request.RunDir) {
		return errors.New("SSH, ssh-keygen, and run paths must be absolute")
	}
	if request.Port < 1024 || request.Port > 65535 {
		return errors.New("loopback SSH port must be between 1024 and 65535")
	}
	if !validAuthRotationRunID(request.RunID) {
		return errors.New("authentication rotation requires a path-safe run ID")
	}
	if request.Timeout <= 0 || request.Timeout > maximumAuthRotationTimeout {
		return fmt.Errorf("authentication rotation timeout must be between 1ns and %s", maximumAuthRotationTimeout)
	}
	if err := ValidateInputs(request.SSHProgram, request.Bootstrap); err != nil {
		return err
	}
	if err := requireRegularExecutable(request.SSHKeygenProgram); err != nil {
		return fmt.Errorf("ssh-keygen program: %w", err)
	}
	return requirePrivateDirectory(request.RunDir)
}

func readSSHIdentityPublicKey(ctx context.Context, request AuthRotationRequest) (string, error) {
	cmd := exec.CommandContext(ctx, request.SSHKeygenProgram, "-y", "-P", "", "-f", request.Bootstrap.IdentityFile)
	cmd.Dir = request.RunDir
	cmd.Env = []string{"HOME=" + request.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	stdout := &boundedBuffer{limit: maximumPublicKeyBytes}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil || stdout.Overflow {
		return "", probeError("SSH_CREDENTIAL_UNAVAILABLE", errors.New("could not derive the enrolled bootstrap public key"))
	}
	key, err := parsePublicKey(stdout.String())
	if err != nil {
		return "", probeError("SSH_CREDENTIAL_UNAVAILABLE", errors.New("bootstrap identity did not produce a valid public key"))
	}
	return key, nil
}

func createPerRunIdentity(ctx context.Context, request AuthRotationRequest, identityPath string) error {
	cmd := exec.CommandContext(ctx, request.SSHKeygenProgram, "-q", "-t", "ed25519", "-N", "", "-C", "macemu-per-run", "-f", identityPath)
	cmd.Dir = request.RunDir
	cmd.Env = []string{"HOME=" + filepath.Dir(identityPath), "PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin = strings.NewReader("")
	stdout := &boundedBuffer{limit: maximumOutputSize}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		return probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("could not generate an ephemeral Ed25519 client identity"))
	}
	if _, err := secureFileSHA256(identityPath); err != nil {
		return probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("generated per-run private identity is not protected"))
	}
	return nil
}

func readGeneratedPublicKey(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maximumPublicKeyBytes {
		return "", errors.New("generated public-key file is not a bounded regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return parsePublicKey(string(data))
}

func parsePublicKey(value string) (string, error) {
	value = strings.TrimSuffix(value, "\n")
	value = strings.TrimSuffix(value, "\r")
	if len(value) == 0 || len(value) > maximumPublicKeyBytes || strings.ContainsAny(value, "\r\n\x00") {
		return "", errors.New("public-key line is empty, oversized, or multiline")
	}
	fields := strings.Fields(value)
	if len(fields) < 2 || len(fields[0]) > 128 || len(fields[1]) > maximumPublicKeyBytes {
		return "", errors.New("public-key line is malformed")
	}
	switch fields[0] {
	case "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com":
	default:
		return "", errors.New("public-key algorithm is not supported")
	}
	decoded, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(decoded) == 0 {
		return "", errors.New("public-key data is not base64")
	}
	return fields[0] + " " + fields[1], nil
}

func publicKeySHA256(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func installPerRunPublicKeyCommand(bootstrapPublic, perRunPublic string) string {
	bootstrapFields := strings.Fields(bootstrapPublic)
	perRunFields := strings.Fields(perRunPublic)
	script := `set -eu
umask 077
home=${HOME:?}
[ -d "$home" ] && [ ! -L "$home" ] || exit 73
ssh_dir="$home/.ssh"
if [ ! -e "$ssh_dir" ]; then mkdir -m 700 "$ssh_dir"; fi
[ -d "$ssh_dir" ] && [ ! -L "$ssh_dir" ] || exit 73
auth="$ssh_dir/authorized_keys"
[ -f "$auth" ] && [ ! -L "$auth" ] || exit 73
bootstrap_count=$(` + authorizedKeyCountCommand(bootstrapFields[0], bootstrapFields[1]) + ` "$auth")
[ "$bootstrap_count" -eq 1 ] || exit 74
tmp="$ssh_dir/.authorized_keys.macemu.$$"
trap 'rm -f "$tmp"' 0 HUP INT TERM
cat "$auth" > "$tmp"
per_run_count=$(` + authorizedKeyCountCommand(perRunFields[0], perRunFields[1]) + ` "$tmp")
[ "$per_run_count" -le 1 ] || exit 73
if [ "$per_run_count" -eq 0 ]; then
  if [ -s "$tmp" ]; then
    last_byte=$(tail -c 1 "$tmp")
    [ -z "$last_byte" ] || printf '\n' >> "$tmp"
  fi
  printf '%s\n' ` + shellQuote(perRunPublic) + ` >> "$tmp"
fi
chmod 600 "$tmp"
mv -f "$tmp" "$auth"
chmod 700 "$ssh_dir"
`
	return "exec /bin/sh -c " + shellQuote(script)
}

func revokeBootstrapPublicKeyCommand(bootstrapPublic, perRunPublic string) string {
	bootstrapFields := strings.Fields(bootstrapPublic)
	perRunFields := strings.Fields(perRunPublic)
	script := `set -eu
umask 077
home=${HOME:?}
ssh_dir="$home/.ssh"
[ -d "$home" ] && [ ! -L "$home" ] || exit 73
[ -d "$ssh_dir" ] && [ ! -L "$ssh_dir" ] || exit 73
auth="$ssh_dir/authorized_keys"
[ -f "$auth" ] && [ ! -L "$auth" ] || exit 73
per_run_count=$(` + authorizedKeyCountCommand(perRunFields[0], perRunFields[1]) + ` "$auth")
[ "$per_run_count" -eq 1 ] || exit 74
tmp="$ssh_dir/.authorized_keys.macemu.$$"
trap 'rm -f "$tmp"' 0 HUP INT TERM
awk -v keytype=` + shellQuote(bootstrapFields[0]) + ` -v keydata=` + shellQuote(bootstrapFields[1]) + ` '
/^[[:space:]]*#/ { print; next }
{
  for (i = 1; i < NF; i++) {
    if ($i == keytype && $(i + 1) == keydata) { removed++; next }
  }
  print
}
END { if (removed != 1) exit 73 }
' "$auth" > "$tmp"
bootstrap_count=$(` + authorizedKeyCountCommand(bootstrapFields[0], bootstrapFields[1]) + ` "$tmp")
[ "$bootstrap_count" -eq 0 ] || exit 73
per_run_count=$(` + authorizedKeyCountCommand(perRunFields[0], perRunFields[1]) + ` "$tmp")
[ "$per_run_count" -eq 1 ] || exit 74
chmod 600 "$tmp"
mv -f "$tmp" "$auth"
`
	return "exec /bin/sh -c " + shellQuote(script)
}

func authorizedKeyCountCommand(keyType, keyData string) string {
	return "awk -v keytype=" + shellQuote(keyType) + " -v keydata=" + shellQuote(keyData) + ` '
BEGIN { found = 0 }
/^[[:space:]]*#/ { next }
{
  for (i = 1; i < NF; i++) {
    if ($i == keytype && $(i + 1) == keydata) { found++; break }
  }
}
END { print found + 0 }
'`
}

func verifyPerRunSSH(ctx context.Context, request AuthRotationRequest, credentials Credentials) error {
	nonce, err := probeNonce()
	if err != nil {
		return probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("could not create a per-run authentication challenge"))
	}
	want := "MACEMU_PER_RUN_AUTH_" + nonce
	output, err := runAuthRotationSSH(ctx, request, credentials, "printf '%s\\n' "+shellQuote(want))
	if err != nil {
		return wrapAuthRotationSSHError("per-run identity failed its authenticated reconnect", err)
	}
	if strings.TrimSpace(output) != want {
		return probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("per-run authenticated reconnect returned an invalid challenge"))
	}
	return nil
}

func runAuthRotationSSH(ctx context.Context, request AuthRotationRequest, credentials Credentials, remoteCommand string) (string, error) {
	connectTimeout := request.Timeout
	if connectTimeout > maximumAuthRotationConnect {
		connectTimeout = maximumAuthRotationConnect
	}
	sshRequest := Request{
		SSHProgram: request.SSHProgram, Port: request.Port, Credentials: credentials,
		RunDir: request.RunDir, Timeout: connectTimeout,
	}
	commandCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	cmd := exec.CommandContext(commandCtx, request.SSHProgram, sshCommandArgs(sshRequest, remoteCommand)...)
	cmd.Dir = request.RunDir
	cmd.Env = []string{"HOME=" + request.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	stdout := &boundedBuffer{limit: maximumOutputSize}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		return "", classifySSHFailure(ctx, commandCtx, err, stderr.String())
	}
	if stdout.Overflow || stderr.Overflow {
		return "", probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("SSH authentication-rotation output exceeded its limit"))
	}
	return stdout.String(), nil
}

func wrapAuthRotationSSHError(action string, err error) error {
	if hasProbeErrorCode(err, "SSH_HOST_KEY_REJECTED") || hasProbeErrorCode(err, "SSH_AUTHENTICATION_FAILED") ||
		hasProbeErrorCode(err, "SSH_UNAVAILABLE") || hasProbeErrorCode(err, "SSH_CREDENTIAL_UNAVAILABLE") {
		return err
	}
	return probeError("GUEST_AUTH_ROTATION_FAILED", errors.New(action))
}

func hasProbeErrorCode(err error, code string) bool {
	var probeErr *ProbeError
	return errors.As(err, &probeErr) && probeErr.Code == code
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}
