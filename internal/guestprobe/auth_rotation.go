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
	maximumAuthRotationTimeout                = maximumGuestCommandSessionTimeout
	maximumAuthRotationConnect                = 10 * time.Second
	maximumAuthRotationCommandOutputBytes     = 64 << 10
	maximumAuthRotationPrivateDiagnosticBytes = 4 << 10
	maximumPublicKeyBytes                     = 16 << 10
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

// BaselineAuthRotationRequest replaces the temporary per-run authorization in
// one writable guest clone with an external client identity for its next
// baseline. All three client identities must share the same pinned guest.
type BaselineAuthRotationRequest struct {
	SSHProgram        string
	SSHKeygenProgram  string
	RunID             string
	Port              int
	PreviousBootstrap Credentials
	PerRun            Credentials
	NewBaseline       Credentials
	RunDir            string
	Timeout           time.Duration
}

// BaselineAuthRotationEvidence records successful guest-side key replacement.
// It contains public-key fingerprints and observed authentication results.
type BaselineAuthRotationEvidence struct {
	SchemaVersion                         int    `json:"schema_version"`
	RunID                                 string `json:"run_id"`
	PreviousBootstrapPublicKeySHA256      string `json:"previous_bootstrap_public_key_sha256"`
	PerRunPublicKeySHA256                 string `json:"per_run_public_key_sha256"`
	NewBaselinePublicKeySHA256            string `json:"new_baseline_public_key_sha256"`
	GuestHostKeySHA256                    string `json:"guest_host_key_sha256"`
	PreviousBootstrapAuthorizationRemoved bool   `json:"previous_bootstrap_authorization_removed"`
	PerRunAuthorizationRemoved            bool   `json:"per_run_authorization_removed"`
	NewBaselineAuthorizationInstalled     bool   `json:"new_baseline_authorization_installed"`
	NewBaselineAuthenticationVerified     bool   `json:"new_baseline_authentication_verified"`
	PreviousBootstrapAuthenticationDenied bool   `json:"previous_bootstrap_authentication_denied"`
	PerRunAuthenticationDenied            bool   `json:"per_run_authentication_denied"`
	KnownHostsUnchanged                   bool   `json:"known_hosts_unchanged"`
	NewBaselinePrivateKeyOutsideRun       bool   `json:"new_baseline_private_key_outside_run"`
}

// Validate rejects incomplete or internally inconsistent key-handoff records.
func (e BaselineAuthRotationEvidence) Validate() error {
	if e.SchemaVersion != 1 || !validAuthRotationRunID(e.RunID) {
		return errors.New("baseline authentication evidence has an unsupported schema or run ID")
	}
	for _, digest := range []string{
		e.PreviousBootstrapPublicKeySHA256, e.PerRunPublicKeySHA256,
		e.NewBaselinePublicKeySHA256, e.GuestHostKeySHA256,
	} {
		if !validAuthRotationDigest(digest) {
			return errors.New("baseline authentication evidence contains an invalid SHA-256 digest")
		}
	}
	if e.PreviousBootstrapPublicKeySHA256 == e.PerRunPublicKeySHA256 ||
		e.PreviousBootstrapPublicKeySHA256 == e.NewBaselinePublicKeySHA256 ||
		e.PerRunPublicKeySHA256 == e.NewBaselinePublicKeySHA256 ||
		!e.PreviousBootstrapAuthorizationRemoved || !e.PerRunAuthorizationRemoved ||
		!e.NewBaselineAuthorizationInstalled || !e.NewBaselineAuthenticationVerified ||
		!e.PreviousBootstrapAuthenticationDenied || !e.PerRunAuthenticationDenied ||
		!e.KnownHostsUnchanged || !e.NewBaselinePrivateKeyOutsideRun {
		return errors.New("baseline authentication evidence does not prove a complete key handoff")
	}
	return nil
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
	stage := "validate_request"
	defer func() {
		if resultErr != nil {
			appendAuthRotationPrivateDiagnostic(resultErr, "auth_rotation_stage="+stage)
		}
	}()
	if err := validateAuthRotationRequest(request); err != nil {
		return nil, probeError("GUEST_AUTH_ROTATION_INVALID", err)
	}
	rotationCtx, cancel := context.WithTimeout(ctx, request.Timeout)
	defer cancel()

	stage = "verify_pinned_guest_host_key"
	knownHostsSHA, err := secureFileSHA256(request.Bootstrap.KnownHostsFile)
	if err != nil {
		return nil, probeError("SSH_HOST_KEY_UNAVAILABLE", errors.New("could not verify pinned guest host key"))
	}
	stage = "read_bootstrap_public_key"
	bootstrapPublic, err := readSSHIdentityPublicKey(rotationCtx, request)
	if err != nil {
		return nil, err
	}
	bootstrapSHA := publicKeySHA256(bootstrapPublic)

	stage = "create_private_identity_directory"
	privateDirectory, err := os.MkdirTemp(request.RunDir, ".guest-auth-")
	if err != nil {
		return nil, probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("could not create a private per-run key directory"))
	}
	stage = "protect_private_identity_directory"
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
	stage = "generate_per_run_identity"
	if err := createPerRunIdentity(rotationCtx, request, identityPath); err != nil {
		return nil, err
	}
	stage = "read_per_run_public_key"
	perRunPublic, err := readGeneratedPublicKey(identityPath + ".pub")
	if err != nil {
		return nil, probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("generated per-run public key is invalid"))
	}
	rotation.Credentials.IdentityFile = identityPath
	rotation.PerRunPublicKeySHA256 = publicKeySHA256(perRunPublic)
	stage = "validate_per_run_identity"
	if err := ValidateInputs(request.SSHProgram, rotation.Credentials); err != nil {
		return nil, probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("generated per-run SSH identity is not private and usable"))
	}

	stage = "install_per_run_authorization"
	installCommand := installPerRunPublicKeyCommand(bootstrapPublic, perRunPublic)
	if _, err := runAuthRotationSSH(rotationCtx, request, request.Bootstrap, installCommand); err != nil {
		return nil, wrapAuthRotationSSHError("could not install the per-run public key with the bootstrap identity", err)
	}
	stage = "verify_per_run_authorization"
	if err := verifyPerRunSSH(rotationCtx, request, rotation.Credentials); err != nil {
		return nil, err
	}
	stage = "revoke_bootstrap_authorization"
	revokeCommand := revokeBootstrapPublicKeyCommand(bootstrapPublic, perRunPublic)
	if _, err := runAuthRotationSSH(rotationCtx, request, rotation.Credentials, revokeCommand); err != nil {
		return nil, wrapAuthRotationSSHError("could not remove bootstrap authorization from the run clone", err)
	}
	stage = "reverify_per_run_authorization"
	if err := verifyPerRunSSH(rotationCtx, request, rotation.Credentials); err != nil {
		return nil, err
	}
	stage = "verify_bootstrap_authorization_revoked"
	if _, err := runAuthRotationSSH(rotationCtx, request, request.Bootstrap, "printf '%s\\n' MACEMU_BOOTSTRAP_AUTH_MUST_BE_REVOKED"); err == nil {
		return nil, probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("bootstrap identity remains authorized after key rotation"))
	} else if !hasProbeErrorCode(err, "SSH_AUTHENTICATION_FAILED") {
		return nil, wrapAuthRotationSSHError("could not verify bootstrap authorization was revoked", err)
	}

	stage = "verify_pinned_guest_host_key_unchanged"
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
	stage = "persist_success_evidence"
	auditPath := filepath.Join(request.RunDir, "auth-rotation.json")
	if err := writeAuthRotationEvidence(auditPath, rotation.evidence, false); err != nil {
		return nil, probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("could not persist private authentication-rotation evidence"))
	}
	rotation.evidencePath = auditPath
	removeOnError = false
	return rotation, nil
}

// RotateRunCloneToBaselineCredentials replaces the per-run authorization in
// the writable clone with the supplied external baseline key. It first proves
// that the previous baseline key is already revoked, stages and authenticates
// the new key while the per-run session still works, then atomically leaves
// only the new key authorized and verifies the per-run key is rejected.
func RotateRunCloneToBaselineCredentials(ctx context.Context, request BaselineAuthRotationRequest) (BaselineAuthRotationEvidence, error) {
	if ctx == nil || ctx.Err() != nil {
		if ctx == nil {
			return BaselineAuthRotationEvidence{}, probeError("GUEST_AUTH_ROTATION_INVALID", errors.New("nil context"))
		}
		return BaselineAuthRotationEvidence{}, ctx.Err()
	}
	if request.SSHProgram == "" {
		request.SSHProgram = DefaultSSHProgram
	}
	if request.SSHKeygenProgram == "" {
		request.SSHKeygenProgram = DefaultSSHKeygenProgram
	}
	if err := validateBaselineAuthRotationRequest(request); err != nil {
		return BaselineAuthRotationEvidence{}, probeError("GUEST_AUTH_ROTATION_INVALID", err)
	}
	rotationCtx, cancel := context.WithTimeout(ctx, request.Timeout)
	defer cancel()
	base := AuthRotationRequest{
		SSHProgram: request.SSHProgram, SSHKeygenProgram: request.SSHKeygenProgram,
		RunID: request.RunID, Port: request.Port, Bootstrap: request.PerRun,
		RunDir: request.RunDir, Timeout: request.Timeout,
	}
	knownHostsSHA, err := secureFileSHA256(request.PerRun.KnownHostsFile)
	if err != nil {
		return BaselineAuthRotationEvidence{}, probeError("SSH_HOST_KEY_UNAVAILABLE", errors.New("could not verify pinned guest host key"))
	}
	previousPublic, err := readSSHIdentityPublicKeyFor(rotationCtx, base, request.PreviousBootstrap)
	if err != nil {
		return BaselineAuthRotationEvidence{}, err
	}
	perRunPublic, err := readSSHIdentityPublicKeyFor(rotationCtx, base, request.PerRun)
	if err != nil {
		return BaselineAuthRotationEvidence{}, err
	}
	newBaselinePublic, err := readSSHIdentityPublicKeyFor(rotationCtx, base, request.NewBaseline)
	if err != nil {
		return BaselineAuthRotationEvidence{}, err
	}
	previousSHA, perRunSHA, newBaselineSHA := publicKeySHA256(previousPublic), publicKeySHA256(perRunPublic), publicKeySHA256(newBaselinePublic)
	if previousSHA == perRunSHA || previousSHA == newBaselineSHA || perRunSHA == newBaselineSHA {
		return BaselineAuthRotationEvidence{}, probeError("GUEST_AUTH_ROTATION_INVALID", errors.New("previous, per-run, and replacement baseline SSH keys must all be distinct"))
	}
	if !identityOutsideDirectory(request.NewBaseline.IdentityFile, request.RunDir) {
		return BaselineAuthRotationEvidence{}, probeError("GUEST_AUTH_ROTATION_INVALID", errors.New("replacement baseline private key must remain outside the run directory"))
	}
	if err := verifyIdentitySSH(rotationCtx, base, request.PerRun, "MACEMU_PER_RUN_AUTH"); err != nil {
		return BaselineAuthRotationEvidence{}, err
	}
	if err := requireIdentitySSHRejected(rotationCtx, base, request.PreviousBootstrap, "previous baseline identity"); err != nil {
		return BaselineAuthRotationEvidence{}, err
	}
	if err := requireIdentitySSHRejected(rotationCtx, base, request.NewBaseline, "replacement baseline identity before installation"); err != nil {
		return BaselineAuthRotationEvidence{}, err
	}
	stageTempToken, err := probeNonce()
	if err != nil {
		return BaselineAuthRotationEvidence{}, probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("could not create a private authorization staging name"))
	}
	replaceTempToken, err := probeNonce()
	if err != nil {
		return BaselineAuthRotationEvidence{}, probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("could not create a private authorization replacement name"))
	}
	install := installReplacementBaselineKeyCommand(previousPublic, perRunPublic, newBaselinePublic, stageTempToken)
	if _, err := runAuthRotationSSH(rotationCtx, base, request.PerRun, install); err != nil {
		return BaselineAuthRotationEvidence{}, wrapAuthRotationSSHError("could not stage the replacement baseline authorization", err)
	}
	if err := verifyIdentitySSH(rotationCtx, base, request.NewBaseline, "MACEMU_BASELINE_AUTH"); err != nil {
		return BaselineAuthRotationEvidence{}, err
	}
	replace := replaceRunAuthorizationWithBaselineCommand(previousPublic, perRunPublic, newBaselinePublic, replaceTempToken)
	if _, err := runAuthRotationSSH(rotationCtx, base, request.NewBaseline, replace); err != nil {
		return BaselineAuthRotationEvidence{}, wrapAuthRotationSSHError("could not remove temporary and previous baseline authorizations", err)
	}
	if err := verifyIdentitySSH(rotationCtx, base, request.NewBaseline, "MACEMU_BASELINE_AUTH"); err != nil {
		return BaselineAuthRotationEvidence{}, err
	}
	if err := requireIdentitySSHRejected(rotationCtx, base, request.PerRun, "per-run identity after baseline rotation"); err != nil {
		return BaselineAuthRotationEvidence{}, err
	}
	finalKnownHostsSHA, err := secureFileSHA256(request.PerRun.KnownHostsFile)
	if err != nil || finalKnownHostsSHA != knownHostsSHA {
		return BaselineAuthRotationEvidence{}, probeError("SSH_HOST_KEY_REJECTED", errors.New("guest host-key enrollment changed during baseline key rotation"))
	}
	evidence := BaselineAuthRotationEvidence{
		SchemaVersion: 1, RunID: request.RunID,
		PreviousBootstrapPublicKeySHA256: previousSHA, PerRunPublicKeySHA256: perRunSHA,
		NewBaselinePublicKeySHA256: newBaselineSHA, GuestHostKeySHA256: knownHostsSHA,
		PreviousBootstrapAuthorizationRemoved: true, PerRunAuthorizationRemoved: true,
		NewBaselineAuthorizationInstalled: true, NewBaselineAuthenticationVerified: true,
		PreviousBootstrapAuthenticationDenied: true, PerRunAuthenticationDenied: true,
		KnownHostsUnchanged: true, NewBaselinePrivateKeyOutsideRun: true,
	}
	if err := evidence.Validate(); err != nil {
		return BaselineAuthRotationEvidence{}, probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("completed baseline authentication evidence is inconsistent"))
	}
	return evidence, nil
}

func validateBaselineAuthRotationRequest(request BaselineAuthRotationRequest) error {
	if !filepath.IsAbs(request.SSHProgram) || !filepath.IsAbs(request.SSHKeygenProgram) || !filepath.IsAbs(request.RunDir) {
		return errors.New("SSH, ssh-keygen, and run paths must be absolute")
	}
	if request.Port < 1024 || request.Port > 65535 || !validAuthRotationRunID(request.RunID) {
		return errors.New("baseline authentication rotation requires a valid loopback port and path-safe run ID")
	}
	if request.Timeout <= 0 || request.Timeout > maximumAuthRotationTimeout {
		return fmt.Errorf("baseline authentication rotation timeout must be between 1ns and %s", maximumAuthRotationTimeout)
	}
	if err := requireRegularExecutable(request.SSHKeygenProgram); err != nil {
		return fmt.Errorf("ssh-keygen program: %w", err)
	}
	if err := requirePrivateDirectory(request.RunDir); err != nil {
		return err
	}
	credentials := []Credentials{request.PreviousBootstrap, request.PerRun, request.NewBaseline}
	for _, item := range credentials {
		if err := ValidateInputs(request.SSHProgram, item); err != nil {
			return err
		}
	}
	first := request.PerRun
	for _, item := range []Credentials{request.PreviousBootstrap, request.NewBaseline} {
		if item.Username != first.Username || filepath.Clean(item.KnownHostsFile) != filepath.Clean(first.KnownHostsFile) || item.HostKeyAlias != first.HostKeyAlias {
			return errors.New("all SSH identities must use the same username and pinned guest host key")
		}
	}
	return nil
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
	return readSSHIdentityPublicKeyFor(ctx, request, request.Bootstrap)
}

func readSSHIdentityPublicKeyFor(ctx context.Context, request AuthRotationRequest, credentials Credentials) (string, error) {
	cmd := exec.CommandContext(ctx, request.SSHKeygenProgram, "-y", "-P", "", "-f", credentials.IdentityFile)
	cmd.Dir = request.RunDir
	cmd.Env = []string{"HOME=" + request.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	stdout := &boundedBuffer{limit: maximumPublicKeyBytes}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil || stdout.Overflow {
		return "", probeError("SSH_CREDENTIAL_UNAVAILABLE", errors.New("could not derive the public key for a private SSH identity"))
	}
	key, err := parsePublicKey(stdout.String())
	if err != nil {
		return "", probeError("SSH_CREDENTIAL_UNAVAILABLE", errors.New("private SSH identity did not produce a valid public key"))
	}
	return key, nil
}

func createPerRunIdentity(ctx context.Context, request AuthRotationRequest, identityPath string) error {
	cmd := exec.CommandContext(ctx, request.SSHKeygenProgram, "-q", "-t", "ed25519", "-N", "", "-C", "macemu-per-run", "-f", identityPath)
	cmd.Dir = request.RunDir
	cmd.Env = []string{"HOME=" + filepath.Dir(identityPath), "PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin = strings.NewReader("")
	stdout := &boundedBuffer{limit: maximumAuthRotationCommandOutputBytes}
	stderr := &boundedBuffer{limit: maximumAuthRotationCommandOutputBytes}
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

func installReplacementBaselineKeyCommand(previousPublic, perRunPublic, newBaselinePublic, tempToken string) string {
	previousFields := strings.Fields(previousPublic)
	perRunFields := strings.Fields(perRunPublic)
	newFields := strings.Fields(newBaselinePublic)
	script := `set -eu
umask 077
home=${HOME:?}
ssh_dir="$home/.ssh"
[ -d "$home" ] && [ ! -L "$home" ] || exit 73
[ -d "$ssh_dir" ] && [ ! -L "$ssh_dir" ] || exit 73
auth="$ssh_dir/authorized_keys"
[ -f "$auth" ] && [ ! -L "$auth" ] || exit 73
previous_count=$(` + authorizedKeyCountCommand(previousFields[0], previousFields[1]) + ` "$auth")
per_run_count=$(` + authorizedKeyCountCommand(perRunFields[0], perRunFields[1]) + ` "$auth")
baseline_count=$(` + authorizedKeyCountCommand(newFields[0], newFields[1]) + ` "$auth")
active_count=$(awk '!/^[[:space:]]*#/ && NF { count++ } END { print count + 0 }' "$auth")
[ "$previous_count" -eq 0 ] && [ "$per_run_count" -eq 1 ] && [ "$baseline_count" -eq 0 ] && [ "$active_count" -eq 1 ] || exit 74
tmp="$ssh_dir/.authorized_keys.macemu-"` + shellQuote(tempToken) + `
tmp_created=0
trap '[ "$tmp_created" -eq 0 ] || rm -f "$tmp"' 0 HUP INT TERM
set -C
exec 3>"$tmp" 2>/dev/null || exit 73
set +C
tmp_created=1
cat "$auth" >&3
if [ -s "$auth" ]; then
  last_byte=$(tail -c 1 "$auth")
  [ -z "$last_byte" ] || printf '\n' >&3
fi
printf '%s\n' ` + shellQuote(newBaselinePublic) + ` >&3
exec 3>&-
chmod 600 "$tmp"
mv -f "$tmp" "$auth"
tmp_created=0
`
	return "exec /bin/sh -c " + shellQuote(script)
}

func replaceRunAuthorizationWithBaselineCommand(previousPublic, perRunPublic, newBaselinePublic, tempToken string) string {
	previousFields := strings.Fields(previousPublic)
	perRunFields := strings.Fields(perRunPublic)
	newFields := strings.Fields(newBaselinePublic)
	script := `set -eu
umask 077
home=${HOME:?}
ssh_dir="$home/.ssh"
[ -d "$home" ] && [ ! -L "$home" ] || exit 73
[ -d "$ssh_dir" ] && [ ! -L "$ssh_dir" ] || exit 73
auth="$ssh_dir/authorized_keys"
[ -f "$auth" ] && [ ! -L "$auth" ] || exit 73
previous_count=$(` + authorizedKeyCountCommand(previousFields[0], previousFields[1]) + ` "$auth")
per_run_count=$(` + authorizedKeyCountCommand(perRunFields[0], perRunFields[1]) + ` "$auth")
baseline_count=$(` + authorizedKeyCountCommand(newFields[0], newFields[1]) + ` "$auth")
active_count=$(awk '!/^[[:space:]]*#/ && NF { count++ } END { print count + 0 }' "$auth")
[ "$previous_count" -eq 0 ] && [ "$per_run_count" -eq 1 ] && [ "$baseline_count" -eq 1 ] && [ "$active_count" -eq 2 ] || exit 74
tmp="$ssh_dir/.authorized_keys.macemu-"` + shellQuote(tempToken) + `
tmp_created=0
trap '[ "$tmp_created" -eq 0 ] || rm -f "$tmp"' 0 HUP INT TERM
set -C
exec 3>"$tmp" 2>/dev/null || exit 73
set +C
tmp_created=1
printf '%s\n' ` + shellQuote(newBaselinePublic) + ` >&3
exec 3>&-
chmod 600 "$tmp"
mv -f "$tmp" "$auth"
tmp_created=0
chmod 700 "$ssh_dir"
previous_count=$(` + authorizedKeyCountCommand(previousFields[0], previousFields[1]) + ` "$auth")
per_run_count=$(` + authorizedKeyCountCommand(perRunFields[0], perRunFields[1]) + ` "$auth")
baseline_count=$(` + authorizedKeyCountCommand(newFields[0], newFields[1]) + ` "$auth")
[ "$previous_count" -eq 0 ] && [ "$per_run_count" -eq 0 ] && [ "$baseline_count" -eq 1 ] || exit 73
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
	return verifyIdentitySSH(ctx, request, credentials, "MACEMU_PER_RUN_AUTH")
}

func verifyIdentitySSH(ctx context.Context, request AuthRotationRequest, credentials Credentials, marker string) error {
	nonce, err := probeNonce()
	if err != nil {
		return probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("could not create an SSH authentication challenge"))
	}
	want := marker + "_" + nonce
	output, err := runAuthRotationSSH(ctx, request, credentials, "printf '%s\\n' "+shellQuote(want))
	if err != nil {
		return wrapAuthRotationSSHError("SSH identity failed its authenticated reconnect", err)
	}
	if strings.TrimSpace(output) != want {
		return probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("authenticated reconnect returned an invalid challenge"))
	}
	return nil
}

func requireIdentitySSHRejected(ctx context.Context, request AuthRotationRequest, credentials Credentials, identityName string) error {
	_, err := runAuthRotationSSH(ctx, request, credentials, "printf '%s\\n' MACEMU_UNEXPECTED_AUTH_SUCCESS")
	if err == nil {
		return probeError("GUEST_AUTH_ROTATION_FAILED", fmt.Errorf("%s remains authorized", identityName))
	}
	if !hasProbeErrorCode(err, "SSH_AUTHENTICATION_FAILED") {
		return wrapAuthRotationSSHError("could not verify that "+identityName+" is rejected", err)
	}
	return nil
}

func identityOutsideDirectory(filename, directory string) bool {
	if !filepath.IsAbs(filename) || !filepath.IsAbs(directory) {
		return false
	}
	relative, err := filepath.Rel(filepath.Clean(directory), filepath.Clean(filename))
	return err == nil && (relative == ".." || filepath.IsAbs(relative) || strings.HasPrefix(relative, ".."+string(filepath.Separator)))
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
		failure := classifySSHFailure(ctx, commandCtx, err, stderr.String())
		appendAuthRotationPrivateDiagnostic(failure, authRotationSSHPrivateDiagnostic(stderr.String(), err))
		return "", failure
	}
	if stdout.Overflow || stderr.Overflow {
		failure := probeError("GUEST_AUTH_ROTATION_FAILED", errors.New("SSH authentication-rotation output exceeded its limit"))
		appendAuthRotationPrivateDiagnostic(failure, authRotationOutputOverflowPrivateDiagnostic(
			stdout.Overflow, len(stdout.String()), stderr.Overflow, len(stderr.String()),
		))
		return "", failure
	}
	return stdout.String(), nil
}

func authRotationOutputOverflowPrivateDiagnostic(stdoutOverflow bool, stdoutCapturedBytes int, stderrOverflow bool, stderrCapturedBytes int) string {
	return fmt.Sprintf("ssh_stdout_overflow=%t; ssh_stdout_captured_bytes=%d; ssh_stderr_overflow=%t; ssh_stderr_captured_bytes=%d",
		stdoutOverflow, stdoutCapturedBytes, stderrOverflow, stderrCapturedBytes)
}

func authRotationSSHPrivateDiagnostic(stderr string, processErr error) string {
	parts := make([]string, 0, 2)
	if processErr != nil {
		rootErr := processErr
		for errors.Unwrap(rootErr) != nil {
			rootErr = errors.Unwrap(rootErr)
		}
		parts = append(parts, "ssh_process_error="+rootErr.Error())
	}
	if stderr = strings.TrimSpace(stderr); stderr != "" {
		parts = append(parts, "ssh_stderr="+stderr)
	}
	return strings.Join(parts, "; ")
}

func appendAuthRotationPrivateDiagnostic(err error, detail string) {
	if err == nil || detail == "" {
		return
	}
	var probeErr *ProbeError
	if !errors.As(err, &probeErr) {
		return
	}
	if existing := probeErr.privateDiagnostic; existing != "" {
		detail = existing + "; " + detail
	}
	if len(detail) > maximumAuthRotationPrivateDiagnosticBytes {
		detail = strings.ToValidUTF8(detail[:maximumAuthRotationPrivateDiagnosticBytes], "")
	}
	probeErr.privateDiagnostic = detail
}

func wrapAuthRotationSSHError(action string, err error) error {
	if hasProbeErrorCode(err, "SSH_HOST_KEY_REJECTED") || hasProbeErrorCode(err, "SSH_AUTHENTICATION_FAILED") ||
		hasProbeErrorCode(err, "SSH_UNAVAILABLE") || hasProbeErrorCode(err, "SSH_CREDENTIAL_UNAVAILABLE") {
		return err
	}
	failure := probeError("GUEST_AUTH_ROTATION_FAILED", errors.New(action))
	var probeErr *ProbeError
	if errors.As(err, &probeErr) {
		appendAuthRotationPrivateDiagnostic(failure, probeErr.PrivateDiagnostic())
	}
	return failure
}

func hasProbeErrorCode(err error, code string) bool {
	var probeErr *ProbeError
	return errors.As(err, &probeErr) && probeErr.Code == code
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}
