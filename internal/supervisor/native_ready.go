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
	"reflect"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/readiness"
)

const (
	nativeSmokeAttemptTimeout        = 5 * time.Minute
	nativeSmokeRetryInterval         = 5 * time.Second
	nativeSmokeArtifactName          = "native-smoke-v1"
	maxNativeSmokeEvidenceText       = 128 << 10
	maxNativeSmokeEvidenceTotalBytes = 160 << 10
)

// NativeReadinessEvidence contains host-collected observations for the fixed
// native-smoke profile. ExecutableArtifact is a run-relative name and never an
// arbitrary path supplied by a guest or control client.
type NativeReadinessEvidence struct {
	Observation         readiness.Observation `json:"observation"`
	Evaluation          readiness.Evaluation  `json:"evaluation"`
	ExecutableArtifact  string                `json:"executable_artifact,omitempty"`
	ExecutableSizeBytes int64                 `json:"executable_size_bytes,omitempty"`
	ExecutableSHA256    string                `json:"executable_sha256,omitempty"`
	GuestEgressDisabled bool                  `json:"guest_egress_disabled,omitempty"`
}

func (e NativeReadinessEvidence) Validate() error {
	if err := readiness.ValidateNativeSmokeV1(); err != nil {
		return err
	}
	var totalBytes int
	for _, value := range []string{e.Observation.CompilerVersion, e.Observation.SDKIdentity, e.Observation.SDKPath,
		e.Observation.GuestOSVersion, e.Observation.GuestOSBuild, e.Observation.GuestArchitecture,
		e.Observation.CompileTarget, e.Observation.CompilerOutput, e.Observation.ExecutableArchitecture,
		e.Observation.ExecutableSHA256, e.Observation.ExecutionStdout, e.Observation.ExecutionStderr} {
		if len(value) > maxNativeSmokeEvidenceText || strings.IndexByte(value, 0) >= 0 {
			return errors.New("native readiness evidence contains oversized or NUL text")
		}
		totalBytes += len(value)
	}
	if totalBytes > maxNativeSmokeEvidenceTotalBytes {
		return errors.New("native readiness evidence exceeds its aggregate text limit")
	}
	if e.Evaluation.ProfileID != readiness.NativeSmokeV1ID || e.Evaluation.ProfileVersion != readiness.NativeSmokeV1Version {
		return errors.New("native readiness evidence profile does not match native-smoke v1")
	}
	if expected := readiness.EvaluateNativeSmokeV1(e.Observation); !reflect.DeepEqual(expected, e.Evaluation) {
		return errors.New("native readiness assertion results do not match the recorded observation")
	}
	if e.ExecutableArtifact == "" {
		if e.ExecutableSizeBytes != 0 || e.ExecutableSHA256 != "" {
			return errors.New("native readiness artifact metadata is incomplete")
		}
		return nil
	}
	if e.ExecutableArtifact != nativeSmokeArtifactName || e.ExecutableSizeBytes < 1 || e.ExecutableSizeBytes > guestprobe.MaxNativeSmokeExecutableBytes ||
		e.ExecutableSHA256 != e.Observation.ExecutableSHA256 || !validSHA256Hex(e.ExecutableSHA256) {
		return errors.New("native readiness artifact metadata is invalid")
	}
	return nil
}

func (e NativeReadinessEvidence) ValidatePassed() error {
	if err := e.Validate(); err != nil {
		return err
	}
	if !e.Evaluation.Passed || e.ExecutableArtifact != nativeSmokeArtifactName || e.ExecutableSizeBytes == 0 {
		return errors.New("VALIDATION_READY requires passing native-smoke assertions and a collected executable")
	}
	return nil
}

func cloneNativeReadinessEvidence(value *NativeReadinessEvidence) *NativeReadinessEvidence {
	if value == nil {
		return nil
	}
	copy := *value
	copy.Evaluation.Assertions = append([]readiness.Assertion(nil), value.Evaluation.Assertions...)
	return &copy
}

func applyNativeReadinessRunEvidence(target *RunResultEvidence, value *NativeReadinessEvidence) {
	if value == nil {
		return
	}
	target.NativeReadiness = cloneNativeReadinessEvidence(value)
	if target.Capabilities == nil {
		target.Capabilities = make(map[string]string)
	}
	if value.Evaluation.Passed && value.ExecutableArtifact == nativeSmokeArtifactName {
		target.Capabilities["native_toolchain"] = "available"
	} else {
		target.Capabilities["native_toolchain"] = "failed"
	}
}

// NativeReadinessEvidenceFromProbe persists the bounded executable from a
// successful guest probe and returns evidence the supervisor can verify and
// durably record through its private control socket.
func NativeReadinessEvidenceFromProbe(runDir string, result guestprobe.NativeSmokeResult) (NativeReadinessEvidence, error) {
	evidence := NativeReadinessEvidence{Observation: result.Observation, Evaluation: result.Evaluation}
	if len(result.Executable) > 0 {
		digest, size, err := persistNativeExecutable(runDir, result.Executable)
		if err != nil {
			return NativeReadinessEvidence{}, err
		}
		if digest != result.Observation.ExecutableSHA256 {
			return NativeReadinessEvidence{}, errors.New("native readiness stored artifact digest differs from guest observation")
		}
		evidence.ExecutableArtifact, evidence.ExecutableSHA256, evidence.ExecutableSizeBytes = nativeSmokeArtifactName, digest, size
	}
	if err := evidence.Validate(); err != nil {
		return NativeReadinessEvidence{}, fmt.Errorf("native readiness evidence: %w", err)
	}
	return evidence, nil
}

func nativeReadinessReasonCode(err error) string {
	var probeErr *guestprobe.ProbeError
	if errors.As(err, &probeErr) {
		switch probeErr.Code {
		case "NATIVE_SMOKE_TIMEOUT", "NATIVE_SMOKE_CANCELLED", "NATIVE_SMOKE_FAILED",
			"NATIVE_SMOKE_OUTPUT_TOO_LARGE", "NATIVE_SMOKE_PROTOCOL_INVALID", "NATIVE_SMOKE_ASSERTION_FAILED",
			"SSH_HOST_KEY_REJECTED", "SSH_AUTHENTICATION_FAILED", "SSH_CREDENTIAL_UNAVAILABLE", "SSH_CLIENT_UNAVAILABLE":
			return probeErr.Code
		case "SSH_UNAVAILABLE", "SSH_CONNECTION_FAILED":
			return "NATIVE_SMOKE_FAILED"
		}
	}
	return "NATIVE_SMOKE_FAILED"
}

func waitForNativeReadiness(ctx context.Context, config DaemonConfig, osReady OSReadyEvidence, retryInterval time.Duration) (guestprobe.NativeSmokeResult, error) {
	if ctx == nil || config.GuestReadiness == nil || config.ValidationReadiness == nil || config.VMappleDisks == nil {
		return guestprobe.NativeSmokeResult{}, errors.New("native readiness: managed guest and profile inputs are required")
	}
	if retryInterval < 0 {
		return guestprobe.NativeSmokeResult{}, errors.New("native readiness: retry interval cannot be negative")
	}
	if err := validateOSReadyForRun(config, osReady); err != nil {
		return guestprobe.NativeSmokeResult{}, fmt.Errorf("native readiness requires matching OS_READY evidence: %w", err)
	}
	if config.ValidationReadiness.Profile != readiness.NativeSmokeV1ID || config.ValidationReadiness.Version != readiness.NativeSmokeV1Version {
		return guestprobe.NativeSmokeResult{}, errors.New("native readiness: unsupported profile")
	}
	request := guestprobe.Request{
		SSHProgram: config.GuestReadiness.SSHProgram, Port: config.Network.SSHHostPort,
		Credentials: guestprobe.Credentials{
			Username: config.GuestReadiness.Username, IdentityFile: config.GuestReadiness.IdentityFile,
			KnownHostsFile: config.GuestReadiness.KnownHostsFile, HostKeyAlias: config.GuestReadiness.HostKeyAlias,
		},
		RunDir: filepath.Dir(config.QEMU.QMPPath), ExpectedOSVersion: osReady.GuestOSVersion,
		ExpectedOSBuild: osReady.GuestOSBuild, ExpectedArchitecture: osReady.GuestArchitecture,
		Timeout: nativeSmokeAttemptTimeoutForConfig(config),
	}
	attemptTimeout := request.Timeout
	for {
		if err := ctx.Err(); err != nil {
			return guestprobe.NativeSmokeResult{}, nativeReadinessContextError(err)
		}
		attemptCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		result, probeErr := guestprobe.ProbeNativeSmoke(attemptCtx, request)
		cancel()
		if probeErr == nil {
			return result, nil
		}
		var probeFailure *guestprobe.ProbeError
		if !errors.As(probeErr, &probeFailure) || (probeFailure.Code != "SSH_UNAVAILABLE" && probeFailure.Code != "SSH_CONNECTION_FAILED") {
			return guestprobe.NativeSmokeResult{}, probeErr
		}
		timer := time.NewTimer(retryInterval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return guestprobe.NativeSmokeResult{}, nativeReadinessContextError(ctx.Err())
		case <-timer.C:
		}
	}
}

func nativeSmokeAttemptTimeoutForConfig(config DaemonConfig) time.Duration {
	if config.Network.Mode == NetworkModeProvisioning && config.VMappleDisks != nil &&
		config.VMappleDisks.Qualification && config.VMappleDisks.QualificationProvisioning &&
		config.ValidationReadiness != nil && config.ValidationReadiness.TimeoutSeconds > 0 {
		return time.Duration(config.ValidationReadiness.TimeoutSeconds) * time.Second
	}
	return nativeSmokeAttemptTimeout
}

func nativeReadinessContextError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return &guestprobe.ProbeError{Code: "NATIVE_SMOKE_CANCELLED", Err: context.Canceled}
	case errors.Is(err, context.DeadlineExceeded):
		return &guestprobe.ProbeError{Code: "NATIVE_SMOKE_TIMEOUT", Err: context.DeadlineExceeded}
	default:
		return &guestprobe.ProbeError{Code: "NATIVE_SMOKE_FAILED", Err: errors.New("native readiness ended unexpectedly")}
	}
}

func persistNativeExecutable(runDir string, executable []byte) (string, int64, error) {
	if len(executable) == 0 || len(executable) > guestprobe.MaxNativeSmokeExecutableBytes {
		return "", 0, errors.New("native readiness executable is empty or exceeds its size limit")
	}
	if err := requirePrivateDirectory(runDir); err != nil {
		return "", 0, fmt.Errorf("native readiness run directory: %w", err)
	}
	path := filepath.Join(runDir, nativeSmokeArtifactName)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", 0, fmt.Errorf("create native readiness artifact: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(path)
		}
	}()
	n, writeErr := file.Write(executable)
	if writeErr == nil && n != len(executable) {
		writeErr = errors.New("short write")
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return "", 0, fmt.Errorf("write native readiness artifact: %w", err)
	}
	if err := syncDirectory(runDir); err != nil {
		return "", 0, fmt.Errorf("sync native readiness artifact directory: %w", err)
	}
	digest := sha256.Sum256(executable)
	cleanup = false
	return hex.EncodeToString(digest[:]), int64(len(executable)), nil
}

func verifyNativeReadinessArtifact(runDir string, evidence NativeReadinessEvidence) error {
	if evidence.ExecutableArtifact == "" {
		return nil
	}
	if evidence.ExecutableArtifact != nativeSmokeArtifactName {
		return errors.New("native readiness artifact name is not run-relative and fixed")
	}
	if err := requirePrivateDirectory(runDir); err != nil {
		return err
	}
	path := filepath.Join(runDir, nativeSmokeArtifactName)
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() != evidence.ExecutableSizeBytes {
		return errors.New("native readiness artifact is not a private regular file with the recorded size")
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, opened) {
		return errors.New("native readiness artifact changed while opening")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != evidence.ExecutableSHA256 {
		return errors.New("native readiness artifact digest differs from the journal")
	}
	return nil
}
