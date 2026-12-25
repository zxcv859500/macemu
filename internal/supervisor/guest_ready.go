package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
)

const guestReadinessAttemptTimeout = 15 * time.Second
const guestReadinessRetryInterval = 5 * time.Second

// OSReadyEvidence is the bounded observation produced by the authenticated
// host-side guest probe. It contains no credential contents or file paths.
type OSReadyEvidence struct {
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

// Validate checks that evidence is complete, loopback-only, and safe to
// persist. Matching it to this run's selected guest and SSH port is a separate
// supervisor check.
func (e OSReadyEvidence) Validate() error {
	if !e.Authenticated || !e.FileIOVerified {
		return errors.New("OS_READY requires authenticated SSH and verified guest file I/O")
	}
	if e.Host != "127.0.0.1" || e.Port < 1024 || e.Port > 65535 {
		return errors.New("OS_READY must use a valid loopback SSH endpoint")
	}
	if !validOSVersion(e.GuestOSVersion) || !validGuestBuild(e.GuestOSBuild) || e.GuestArchitecture != "arm64" {
		return errors.New("OS_READY guest version, build, or architecture is invalid")
	}
	if !validPrintableField(e.BootIdentity, 256) {
		return errors.New("OS_READY boot identity is invalid")
	}
	if !validSHA256Hex(e.IdentityFileSHA256) || !validSHA256Hex(e.KnownHostsSHA256) ||
		strings.ToLower(e.IdentityFileSHA256) != e.IdentityFileSHA256 || strings.ToLower(e.KnownHostsSHA256) != e.KnownHostsSHA256 {
		return errors.New("OS_READY credential evidence digests are invalid")
	}
	return nil
}

func (e OSReadyEvidence) runGuestIdentity() RunGuestIdentity {
	version, build, architecture, bootIdentity := e.GuestOSVersion, e.GuestOSBuild, e.GuestArchitecture, e.BootIdentity
	host, port := e.Host, e.Port
	authenticated, fileIO := e.Authenticated, e.FileIOVerified
	identitySHA, knownHostsSHA := e.IdentityFileSHA256, e.KnownHostsSHA256
	return RunGuestIdentity{
		OSVersion: &version, OSBuild: &build, Arch: &architecture, BootIdentity: &bootIdentity,
		SSHHost: &host, SSHPort: &port, SSHAuthenticated: &authenticated, FileIOVerified: &fileIO,
		IdentityFileSHA256: &identitySHA, KnownHostsSHA256: &knownHostsSHA,
	}
}

func cloneOSReadyEvidence(value *OSReadyEvidence) *OSReadyEvidence {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func validOSVersion(value string) bool {
	if value == "" || len(value) > 32 {
		return false
	}
	segmentHasDigit := false
	for _, char := range value {
		if char >= '0' && char <= '9' {
			segmentHasDigit = true
			continue
		}
		if char == '.' && segmentHasDigit {
			segmentHasDigit = false
			continue
		}
		return false
	}
	return segmentHasDigit
}

func validGuestBuild(value string) bool {
	if value == "" || len(value) > 32 {
		return false
	}
	for _, char := range value {
		if (char >= '0' && char <= '9') || (char >= 'A' && char <= 'Z') || (char >= 'a' && char <= 'z') {
			continue
		}
		return false
	}
	return true
}

func validPrintableField(value string, maximum int) bool {
	if strings.TrimSpace(value) == "" || len(value) > maximum {
		return false
	}
	for _, char := range value {
		if char < 0x20 || char > 0x7e {
			return false
		}
	}
	return true
}

func validateOSReadyForRun(config DaemonConfig, evidence OSReadyEvidence) error {
	if err := evidence.Validate(); err != nil {
		return err
	}
	if !networkAllowsGuestSSH(config.Network.Mode) || config.Network.SSHHostPort != evidence.Port {
		return errors.New("OS_READY endpoint does not match this run's managed loopback SSH port")
	}
	if config.VMappleDisks == nil {
		return errors.New("OS_READY cannot be matched without this run's image tuple")
	}
	manifest, err := imagemanifest.LoadPrivate(config.VMappleDisks.ImageStoreDir, config.VMappleDisks.ImageID)
	if err != nil {
		return fmt.Errorf("OS_READY cannot load this run's image identity: %w", err)
	}
	if err := validateGuestReadinessManifest(manifest, *config.VMappleDisks); err != nil {
		return fmt.Errorf("OS_READY run image is not usable: %w", err)
	}
	if manifest.Guest.Build == nil || manifest.Guest.Version != evidence.GuestOSVersion || *manifest.Guest.Build != evidence.GuestOSBuild ||
		manifest.Guest.Arch != evidence.GuestArchitecture {
		return errors.New("OS_READY guest identity does not match this run's image manifest")
	}
	return nil
}

func applyOSReadyRunEvidence(target *RunResultEvidence, ready *OSReadyEvidence, guest RunGuestIdentity) {
	if ready == nil {
		return
	}
	target.Guest = cloneRunGuest(guest)
	if target.Capabilities == nil {
		target.Capabilities = make(map[string]string)
	}
	target.Capabilities["guest_boot"] = "available"
}

func waitForGuestReadiness(ctx context.Context, config DaemonConfig, retryInterval time.Duration) (OSReadyEvidence, error) {
	if ctx == nil {
		return OSReadyEvidence{}, errors.New("guest readiness: nil context")
	}
	if config.GuestReadiness == nil || config.VMappleDisks == nil {
		return OSReadyEvidence{}, errors.New("guest readiness: managed guest probe inputs are required")
	}
	if retryInterval < 0 {
		return OSReadyEvidence{}, errors.New("guest readiness: retry interval cannot be negative")
	}
	manifest, err := imagemanifest.LoadPrivate(config.VMappleDisks.ImageStoreDir, config.VMappleDisks.ImageID)
	if err != nil {
		return OSReadyEvidence{}, fmt.Errorf("guest readiness: load image identity: %w", err)
	}
	if err := validateGuestReadinessManifest(manifest, *config.VMappleDisks); err != nil {
		return OSReadyEvidence{}, fmt.Errorf("guest readiness: image is not usable: %w", err)
	}
	if manifest.Guest.Build == nil {
		return OSReadyEvidence{}, errors.New("guest readiness: image manifest does not pin a guest build")
	}
	request := guestprobe.Request{
		SSHProgram: config.GuestReadiness.SSHProgram, Port: config.Network.SSHHostPort,
		Credentials: guestprobe.Credentials{
			Username: config.GuestReadiness.Username, IdentityFile: config.GuestReadiness.IdentityFile,
			KnownHostsFile: config.GuestReadiness.KnownHostsFile, HostKeyAlias: config.GuestReadiness.HostKeyAlias,
		},
		RunDir: filepath.Dir(config.QEMU.QMPPath), ExpectedOSVersion: manifest.Guest.Version,
		ExpectedOSBuild: *manifest.Guest.Build, ExpectedArchitecture: manifest.Guest.Arch,
		Timeout: guestReadinessAttemptTimeout,
	}
	for {
		if err := ctx.Err(); err != nil {
			return OSReadyEvidence{}, guestReadinessContextError(err)
		}
		if config.GuestReadiness.FirstBootHostKeyEnrollment {
			if _, err := enrollFirstBootHostKey(config); err != nil {
				return OSReadyEvidence{}, fmt.Errorf("guest readiness: first-boot host-key enrollment failed: %w", err)
			}
		}
		attemptCtx, cancel := context.WithTimeout(ctx, guestReadinessAttemptTimeout)
		observation, probeErr := guestprobe.Probe(attemptCtx, request)
		cancel()
		if probeErr == nil {
			evidence := OSReadyEvidence{
				Authenticated: observation.Authenticated, Host: observation.Host, Port: observation.Port,
				GuestOSVersion: observation.GuestOSVersion, GuestOSBuild: observation.GuestOSBuild,
				GuestArchitecture: observation.GuestArchitecture, BootIdentity: observation.BootIdentity,
				FileIOVerified: observation.FileIOVerified, IdentityFileSHA256: observation.IdentityFileSHA256,
				KnownHostsSHA256: observation.KnownHostsSHA256,
			}
			if err := validateOSReadyForRun(config, evidence); err != nil {
				return OSReadyEvidence{}, fmt.Errorf("guest readiness: %w", err)
			}
			return evidence, nil
		}
		if fatalGuestProbeFailure(probeErr) && !retryFirstBootHostKeyProbe(config.GuestReadiness, probeErr) {
			return OSReadyEvidence{}, sanitizedGuestProbeError(probeErr)
		}
		timer := time.NewTimer(retryInterval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return OSReadyEvidence{}, guestReadinessContextError(ctx.Err())
		case <-timer.C:
		}
	}
}

func retryFirstBootHostKeyProbe(config *GuestReadinessConfig, err error) bool {
	if config == nil || !config.FirstBootHostKeyEnrollment {
		return false
	}
	var probeErr *guestprobe.ProbeError
	if !errors.As(err, &probeErr) {
		return false
	}
	if probeErr.Code == "SSH_HOST_KEY_REJECTED" {
		return true
	}
	if probeErr.Code != "SSH_CREDENTIAL_UNAVAILABLE" && probeErr.Code != "SSH_HOST_KEY_UNAVAILABLE" {
		return false
	}
	info, statErr := os.Lstat(config.KnownHostsFile)
	return errors.Is(statErr, os.ErrNotExist) || statErr == nil && info.Size() == 0
}

func validateGuestReadinessManifest(manifest imagemanifest.Manifest, disks VMappleDiskConfig) error {
	if !disks.QualificationProvisioning && !disks.QualificationGuestReadiness {
		return imagemanifest.CheckUsable(manifest, disks.BackendID)
	}
	if manifest.Status != "unverified" || manifest.Qualification != nil {
		return errors.New("candidate readiness requires an unverified image that has not been qualified")
	}
	if manifest.Guest.OS != "macos" || manifest.Guest.Arch != "arm64" || manifest.Guest.Build == nil || manifest.Machine.ECIDDecimal == nil {
		return errors.New("candidate readiness requires a pinned macOS arm64 build and ECID")
	}
	return nil
}

func fatalGuestProbeFailure(err error) bool {
	var probeErr *guestprobe.ProbeError
	if !errors.As(err, &probeErr) {
		return true
	}
	switch probeErr.Code {
	case "SSH_UNAVAILABLE", "SSH_CONNECTION_FAILED", "OS_READY_TIMEOUT":
		return false
	default:
		return true
	}
}

func sanitizedGuestProbeError(err error) error {
	var probeErr *guestprobe.ProbeError
	if errors.As(err, &probeErr) {
		return &guestprobe.ProbeError{Code: probeErr.Code, Err: errors.New(probeErr.Code)}
	}
	return &guestprobe.ProbeError{Code: "OS_READY_FAILED", Err: errors.New("guest readiness probe failed")}
}

func guestReadinessContextError(err error) error {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return &guestprobe.ProbeError{Code: "OS_READY_TIMEOUT", Err: context.DeadlineExceeded}
	case errors.Is(err, context.Canceled):
		return &guestprobe.ProbeError{Code: "OS_READY_CANCELLED", Err: context.Canceled}
	default:
		return &guestprobe.ProbeError{Code: "OS_READY_FAILED", Err: errors.New("guest readiness ended unexpectedly")}
	}
}

func guestReadinessReasonCode(err error) string {
	var probeErr *guestprobe.ProbeError
	if errors.As(err, &probeErr) && probeErr.Code != "" {
		return probeErr.Code
	}
	return "OS_READY_FAILED"
}
