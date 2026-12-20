package supervisor

import (
	"errors"
	"path/filepath"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
)

func guestShutdownRequestForRun(config DaemonConfig, ready *OSReadyEvidence, handoff *guestprobe.BaselineAuthRotationEvidence, jobCredentials *guestprobe.Credentials) (guestprobe.Request, error) {
	if ready == nil || config.GuestReadiness == nil {
		return guestprobe.Request{}, errors.New("supervisor: authenticated guest readiness is unavailable for shutdown")
	}
	if err := ready.Validate(); err != nil {
		return guestprobe.Request{}, errors.New("supervisor: invalid guest readiness evidence for shutdown")
	}
	if ready.Port != config.Network.SSHHostPort {
		return guestprobe.Request{}, errors.New("supervisor: guest readiness SSH port does not match the run")
	}
	readiness := config.GuestReadiness
	credentials := guestprobe.Credentials{
		Username: readiness.Username, IdentityFile: readiness.IdentityFile,
		KnownHostsFile: readiness.KnownHostsFile, HostKeyAlias: readiness.HostKeyAlias,
	}
	if jobCredentials != nil {
		credentials = *jobCredentials
	}
	if handoff != nil {
		if config.PromotionBootstrap == nil || config.PromotionBootstrap.IdentityFile == "" {
			return guestprobe.Request{}, errors.New("supervisor: replacement baseline SSH identity is unavailable for shutdown")
		}
		credentials.IdentityFile = config.PromotionBootstrap.IdentityFile
	}
	return guestprobe.Request{
		SSHProgram:           readiness.SSHProgram,
		Port:                 ready.Port,
		Credentials:          credentials,
		RunDir:               filepath.Dir(config.QEMU.QMPPath),
		ExpectedOSVersion:    ready.GuestOSVersion,
		ExpectedOSBuild:      ready.GuestOSBuild,
		ExpectedArchitecture: ready.GuestArchitecture,
		Timeout:              15 * time.Second,
	}, nil
}

func recordGuestShutdownAfterValidation(evidence *RunResultEvidence, guestShutdownAfterValidation bool, readinessErr, storageCapacityError error) {
	if evidence == nil || !guestShutdownAfterValidation || readinessErr != nil || storageCapacityError != nil {
		return
	}
	evidence.PrimaryReasonCode = "GUEST_SHUTDOWN_AFTER_VALIDATION_READY"
}

func isCleanGuestShutdownAfterValidation(state LifecycleState, result StopResult) bool {
	return state == StateValidationReady && result.Method == "guest-shutdown" && result.ProcessExited &&
		!result.Forced && result.ExitCode == 0 && result.GuestShutdown && !result.QMPLogTruncated &&
		result.QMPLogDiscardedBytes == 0 && result.ControlLogError == "" && result.OutputLogError == "" &&
		result.SerialLogError == ""
}
