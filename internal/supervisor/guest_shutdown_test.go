package supervisor

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/zxcv859500/macemu/internal/guestprobe"
)

func TestGuestShutdownRequestUsesCurrentOrReplacementJobIdentity(t *testing.T) {
	ready := validTestOSReadyEvidence()
	config := DaemonConfig{
		QEMU:    Config{QMPPath: filepath.Join(t.TempDir(), "run", "qmp.sock")},
		Network: NetworkConfig{SSHHostPort: ready.Port},
		GuestReadiness: &GuestReadinessConfig{
			SSHProgram: "/usr/bin/ssh", Username: "macemu", IdentityFile: "/run/bootstrap-key",
			KnownHostsFile: "/run/known-hosts", HostKeyAlias: "macemu-guest",
		},
		PromotionBootstrap: &PromotionBootstrapConfig{IdentityFile: "/run/replacement-key"},
	}
	perRun := guestprobe.Credentials{
		Username: "macemu", IdentityFile: "/run/per-run-key",
		KnownHostsFile: "/run/known-hosts", HostKeyAlias: "macemu-guest",
	}

	request, err := guestShutdownRequestForRun(config, &ready, nil, &perRun)
	if err != nil || request.Credentials.IdentityFile != perRun.IdentityFile || request.Port != ready.Port ||
		request.ExpectedOSBuild != ready.GuestOSBuild || request.RunDir != filepath.Dir(config.QEMU.QMPPath) {
		t.Fatalf("per-run shutdown request=%+v error=%v", request, err)
	}

	handoff := &guestprobe.BaselineAuthRotationEvidence{}
	request, err = guestShutdownRequestForRun(config, &ready, handoff, &perRun)
	if err != nil || request.Credentials.IdentityFile != config.PromotionBootstrap.IdentityFile {
		t.Fatalf("baseline shutdown request=%+v error=%v", request, err)
	}
}

func TestIsCleanGuestShutdownAfterValidation(t *testing.T) {
	base := StopResult{
		Method: "guest-shutdown", ProcessExited: true, GuestShutdown: true, ExitCode: 0,
	}
	if !isCleanGuestShutdownAfterValidation(StateValidationReady, base) {
		t.Fatal("verified guest-initiated shutdown after VALIDATION_READY was rejected")
	}
	for name, mutate := range map[string]func(*StopResult){
		"before validation": func(_ *StopResult) {},
		"forced":            func(result *StopResult) { result.Forced = true },
		"nonzero exit":      func(result *StopResult) { result.ExitCode = 1 },
		"missing event":     func(result *StopResult) { result.GuestShutdown = false },
		"truncated qmp":     func(result *StopResult) { result.QMPLogTruncated = true },
		"qmp error":         func(result *StopResult) { result.ControlLogError = "incomplete QMP log" },
	} {
		t.Run(name, func(t *testing.T) {
			result := base
			state := StateValidationReady
			if name == "before validation" {
				state = StateOSReady
			}
			mutate(&result)
			if isCleanGuestShutdownAfterValidation(state, result) {
				t.Fatal("incomplete or premature shutdown evidence was accepted")
			}
		})
	}
}

func TestGuestShutdownAfterValidationReasonIsRecordedWithoutJob(t *testing.T) {
	evidence := RunResultEvidence{PrimaryReasonCode: "RUN_BLOCKED"}
	recordGuestShutdownAfterValidation(&evidence, true, nil, nil)
	if evidence.PrimaryReasonCode != "GUEST_SHUTDOWN_AFTER_VALIDATION_READY" {
		t.Fatalf("reason code=%q; want guest shutdown after VALIDATION_READY", evidence.PrimaryReasonCode)
	}

	for name, values := range map[string]struct {
		guestShutdownAfterValidation bool
		readinessErr                 error
		storageCapacityError         error
	}{
		"unverified shutdown": {guestShutdownAfterValidation: false},
		"readiness failure":   {guestShutdownAfterValidation: true, readinessErr: errors.New("readiness failed")},
		"storage failure":     {guestShutdownAfterValidation: true, storageCapacityError: errors.New("storage failed")},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := RunResultEvidence{PrimaryReasonCode: "RUN_BLOCKED"}
			recordGuestShutdownAfterValidation(&candidate, values.guestShutdownAfterValidation, values.readinessErr, values.storageCapacityError)
			if candidate.PrimaryReasonCode != "RUN_BLOCKED" {
				t.Fatalf("reason code=%q; expected existing classification to remain", candidate.PrimaryReasonCode)
			}
		})
	}
}
