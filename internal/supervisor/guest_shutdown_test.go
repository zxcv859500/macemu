package supervisor

import "testing"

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
