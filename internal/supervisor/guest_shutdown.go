package supervisor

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
