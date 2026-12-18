package supervisor

func isCleanGuestShutdownAfterValidation(state LifecycleState, result StopResult) bool {
	return state == StateValidationReady && result.Method == "guest-shutdown" && result.ProcessExited &&
		!result.Forced && result.ExitCode == 0 && result.GuestShutdown && !result.QMPLogTruncated &&
		result.QMPLogDiscardedBytes == 0 && result.ControlLogError == "" && result.OutputLogError == "" &&
		result.SerialLogError == ""
}
