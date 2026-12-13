package supervisor

import "testing"

func TestStopResultErrorRequiresCleanGuestInitiatedShutdown(t *testing.T) {
	tests := []struct {
		name   string
		result StopResult
		want   bool
	}{
		{name: "guest powerdown", result: StopResult{ProcessExited: true, GuestShutdown: true, ExitCode: 0}},
		{name: "forced QMP quit", result: StopResult{ProcessExited: true, Forced: true, ExitCode: 0}, want: true},
		{name: "host shutdown", result: StopResult{ProcessExited: true, ExitCode: 0}, want: true},
		{name: "nonzero guest powerdown", result: StopResult{ProcessExited: true, GuestShutdown: true, ExitCode: 1}, want: true},
		{name: "unconfirmed guest powerdown", result: StopResult{GuestShutdown: true, ExitCode: -1}, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := stopResultError(test.result)
			if (err != nil) != test.want {
				t.Fatalf("stopResultError(%+v)=%v, want error=%t", test.result, err, test.want)
			}
		})
	}
}
