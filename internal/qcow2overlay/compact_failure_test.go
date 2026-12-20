package qcow2overlay

import (
	"context"
	"errors"
	"testing"
)

func TestSafeCompactionFailureClassifiesDeadlineKilledCompare(t *testing.T) {
	commandErr := errors.New("qemu-img compare: signal: killed")
	err := errors.Join(commandErr, context.DeadlineExceeded)
	if got := safeCompactionFailure(err); got != "compaction_timeout" {
		t.Fatalf("safeCompactionFailure() = %q, want compaction_timeout", got)
	}
}

func TestSafeCompactionFailureDistinguishesCancellationAndKill(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{name: "cancelled", err: context.Canceled, want: "compaction_cancelled"},
		{name: "killed without deadline", err: errors.New("qemu-img compare: signal: killed"), want: "compaction_command_terminated"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := safeCompactionFailure(test.err); got != test.want {
				t.Fatalf("safeCompactionFailure() = %q, want %q", got, test.want)
			}
		})
	}
}
