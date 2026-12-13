package supervisor

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/job"
)

type daemonT27CommandRunner func(context.Context, job.CommandRequest, io.Writer, io.Writer) (job.CommandTermination, error)

func (runner daemonT27CommandRunner) RunCommand(ctx context.Context, request job.CommandRequest, stdout, stderr io.Writer) (job.CommandTermination, error) {
	return runner(ctx, request, stdout, stderr)
}

func TestRunDaemonT27PersistsMultiCommandSequenceResults(t *testing.T) {
	tests := []struct {
		name           string
		failAt         int
		failureCode    int
		failureSignal  string
		wantCalls      int
		wantOutcome    job.Outcome
		wantRunOutcome RunOutcome
		wantStatuses   []string
		wantExitCode   *int
		wantSignal     string
	}{
		{
			name: "success", failAt: -1, wantCalls: 3, wantOutcome: job.OutcomePassed,
			wantRunOutcome: OutcomeInfrastructureError, wantStatuses: []string{job.CommandExited, job.CommandExited, job.CommandExited},
			wantExitCode: intPointer(0),
		},
		{
			name: "early nonzero", failAt: 1, failureCode: 17, wantCalls: 2, wantOutcome: job.OutcomeFailed,
			wantRunOutcome: OutcomeInfrastructureError, wantStatuses: []string{job.CommandExited, job.CommandExited, job.CommandNotStarted},
			wantExitCode: intPointer(17),
		},
		{
			name: "signal", failAt: 1, failureSignal: "SIGTERM", wantCalls: 2, wantOutcome: job.OutcomeFailed,
			wantRunOutcome: OutcomeInfrastructureError, wantStatuses: []string{job.CommandExited, job.CommandSignaled, job.CommandNotStarted},
			wantSignal: "SIGTERM",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var calls []int
			ops := daemonGuestJobOps{
				deploy: func(_ context.Context, request ControlJobRequest, _ string, _ guestprobe.Credentials, _ int) (guestprobe.RunnerDeployment, error) {
					return guestprobe.RunnerDeployment{
						ProtocolVersion: 1, Nonce: strings.Repeat("a", 64),
						RemoteDirectory: "/private/tmp/macemu-runner-t27", RemoteRunnerPath: "/private/tmp/macemu-runner-t27/macemu-guest-runner",
						RunnerSHA256: request.RunnerSHA256, IdentityFileSHA256: strings.Repeat("b", 64), KnownHostsSHA256: strings.Repeat("c", 64),
					}, nil
				},
				transfer: func(context.Context, ControlJobRequest, guestprobe.RunnerDeployment, string, guestprobe.Credentials, int, job.DispatchTicket, job.Spec) error {
					return nil
				},
				execute: func(ctx context.Context, runDir string, _ guestprobe.GuestCommandSession, store *job.Store, ticket job.DispatchTicket, spec job.Spec, secrets map[string][]byte) (job.CommandExecutionSummary, error) {
					if _, err := store.Acknowledge(ticket.JobID, ticket.Nonce); err != nil {
						return job.CommandExecutionSummary{}, err
					}
					runner := daemonT27CommandRunner(func(ctx context.Context, request job.CommandRequest, stdout, stderr io.Writer) (job.CommandTermination, error) {
						if request.Index != len(calls) || request.Argv[0] != spec.Commands[request.Index].Argv[0] {
							return job.CommandTermination{Kind: job.TerminationUnknown}, fmt.Errorf("command sequence request index=%d argv=%v calls=%v", request.Index, request.Argv, calls)
						}
						calls = append(calls, request.Index)
						if _, err := fmt.Fprintf(stdout, "stdout-%d", request.Index); err != nil {
							return job.CommandTermination{Kind: job.TerminationUnknown}, err
						}
						if _, err := fmt.Fprintf(stderr, "stderr-%d", request.Index); err != nil {
							return job.CommandTermination{Kind: job.TerminationUnknown}, err
						}
						if request.Index == test.failAt {
							if test.failureSignal != "" {
								return job.CommandTermination{Kind: job.TerminationSignaled, Signal: test.failureSignal}, nil
							}
							code := test.failureCode
							return job.CommandTermination{Kind: job.TerminationExited, ExitCode: &code}, nil
						}
						return job.CommandTermination{Kind: job.TerminationExited, ExitCode: intPointer(0)}, nil
					})
					return job.ExecuteCommandSequence(ctx, runDir, spec, ticket, secrets, runner, job.DefaultPolicy())
				},
				cleanup: func(context.Context, guestprobe.GuestCommandSession, job.DispatchTicket) error { return nil },
			}
			nativeEvidence := validTestNativeReadinessEvidence()
			fixture := startDaemonJobRunIntegrationWithNativeResultAndQEMU(t, &ops, guestprobe.NativeSmokeResult{
				Observation: nativeEvidence.Observation,
				Evaluation:  nativeEvidence.Evaluation,
				Executable:  []byte("native-smoke-v1 fixture executable"),
			}, StateValidationReady, "qmp-quit")
			jobRequest := daemonJobRequestForIntegration(t, fixture)
			spec := daemonGuestJobTestSpec()
			spec.Commands = []job.Command{
				{Argv: []string{"./first"}, TimeoutSeconds: 30},
				{Argv: []string{"./second"}, TimeoutSeconds: 30},
				{Argv: []string{"./third"}, TimeoutSeconds: 30},
			}
			identity, err := spec.CanonicalIdentity()
			if err != nil {
				t.Fatal(err)
			}
			jobRequest.SpecJSON = identity.JSON
			response, err := Control(fixture.ctx, fixture.config.ControlSocketPath, ControlRequest{
				Version: controlProtocolVersion, RunID: fixture.config.RunID, Operation: "job_run", Job: &jobRequest,
			})
			if err != nil || response.OperationStatus != "succeeded" || response.Job == nil {
				t.Fatalf("multi-command submission response=%+v error=%v", response, err)
			}
			waitDaemonJobRunIntegration(t, fixture, "T27 multi-command sequence")

			completed, err := ReadJournal(filepath.Join(fixture.runDir, "journal"), fixture.config.RunID)
			if err != nil || completed.State != StateFinished || completed.Finalization != "complete" || completed.Result == nil || completed.Result.JobResult == nil {
				t.Fatalf("T27 final run journal=%+v error=%v", completed, err)
			}
			jobResult := completed.Result.JobResult
			if completed.Outcome != test.wantRunOutcome || jobResult.Outcome != test.wantOutcome || len(jobResult.Commands) != len(test.wantStatuses) || len(calls) != test.wantCalls {
				t.Fatalf("T27 outcomes/run commands=%+v run_outcome=%s job_outcome=%s calls=%v; want run=%s job=%s commands=%v calls=%d", jobResult.Commands, completed.Outcome, jobResult.Outcome, calls, test.wantRunOutcome, test.wantOutcome, test.wantStatuses, test.wantCalls)
			}
			stop := completed.Result.Cleanup.StopResult
			if stop == nil || !stop.Forced || !strings.HasPrefix(stop.Method, "qmp-quit") || !stop.ProcessExited {
				t.Fatalf("QEMU helper shutdown evidence=%+v; expected forced QMP escalation to remain an infrastructure error", stop)
			}
			if test.wantExitCode == nil {
				if jobResult.GuestExitCode != nil {
					t.Fatalf("aggregate guest exit code=%d, want nil for signal termination", *jobResult.GuestExitCode)
				}
			} else if jobResult.GuestExitCode == nil || *jobResult.GuestExitCode != *test.wantExitCode {
				t.Fatalf("aggregate guest exit code=%v, want %d", jobResult.GuestExitCode, *test.wantExitCode)
			}
			if test.wantSignal == "" {
				if jobResult.TerminationSignal != nil {
					t.Fatalf("aggregate signal=%q, want none", *jobResult.TerminationSignal)
				}
			} else if jobResult.TerminationSignal == nil || *jobResult.TerminationSignal != test.wantSignal {
				t.Fatalf("aggregate signal=%v, want %q", jobResult.TerminationSignal, test.wantSignal)
			}
			if jobResult.OutputDirectory == nil {
				t.Fatal("job result omitted its output directory")
			}
			outputRoot := filepath.Join(fixture.runDir, filepath.FromSlash(*jobResult.OutputDirectory))
			for index, command := range jobResult.Commands {
				if command.Index != index || command.Status != test.wantStatuses[index] {
					t.Fatalf("T27 command[%d]=%+v, want status %q", index, command, test.wantStatuses[index])
				}
				if command.Status == job.CommandNotStarted {
					if command.Stdout != nil || command.Stderr != nil {
						t.Fatalf("not-started command[%d] unexpectedly has captured output: %+v", index, command)
					}
					continue
				}
				if command.Stdout == nil || command.Stderr == nil || command.Stdout.SHA256 == "" || command.Stderr.SHA256 == "" {
					t.Fatalf("executed command[%d] lacks per-stream output digests: %+v", index, command)
				}
				for _, output := range []struct{ path, want string }{
					{command.Stdout.Path, fmt.Sprintf("stdout-%d", index)},
					{command.Stderr.Path, fmt.Sprintf("stderr-%d", index)},
				} {
					data, readErr := os.ReadFile(filepath.Join(outputRoot, filepath.FromSlash(output.path)))
					if readErr != nil || string(data) != output.want {
						t.Fatalf("command[%d] retained output %q=%q error=%v, want %q", index, output.path, data, readErr, output.want)
					}
				}
			}
		})
	}
}
