package job

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type guestRunnerFunc func(context.Context, CommandRequest, io.Writer, io.Writer) (CommandTermination, error)

func (f guestRunnerFunc) RunCommand(ctx context.Context, request CommandRequest, stdout, stderr io.Writer) (CommandTermination, error) {
	return f(ctx, request, stdout, stderr)
}

func TestExecuteCommandSequenceRunsArgvSequentiallyAndCapsOutput(t *testing.T) {
	spec := executionTestSpec(t)
	spec.SecretRefs = []string{"vault://team/build-token"}
	spec.Environment["BUILD_TOKEN"] = spec.SecretRefs[0]
	policy := DefaultPolicy()
	policy.MaxCommandOutputBytes = 7
	var calls []int
	runner := guestRunnerFunc(func(ctx context.Context, request CommandRequest, stdout, stderr io.Writer) (CommandTermination, error) {
		calls = append(calls, request.Index)
		if request.RunID != "run-command" || request.JobID != "job-0123456789abcdef0123456789abcdef" || request.RequestID != spec.RequestID || request.SpecDigest == "" {
			t.Fatalf("runner request identity=%+v", request)
		}
		if request.WorkingDirectory != "project" || request.Argv[0] == "" || len(request.SecretRefs) != 1 || request.SecretRefs[0] != spec.SecretRefs[0] {
			t.Fatalf("runner command request=%+v", request)
		}
		if request.Environment["LANG"] != "en_US.UTF-8" {
			t.Fatalf("runner environment=%v", request.Environment)
		}
		if _, leakedReference := request.Environment["BUILD_TOKEN"]; leakedReference ||
			request.SecretEnvironment["BUILD_TOKEN"] != spec.SecretRefs[0] || string(request.SecretValues[spec.SecretRefs[0]]) != "private-token" {
			t.Fatal("runner request did not separate the secret reference and private value")
		}
		if request.Index == 0 {
			_, _ = io.WriteString(stdout, "OUT")
			_, _ = io.WriteString(stderr, "ERR")
		} else {
			_, _ = io.WriteString(stdout, "NEXT")
		}
		zero := 0
		return CommandTermination{Kind: TerminationExited, ExitCode: &zero}, nil
	})
	runDir := privateTempDir(t)
	resolved := map[string][]byte{spec.SecretRefs[0]: []byte("private-token")}
	summary, err := ExecuteCommandSequence(context.Background(), runDir, spec, executionTestTicket(t, spec), resolved, runner, policy)
	if err != nil {
		t.Fatal(err)
	}
	if summary.State != ExecutionCompleted || summary.GuestExitCode == nil || *summary.GuestExitCode != 0 || summary.CommandFailure || len(calls) != 2 {
		t.Fatalf("execution summary=%+v calls=%v", summary, calls)
	}
	if summary.BytesCaptured != 7 || summary.BytesDiscarded != 3 || len(summary.InfrastructureReasons) != 0 {
		t.Fatalf("output accounting=%+v", summary)
	}
	if summary.Commands[0].Status != CommandExited || summary.Commands[0].ExitCode == nil || *summary.Commands[0].ExitCode != 0 || summary.Commands[1].Status != CommandExited {
		t.Fatalf("command records=%+v", summary.Commands)
	}
	if !summary.Commands[1].Stdout.Truncated || summary.Commands[1].Stdout.SizeBytes != 1 || summary.Commands[1].Stdout.DiscardedBytes != 3 {
		t.Fatalf("bounded output record=%+v", summary.Commands[1].Stdout)
	}
	outputRoot := filepath.Join(runDir, filepath.FromSlash(summary.OutputDirectory))
	secondStdout, err := os.ReadFile(filepath.Join(outputRoot, filepath.FromSlash(summary.Commands[1].Stdout.Path)))
	if err != nil || string(secondStdout) != "N" {
		t.Fatalf("stored bounded stdout=%q err=%v", secondStdout, err)
	}
	if summary.Commands[1].Stdout.SHA256 != digestForOutput("N") {
		t.Fatalf("stored stdout digest=%q", summary.Commands[1].Stdout.SHA256)
	}
	firstStderr, err := os.ReadFile(filepath.Join(outputRoot, filepath.FromSlash(summary.Commands[0].Stderr.Path)))
	if err != nil || string(firstStderr) != "ERR" {
		t.Fatalf("stored stderr=%q err=%v", firstStderr, err)
	}
	if summary.Commands[0].Stderr.SHA256 != digestForOutput("ERR") {
		t.Fatalf("stored stderr digest=%q", summary.Commands[0].Stderr.SHA256)
	}
	info, err := os.Stat(filepath.Join(outputRoot, filepath.FromSlash(summary.Commands[0].Stdout.Path)))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("command log mode=%v", info.Mode())
	}
}

func TestExecuteCommandSequenceStopsAfterFirstNonzeroExit(t *testing.T) {
	spec := executionTestSpec(t)
	spec.Commands = append(spec.Commands, Command{Argv: []string{"./third"}, TimeoutSeconds: 5})
	var calls int
	runner := guestRunnerFunc(func(_ context.Context, _ CommandRequest, _, _ io.Writer) (CommandTermination, error) {
		calls++
		code := 17
		return CommandTermination{Kind: TerminationExited, ExitCode: &code}, nil
	})
	summary, err := ExecuteCommandSequence(context.Background(), privateTempDir(t), spec, executionTestTicket(t, spec), map[string][]byte{}, runner, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || summary.State != ExecutionCompleted || !summary.CommandFailure || summary.PrimaryReasonCode != ExecutionReasonCommandFailed || summary.GuestExitCode == nil || *summary.GuestExitCode != 17 {
		t.Fatalf("failed command summary=%+v calls=%d", summary, calls)
	}
	if summary.Commands[0].Status != CommandExited || summary.Commands[1].Status != CommandNotStarted || summary.Commands[2].Status != CommandNotStarted {
		t.Fatalf("commands after failure were not marked not_started: %+v", summary.Commands)
	}
}

func TestExecuteCommandSequenceSeparatesSignalAndUnknownResults(t *testing.T) {
	t.Run("signal", func(t *testing.T) {
		spec := executionTestSpec(t)
		spec.Commands = append(spec.Commands, Command{Argv: []string{"./next"}, TimeoutSeconds: 5})
		calls := 0
		runner := guestRunnerFunc(func(_ context.Context, _ CommandRequest, _, _ io.Writer) (CommandTermination, error) {
			calls++
			return CommandTermination{Kind: TerminationSignaled, Signal: "SIGTERM"}, nil
		})
		summary, err := ExecuteCommandSequence(context.Background(), privateTempDir(t), spec, executionTestTicket(t, spec), map[string][]byte{}, runner, DefaultPolicy())
		if err != nil {
			t.Fatal(err)
		}
		if summary.GuestExitCode != nil || summary.TerminationSignal != "SIGTERM" || !summary.CommandFailure || summary.Commands[0].Status != CommandSignaled || summary.Commands[1].Status != CommandNotStarted || calls != 1 {
			t.Fatalf("signal summary=%+v calls=%d", summary, calls)
		}
	})
	t.Run("lost response", func(t *testing.T) {
		spec := executionTestSpec(t)
		runner := guestRunnerFunc(func(_ context.Context, _ CommandRequest, _, _ io.Writer) (CommandTermination, error) {
			return CommandTermination{Kind: TerminationUnknown}, executionTestReasonError{code: "GUEST_COMMAND_CHANNEL_CLOSED"}
		})
		summary, err := ExecuteCommandSequence(context.Background(), privateTempDir(t), spec, executionTestTicket(t, spec), map[string][]byte{}, runner, DefaultPolicy())
		if err != nil {
			t.Fatal(err)
		}
		if summary.State != ExecutionResultUnknown || summary.GuestExitCode != nil || summary.Commands[0].Status != CommandUnknown || summary.Commands[0].RunnerErrorCode != "GUEST_COMMAND_CHANNEL_CLOSED" || !containsReason(summary.InfrastructureReasons, ExecutionReasonTransportError) {
			t.Fatalf("unknown completion summary=%+v", summary)
		}
	})
	t.Run("known exit plus transport error", func(t *testing.T) {
		spec := executionTestSpec(t)
		code := 17
		runner := guestRunnerFunc(func(_ context.Context, _ CommandRequest, _, _ io.Writer) (CommandTermination, error) {
			return CommandTermination{Kind: TerminationExited, ExitCode: &code}, errors.New("connection closed after exit response")
		})
		summary, err := ExecuteCommandSequence(context.Background(), privateTempDir(t), spec, executionTestTicket(t, spec), map[string][]byte{}, runner, DefaultPolicy())
		if err != nil {
			t.Fatal(err)
		}
		if summary.State != ExecutionInfrastructureError || !summary.CommandFailure || summary.GuestExitCode == nil || *summary.GuestExitCode != code || !containsReason(summary.InfrastructureReasons, ExecutionReasonTransportError) {
			t.Fatalf("known exit/transport summary=%+v", summary)
		}
	})
}

type executionTestReasonError struct{ code string }

func (err executionTestReasonError) Error() string      { return "private transport diagnostic" }
func (err executionTestReasonError) ReasonCode() string { return err.code }

func TestExecuteCommandSequenceRejectsInvalidRunnerTermination(t *testing.T) {
	spec := executionTestSpec(t)
	summary, err := ExecuteCommandSequence(context.Background(), privateTempDir(t), spec, executionTestTicket(t, spec), map[string][]byte{}, guestRunnerFunc(func(_ context.Context, _ CommandRequest, _, _ io.Writer) (CommandTermination, error) {
		return CommandTermination{Kind: TerminationExited}, nil
	}), DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if summary.State != ExecutionResultUnknown || summary.Commands[0].Status != CommandUnknown || !containsReason(summary.InfrastructureReasons, ExecutionReasonRunnerProtocol) {
		t.Fatalf("invalid termination summary=%+v", summary)
	}
}

func TestExecuteCommandSequenceCancellationIsNotTransportFailure(t *testing.T) {
	spec := executionTestSpec(t)
	ctx, cancel := context.WithCancel(context.Background())
	runner := guestRunnerFunc(func(_ context.Context, _ CommandRequest, _, _ io.Writer) (CommandTermination, error) {
		cancel()
		return CommandTermination{Kind: TerminationUnknown}, context.Canceled
	})
	summary, err := ExecuteCommandSequence(ctx, privateTempDir(t), spec, executionTestTicket(t, spec), map[string][]byte{}, runner, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if summary.State != ExecutionCancelled || summary.PrimaryReasonCode != ExecutionReasonCancelled || summary.Commands[0].TransportError || containsReason(summary.InfrastructureReasons, ExecutionReasonTransportError) {
		t.Fatalf("cancelled execution summary=%+v", summary)
	}
}

func TestExecuteCommandSequenceUsesCommandAndJobMonotonicDeadlines(t *testing.T) {
	t.Run("command timeout", func(t *testing.T) {
		spec := executionTestSpec(t)
		spec.Commands[0].TimeoutSeconds = 1
		runner := guestRunnerFunc(func(ctx context.Context, _ CommandRequest, _, _ io.Writer) (CommandTermination, error) {
			<-ctx.Done()
			return CommandTermination{Kind: TerminationUnknown}, ctx.Err()
		})
		start := time.Now()
		summary, err := ExecuteCommandSequence(context.Background(), privateTempDir(t), spec, executionTestTicket(t, spec), map[string][]byte{}, runner, DefaultPolicy())
		if err != nil {
			t.Fatal(err)
		}
		if summary.State != ExecutionTimedOut || summary.PrimaryReasonCode != ExecutionReasonCommandTimeout || summary.Commands[0].Status != CommandUnknown || summary.Commands[0].TransportError || containsReason(summary.InfrastructureReasons, ExecutionReasonTransportError) || summary.Commands[1].Status != CommandNotStarted || time.Since(start) > 3*time.Second {
			t.Fatalf("command timeout summary=%+v elapsed=%s", summary, time.Since(start))
		}
	})
	t.Run("overall job timeout", func(t *testing.T) {
		spec := executionTestSpec(t)
		spec.TimeoutSeconds = 1
		spec.Commands[0].TimeoutSeconds = 10
		runner := guestRunnerFunc(func(ctx context.Context, _ CommandRequest, _, _ io.Writer) (CommandTermination, error) {
			<-ctx.Done()
			return CommandTermination{Kind: TerminationUnknown}, ctx.Err()
		})
		summary, err := ExecuteCommandSequence(context.Background(), privateTempDir(t), spec, executionTestTicket(t, spec), map[string][]byte{}, runner, DefaultPolicy())
		if err != nil {
			t.Fatal(err)
		}
		if summary.State != ExecutionTimedOut || summary.PrimaryReasonCode != ExecutionReasonJobTimeout || summary.Commands[0].TransportError || containsReason(summary.InfrastructureReasons, ExecutionReasonTransportError) {
			t.Fatalf("job timeout summary=%+v", summary)
		}
	})
}

func TestExecuteCommandSequenceRejectsUnresolvedSecretsAndInvalidTickets(t *testing.T) {
	spec := executionTestSpec(t)
	spec.SecretRefs = []string{"vault://team/token"}
	spec.Environment["TOKEN"] = spec.SecretRefs[0]
	called := false
	runner := guestRunnerFunc(func(_ context.Context, _ CommandRequest, _, _ io.Writer) (CommandTermination, error) {
		called = true
		return CommandTermination{Kind: TerminationExited, ExitCode: intPointer(0)}, nil
	})
	runDir := privateTempDir(t)
	if _, err := ExecuteCommandSequence(context.Background(), runDir, spec, executionTestTicket(t, spec), map[string][]byte{}, runner, DefaultPolicy()); err == nil || !strings.Contains(err.Error(), "unresolved secret") {
		t.Fatalf("unresolved secret error=%v", err)
	}
	badTicket := executionTestTicket(t, spec)
	badTicket.SpecDigest = "sha256:" + strings.Repeat("0", 64)
	if _, err := ExecuteCommandSequence(context.Background(), runDir, spec, badTicket, map[string][]byte{spec.SecretRefs[0]: []byte("private-token")}, runner, DefaultPolicy()); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched ticket error=%v", err)
	}
	if called {
		t.Fatal("runner was invoked before preflight passed")
	}
}

func TestExecuteCommandSequenceRedactsSecretsAcrossOutputWrites(t *testing.T) {
	spec := executionTestSpec(t)
	reference := "vault://team/build-token"
	spec.SecretRefs = []string{reference}
	spec.Environment["BUILD_TOKEN"] = reference
	secret := []byte("private-token")
	runner := guestRunnerFunc(func(_ context.Context, request CommandRequest, stdout, stderr io.Writer) (CommandTermination, error) {
		if len(request.SecretValues) != 1 || string(request.SecretValues[reference]) != string(secret) {
			t.Fatal("runner did not receive the resolved secret")
		}
		_, _ = io.WriteString(stdout, "before private-")
		_, _ = io.WriteString(stdout, "token after")
		_, _ = io.WriteString(stderr, "private-token")
		return CommandTermination{Kind: TerminationExited, ExitCode: intPointer(0)}, nil
	})
	runDir := privateTempDir(t)
	summary, err := ExecuteCommandSequence(context.Background(), runDir, spec, executionTestTicket(t, spec), map[string][]byte{reference: secret}, runner, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	outputRoot := filepath.Join(runDir, filepath.FromSlash(summary.OutputDirectory))
	stdout, err := os.ReadFile(filepath.Join(outputRoot, filepath.FromSlash(summary.Commands[0].Stdout.Path)))
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := os.ReadFile(filepath.Join(outputRoot, filepath.FromSlash(summary.Commands[0].Stderr.Path)))
	if err != nil {
		t.Fatal(err)
	}
	want := append(append([]byte("before "), secretLogMarker...), []byte(" after")...)
	if !bytes.Equal(stdout, want) || !bytes.Equal(stderr, secretLogMarker) {
		t.Fatalf("stored output was not redacted: stdout=%q stderr=%q", stdout, stderr)
	}
	if bytes.Contains(stdout, secret) || bytes.Contains(stderr, secret) {
		t.Fatal("resolved secret was stored in command logs")
	}
}

func TestExecuteCommandSequenceRedactsOverlappingSecretsAcrossOutputWrites(t *testing.T) {
	spec := executionTestSpec(t)
	firstReference := "vault://team/first-token"
	secondReference := "vault://team/second-token"
	spec.SecretRefs = []string{firstReference, secondReference}
	spec.Environment["FIRST_TOKEN"] = firstReference
	spec.Environment["SECOND_TOKEN"] = secondReference
	firstSecret := []byte("abcdef")
	secondSecret := []byte("defghi")
	runner := guestRunnerFunc(func(_ context.Context, request CommandRequest, stdout, _ io.Writer) (CommandTermination, error) {
		if len(request.SecretValues) != 2 {
			t.Fatalf("runner secret values=%d, want 2", len(request.SecretValues))
		}
		_, _ = io.WriteString(stdout, "abcd")
		_, _ = io.WriteString(stdout, "efghi")
		return CommandTermination{Kind: TerminationExited, ExitCode: intPointer(0)}, nil
	})
	runDir := privateTempDir(t)
	summary, err := ExecuteCommandSequence(context.Background(), runDir, spec, executionTestTicket(t, spec), map[string][]byte{
		firstReference: firstSecret, secondReference: secondSecret,
	}, runner, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	outputPath := filepath.Join(runDir, filepath.FromSlash(summary.OutputDirectory), filepath.FromSlash(summary.Commands[0].Stdout.Path))
	output, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(output, secretLogMarker) {
		t.Fatalf("overlapping secret output=%q, want a single redaction marker", output)
	}
	if bytes.Contains(output, firstSecret) || bytes.Contains(output, secondSecret) || bytes.Contains(output, []byte("ghi")) {
		t.Fatalf("overlapping secret bytes leaked into output: %q", output)
	}
}

func TestExecuteCommandSequenceCanceledBeforeStartAndExistingOutput(t *testing.T) {
	spec := executionTestSpec(t)
	called := false
	runner := guestRunnerFunc(func(_ context.Context, _ CommandRequest, _, _ io.Writer) (CommandTermination, error) {
		called = true
		return CommandTermination{Kind: TerminationExited, ExitCode: intPointer(0)}, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	summary, err := ExecuteCommandSequence(ctx, privateTempDir(t), spec, executionTestTicket(t, spec), map[string][]byte{}, runner, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if summary.State != ExecutionCancelled || summary.PrimaryReasonCode != ExecutionReasonCancelled || summary.Commands[0].Status != CommandNotStarted || called {
		t.Fatalf("pre-cancel summary=%+v called=%t", summary, called)
	}

	runDir := privateTempDir(t)
	if err := os.Mkdir(filepath.Join(runDir, "jobs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(runDir, "jobs", executionTestTicket(t, spec).JobID), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ExecuteCommandSequence(context.Background(), runDir, spec, executionTestTicket(t, spec), map[string][]byte{}, runner, DefaultPolicy()); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing output error=%v", err)
	}
}

func executionTestSpec(t *testing.T) Spec {
	t.Helper()
	spec, err := Decode([]byte(validJobJSON))
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func executionTestTicket(t *testing.T, spec Spec) DispatchTicket {
	t.Helper()
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return DispatchTicket{
		RunID: "run-command", JobID: "job-0123456789abcdef0123456789abcdef",
		RequestID: spec.RequestID, SpecDigest: identity.Digest, Nonce: strings.Repeat("a", 64), SpecJSON: identity.JSON,
	}
}

func intPointer(value int) *int { return &value }

func digestForOutput(value string) string {
	digest := sha256.Sum256([]byte(value))
	return "sha256:" + fmt.Sprintf("%x", digest)
}

func containsReason(reasons []string, wanted string) bool {
	for _, reason := range reasons {
		if reason == wanted {
			return true
		}
	}
	return false
}
