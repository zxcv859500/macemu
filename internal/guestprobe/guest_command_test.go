package guestprobe

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprotocol"
	"github.com/zxcv859500/macemu/internal/job"
)

func TestRunGuestCommandCommitsOnlyAfterDurableAcknowledgment(t *testing.T) {
	fixture := guestCommandFixture(t, "valid")
	var stdout, stderr strings.Builder
	var acknowledged guestprotocol.Ack
	termination, err := RunGuestCommand(context.Background(), fixture.session, fixture.request, &stdout, &stderr, func(_ context.Context, ack guestprotocol.Ack) error {
		acknowledged = ack
		return os.WriteFile(filepath.Join(fixture.session.RunDir, "ack-marker"), []byte("durable"), 0o600)
	})
	if err != nil {
		t.Fatalf("RunGuestCommand: %v", err)
	}
	if termination.Kind != job.TerminationExited || termination.ExitCode == nil || *termination.ExitCode != 17 {
		t.Fatalf("termination=%+v", termination)
	}
	if stdout.String() != "compiled output\n" || stderr.String() != "guest warning\n" {
		t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	if acknowledged != fixture.requestProtocol().Ack() {
		t.Fatalf("durable ACK=%+v", acknowledged)
	}
	args := readJSONArgs(t, filepath.Join(fixture.session.RunDir, "guest-command-ssh-args.json"))
	for _, required := range []string{"/dev/null", "StrictHostKeyChecking=yes", "IdentitiesOnly=yes", "IdentityAgent=none", "IdentityFile=none", "ConnectTimeout=60", "HostKeyAlias=" + fixture.session.Credentials.HostKeyAlias, fixture.session.Credentials.IdentityFile, "macemu@127.0.0.1"} {
		if !containsString(args, required) {
			t.Errorf("SSH arguments omit %q: %q", required, args)
		}
	}
	remote := args[len(args)-1]
	if remote != "exec "+fixture.session.Deployment.RemoteRunnerPath+" --run "+fixture.session.Deployment.RemoteDirectory+"/"+guestprotocol.GuestJobRootName || strings.Contains(remote, "argument with spaces") || strings.Contains(remote, ";") {
		t.Fatalf("SSH remote command includes job values: %q", remote)
	}
}

func TestRunGuestCommandClassifiesSSHFailureBeforePreamble(t *testing.T) {
	fixture := guestCommandFixture(t, "connect-timeout")
	_, err := RunGuestCommand(context.Background(), fixture.session, fixture.request, io.Discard, io.Discard, func(context.Context, guestprotocol.Ack) error { return nil })
	var probeErr *ProbeError
	if !errors.As(err, &probeErr) || probeErr.Code != "SSH_UNAVAILABLE" {
		t.Fatalf("pre-preamble SSH failure=%v, want SSH_UNAVAILABLE", err)
	}
}

func TestRunGuestCommandIgnoresEmptyStderrHeartbeatFrames(t *testing.T) {
	fixture := guestCommandFixture(t, "heartbeat")
	var stdout, stderr strings.Builder
	termination, err := RunGuestCommand(context.Background(), fixture.session, fixture.request, &stdout, &stderr, func(context.Context, guestprotocol.Ack) error { return nil })
	if err != nil {
		t.Fatalf("RunGuestCommand: %v", err)
	}
	if termination.Kind != job.TerminationExited || termination.ExitCode == nil || *termination.ExitCode != 17 {
		t.Fatalf("termination=%+v", termination)
	}
	if stdout.String() != "compiled output\n" || stderr.String() != "guest warning\n" {
		t.Fatalf("heartbeat changed command output: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestRunGuestCommandClassifiesLocalPreflightFailures(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*guestCommandTestFixture)
		want string
	}{
		{name: "invalid session", edit: func(fixture *guestCommandTestFixture) { fixture.session.Port = 22 }, want: "GUEST_COMMAND_SESSION_INVALID"},
		{name: "invalid request", edit: func(fixture *guestCommandTestFixture) { fixture.request.Argv = nil }, want: "GUEST_COMMAND_REQUEST_INVALID"},
		{name: "session timeout", edit: func(fixture *guestCommandTestFixture) { fixture.session.Timeout = time.Second }, want: "GUEST_COMMAND_SESSION_TIMEOUT_INVALID"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := guestCommandFixture(t, "valid")
			test.edit(&fixture)
			_, err := RunGuestCommand(context.Background(), fixture.session, fixture.request, io.Discard, io.Discard, func(context.Context, guestprotocol.Ack) error { return nil })
			var probeErr *ProbeError
			if !errors.As(err, &probeErr) || probeErr.Code != test.want {
				t.Fatalf("preflight error=%v, want %s", err, test.want)
			}
		})
	}
}

func TestGuestCommandSessionAllowsOneHourJobBudget(t *testing.T) {
	fixture := guestCommandFixture(t, "valid")
	fixture.session.Timeout = 60*time.Minute + 8*time.Second
	if err := validateGuestCommandSession(fixture.session); err != nil {
		t.Fatalf("one-hour guest command session rejected: %v", err)
	}
}

func TestGuestCommandTerminationPreservesStartFailureCategory(t *testing.T) {
	for _, code := range []string{
		"GUEST_COMMAND_NOT_FOUND",
		"GUEST_COMMAND_PERMISSION_DENIED",
		"GUEST_COMMAND_INVALID_EXECUTABLE",
		"GUEST_COMMAND_START_FAILED",
	} {
		t.Run(code, func(t *testing.T) {
			result := guestprotocol.Request{Version: guestprotocol.Version}.Result("start_failed")
			result.ReasonCode = code
			termination, err := guestCommandTermination(result)
			var probeErr *ProbeError
			if termination.Kind != job.TerminationUnknown || !errors.As(err, &probeErr) || probeErr.Code != code {
				t.Fatalf("termination=%+v error=%v, want preserved reason %s", termination, err, code)
			}
		})
	}
	result := guestprotocol.Request{Version: guestprotocol.Version}.Result("start_failed")
	if _, err := guestCommandTermination(result); err == nil || !strings.Contains(err.Error(), "unsupported reason code") {
		t.Fatalf("unclassified start failure error=%v", err)
	}
}

func TestGuestCommandTerminationAcceptsCanonicalTimeoutSignals(t *testing.T) {
	for _, signal := range []string{"SIGTERM", "SIGKILL"} {
		t.Run(signal, func(t *testing.T) {
			result := guestprotocol.Request{Version: guestprotocol.Version}.Result("timed_out")
			result.Signal = signal
			termination, err := guestCommandTermination(result)
			if err != nil || termination.Kind != job.TerminationSignaled || termination.Signal != signal {
				t.Fatalf("termination=%+v error=%v, want canonical %s", termination, err, signal)
			}
		})
	}
}

func TestDecodeGuestRunnerErrorPreservesPrivateDirectoryFailure(t *testing.T) {
	for code, message := range map[string]string{
		"GUEST_RUNNER_ROOT_INVALID":     "rejected the private job root",
		"GUEST_RUNNER_TEMP_UNAVAILABLE": "could not create its private command temporary directory",
	} {
		t.Run(code, func(t *testing.T) {
			payload, err := json.Marshal(guestprotocol.ErrorFrame{ReasonCode: code})
			if err != nil {
				t.Fatal(err)
			}
			var probeErr *ProbeError
			if err := decodeGuestRunnerError(payload); !errors.As(err, &probeErr) || probeErr.Code != code || !strings.Contains(err.Error(), message) {
				t.Fatalf("decoded runner error=%v, want %s with safe diagnostic", err, code)
			}
		})
	}
}

func TestRunGuestCommandAbortsMismatchedAndUnpersistedAcknowledgments(t *testing.T) {
	for _, mode := range []string{"ack-mismatch", "ack-store-failure"} {
		t.Run(mode, func(t *testing.T) {
			fixture := guestCommandFixture(t, mode)
			callbackCalled := false
			termination, err := RunGuestCommand(context.Background(), fixture.session, fixture.request, io.Discard, io.Discard, func(context.Context, guestprotocol.Ack) error {
				callbackCalled = true
				if mode == "ack-store-failure" {
					return errors.New("private store write failed")
				}
				return nil
			})
			if err == nil || termination.Kind != job.TerminationUnknown {
				t.Fatalf("termination=%+v err=%v; want aborted unknown result", termination, err)
			}
			if callbackCalled != (mode == "ack-store-failure") {
				t.Fatalf("ack callback called=%v", callbackCalled)
			}
		})
	}
}

func TestRunGuestCommandSendsCancellationAfterCommit(t *testing.T) {
	fixture := guestCommandFixture(t, "cancel")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	termination, err := RunGuestCommand(ctx, fixture.session, fixture.request, io.Discard, io.Discard, func(context.Context, guestprotocol.Ack) error { return nil })
	if err != nil {
		t.Fatalf("RunGuestCommand after cancellation result: %v", err)
	}
	if termination.Kind != job.TerminationSignaled || termination.Signal != "SIGTERM" {
		t.Fatalf("cancellation termination=%+v", termination)
	}
}

func TestRunGuestCommandSendsSecretsInSeparateFrameAfterDurableAck(t *testing.T) {
	fixture := guestCommandFixture(t, "secret")
	reference := "vault://team/token"
	secret := []byte("synthetic-private-token")
	fixture.request.SecretRefs = []string{reference}
	fixture.request.SecretEnvironment = map[string]string{"BUILD_TOKEN": reference}
	fixture.request.SecretValues = map[string][]byte{reference: secret}
	termination, err := RunGuestCommand(context.Background(), fixture.session, fixture.request, io.Discard, io.Discard, func(context.Context, guestprotocol.Ack) error {
		return os.WriteFile(filepath.Join(fixture.session.RunDir, "ack-marker"), []byte("durable"), 0o600)
	})
	if err != nil || termination.Kind != job.TerminationExited {
		t.Fatalf("termination=%+v err=%v", termination, err)
	}
	encodedRequest, err := os.ReadFile(filepath.Join(fixture.session.RunDir, "guest-command-request.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encodedRequest), string(secret)) {
		t.Fatal("secret value entered the command metadata request")
	}
}

func TestDurableJobAcknowledgerPersistsOnlyMatchingTicket(t *testing.T) {
	fixture := guestCommandFixture(t, "valid")
	store, err := job.OpenStore(fixture.session.RunDir, fixture.request.RunID)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	spec := job.Spec{
		SchemaVersion: job.SchemaVersion, RequestID: fixture.request.RequestID,
		Profile:          job.Profile{Name: "native-cli", Version: 1},
		Source:           job.Source{Archive: "source.tar", SHA256: strings.Repeat("a", 64)},
		WorkingDirectory: fixture.request.WorkingDirectory,
		Commands:         []job.Command{{Argv: append([]string(nil), fixture.request.Argv...), TimeoutSeconds: fixture.request.TimeoutSeconds}},
		Environment:      fixture.request.Environment, SecretRefs: []string{}, Artifacts: []job.Artifact{},
		ArtifactLimitMiB: 1, TimeoutSeconds: fixture.request.TimeoutSeconds,
	}
	submission, err := store.Accept(spec, job.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := store.BeginDispatch(submission.Record.JobID)
	if err != nil {
		t.Fatal(err)
	}
	fixture.request.RunID = ticket.RunID
	fixture.request.JobID = ticket.JobID
	fixture.request.RequestID = ticket.RequestID
	fixture.request.Nonce = ticket.Nonce
	fixture.request.SpecDigest = ticket.SpecDigest
	acknowledge := DurableJobAcknowledger(store, ticket)
	wrong := fixture.requestProtocol().Ack()
	wrong.Nonce = strings.Repeat("e", 64)
	if err := acknowledge(context.Background(), wrong); err == nil {
		t.Fatal("acknowledger accepted a mismatched command ticket")
	}
	record, _, err := store.Get()
	if err != nil || record.State != job.StateDispatching {
		t.Fatalf("store changed after invalid ACK: record=%+v err=%v", record, err)
	}
	if err := acknowledge(context.Background(), fixture.requestProtocol().Ack()); err != nil {
		t.Fatalf("persist matching ACK: %v", err)
	}
	record, _, err = store.Get()
	if err != nil || record.State != job.StateRunning || record.AcknowledgedAt == "" {
		t.Fatalf("matching ACK was not durable: record=%+v err=%v", record, err)
	}
}

func TestGuestCommandSSHShimProcess(t *testing.T) {
	mode := os.Getenv("MACEMU_GUEST_COMMAND_SHIM")
	if mode == "" {
		return
	}
	if err := serveGuestCommandSSHShim(mode); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(17)
	}
	os.Exit(0)
}

type guestCommandTestFixture struct {
	session GuestCommandSession
	request job.CommandRequest
}

func (fixture guestCommandTestFixture) requestProtocol() guestprotocol.Request {
	request := fixture.request
	return guestprotocol.Request{
		Version: guestprotocol.Version, RunID: request.RunID, JobID: request.JobID,
		RequestID: request.RequestID, Nonce: request.Nonce, SpecDigest: request.SpecDigest,
		Index: request.Index, Argv: request.Argv, WorkingDirectory: request.WorkingDirectory,
		Environment: request.Environment, SecretRefs: request.SecretRefs, SecretEnvironment: request.SecretEnvironment, TimeoutSeconds: request.TimeoutSeconds,
	}
}

func guestCommandFixture(t *testing.T, mode string) guestCommandTestFixture {
	t.Helper()
	probe := newProbeFixture(t, "exit 1")
	testBinary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	shim := "#!/bin/sh\nMACEMU_GUEST_COMMAND_SHIM=" + mode + " exec " + shellSingleQuote(testBinary) + " -test.run='^TestGuestCommandSSHShimProcess$' -- \"$@\"\n"
	if err := os.WriteFile(probe.SSHProgram, []byte(shim), 0o700); err != nil {
		t.Fatal(err)
	}
	identitySHA, err := secureFileSHA256(probe.Credentials.IdentityFile)
	if err != nil {
		t.Fatal(err)
	}
	knownHostsSHA, err := secureFileSHA256(probe.Credentials.KnownHostsFile)
	if err != nil {
		t.Fatal(err)
	}
	deployNonce := strings.Repeat("b", 64)
	directory := guestRunnerRemotePrefix + deployNonce
	return guestCommandTestFixture{
		session: GuestCommandSession{
			SSHProgram: probe.SSHProgram, Port: probe.Port, Credentials: probe.Credentials,
			RunDir: probe.RunDir, Timeout: 60 * time.Second,
			Deployment: RunnerDeployment{
				ProtocolVersion: guestprotocol.Version, Nonce: deployNonce,
				RemoteDirectory: directory, RemoteRunnerPath: directory + "/macemu-guest-runner",
				RunnerSHA256: strings.Repeat("a", 64), IdentityFileSHA256: identitySHA, KnownHostsSHA256: knownHostsSHA,
			},
		},
		request: job.CommandRequest{
			RunID: "run-d068", JobID: "job-0123456789abcdef0123456789abcdef", RequestID: "request-d068",
			Nonce: strings.Repeat("c", 64), SpecDigest: "sha256:" + strings.Repeat("d", 64),
			Index: 0, Argv: []string{"./tool", "argument with spaces; should remain argv"},
			WorkingDirectory: "project", Environment: map[string]string{"BUILD_MODE": "debug"}, TimeoutSeconds: 30,
		},
	}
}

func serveGuestCommandSSHShim(mode string) error {
	args := argsAfterDoubleDash(os.Args)
	if len(args) == 0 {
		return errors.New("SSH shim got no command arguments")
	}
	if err := jsonWrite(filepath.Join(mustGetwd(), "guest-command-ssh-args.json"), args); err != nil {
		return err
	}
	if !strings.Contains(args[len(args)-1], " --run ") {
		return fmt.Errorf("unexpected remote command %q", args[len(args)-1])
	}
	if mode == "connect-timeout" {
		fmt.Fprintln(os.Stderr, "ssh: connect to host 127.0.0.1 port 2222: Connection timed out")
		return errors.New("synthetic SSH connection timeout")
	}
	reader := bufio.NewReader(os.Stdin)
	if _, err := io.WriteString(os.Stdout, guestprotocol.Preamble); err != nil {
		return err
	}
	request, err := guestprotocol.ReadRequest(reader)
	if err != nil {
		return err
	}
	ack := request.Ack()
	if mode == "ack-mismatch" {
		ack.Nonce = strings.Repeat("e", 64)
	}
	ackBytes, err := json.Marshal(ack)
	if err != nil {
		return err
	}
	if err := guestprotocol.WriteFrame(os.Stdout, guestprotocol.FrameAck, ackBytes); err != nil {
		return err
	}
	control, err := reader.ReadByte()
	if err != nil {
		return err
	}
	if control == guestprotocol.FrameSecrets {
		_, payload, frameErr := guestprotocol.ReadFramePayload(reader, control)
		if frameErr != nil {
			return frameErr
		}
		secretValues, decodeErr := guestprotocol.DecodeSecretValues(payload, request)
		clear(payload)
		if decodeErr != nil {
			return decodeErr
		}
		defer func() {
			for reference, value := range secretValues {
				clear(value)
				delete(secretValues, reference)
			}
		}()
		if mode != "secret" || string(secretValues["vault://team/token"]) != "synthetic-private-token" || request.SecretEnvironment["BUILD_TOKEN"] != "vault://team/token" {
			return errors.New("SSH shim received unexpected secret-frame contents")
		}
		requestJSON, _ := json.Marshal(request)
		if err := os.WriteFile(filepath.Join(mustGetwd(), "guest-command-request.json"), requestJSON, 0o600); err != nil {
			return err
		}
		control, err = reader.ReadByte()
		if err != nil {
			return err
		}
	} else if mode == "secret" {
		return errors.New("SSH shim did not receive a separate secret frame")
	}
	if mode == "ack-mismatch" || mode == "ack-store-failure" {
		if control != guestprotocol.ControlAbort {
			return fmt.Errorf("unverified ACK received control %d", control)
		}
		resultBytes, _ := json.Marshal(request.Result("aborted"))
		return guestprotocol.WriteFrame(os.Stdout, guestprotocol.FrameResult, resultBytes)
	}
	if control != guestprotocol.ControlCommit {
		return fmt.Errorf("guest command received control %d; want commit", control)
	}
	if mode == "heartbeat" {
		for range 3 {
			if err := guestprotocol.WriteFrame(os.Stdout, guestprotocol.FrameStderr, nil); err != nil {
				return err
			}
		}
	}
	if mode == "valid" || mode == "secret" {
		if _, err := os.Stat(filepath.Join(mustGetwd(), "ack-marker")); err != nil {
			return errors.New("command was committed before durable ACK callback")
		}
	} else if mode == "cancel" {
		control, err = reader.ReadByte()
		if err != nil {
			return err
		}
		if control != guestprotocol.ControlCancel {
			return fmt.Errorf("guest command received control %d; want cancel", control)
		}
		result := request.Result("cancelled")
		result.Signal = "SIGTERM"
		resultBytes, _ := json.Marshal(result)
		return guestprotocol.WriteFrame(os.Stdout, guestprotocol.FrameResult, resultBytes)
	}
	stdoutPayload := []byte("compiled output\n")
	stderrPayload := []byte("guest warning\n")
	if err := guestprotocol.WriteFrame(os.Stdout, guestprotocol.FrameStdout, stdoutPayload); err != nil {
		return err
	}
	if err := guestprotocol.WriteFrame(os.Stdout, guestprotocol.FrameStderr, stderrPayload); err != nil {
		return err
	}
	code := 17
	result := request.Result("exited")
	result.ExitCode = &code
	result.CapturedBytes = int64(len(stdoutPayload) + len(stderrPayload))
	result.DiscardedBytes = 3
	resultBytes, _ := json.Marshal(result)
	return guestprotocol.WriteFrame(os.Stdout, guestprotocol.FrameResult, resultBytes)
}

func argsAfterDoubleDash(args []string) []string {
	for index, arg := range args {
		if arg == "--" {
			return args[index+1:]
		}
	}
	return nil
}

func jsonWrite(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func mustGetwd() string {
	path, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	return path
}

func shellSingleQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func readJSONArgs(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var args []string
	if err := json.Unmarshal(data, &args); err != nil {
		t.Fatal(err)
	}
	return args
}
