package guestprotocol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/job"
)

func TestProtocolServeRunsArgvAfterMatchingAckAndCommit(t *testing.T) {
	root := runnerRoot(t, "printf 'out:%s' \"$1\"; printf 'err' >&2; exit 7\n")
	request := validRequest()
	request.Argv = []string{"./tool", "arg with spaces"}
	frames, serveErr := serveAndCollect(t, root, request, ControlCommit)
	if serveErr != nil {
		t.Fatalf("Serve: %v", serveErr)
	}
	ack := decodeFrame[Ack](t, frames.ack)
	if ack != request.Ack() {
		t.Fatalf("ack=%+v, want %+v", ack, request.Ack())
	}
	result := decodeFrame[Result](t, frames.result)
	if result.Status != "exited" || result.ExitCode == nil || *result.ExitCode != 7 {
		t.Fatalf("result=%+v", result)
	}
	if frames.stdout != "out:arg with spaces" || frames.stderr != "err" {
		t.Fatalf("stdout=%q stderr=%q", frames.stdout, frames.stderr)
	}
}

func TestProtocolServeRunsArgvFromJobRoot(t *testing.T) {
	root := runnerRoot(t, "exit 99\n")
	if err := os.WriteFile(filepath.Join(root, "tool"), []byte("#!/bin/sh\nprintf 'root-ok'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	request := validRequest()
	request.WorkingDirectory = "."
	frames, err := serveAndCollect(t, root, request, ControlCommit)
	if err != nil {
		t.Fatalf("Serve from job root: %v", err)
	}
	result := decodeFrame[Result](t, frames.result)
	if result.Status != "exited" || result.ExitCode == nil || *result.ExitCode != 0 || frames.stdout != "root-ok" {
		t.Fatalf("result=%+v stdout=%q", result, frames.stdout)
	}
}

func TestProtocolAbortAcknowledgedCommandWithoutStartingIt(t *testing.T) {
	root := runnerRoot(t, "echo started > marker\n")
	frames, err := serveAndCollect(t, root, validRequest(), ControlAbort)
	if err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if result := decodeFrame[Result](t, frames.result); result.Status != "aborted" {
		t.Fatalf("result=%+v", result)
	}
	if _, err := os.Stat(filepath.Join(root, "project", "marker")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("aborted command ran: stat err=%v", err)
	}
}

func TestProtocolReportsSafeMissingExecutableFailure(t *testing.T) {
	root := runnerRoot(t, "echo must not run\n")
	request := validRequest()
	toolPath := filepath.Join(root, "project", "tool")
	if err := os.WriteFile(toolPath, []byte("#!/missing/macemu-test-interpreter\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	frames, err := serveAndCollect(t, root, request, ControlCommit)
	if err != nil {
		t.Fatalf("Serve missing executable: %v", err)
	}
	result := decodeFrame[Result](t, frames.result)
	if result.Status != "start_failed" || result.ReasonCode != "GUEST_COMMAND_NOT_FOUND" {
		t.Fatalf("missing executable result=%+v", result)
	}
}

func TestProtocolSecretValuesUseSeparateFrameAndBecomeEnvironment(t *testing.T) {
	secret := []byte("private-job-token")
	root := runnerRoot(t, "printf '%s' \"$BUILD_TOKEN\"\n")
	request := validRequest()
	reference := "vault://team/build-token"
	request.SecretRefs = []string{reference}
	request.SecretEnvironment = map[string]string{"BUILD_TOKEN": reference}
	frames, err := serveAndCollectWithSecrets(t, root, request, ControlCommit, map[string][]byte{reference: secret})
	if err != nil {
		t.Fatalf("Serve with secret environment: %v", err)
	}
	if frames.stdout != string(secret) {
		t.Fatalf("guest stdout=%q, want value from separate secret frame", frames.stdout)
	}
	if err := request.Validate(); err != nil {
		t.Fatalf("request validation: %v", err)
	}
}

func TestDecodeSecretValuesRejectsMissingExtraAndOversizedValues(t *testing.T) {
	reference := "vault://team/token"
	request := validRequest()
	request.SecretRefs = []string{reference}
	request.SecretEnvironment = map[string]string{"TOKEN": reference}
	for name, data := range map[string][]byte{
		"missing": []byte(`{}`),
		"extra":   []byte(`{"vault://team/token":"dG9rZW4=","vault://team/other":"b3RoZXI="}`),
		"oversized": func() []byte {
			value, _ := json.Marshal(map[string][]byte{reference: bytes.Repeat([]byte("x"), MaxSecretValueBytes+1)})
			return value
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if values, err := DecodeSecretValues(data, request); err == nil {
				wipeSecretValues(values)
				t.Fatal("DecodeSecretValues accepted invalid input")
			}
		})
	}
}

func TestProtocolDeadlineTerminatesCommandGroup(t *testing.T) {
	root := runnerRoot(t, "sleep 5\n")
	request := validRequest()
	request.TimeoutSeconds = 1
	started := time.Now()
	frames, err := serveAndCollect(t, root, request, ControlCommit)
	if err != nil {
		t.Fatalf("Serve: %v", err)
	}
	result := decodeFrame[Result](t, frames.result)
	if result.Status != "timed_out" || time.Since(started) > 4*time.Second {
		t.Fatalf("result=%+v elapsed=%s", result, time.Since(started))
	}
	if result.Signal != "SIGTERM" && result.Signal != "SIGKILL" {
		t.Fatalf("timeout signal=%q, want canonical SIGTERM or SIGKILL", result.Signal)
	}
}

func TestProtocolControlCancelTerminatesRunningCommand(t *testing.T) {
	root := runnerRoot(t, "sleep 5\n")
	request := validRequest()
	request.TimeoutSeconds = 10
	inReader, inWriter := io.Pipe()
	defer inReader.Close()
	defer inWriter.Close()
	var output bytes.Buffer
	finished := make(chan error, 1)
	started := time.Now()
	go func() {
		finished <- runCommandWithHeartbeat(
			context.Background(), root, filepath.Join(root, "project"), filepath.Join(root, "project", "tool"),
			request, nil, inReader, &output, 25*time.Millisecond,
		)
	}()
	time.Sleep(50 * time.Millisecond)
	if _, err := inWriter.Write([]byte{ControlCancel}); err != nil {
		t.Fatalf("send cancellation control: %v", err)
	}
	select {
	case err := <-finished:
		if err != nil {
			t.Fatalf("runCommandWithHeartbeat after cancellation: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("guest command did not stop after ControlCancel")
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("cancellation took %s", elapsed)
	}
	reader := bufio.NewReader(bytes.NewReader(output.Bytes()))
	for {
		frameType, payload, err := ReadFrame(reader)
		if err != nil {
			t.Fatalf("read cancellation result frame: %v", err)
		}
		if frameType == FrameStderr && len(payload) == 0 {
			continue
		}
		if frameType != FrameResult {
			t.Fatalf("unexpected frame %d during cancellation", frameType)
		}
		result, err := DecodeResult(payload)
		if err != nil {
			t.Fatalf("decode cancellation result: %v", err)
		}
		if result.Status != "cancelled" || result.Signal != "SIGTERM" {
			t.Fatalf("cancellation result=%+v, want cancelled SIGTERM", result)
		}
		break
	}
}

func TestProtocolCommandTimeoutMatchesJobPolicy(t *testing.T) {
	maximum := job.DefaultPolicy().MaxCommandTimeoutSeconds
	if maximum != MaxCommandTimeoutSeconds {
		t.Fatalf("protocol timeout maximum=%d, job policy maximum=%d", MaxCommandTimeoutSeconds, maximum)
	}
	request := validRequest()
	request.TimeoutSeconds = maximum
	if err := request.Validate(); err != nil {
		t.Fatalf("request rejected the job policy's maximum command timeout: %v", err)
	}
	request.TimeoutSeconds = maximum + 1
	if err := request.Validate(); err == nil {
		t.Fatal("request accepted a command timeout above the job policy maximum")
	}
}

func TestProtocolRunnerSendsHeartbeatsDuringSilentCommands(t *testing.T) {
	root := runnerRoot(t, "sleep 1\n")
	request := validRequest()
	request.TimeoutSeconds = 5
	project := filepath.Join(root, "project")
	stdinReader, stdinWriter := io.Pipe()
	stdoutReader, stdoutWriter := io.Pipe()
	defer stdinWriter.Close()
	done := make(chan error, 1)
	go func() {
		done <- runCommandWithHeartbeat(context.Background(), root, project, filepath.Join(project, "tool"), request, nil, stdinReader, stdoutWriter, 10*time.Millisecond)
	}()

	heartbeats := 0
	for {
		frameType, payload, err := ReadFrame(stdoutReader)
		if err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
		switch frameType {
		case FrameStderr:
			if len(payload) != 0 {
				t.Fatalf("heartbeat payload=%q, want empty", payload)
			}
			heartbeats++
		case FrameResult:
			result, err := DecodeResult(payload)
			if err != nil || result.Status != "exited" || result.CapturedBytes != 0 {
				t.Fatalf("result=%+v decode error=%v", result, err)
			}
			if heartbeats < 2 {
				t.Fatalf("received %d heartbeats, want at least 2", heartbeats)
			}
			if err := <-done; err != nil {
				t.Fatalf("runCommandWithHeartbeat: %v", err)
			}
			_ = stdoutReader.Close()
			return
		default:
			t.Fatalf("unexpected frame type %d", frameType)
		}
	}
}

func TestProtocolRejectsUnsafeAndUnresolvedRequests(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Request)
	}{
		{"traversal working directory", func(r *Request) { r.WorkingDirectory = "../outside" }},
		{"absolute working directory", func(r *Request) { r.WorkingDirectory = "/tmp" }},
		{"relative executable traversal", func(r *Request) { r.Argv[0] = "../../tool" }},
		{"secret reference", func(r *Request) { r.SecretRefs = []string{"token"} }},
		{"reserved environment", func(r *Request) { r.Environment = map[string]string{"PATH": "/tmp"} }},
		{"reserved MacEmu environment", func(r *Request) { r.Environment = map[string]string{"MACEMU_SWIFT_IMPORTER_STAGE": "stddef"} }},
		{"invalid nonce", func(r *Request) { r.Nonce = strings.Repeat("G", 64) }},
		{"dot run identifier", func(r *Request) { r.RunID = ".." }},
		{"empty job identifier suffix", func(r *Request) { r.JobID = "job-" }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request := validRequest()
			test.edit(&request)
			if err := request.Validate(); err == nil {
				t.Fatal("Validate unexpectedly succeeded")
			}
		})
	}
}

func TestProtocolAllowsJobRootWorkingDirectory(t *testing.T) {
	request := validRequest()
	request.WorkingDirectory = "."
	if err := request.Validate(); err != nil {
		t.Fatalf("Validate rejected the job root as working directory: %v", err)
	}
}

func TestReadRequestRejectsDuplicateUnknownAndOversizedJSON(t *testing.T) {
	for _, input := range []string{
		`{"version":1,"version":1}` + "\n",
		`{"version":1,"unknown":2}` + "\n",
		strings.Repeat("x", MaxRequestBytes+1) + "\n",
	} {
		if _, err := ReadRequest(bufio.NewReader(strings.NewReader(input))); err == nil {
			t.Fatalf("ReadRequest accepted %q", input[:min(len(input), 64)])
		}
	}
}

func TestReadRequestStopsReadingOversizedLineAtBound(t *testing.T) {
	input := &repeatingReader{remaining: MaxRequestBytes + (16 << 20)}
	if _, err := ReadRequest(bufio.NewReaderSize(input, 4096)); err == nil {
		t.Fatal("ReadRequest accepted an oversized unterminated line")
	}
	if input.read > MaxRequestBytes+4096 {
		t.Fatalf("read %d bytes before rejecting a %d-byte request", input.read, MaxRequestBytes+(16<<20))
	}
}

func TestFrameReaderRejectsOversizeAndUnknownType(t *testing.T) {
	for _, frame := range [][]byte{{99, 0, 0, 0, 0}, {FrameAck, 0, 1, 0, 0}} {
		if _, _, err := ReadFrame(bytes.NewReader(frame)); err == nil {
			t.Fatalf("ReadFrame accepted %v", frame)
		}
	}
}

func TestOutputMultiplexerCapsCapturedBytesAndCountsDiscardedOutput(t *testing.T) {
	var encoded bytes.Buffer
	mux := &outputMux{writer: &encoded, limit: 5}
	writer := streamWriter{mux: mux, frame: FrameStdout}
	if n, err := writer.Write([]byte("abcdefgh")); err != nil || n != 8 {
		t.Fatalf("Write=(%d,%v)", n, err)
	}
	typ, payload, err := ReadFrame(&encoded)
	if err != nil || typ != FrameStdout || string(payload) != "abcde" {
		t.Fatalf("frame=(%d,%q,%v)", typ, payload, err)
	}
	if mux.captured != 5 || mux.discarded != 3 {
		t.Fatalf("captured=%d discarded=%d", mux.captured, mux.discarded)
	}
}

func TestResolveCommandRejectsSymlinkEscapingJobRoot(t *testing.T) {
	root := runnerRoot(t, "exit 0\n")
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "project", "escape")); err != nil {
		t.Fatal(err)
	}
	request := validRequest()
	request.WorkingDirectory = "project/escape"
	if _, _, err := resolveCommand(root, request); err == nil {
		t.Fatal("resolveCommand accepted a working-directory symlink outside the job root")
	}
}

func TestHandshakeEchoesProtocolAndNonce(t *testing.T) {
	nonce := strings.Repeat("a", 64)
	var output bytes.Buffer
	if err := Handshake(&output, nonce); err != nil {
		t.Fatal(err)
	}
	var value struct {
		ProtocolVersion int    `json:"protocol_version"`
		Nonce           string `json:"nonce"`
	}
	if err := json.Unmarshal(output.Bytes(), &value); err != nil || value.ProtocolVersion != Version || value.Nonce != nonce {
		t.Fatalf("handshake=%s err=%v", output.String(), err)
	}
}

func TestStrictFrameJSONDecodersRejectDuplicateAndUnknownFields(t *testing.T) {
	validAck, err := json.Marshal(validRequest().Ack())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeAck(validAck); err != nil {
		t.Fatalf("DecodeAck valid payload: %v", err)
	}
	if _, err := DecodeAck(bytes.Replace(validAck, []byte(`"run_id"`), []byte(`"run_id":"forged","run_id"`), 1)); err == nil {
		t.Fatal("DecodeAck accepted duplicate identity fields")
	}
	if _, err := DecodeAck(append(validAck[:len(validAck)-1], []byte(`,"extra":true}`)...)); err == nil {
		t.Fatal("DecodeAck accepted an unknown field")
	}
	validResult := validRequest().Result("exited")
	zero := 0
	validResult.ExitCode = &zero
	resultBytes, err := json.Marshal(validResult)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeResult(resultBytes); err != nil {
		t.Fatalf("DecodeResult valid payload: %v", err)
	}
	if _, err := DecodeResult(bytes.Replace(resultBytes, []byte(`"status"`), []byte(`"status":"aborted","status"`), 1)); err == nil {
		t.Fatal("DecodeResult accepted duplicate status fields")
	}
	if _, err := DecodeErrorFrame([]byte(`{"reason_code":"GUEST_RUNNER_PATH_INVALID","extra":1}`)); err == nil {
		t.Fatal("DecodeErrorFrame accepted an unknown field")
	}
}

func TestSourceExtractRequestAndResultBindTheCanonicalJobTicket(t *testing.T) {
	spec := sourceExtractTestSpec()
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ticket := job.DispatchTicket{
		RunID: "run-extract", JobID: "job-0123456789abcdef0123456789abcdef",
		RequestID: spec.RequestID, SpecDigest: identity.Digest,
		Nonce: strings.Repeat("a", 64), SpecJSON: identity.JSON,
	}
	request, err := NewSourceExtractRequest(ticket, spec)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := EncodeSourceExtractRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	decoded, decodedSpec, err := DecodeSourceExtractRequest(encoded)
	if err != nil || decoded.Version != request.Version || decoded.RunID != request.RunID || decoded.JobID != request.JobID ||
		decoded.RequestID != request.RequestID || decoded.Nonce != request.Nonce || decoded.SpecDigest != request.SpecDigest ||
		!bytes.Equal(decoded.SpecJSON, request.SpecJSON) || decodedSpec.RequestID != spec.RequestID {
		t.Fatalf("decode request=%+v spec=%+v err=%v", decoded, decodedSpec, err)
	}
	duplicate := bytes.Replace(encoded, []byte(`"job_id"`), []byte(`"job_id":"job-forged","job_id"`), 1)
	if _, _, err := DecodeSourceExtractRequest(duplicate); err == nil {
		t.Fatal("source-extraction request accepted duplicate ticket fields")
	}

	result := SourceExtractResult{
		Version: Version, RunID: ticket.RunID, JobID: ticket.JobID, RequestID: ticket.RequestID,
		Nonce: ticket.Nonce, SpecDigest: ticket.SpecDigest, JobRoot: "/private/tmp/macemu/job",
		Archive: job.ArchiveResult{SHA256: spec.Source.SHA256, ArchiveBytes: 24, ExpandedBytes: 40, FileBytes: 16, Files: 1},
	}
	resultBytes, err := EncodeSourceExtractResult(result)
	if err != nil {
		t.Fatal(err)
	}
	decodedResult, err := DecodeSourceExtractResult(resultBytes)
	if err != nil || decodedResult != result {
		t.Fatalf("decode result=%+v err=%v", decodedResult, err)
	}
	if _, err := DecodeSourceExtractResult(bytes.Replace(resultBytes, []byte(`"spec_digest"`), []byte(`"spec_digest":"sha256:forged","spec_digest"`), 1)); err == nil {
		t.Fatal("source-extraction result accepted duplicate ticket fields")
	}
}

func sourceExtractTestSpec() job.Spec {
	return job.Spec{
		SchemaVersion: job.SchemaVersion, RequestID: "request-extract",
		Profile:          job.Profile{Name: "native-cli", Version: 1},
		Source:           job.Source{Archive: "source.tar", SHA256: strings.Repeat("f", 64)},
		WorkingDirectory: "project", Commands: []job.Command{{Argv: []string{"./tool"}, TimeoutSeconds: 30}},
		Environment: map[string]string{}, SecretRefs: []string{}, Artifacts: []job.Artifact{},
		ArtifactLimitMiB: 1, TimeoutSeconds: 60,
	}
}

type collectedFrames struct {
	ack, result    []byte
	stdout, stderr string
}

func serveAndCollect(t *testing.T, root string, request Request, control byte) (collectedFrames, error) {
	values := make(map[string][]byte, len(request.SecretRefs))
	for _, reference := range request.SecretRefs {
		values[reference] = []byte("test-secret-value")
	}
	return serveAndCollectWithSecrets(t, root, request, control, values)
}

func serveAndCollectWithSecrets(t *testing.T, root string, request Request, control byte, secretValues map[string][]byte) (collectedFrames, error) {
	t.Helper()
	requestBytes, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	inReader, inWriter := io.Pipe()
	outReader, outWriter := io.Pipe()
	finished := make(chan error, 1)
	go func() {
		defer outWriter.Close()
		finished <- Serve(context.Background(), root, inReader, outWriter)
	}()
	requestWritten := make(chan error, 1)
	go func() { _, writeErr := io.WriteString(inWriter, string(requestBytes)+"\n"); requestWritten <- writeErr }()
	var preamble [len(Preamble)]byte
	if _, err := io.ReadFull(outReader, preamble[:]); err != nil {
		t.Fatal(err)
	}
	if string(preamble[:]) != Preamble {
		t.Fatalf("preamble=%q", preamble)
	}
	if err := <-requestWritten; err != nil {
		t.Fatal(err)
	}
	var frames collectedFrames
	for {
		typ, payload, err := ReadFrame(outReader)
		if err != nil {
			t.Fatal(err)
		}
		switch typ {
		case FrameAck:
			frames.ack = payload
			if control == ControlCommit && len(request.SecretRefs) != 0 {
				secretFrame, err := json.Marshal(secretValues)
				if err != nil {
					t.Fatal(err)
				}
				if err := WriteFrame(inWriter, FrameSecrets, secretFrame); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := inWriter.Write([]byte{control}); err != nil {
				t.Fatal(err)
			}
		case FrameStdout:
			frames.stdout += string(payload)
		case FrameStderr:
			frames.stderr += string(payload)
		case FrameResult:
			frames.result = payload
			_ = inWriter.Close()
			if err := <-finished; err != nil {
				return frames, err
			}
			return frames, nil
		case FrameError:
			t.Fatalf("runner error frame: %s", payload)
		default:
			t.Fatalf("unexpected frame %d", typ)
		}
	}
}

func runnerRoot(t *testing.T, script string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(root, "project")
	if err := os.Mkdir(project, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "tool"), []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestProtocolAllowsPrivateBuildTMPDIROverride(t *testing.T) {
	request := validRequest()
	request.Environment = map[string]string{"TMPDIR": "/Volumes/MacEmuBuild/macemu-job-tmp"}
	if err := request.Validate(); err != nil {
		t.Fatalf("Validate rejected the caller's bounded build TMPDIR: %v", err)
	}
}

func validRequest() Request {
	return Request{Version: Version, RunID: "run-1", JobID: "job-1", RequestID: "request-1", Nonce: strings.Repeat("a", 64), SpecDigest: "sha256:" + strings.Repeat("b", 64), Index: 0, Argv: []string{"./tool"}, WorkingDirectory: "project", Environment: map[string]string{"LANG": "en_US.UTF-8"}, SecretRefs: []string{}, SecretEnvironment: map[string]string{}, TimeoutSeconds: 5}
}

func decodeFrame[T any](t *testing.T, data []byte) T {
	t.Helper()
	var value T
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatalf("decode %s: %v", data, err)
	}
	return value
}

type repeatingReader struct{ remaining, read int }

func (r *repeatingReader) Read(buffer []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	n := len(buffer)
	if n > r.remaining {
		n = r.remaining
	}
	for i := 0; i < n; i++ {
		buffer[i] = 'x'
	}
	r.remaining -= n
	r.read += n
	return n, nil
}
