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

type collectedFrames struct {
	ack, result    []byte
	stdout, stderr string
}

func serveAndCollect(t *testing.T, root string, request Request, control byte) (collectedFrames, error) {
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

func validRequest() Request {
	return Request{Version: Version, RunID: "run-1", JobID: "job-1", RequestID: "request-1", Nonce: strings.Repeat("a", 64), SpecDigest: "sha256:" + strings.Repeat("b", 64), Index: 0, Argv: []string{"./tool"}, WorkingDirectory: "project", Environment: map[string]string{"LANG": "en_US.UTF-8"}, SecretRefs: []string{}, TimeoutSeconds: 5}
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
