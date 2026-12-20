package guestprotocol

import (
	"bytes"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/job"
)

func TestCleanupRequestAndResultAreBoundToRunRootAndTicket(t *testing.T) {
	ticket := cleanupTestTicket()
	runRoot := GuestRunnerRemotePrefix + strings.Repeat("b", 64)
	request, err := NewCleanupRequest(ticket, runRoot)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := EncodeCleanupRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeCleanupRequest(encoded)
	if err != nil || decoded != request {
		t.Fatalf("decoded=%+v err=%v", decoded, err)
	}
	result := CleanupResult{
		Version: Version, RunID: ticket.RunID, JobID: ticket.JobID, RequestID: ticket.RequestID,
		Nonce: ticket.Nonce, SpecDigest: ticket.SpecDigest, RunRoot: runRoot, JobTreeAbsent: true,
	}
	encodedResult, err := EncodeCleanupResult(result)
	if err != nil {
		t.Fatal(err)
	}
	decodedResult, err := DecodeCleanupResult(encodedResult)
	if err != nil || !CleanupResultMatches(request, decodedResult) {
		t.Fatalf("decoded result=%+v err=%v", decodedResult, err)
	}
	wrong := decodedResult
	wrong.Nonce = strings.Repeat("e", 64)
	if CleanupResultMatches(request, wrong) {
		t.Fatal("cleanup accepted a result for a different dispatch ticket")
	}
	wrong = decodedResult
	wrong.RunRoot += "/child"
	if CleanupResultMatches(request, wrong) {
		t.Fatal("cleanup accepted a result for a different run root")
	}
}

func TestCleanupProtocolRejectsUnsafeRootsAndMalformedMessages(t *testing.T) {
	for _, root := range []string{
		"/tmp/macemu-runner-v1-" + strings.Repeat("a", 64),
		"/private/tmp/macemu-runner-v1-" + strings.Repeat("a", 64),
		"/private/tmp/" + strings.Repeat("a", 64),
		GuestRunnerRemotePrefix + strings.Repeat("A", 64),
		GuestRunnerRemotePrefix + strings.Repeat("a", 63),
		GuestRunnerRemotePrefix + strings.Repeat("a", 64) + "/nested",
		GuestRunnerRemotePrefix + strings.Repeat("a", 64) + "/../other",
	} {
		if ValidCleanupRunRoot(root) {
			t.Errorf("accepted unsafe cleanup root %q", root)
		}
		if _, err := NewCleanupRequest(cleanupTestTicket(), root); err == nil {
			t.Errorf("created cleanup request for unsafe root %q", root)
		}
	}
	valid, err := EncodeCleanupRequest(mustCleanupRequest(t))
	if err != nil {
		t.Fatal(err)
	}
	unknownField := bytes.Replace(valid, []byte("\"run_root\":"), []byte("\"unexpected\":true,\"run_root\":"), 1)
	if _, err := DecodeCleanupRequest(unknownField); err == nil {
		t.Fatal("accepted unknown cleanup request field")
	}
	if _, err := DecodeCleanupRequest(bytes.Repeat([]byte("x"), MaxCleanupMessageBytes+1)); err == nil {
		t.Fatal("accepted oversized cleanup request")
	}
	result := CleanupResult{
		Version: Version, RunID: "run-cleanup", JobID: "job-0123456789abcdef0123456789abcdef",
		RequestID: "request-cleanup", Nonce: strings.Repeat("c", 64),
		SpecDigest: "sha256:" + strings.Repeat("d", 64),
		RunRoot:    GuestRunnerRemotePrefix + strings.Repeat("b", 64),
	}
	if _, err := EncodeCleanupResult(result); err == nil {
		t.Fatal("encoded cleanup result without confirming the tree is absent")
	}
}

func cleanupTestTicket() job.DispatchTicket {
	return job.DispatchTicket{
		RunID: "run-cleanup", JobID: "job-0123456789abcdef0123456789abcdef", RequestID: "request-cleanup",
		Nonce: strings.Repeat("c", 64), SpecDigest: "sha256:" + strings.Repeat("d", 64),
	}
}

func mustCleanupRequest(t *testing.T) CleanupRequest {
	t.Helper()
	request, err := NewCleanupRequest(cleanupTestTicket(), GuestRunnerRemotePrefix+strings.Repeat("b", 64))
	if err != nil {
		t.Fatal(err)
	}
	return request
}
