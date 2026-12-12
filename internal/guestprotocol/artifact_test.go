package guestprotocol

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/job"
)

func TestArtifactInspectRequestAndResultBindCanonicalTicket(t *testing.T) {
	spec := sourceExtractTestSpec()
	spec.Artifacts = []job.Artifact{{Path: "project/result.bin", Required: true}, {Path: "project/build.log"}}
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ticket := job.DispatchTicket{
		RunID: "run-artifact-inspect", JobID: "job-0123456789abcdef0123456789abcdef",
		RequestID: spec.RequestID, SpecDigest: identity.Digest,
		Nonce: strings.Repeat("a", 64), SpecJSON: identity.JSON,
	}
	request, err := NewArtifactInspectRequest(ticket, spec)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := EncodeArtifactInspectRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	nonCanonicalSpec := bytes.Replace(identity.JSON, []byte(`"request_id":`), []byte(`"request_id" :`), 1)
	nonCanonicalBytes := bytes.Replace(encoded, identity.JSON, nonCanonicalSpec, 1)
	if _, _, err := DecodeArtifactInspectRequest(nonCanonicalBytes); err == nil {
		t.Fatal("artifact-inspection request accepted a non-canonical spec encoding")
	}
	decoded, decodedSpec, err := DecodeArtifactInspectRequest(encoded)
	if err != nil || decoded.RunID != ticket.RunID || decoded.JobID != ticket.JobID || decoded.RequestID != ticket.RequestID ||
		decoded.Nonce != ticket.Nonce || decoded.SpecDigest != ticket.SpecDigest || decodedSpec.RequestID != spec.RequestID {
		t.Fatalf("decoded request=%+v spec=%+v err=%v", decoded, decodedSpec, err)
	}
	duplicate := bytes.Replace(encoded, []byte(`"request_id"`), []byte(`"request_id":"forged","request_id"`), 1)
	if _, _, err := DecodeArtifactInspectRequest(duplicate); err == nil {
		t.Fatal("artifact inspection accepted duplicate ticket fields")
	}
	wrongSpec := spec
	wrongSpec.Artifacts = []job.Artifact{{Path: "other.bin", Required: true}}
	if _, err := NewArtifactInspectRequest(ticket, wrongSpec); err == nil {
		t.Fatal("artifact inspection accepted a spec different from the ticket")
	}

	result := ArtifactInspectResult{
		Version: Version, RunID: ticket.RunID, JobID: ticket.JobID, RequestID: ticket.RequestID,
		Nonce: ticket.Nonce, SpecDigest: ticket.SpecDigest,
		Evidence: []job.ArtifactEvidence{
			{Path: "project/result.bin", Status: job.ArtifactPresent, Size: 4, SHA256: "sha256:" + strings.Repeat("b", 64)},
			{Path: "project/build.log", Status: job.ArtifactMissing},
		},
	}
	resultBytes, err := EncodeArtifactInspectResult(result)
	if err != nil {
		t.Fatal(err)
	}
	decodedResult, err := DecodeArtifactInspectResult(resultBytes)
	if err != nil || len(decodedResult.Evidence) != 2 || decodedResult.Evidence[0] != result.Evidence[0] || decodedResult.Evidence[1] != result.Evidence[1] {
		t.Fatalf("decoded result=%+v err=%v", decodedResult, err)
	}
	duplicateResult := bytes.Replace(resultBytes, []byte(`"job_id"`), []byte(`"job_id":"job-forged","job_id"`), 1)
	if _, err := DecodeArtifactInspectResult(duplicateResult); err == nil {
		t.Fatal("artifact inspection accepted duplicate result fields")
	}
	badPath := result
	badPath.Evidence = append([]job.ArtifactEvidence(nil), result.Evidence...)
	badPath.Evidence[0].Path = "../outside"
	if _, err := EncodeArtifactInspectResult(badPath); err == nil {
		t.Fatal("artifact inspection encoded a traversal path")
	}
	unknownFields, err := json.Marshal(map[string]any{"version": Version, "unexpected": true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeArtifactInspectResult(unknownFields); err == nil {
		t.Fatal("artifact inspection accepted unknown result fields")
	}
}
