package guestprotocol

import (
	"bytes"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/job"
)

func TestArtifactReadRequestBindsDeclaredPresentEvidenceAndLimit(t *testing.T) {
	spec := sourceExtractTestSpec()
	spec.Artifacts = []job.Artifact{{Path: "project/result.bin", Required: true}, {Path: "project/build.log"}}
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ticket := job.DispatchTicket{
		RunID: "run-artifact-read", JobID: "job-0123456789abcdef0123456789abcdef",
		RequestID: spec.RequestID, SpecDigest: identity.Digest, Nonce: strings.Repeat("c", 64), SpecJSON: identity.JSON,
	}
	evidence := job.ArtifactEvidence{Path: "project/result.bin", Status: job.ArtifactPresent, Size: 17, SHA256: "sha256:" + strings.Repeat("d", 64)}
	request, err := NewArtifactReadRequest(ticket, spec, evidence)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := EncodeArtifactReadRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	decoded, decodedSpec, err := DecodeArtifactReadRequest(encoded)
	if err != nil || decoded.Path != evidence.Path || decoded.Evidence != evidence || decodedSpec.RequestID != spec.RequestID {
		t.Fatalf("decoded request=%+v spec=%+v err=%v", decoded, decodedSpec, err)
	}
	duplicate := bytes.Replace(encoded, []byte(`"path"`), []byte(`"path":"project/forged","path"`), 1)
	if _, _, err := DecodeArtifactReadRequest(duplicate); err == nil {
		t.Fatal("artifact-read request accepted duplicate path fields")
	}
	nonCanonicalSpec := bytes.Replace(identity.JSON, []byte(`"request_id":`), []byte(`"request_id" :`), 1)
	nonCanonicalBytes := bytes.Replace(encoded, identity.JSON, nonCanonicalSpec, 1)
	if _, _, err := DecodeArtifactReadRequest(nonCanonicalBytes); err == nil {
		t.Fatal("artifact-read request accepted a non-canonical spec encoding")
	}
	for _, bad := range []job.ArtifactEvidence{
		{Path: "project/not-declared", Status: job.ArtifactPresent, Size: 1, SHA256: "sha256:" + strings.Repeat("a", 64)},
		{Path: "project/result.bin", Status: job.ArtifactMissing},
		{Path: "project/result.bin", Status: job.ArtifactPresent, Size: 1<<20 + 1, SHA256: "sha256:" + strings.Repeat("a", 64)},
	} {
		if _, err := NewArtifactReadRequest(ticket, spec, bad); err == nil {
			t.Fatalf("NewArtifactReadRequest accepted %+v", bad)
		}
	}
	wrongTicket := ticket
	wrongTicket.SpecDigest = "sha256:" + strings.Repeat("0", 64)
	if _, err := NewArtifactReadRequest(wrongTicket, spec, evidence); err == nil {
		t.Fatal("artifact-read request accepted a mismatched ticket")
	}
}
