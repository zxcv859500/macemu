package guestprobe

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprotocol"
	"github.com/zxcv859500/macemu/internal/job"
)

func TestInspectGuestArtifactsUsesPinnedSSHAndValidatesTicket(t *testing.T) {
	fixture := guestArtifactInspectionFixture(t)
	result := fixture.response([]job.ArtifactEvidence{
		{Path: "project/result.bin", Status: job.ArtifactPresent, Size: 4, SHA256: "sha256:" + strings.Repeat("c", 64)},
		{Path: "project/missing.txt", Status: job.ArtifactMissing},
	})
	writeGuestArtifactInspectionResponse(t, fixture.session.RunDir, result)
	evidence, err := InspectGuestArtifacts(context.Background(), fixture.session, fixture.ticket, fixture.spec)
	if err != nil {
		t.Fatalf("InspectGuestArtifacts: %v", err)
	}
	if len(evidence) != 2 || evidence[0].Path != fixture.spec.Artifacts[0].Path || evidence[0].Status != job.ArtifactPresent ||
		evidence[1].Path != fixture.spec.Artifacts[1].Path || evidence[1].Status != job.ArtifactMissing {
		t.Fatalf("evidence=%+v", evidence)
	}
	remoteArgs, err := os.ReadFile(filepath.Join(fixture.session.RunDir, "guest-artifact-inspection-ssh-args.txt"))
	if err != nil {
		t.Fatal(err)
	}
	remote := fixture.session.Deployment.RemoteRunnerPath + " --inspect-artifacts " + fixture.session.Deployment.RemoteDirectory + "/" + guestprotocol.GuestJobRootName
	if !strings.Contains(string(remoteArgs), "StrictHostKeyChecking=yes") || !strings.Contains(string(remoteArgs), "IdentityAgent=none") || !strings.Contains(string(remoteArgs), remote) {
		t.Fatalf("SSH shim args do not pin the guest runner: %q", remoteArgs)
	}
	requestBytes, err := os.ReadFile(filepath.Join(fixture.session.RunDir, "guest-artifact-inspection-request.json"))
	if err != nil {
		t.Fatal(err)
	}
	request, decodedSpec, err := guestprotocol.DecodeArtifactInspectRequest(requestBytes)
	if err != nil || request.SpecDigest != fixture.ticket.SpecDigest || decodedSpec.RequestID != fixture.spec.RequestID {
		t.Fatalf("wire request=%+v spec=%+v err=%v", request, decodedSpec, err)
	}
}

func TestInspectGuestArtifactsRejectsMismatchedTicketAndUndeclaredPath(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*guestprotocol.ArtifactInspectResult)
	}{
		{name: "ticket", mutate: func(result *guestprotocol.ArtifactInspectResult) {
			result.JobID = "job-fedcba9876543210fedcba9876543210"
		}},
		{name: "undeclared path", mutate: func(result *guestprotocol.ArtifactInspectResult) { result.Evidence[0].Path = "project/unrequested.bin" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := guestArtifactInspectionFixture(t)
			result := fixture.response([]job.ArtifactEvidence{
				{Path: "project/result.bin", Status: job.ArtifactMissing},
				{Path: "project/missing.txt", Status: job.ArtifactMissing},
			})
			test.mutate(&result)
			writeGuestArtifactInspectionResponse(t, fixture.session.RunDir, result)
			_, err := InspectGuestArtifacts(context.Background(), fixture.session, fixture.ticket, fixture.spec)
			var probeErr *ProbeError
			if !errors.As(err, &probeErr) || probeErr.Code != "GUEST_ARTIFACT_INSPECTION_PROTOCOL_ERROR" {
				t.Fatalf("InspectGuestArtifacts error=%v", err)
			}
		})
	}
}

type guestArtifactInspectionTestFixture struct {
	session GuestCommandSession
	ticket  job.DispatchTicket
	spec    job.Spec
}

func (fixture guestArtifactInspectionTestFixture) response(evidence []job.ArtifactEvidence) guestprotocol.ArtifactInspectResult {
	return guestprotocol.ArtifactInspectResult{
		Version: guestprotocol.Version, RunID: fixture.ticket.RunID, JobID: fixture.ticket.JobID,
		RequestID: fixture.ticket.RequestID, Nonce: fixture.ticket.Nonce, SpecDigest: fixture.ticket.SpecDigest,
		Evidence: evidence,
	}
}

func guestArtifactInspectionFixture(t *testing.T) guestArtifactInspectionTestFixture {
	t.Helper()
	probe := newProbeFixture(t, "")
	shim := "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$@\" > guest-artifact-inspection-ssh-args.txt\ncat > guest-artifact-inspection-request.json\ncat guest-artifact-inspection-response.json\n"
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
	deployNonce := strings.Repeat("d", 64)
	directory := guestRunnerRemotePrefix + deployNonce
	spec := job.Spec{
		SchemaVersion: job.SchemaVersion, RequestID: "request-artifact-inspect",
		Profile:          job.Profile{Name: "native-cli", Version: 1},
		Source:           job.Source{Archive: "source.tar", SHA256: strings.Repeat("a", 64)},
		WorkingDirectory: "project", Commands: []job.Command{{Argv: []string{"./tool"}, TimeoutSeconds: 30}},
		Environment: map[string]string{}, SecretRefs: []string{},
		Artifacts:        []job.Artifact{{Path: "project/result.bin", Required: true}, {Path: "project/missing.txt"}},
		ArtifactLimitMiB: 1, TimeoutSeconds: 60,
	}
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ticket := job.DispatchTicket{
		RunID: "run-artifact-inspection", JobID: "job-0123456789abcdef0123456789abcdef",
		RequestID: spec.RequestID, SpecDigest: identity.Digest, Nonce: strings.Repeat("b", 64), SpecJSON: identity.JSON,
	}
	return guestArtifactInspectionTestFixture{
		session: GuestCommandSession{
			SSHProgram: probe.SSHProgram, Port: probe.Port, Credentials: probe.Credentials,
			RunDir: probe.RunDir, Timeout: 65 * time.Second,
			Deployment: RunnerDeployment{
				ProtocolVersion: guestprotocol.Version, Nonce: deployNonce,
				RemoteDirectory: directory, RemoteRunnerPath: directory + "/macemu-guest-runner",
				RunnerSHA256: strings.Repeat("e", 64), IdentityFileSHA256: identitySHA, KnownHostsSHA256: knownHostsSHA,
			},
		},
		ticket: ticket, spec: spec,
	}
}

func writeGuestArtifactInspectionResponse(t *testing.T, runDir string, result guestprotocol.ArtifactInspectResult) {
	t.Helper()
	encoded, err := guestprotocol.EncodeArtifactInspectResult(result)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "guest-artifact-inspection-response.json"), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
}
