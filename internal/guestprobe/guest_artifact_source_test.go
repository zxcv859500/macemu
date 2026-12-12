package guestprobe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/guestprotocol"
	"github.com/zxcv859500/macemu/internal/job"
)

func TestGuestArtifactSourceStreamsBoundedRawBytesThroughPinnedSSH(t *testing.T) {
	fixture := guestArtifactInspectionFixture(t)
	content := []byte{0, 1, 2, '\n', 0xff, 0x7f}
	evidence := []job.ArtifactEvidence{
		{Path: fixture.spec.Artifacts[0].Path, Status: job.ArtifactPresent, Size: int64(len(content)), SHA256: guestArtifactDigest(content)},
		{Path: fixture.spec.Artifacts[1].Path, Status: job.ArtifactMissing},
	}
	if err := os.WriteFile(filepath.Join(fixture.session.RunDir, "artifact-stream.bin"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	writeArtifactStreamShim(t, fixture.session, "cat artifact-stream.bin\n")
	source, err := NewGuestArtifactSource(fixture.session, fixture.ticket, fixture.spec, evidence)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := source.OpenArtifact(context.Background(), evidence[0].Path)
	if err != nil {
		t.Fatalf("OpenArtifact: %v", err)
	}
	actual, readErr := io.ReadAll(stream)
	closeErr := stream.Close()
	if readErr != nil || closeErr != nil || !bytes.Equal(actual, content) {
		t.Fatalf("stream bytes=%v readErr=%v closeErr=%v", actual, readErr, closeErr)
	}
	requestBytes, err := os.ReadFile(filepath.Join(fixture.session.RunDir, "guest-artifact-read-request.json"))
	if err != nil {
		t.Fatal(err)
	}
	request, decodedSpec, err := guestprotocol.DecodeArtifactReadRequest(requestBytes)
	if err != nil || request.Path != evidence[0].Path || request.Evidence != evidence[0] || decodedSpec.RequestID != fixture.spec.RequestID {
		t.Fatalf("read request=%+v spec=%+v err=%v", request, decodedSpec, err)
	}
	args, err := os.ReadFile(filepath.Join(fixture.session.RunDir, "guest-artifact-read-ssh-args.txt"))
	if err != nil {
		t.Fatal(err)
	}
	wantRemote := fixture.session.Deployment.RemoteRunnerPath + " --read-artifact " + fixture.session.Deployment.RemoteDirectory + "/" + guestprotocol.GuestJobRootName
	if !strings.Contains(string(args), "StrictHostKeyChecking=yes") || !strings.Contains(string(args), "IdentityAgent=none") || !strings.Contains(string(args), wantRemote) {
		t.Fatalf("artifact SSH arguments=%q", args)
	}
}

func TestGuestArtifactSourceRejectsUnobservedPathAndPropagatesRemoteFailure(t *testing.T) {
	t.Run("unobserved path", func(t *testing.T) {
		fixture := guestArtifactInspectionFixture(t)
		evidence := []job.ArtifactEvidence{
			{Path: fixture.spec.Artifacts[0].Path, Status: job.ArtifactPresent, Size: 1, SHA256: guestArtifactDigest([]byte("x"))},
			{Path: fixture.spec.Artifacts[1].Path, Status: job.ArtifactMissing},
		}
		source, err := NewGuestArtifactSource(fixture.session, fixture.ticket, fixture.spec, evidence)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := source.OpenArtifact(context.Background(), "project/not-declared"); err == nil {
			t.Fatal("OpenArtifact accepted an unobserved path")
		}
		if _, err := os.Stat(filepath.Join(fixture.session.RunDir, "guest-artifact-read-request.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unobserved path launched SSH: %v", err)
		}
	})
	t.Run("remote failure", func(t *testing.T) {
		fixture := guestArtifactInspectionFixture(t)
		data := []byte("expected")
		evidence := []job.ArtifactEvidence{
			{Path: fixture.spec.Artifacts[0].Path, Status: job.ArtifactPresent, Size: int64(len(data)), SHA256: guestArtifactDigest(data)},
			{Path: fixture.spec.Artifacts[1].Path, Status: job.ArtifactMissing},
		}
		writeArtifactStreamShim(t, fixture.session, "printf partial\nexit 17\n")
		source, err := NewGuestArtifactSource(fixture.session, fixture.ticket, fixture.spec, evidence)
		if err != nil {
			t.Fatal(err)
		}
		stream, err := source.OpenArtifact(context.Background(), evidence[0].Path)
		if err != nil {
			t.Fatal(err)
		}
		partial, readErr := io.ReadAll(stream)
		closeErr := stream.Close()
		if readErr != nil || string(partial) != "partial" || closeErr == nil {
			t.Fatalf("partial=%q readErr=%v closeErr=%v", partial, readErr, closeErr)
		}
	})
}

func TestGuestArtifactSourceRejectsEvidenceInDifferentOrder(t *testing.T) {
	fixture := guestArtifactInspectionFixture(t)
	evidence := []job.ArtifactEvidence{
		{Path: fixture.spec.Artifacts[1].Path, Status: job.ArtifactMissing},
		{Path: fixture.spec.Artifacts[0].Path, Status: job.ArtifactMissing},
	}
	if _, err := NewGuestArtifactSource(fixture.session, fixture.ticket, fixture.spec, evidence); err == nil {
		t.Fatal("artifact source accepted evidence in a different order from the ticket spec")
	}
}

func writeArtifactStreamShim(t *testing.T, session GuestCommandSession, streamCommand string) {
	t.Helper()
	shim := "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$@\" > guest-artifact-read-ssh-args.txt\ncat > guest-artifact-read-request.json\n" + streamCommand
	if err := os.WriteFile(session.SSHProgram, []byte(shim), 0o700); err != nil {
		t.Fatal(err)
	}
}

func guestArtifactDigest(data []byte) string {
	digest := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(digest[:])
}
