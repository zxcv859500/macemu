package guestprobe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/provisioning"
)

func TestTransferProvisioningArtifactsUsesPinnedSFTPAndPrivateGuestPaths(t *testing.T) {
	request := guestSourceFixture(t, "ok")
	body := []byte("pinned macOS package bytes")
	artifact := stageProvisioningArtifactFixture(t, request.RunDir, "plan-01", "command-line-tools.pkg", body)
	installProvisioningSSHShim(t, &request, artifact.SHA256, false)
	result, err := TransferProvisioningArtifacts(context.Background(), ProvisioningArtifactTransferRequest{
		Session: guestCommandSessionFromSourceFixture(request), PlanID: "plan-01", Artifacts: []provisioning.ArtifactResult{artifact},
	})
	if err != nil {
		t.Fatalf("TransferProvisioningArtifacts: %v", err)
	}
	if result.PlanID != "plan-01" || len(result.TransferID) != 24 || len(result.Artifacts) != 1 || result.Artifacts[0].ID != artifact.ID ||
		result.Artifacts[0].SizeBytes != artifact.SizeBytes || result.Artifacts[0].SHA256 != artifact.SHA256 {
		t.Fatalf("transfer result=%+v", result)
	}
	remotePath := result.Artifacts[0].Path
	if !strings.HasPrefix(remotePath, request.Deployment.RemoteDirectory+"/.macemu-provisioning-") || !strings.HasSuffix(remotePath, "-"+artifact.ID) {
		t.Fatalf("remote path=%q is not a unique private deployment path", remotePath)
	}
	remoteCommand, err := os.ReadFile(filepath.Join(request.RunDir, "provisioning-remote-command"))
	if err != nil || !strings.Contains(string(remoteCommand), "exec /usr/bin/shasum -a 256 --") || !strings.Contains(string(remoteCommand), remotePath) {
		t.Fatalf("guest-side digest verification command=%q error=%v", remoteCommand, err)
	}
	batchBytes, err := os.ReadFile(filepath.Join(request.RunDir, "source-sftp-batch-1"))
	if err != nil {
		t.Fatal(err)
	}
	batch := string(batchBytes)
	for _, required := range []string{
		"put \"" + artifact.Path + "\" \"" + remotePath + "\"",
		"chmod 600 \"" + remotePath + "\"",
	} {
		if !strings.Contains(batch, required) {
			t.Errorf("SFTP batch lacks %q: %s", required, batch)
		}
	}
	if strings.Contains(batch, request.Credentials.IdentityFile) || strings.Contains(batch, request.Credentials.KnownHostsFile) {
		t.Fatalf("SFTP batch exposes host authentication paths: %q", batch)
	}
	if err := CleanupProvisioningArtifacts(context.Background(), guestCommandSessionFromSourceFixture(request), result); err != nil {
		t.Fatalf("CleanupProvisioningArtifacts: %v", err)
	}
	cleanupBytes, err := os.ReadFile(filepath.Join(request.RunDir, "source-sftp-batch-2"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cleanupBytes), "-rm \""+remotePath+"\"") {
		t.Fatalf("cleanup batch does not remove the transferred artifact: %q", cleanupBytes)
	}
}

func TestTransferProvisioningArtifactsRejectsGuestDigestMismatchAndCleansRemoteFile(t *testing.T) {
	request := guestSourceFixture(t, "ok")
	artifact := stageProvisioningArtifactFixture(t, request.RunDir, "plan-01", "tool.pkg", []byte("valid bytes"))
	installProvisioningSSHShim(t, &request, artifact.SHA256, true)
	result, err := TransferProvisioningArtifacts(context.Background(), ProvisioningArtifactTransferRequest{
		Session: guestCommandSessionFromSourceFixture(request), PlanID: "plan-01", Artifacts: []provisioning.ArtifactResult{artifact},
	})
	var probeErr *ProbeError
	if err == nil || result.PlanID != "" || !errors.As(err, &probeErr) || probeErr.Code != "GUEST_PROVISIONING_ARTIFACT_MISMATCH" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	cleanupBytes, err := os.ReadFile(filepath.Join(request.RunDir, "source-sftp-batch-2"))
	if err != nil || !strings.Contains(string(cleanupBytes), "-rm \""+request.Deployment.RemoteDirectory+"/.macemu-provisioning-") {
		t.Fatalf("guest digest mismatch cleanup=%q error=%v", cleanupBytes, err)
	}
}

func TestTransferProvisioningArtifactsRejectsDigestMismatchBeforeSFTP(t *testing.T) {
	request := guestSourceFixture(t, "ok")
	artifact := stageProvisioningArtifactFixture(t, request.RunDir, "plan-01", "tool.pkg", []byte("valid bytes"))
	artifact.SHA256 = strings.Repeat("0", 64)
	result, err := TransferProvisioningArtifacts(context.Background(), ProvisioningArtifactTransferRequest{
		Session: guestCommandSessionFromSourceFixture(request), PlanID: "plan-01", Artifacts: []provisioning.ArtifactResult{artifact},
	})
	var probeErr *ProbeError
	if err == nil || result.PlanID != "" || !errors.As(err, &probeErr) || probeErr.Code != "GUEST_PROVISIONING_ARTIFACT_INVALID" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if _, statErr := os.Stat(filepath.Join(request.RunDir, "source-sftp-batch-1")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("mismatched digest reached SFTP: %v", statErr)
	}
}

func TestTransferProvisioningArtifactsCleansPartialUpload(t *testing.T) {
	request := guestSourceFixture(t, "upload-fail")
	artifact := stageProvisioningArtifactFixture(t, request.RunDir, "plan-01", "tool.pkg", []byte("valid bytes"))
	result, err := TransferProvisioningArtifacts(context.Background(), ProvisioningArtifactTransferRequest{
		Session: guestCommandSessionFromSourceFixture(request), PlanID: "plan-01", Artifacts: []provisioning.ArtifactResult{artifact},
	})
	var probeErr *ProbeError
	if err == nil || result.PlanID != "" || !errors.As(err, &probeErr) || probeErr.Code != "GUEST_PROVISIONING_TRANSFER_FAILED" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	cleanupBytes, err := os.ReadFile(filepath.Join(request.RunDir, "source-sftp-batch-2"))
	if err != nil {
		t.Fatalf("partial upload cleanup batch missing: %v", err)
	}
	cleanup := string(cleanupBytes)
	if !strings.Contains(cleanup, "-rm \"") || !strings.Contains(cleanup, "-"+artifact.ID+"\"") {
		t.Fatalf("partial upload cleanup batch=%q", cleanup)
	}
}

func TestTransferProvisioningArtifactsRejectsUnsafePathsAndIDs(t *testing.T) {
	request := guestSourceFixture(t, "ok")
	artifact := stageProvisioningArtifactFixture(t, request.RunDir, "plan-01", "tool.pkg", []byte("valid bytes"))
	cases := []struct {
		name   string
		planID string
		mutate func(*provisioning.ArtifactResult)
	}{
		{name: "unsafe plan id", planID: "../escape"},
		{name: "unsafe artifact id", planID: "plan-01", mutate: func(value *provisioning.ArtifactResult) { value.ID = "../escape" }},
		{name: "outside path", planID: "plan-01", mutate: func(value *provisioning.ArtifactResult) { value.Path = filepath.Join(request.RunDir, "outside.pkg") }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			value := artifact
			if test.mutate != nil {
				test.mutate(&value)
			}
			_, err := TransferProvisioningArtifacts(context.Background(), ProvisioningArtifactTransferRequest{
				Session: guestCommandSessionFromSourceFixture(request), PlanID: test.planID, Artifacts: []provisioning.ArtifactResult{value},
			})
			var probeErr *ProbeError
			if err == nil || !errors.As(err, &probeErr) || probeErr.Code != "GUEST_PROVISIONING_TRANSFER_INVALID" {
				t.Fatalf("transfer error=%v", err)
			}
		})
	}
}

func guestCommandSessionFromSourceFixture(request GuestSourceTransferRequest) GuestCommandSession {
	return GuestCommandSession{
		SSHProgram: request.SSHProgram, SFTPProgram: request.SFTPProgram, Port: request.Port,
		Credentials: request.Credentials, RunDir: request.RunDir, Deployment: request.Deployment, Timeout: request.Timeout,
	}
}

func stageProvisioningArtifactFixture(t *testing.T, runDir, planID, artifactID string, body []byte) provisioning.ArtifactResult {
	t.Helper()
	base := filepath.Join(runDir, "provisioning-artifacts")
	planDir := filepath.Join(base, planID)
	if err := os.Mkdir(base, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(planDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(planDir, artifactID)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	return provisioning.ArtifactResult{ID: artifactID, Path: path, SizeBytes: uint64(len(body)), SHA256: hex.EncodeToString(digest[:])}
}

func installProvisioningSSHShim(t *testing.T, request *GuestSourceTransferRequest, digest string, mismatch bool) {
	t.Helper()
	outputDigest := digest
	if mismatch {
		outputDigest = strings.Repeat("0", 64)
	}
	path := filepath.Join(request.RunDir, "provisioning-ssh-shim")
	script := fmt.Sprintf("#!/bin/sh\nset -eu\nfor arg do remote_command=$arg; done\nprintf '%%s' \"$remote_command\" > \"$PWD/provisioning-remote-command\"\nremote_path=$(printf '%%s' \"$remote_command\" | sed \"s/.*-- '//;s/'$//\")\nprintf '%%s  %%s\\n' %s \"$remote_path\"\n", shellSingleQuote(outputDigest))
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	request.SSHProgram = path
}
