package guestprobe

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/guestprotocol"
	"github.com/zxcv859500/macemu/internal/job"
)

func TestCleanupGuestJobTreeRunsTicketedSSHAndRemovesRunnerOverConfiguredSFTP(t *testing.T) {
	fixture := guestCommandFixture(t, "valid")
	sshProgram := filepath.Join(fixture.session.RunDir, "cleanup-ssh-shim")
	sftpProgram := filepath.Join(fixture.session.RunDir, "cleanup-sftp-shim")
	ticket := cleanupTicketForFixture(fixture)
	request, err := guestprotocol.NewCleanupRequest(ticket, fixture.session.Deployment.RemoteDirectory)
	if err != nil {
		t.Fatal(err)
	}
	response, err := guestprotocol.EncodeCleanupResult(guestprotocol.CleanupResult{
		Version: guestprotocol.Version, RunID: ticket.RunID, JobID: ticket.JobID, RequestID: ticket.RequestID,
		Nonce: ticket.Nonce, SpecDigest: ticket.SpecDigest, RunRoot: fixture.session.Deployment.RemoteDirectory,
		JobTreeAbsent: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	sshShim := "#!/bin/sh\nset -eu\nprintf '%s\\0' \"$@\" > \"$PWD/cleanup-ssh-args\"\ncat > \"$PWD/cleanup-request.json\"\nprintf '%s' " + shellSingleQuote(string(response)) + "\n"
	if err := os.WriteFile(sshProgram, []byte(sshShim), 0o700); err != nil {
		t.Fatal(err)
	}
	sftpShim := "#!/bin/sh\nset -eu\nprintf '%s\\0' \"$@\" > \"$PWD/cleanup-sftp-args\"\ncat > \"$PWD/cleanup-sftp-batch\"\n"
	if err := os.WriteFile(sftpProgram, []byte(sftpShim), 0o700); err != nil {
		t.Fatal(err)
	}
	fixture.session.SSHProgram = sshProgram
	fixture.session.SFTPProgram = sftpProgram
	if err := CleanupGuestJobTree(context.Background(), fixture.session, ticket); err != nil {
		t.Fatalf("CleanupGuestJobTree: %v", err)
	}
	requestBytes, err := os.ReadFile(filepath.Join(fixture.session.RunDir, "cleanup-request.json"))
	if err != nil {
		t.Fatal(err)
	}
	decodedRequest, err := guestprotocol.DecodeCleanupRequest(requestBytes)
	if err != nil || decodedRequest != request {
		t.Fatalf("cleanup request=%+v err=%v", decodedRequest, err)
	}
	sshArgs, err := os.ReadFile(filepath.Join(fixture.session.RunDir, "cleanup-ssh-args"))
	if err != nil {
		t.Fatal(err)
	}
	remoteArgs := strings.Split(strings.TrimSuffix(string(sshArgs), "\x00"), "\x00")
	if !containsString(remoteArgs, "StrictHostKeyChecking=yes") || !containsString(remoteArgs, "ConnectTimeout=45") || remoteArgs[len(remoteArgs)-2] != "macemu@127.0.0.1" ||
		remoteArgs[len(remoteArgs)-1] != "exec "+fixture.session.Deployment.RemoteRunnerPath+" --cleanup-job-tree "+fixture.session.Deployment.RemoteDirectory {
		t.Fatalf("unexpected SSH cleanup arguments: %q", remoteArgs)
	}
	batch, err := os.ReadFile(filepath.Join(fixture.session.RunDir, "cleanup-sftp-batch"))
	if err != nil {
		t.Fatal(err)
	}
	wantBatch := "rm \"" + fixture.session.Deployment.RemoteRunnerPath + "\"\nrmdir \"" + fixture.session.Deployment.RemoteDirectory + "\"\n"
	if string(batch) != wantBatch {
		t.Fatalf("SFTP cleanup batch=%q want=%q", batch, wantBatch)
	}
}

func TestCleanupGuestJobTreeKeepsRunnerWhenJobTreeCleanupFails(t *testing.T) {
	fixture := guestCommandFixture(t, "valid")
	sshProgram := filepath.Join(fixture.session.RunDir, "cleanup-ssh-failure-shim")
	sftpProgram := filepath.Join(fixture.session.RunDir, "cleanup-sftp-after-failure-shim")
	sshShim := "#!/bin/sh\ncat > \"$PWD/cleanup-failed-request.json\"\nprintf 'simulated cleanup failure\\n' >&2\nexit 9\n"
	sftpShim := "#!/bin/sh\nprintf 'SFTP cleanup must not run after job-tree failure\\n' > \"$PWD/cleanup-after-failure-batch\"\n"
	if err := os.WriteFile(sshProgram, []byte(sshShim), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sftpProgram, []byte(sftpShim), 0o700); err != nil {
		t.Fatal(err)
	}
	fixture.session.SSHProgram = sshProgram
	fixture.session.SFTPProgram = sftpProgram
	err := CleanupGuestJobTree(context.Background(), fixture.session, cleanupTicketForFixture(fixture))
	var probeErr *ProbeError
	if !errors.As(err, &probeErr) || probeErr.Code != "GUEST_JOB_TREE_CLEANUP_FAILED" {
		t.Fatalf("cleanup error=%v", err)
	}
	if _, err := os.Stat(filepath.Join(fixture.session.RunDir, "cleanup-after-failure-batch")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("removed the helper needed to retry failed job-tree cleanup: %v", err)
	}
}

func TestCleanupGuestJobTreeRejectsUntrustedSFTPProgram(t *testing.T) {
	fixture := guestCommandFixture(t, "valid")
	fixture.session.SFTPProgram = filepath.Join(fixture.session.RunDir, "missing-sftp")
	err := CleanupGuestJobTree(context.Background(), fixture.session, cleanupTicketForFixture(fixture))
	var probeErr *ProbeError
	if !errors.As(err, &probeErr) || probeErr.Code != "GUEST_JOB_TREE_CLEANUP_INVALID" {
		t.Fatalf("cleanup error=%v", err)
	}
}

func cleanupTicketForFixture(fixture guestCommandTestFixture) job.DispatchTicket {
	return job.DispatchTicket{
		RunID: fixture.request.RunID, JobID: fixture.request.JobID, RequestID: fixture.request.RequestID,
		Nonce: fixture.request.Nonce, SpecDigest: fixture.request.SpecDigest,
	}
}

func TestCleanupGuestJobTreeResponseMustMatchTicket(t *testing.T) {
	fixture := guestCommandFixture(t, "valid")
	ticket := cleanupTicketForFixture(fixture)
	badResult := guestprotocol.CleanupResult{
		Version: guestprotocol.Version, RunID: ticket.RunID, JobID: ticket.JobID, RequestID: ticket.RequestID,
		Nonce: strings.Repeat("e", 64), SpecDigest: ticket.SpecDigest,
		RunRoot: fixture.session.Deployment.RemoteDirectory, JobTreeAbsent: true,
	}
	response, err := guestprotocol.EncodeCleanupResult(badResult)
	if err != nil {
		t.Fatal(err)
	}
	sshProgram := filepath.Join(fixture.session.RunDir, "cleanup-ssh-mismatch-shim")
	sftpProgram := filepath.Join(fixture.session.RunDir, "cleanup-sftp-mismatch-shim")
	sshShim := "#!/bin/sh\ncat >/dev/null\nprintf '%s' " + shellSingleQuote(string(response)) + "\n"
	sftpShim := "#!/bin/sh\ncat >/dev/null\n"
	if err := os.WriteFile(sshProgram, []byte(sshShim), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sftpProgram, []byte(sftpShim), 0o700); err != nil {
		t.Fatal(err)
	}
	fixture.session.SSHProgram = sshProgram
	fixture.session.SFTPProgram = sftpProgram
	err = CleanupGuestJobTree(context.Background(), fixture.session, ticket)
	var probeErr *ProbeError
	if !errors.As(err, &probeErr) || probeErr.Code != "GUEST_JOB_TREE_CLEANUP_FAILED" {
		t.Fatalf("mismatched cleanup result error=%v", err)
	}
}
