package guestprobe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

func TestTransferAndExtractGuestSourceOverStrictSFTP(t *testing.T) {
	request := guestSourceFixture(t, "ok")
	result, err := TransferAndExtractGuestSource(context.Background(), request)
	if err != nil {
		t.Fatalf("TransferAndExtractGuestSource: %v", err)
	}
	if result.JobRoot != request.Deployment.RemoteDirectory+"/"+guestprotocol.GuestJobRootName ||
		result.Archive.SHA256 != request.Spec.Source.SHA256 || result.Archive.ArchiveBytes != int64(len(guestSourceTestBytes)) {
		t.Fatalf("source transfer result=%+v", result)
	}
	uploadBatch, err := os.ReadFile(filepath.Join(request.RunDir, "source-sftp-batch-1"))
	if err != nil {
		t.Fatal(err)
	}
	upload := string(uploadBatch)
	remoteArchive := request.Deployment.RemoteDirectory + "/" + request.Spec.Source.Archive
	for _, required := range []string{
		"mkdir \"" + request.Deployment.RemoteDirectory + "/source input\"",
		"chmod 700 \"" + request.Deployment.RemoteDirectory + "/source input\"",
		"put \"" + filepath.Join(request.RunDir, ".macemu-source-upload-"),
		"\"" + remoteArchive + "\"",
		"chmod 600 \"" + remoteArchive + "\"",
	} {
		if !strings.Contains(upload, required) {
			t.Errorf("SFTP upload batch lacks %q: %s", required, upload)
		}
	}
	cleanupBytes, err := os.ReadFile(filepath.Join(request.RunDir, "source-sftp-batch-2"))
	if err != nil {
		t.Fatal(err)
	}
	cleanup := string(cleanupBytes)
	if !strings.Contains(cleanup, "rm \""+remoteArchive+"\"") || !strings.Contains(cleanup, "rmdir \""+request.Deployment.RemoteDirectory+"/source input\"") {
		t.Fatalf("guest archive cleanup batch=%q", cleanup)
	}
	args := readJSONArgs(t, filepath.Join(request.RunDir, "source-ssh-args.json"))
	for _, required := range []string{"StrictHostKeyChecking=yes", "IdentityAgent=none", "IdentityFile=none", request.Credentials.IdentityFile} {
		if !containsString(args, required) {
			t.Errorf("SSH extraction args omit %q: %q", required, args)
		}
	}
	wantRemote := "exec " + request.Deployment.RemoteRunnerPath + " --extract " + request.Deployment.RemoteDirectory
	if args[len(args)-1] != wantRemote || strings.Contains(args[len(args)-1], request.Spec.Source.Archive) {
		t.Fatalf("SSH extraction remote command contains an unexpected value: %q", args[len(args)-1])
	}
	if matches, _ := filepath.Glob(filepath.Join(request.RunDir, ".macemu-source-upload-*.tmp")); len(matches) != 0 {
		t.Fatalf("private source staging files remain: %v", matches)
	}
}

func TestTransferAndExtractGuestSourceAllowsOneHourJobBudget(t *testing.T) {
	request := guestSourceFixture(t, "ok")
	request.Timeout = 60*time.Minute + 5*time.Second
	if _, err := TransferAndExtractGuestSource(context.Background(), request); err != nil {
		t.Fatalf("one-hour source transfer timeout rejected: %v", err)
	}
}

func TestClassifyGuestSourceFailureKeepsTransportDetailPrivate(t *testing.T) {
	stderr := "sftp: remote path rejected by server"
	err := classifyGuestSourceFailure(context.Background(), context.Background(), "SFTP", stderr, errors.New("exit status 1"))
	var probeErr *ProbeError
	if !errors.As(err, &probeErr) || probeErr.Code != "GUEST_SOURCE_TRANSFER_FAILED" {
		t.Fatalf("classified error=%v, want source transfer failure", err)
	}
	if strings.Contains(probeErr.Error(), stderr) {
		t.Fatalf("public error leaked transport stderr: %q", probeErr.Error())
	}
	if detail := probeErr.PrivateDiagnostic(); !strings.Contains(detail, "SFTP phase failed") || !strings.Contains(detail, stderr) {
		t.Fatalf("private diagnostic=%q, want bounded SFTP phase detail", detail)
	}
}

func TestTransferAndExtractGuestSourceAllowsSlowCleanup(t *testing.T) {
	request := guestSourceFixture(t, "slow-cleanup")
	result, err := TransferAndExtractGuestSource(context.Background(), request)
	if err != nil {
		t.Fatalf("TransferAndExtractGuestSource with delayed guest cleanup: %v", err)
	}
	if result.JobRoot != request.Deployment.RemoteDirectory+"/"+guestprotocol.GuestJobRootName {
		t.Fatalf("source transfer result=%+v", result)
	}
}

func TestTransferAndExtractGuestSourceRejectsLocalDigestMismatchBeforeSFTP(t *testing.T) {
	request := guestSourceFixture(t, "ok")
	if err := os.WriteFile(request.SourceArchivePath, []byte("tampered local source"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := TransferAndExtractGuestSource(context.Background(), request)
	var probeErr *ProbeError
	if err == nil || result.JobRoot != "" || !errors.As(err, &probeErr) || probeErr.Code != "GUEST_SOURCE_ARCHIVE_INVALID" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if _, statErr := os.Stat(filepath.Join(request.RunDir, "source-sftp-batch-1")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("digest mismatch reached SFTP: %v", statErr)
	}
}

func TestTransferAndExtractGuestSourceCleansPartialSFTPUpload(t *testing.T) {
	request := guestSourceFixture(t, "upload-fail")
	result, err := TransferAndExtractGuestSource(context.Background(), request)
	var probeErr *ProbeError
	if err == nil || result.JobRoot != "" || !errors.As(err, &probeErr) || probeErr.Code != "GUEST_SOURCE_TRANSFER_FAILED" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	cleanupBytes, err := os.ReadFile(filepath.Join(request.RunDir, "source-sftp-batch-2"))
	if err != nil {
		t.Fatalf("partial upload cleanup batch missing: %v", err)
	}
	cleanup := string(cleanupBytes)
	remoteArchive := request.Deployment.RemoteDirectory + "/" + request.Spec.Source.Archive
	if !strings.Contains(cleanup, "-rm \""+remoteArchive+"\"") || !strings.Contains(cleanup, "-rmdir \""+request.Deployment.RemoteDirectory+"/source input\"") {
		t.Fatalf("partial upload cleanup batch=%q", cleanup)
	}
	if _, err := os.Stat(filepath.Join(request.RunDir, "source-ssh-args.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial upload failure started guest extraction: %v", err)
	}
}

func TestTransferAndExtractGuestSourceCleansArchiveAfterGuestFailure(t *testing.T) {
	for _, mode := range []string{"fail", "mismatch"} {
		t.Run(mode, func(t *testing.T) {
			request := guestSourceFixture(t, mode)
			result, err := TransferAndExtractGuestSource(context.Background(), request)
			if err == nil || result.JobRoot != "" {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			cleanupBytes, err := os.ReadFile(filepath.Join(request.RunDir, "source-sftp-batch-2"))
			if err != nil {
				t.Fatalf("guest archive cleanup batch missing: %v", err)
			}
			cleanup := string(cleanupBytes)
			remoteArchive := request.Deployment.RemoteDirectory + "/" + request.Spec.Source.Archive
			if !strings.Contains(cleanup, "-rm \""+remoteArchive+"\"") || !strings.Contains(cleanup, "-rmdir \""+request.Deployment.RemoteDirectory+"/source input\"") {
				t.Fatalf("guest archive cleanup batch=%q", cleanup)
			}
		})
	}
}

func TestGuestSourceSSHShimProcess(t *testing.T) {
	if os.Getenv("MACEMU_GUEST_SOURCE_SSH_SHIM") == "" {
		return
	}
	if err := serveGuestSourceSSHShim(os.Getenv("MACEMU_GUEST_SOURCE_SSH_SHIM")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(17)
	}
	os.Exit(0)
}

var guestSourceTestBytes = []byte("spec-bound source archive bytes")

func guestSourceFixture(t *testing.T, mode string) GuestSourceTransferRequest {
	t.Helper()
	probe := newProbeFixture(t, "exit 1")
	testBinary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	sshShim := "#!/bin/sh\nMACEMU_GUEST_SOURCE_SSH_SHIM=" + mode + " exec " + shellSingleQuote(testBinary) + " -test.run='^TestGuestSourceSSHShimProcess$' -- \"$@\"\n"
	if err := os.WriteFile(probe.SSHProgram, []byte(sshShim), 0o700); err != nil {
		t.Fatal(err)
	}
	sftpPath := filepath.Join(filepath.Dir(probe.RunDir), "source-sftp-shim")
	failFirstBatch := ""
	if mode == "upload-fail" {
		failFirstBatch = "if [ \"$n\" -eq 1 ]; then printf 'simulated partial upload\\n' >&2; exit 1; fi\n"
	}
	cleanupDelay := ""
	if mode == "slow-cleanup" {
		cleanupDelay = "if [ \"$n\" -eq 2 ]; then sleep 6; fi\n"
	}
	sftpShim := "#!/bin/sh\nset -eu\nprintf '%s\\0' \"$@\" > \"$PWD/source-sftp-args\"\nn=1\nwhile [ -e \"$PWD/source-sftp-batch-$n\" ]; do n=$((n+1)); done\ncat > \"$PWD/source-sftp-batch-$n\"\n" + failFirstBatch + cleanupDelay + "printf 'SFTP completed\\n'\n"
	if err := os.WriteFile(sftpPath, []byte(sftpShim), 0o700); err != nil {
		t.Fatal(err)
	}
	inputDir := filepath.Join(probe.RunDir, "input dir")
	if err := os.Mkdir(inputDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sourcePath := filepath.Join(inputDir, "source archive.tar")
	if err := os.WriteFile(sourcePath, guestSourceTestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(guestSourceTestBytes)
	spec := job.Spec{
		SchemaVersion: job.SchemaVersion, RequestID: "request-source-transfer",
		Profile:          job.Profile{Name: "native-cli", Version: 1},
		Source:           job.Source{Archive: "source input/source archive.tar", SHA256: hex.EncodeToString(digest[:])},
		WorkingDirectory: "project", Commands: []job.Command{{Argv: []string{"./tool"}, TimeoutSeconds: 30}},
		Environment: map[string]string{}, SecretRefs: []string{}, Artifacts: []job.Artifact{},
		ArtifactLimitMiB: 1, TimeoutSeconds: 60,
	}
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ticket := job.DispatchTicket{
		RunID: "run-source-transfer", JobID: "job-0123456789abcdef0123456789abcdef",
		RequestID: spec.RequestID, SpecDigest: identity.Digest,
		Nonce: strings.Repeat("c", 64), SpecJSON: identity.JSON,
	}
	identitySHA, err := secureFileSHA256(probe.Credentials.IdentityFile)
	if err != nil {
		t.Fatal(err)
	}
	knownHostsSHA, err := secureFileSHA256(probe.Credentials.KnownHostsFile)
	if err != nil {
		t.Fatal(err)
	}
	deploymentNonce := strings.Repeat("b", 64)
	directory := guestRunnerRemotePrefix + deploymentNonce
	deployment := RunnerDeployment{
		ProtocolVersion: guestprotocol.Version, Nonce: deploymentNonce,
		RemoteDirectory: directory, RemoteRunnerPath: directory + "/macemu-guest-runner",
		RunnerSHA256: strings.Repeat("a", 64), IdentityFileSHA256: identitySHA, KnownHostsSHA256: knownHostsSHA,
	}
	return GuestSourceTransferRequest{
		SSHProgram: probe.SSHProgram, SFTPProgram: sftpPath, Port: probe.Port,
		Credentials: probe.Credentials, RunDir: probe.RunDir, Deployment: deployment,
		Ticket: ticket, Spec: spec, SourceArchivePath: sourcePath, Timeout: 90 * time.Second,
	}
}

func serveGuestSourceSSHShim(mode string) error {
	args := sourceArgsAfterDoubleDash(os.Args)
	if len(args) == 0 {
		return errors.New("SSH source shim got no command arguments")
	}
	if err := jsonWrite(filepath.Join(sourceMustGetwd(), "source-ssh-args.json"), args); err != nil {
		return err
	}
	remoteCommand := args[len(args)-1]
	if !strings.Contains(remoteCommand, " --extract ") {
		return fmt.Errorf("unexpected source extraction command %q", remoteCommand)
	}
	if mode == "fail" {
		_, _ = io.WriteString(os.Stderr, "guest runner source extraction failed\n")
		os.Exit(4)
	}
	data, err := io.ReadAll(io.LimitReader(os.Stdin, guestprotocol.MaxExtractRequestBytes+1))
	if err != nil {
		return err
	}
	request, spec, err := guestprotocol.DecodeSourceExtractRequest(data)
	if err != nil {
		return err
	}
	_, remoteRoot, found := strings.Cut(remoteCommand, " --extract ")
	if !found {
		return errors.New("source runner command has no root")
	}
	result := guestprotocol.SourceExtractResult{
		Version: guestprotocol.Version, RunID: request.RunID, JobID: request.JobID,
		RequestID: request.RequestID, Nonce: request.Nonce, SpecDigest: request.SpecDigest,
		JobRoot: remoteRoot + "/" + guestprotocol.GuestJobRootName,
		Archive: job.ArchiveResult{
			SHA256: spec.Source.SHA256, ArchiveBytes: int64(len(guestSourceTestBytes)),
			ExpandedBytes: 40, FileBytes: 32, Files: 1, Directories: 1,
		},
	}
	if mode == "mismatch" {
		result.Nonce = strings.Repeat("e", 64)
	}
	encoded, err := guestprotocol.EncodeSourceExtractResult(result)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(encoded)
	return err
}

func sourceArgsAfterDoubleDash(args []string) []string {
	for index, arg := range args {
		if arg == "--" {
			return args[index+1:]
		}
	}
	return nil
}

func sourceMustGetwd() string {
	path, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	return path
}
