package guestprobe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeployGuestRunnerUsesPinnedSFTPAndNonceHandshake(t *testing.T) {
	request := newProbeFixture(t, "")
	binaryPath := filepath.Join(request.RunDir, "guest runner binary")
	binary := fixtureARM64MachO()
	if err := os.WriteFile(binaryPath, binary, 0o755); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(binary)
	sftpPath := filepath.Join(filepath.Dir(request.RunDir), "sftp-test-shim")
	sftpScript := "#!/bin/sh\nset -eu\nprintf '%s\\0' \"$@\" > \"$PWD/runner-sftp-args\"\ncat > \"$PWD/runner-sftp-batch\"\nprintf 'SFTP completed\\n'\n"
	if err := os.WriteFile(sftpPath, []byte(sftpScript), 0o700); err != nil {
		t.Fatal(err)
	}
	sshScript := "#!/bin/sh\nset -eu\nprintf '%s\\0' \"$@\" >> \"$PWD/runner-ssh-args\"\nlast=''\nfor arg do last=$arg; done\nprintf '%s\\n' \"$last\" >> \"$PWD/runner-ssh-commands\"\ncase \"$last\" in\n  *'/usr/bin/codesign --force --sign - --timestamp=none '*) exit 0 ;;\n  *' --handshake '*) nonce=${last##*--handshake }; printf '{\"protocol_version\":1,\"nonce\":\"%s\"}\\n' \"$nonce\" ;;\n  *) exit 79 ;;\nesac\n"
	if err := os.WriteFile(request.SSHProgram, []byte(sshScript), 0o700); err != nil {
		t.Fatal(err)
	}
	deployment, err := DeployGuestRunner(context.Background(), RunnerDeploymentRequest{
		SSHProgram: request.SSHProgram, SFTPProgram: sftpPath, Port: request.Port,
		Credentials: request.Credentials, RunDir: request.RunDir,
		RunnerBinaryPath: binaryPath, RunnerSHA256: hex.EncodeToString(digest[:]), Timeout: request.Timeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	if deployment.ProtocolVersion != 1 || len(deployment.Nonce) != 64 || !strings.HasPrefix(deployment.RemoteDirectory, guestRunnerRemotePrefix) ||
		strings.HasPrefix(deployment.RemoteDirectory, "/private/tmp/") || deployment.RemoteRunnerPath != deployment.RemoteDirectory+"/macemu-guest-runner" {
		t.Fatalf("deployment=%+v", deployment)
	}
	if deployment.RunnerSHA256 != hex.EncodeToString(digest[:]) || deployment.IdentityFileSHA256 == "" || deployment.KnownHostsSHA256 == "" {
		t.Fatalf("deployment hashes=%+v", deployment)
	}
	batchBytes, err := os.ReadFile(filepath.Join(request.RunDir, "runner-sftp-batch"))
	if err != nil {
		t.Fatal(err)
	}
	batch := string(batchBytes)
	for _, required := range []string{
		"mkdir \"" + deployment.RemoteDirectory + "\"",
		"chmod 700 \"" + deployment.RemoteDirectory + "\"",
		"chmod 700 \"" + deployment.RemoteRunnerPath + "\"",
	} {
		if !strings.Contains(batch, required) {
			t.Errorf("SFTP batch lacks %q: %s", required, batch)
		}
	}
	putFields := strings.Fields(strings.Split(batch, "\n")[2])
	if len(putFields) != 3 || !strings.HasPrefix(strings.Trim(putFields[1], "\""), filepath.Join(request.RunDir, ".macemu-runner-upload-")) || putFields[2] != "\""+deployment.RemoteRunnerPath+"\"" {
		t.Fatalf("SFTP put line does not use the private staged binary: %q", strings.Split(batch, "\n")[2])
	}
	staged := strings.Trim(putFields[1], "\"")
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatalf("private staged runner was not removed: %s err=%v", staged, err)
	}
	sftpArgs := readNULTerminatedArgs(t, filepath.Join(request.RunDir, "runner-sftp-args"))
	sftpFlags := strings.Join(sftpArgs, "\n")
	for _, required := range []string{"StrictHostKeyChecking=yes", "IdentityAgent=none", "IdentityFile=none", "-b\n-", "-P\n10022", "macemu@127.0.0.1"} {
		if !strings.Contains(sftpFlags, required) {
			t.Errorf("SFTP flags lack %q: %q", required, sftpArgs)
		}
	}
	sshArgs := readNULTerminatedArgs(t, filepath.Join(request.RunDir, "runner-ssh-args"))
	sshFlags := strings.Join(sshArgs, "\n")
	for _, required := range []string{"StrictHostKeyChecking=yes", "HostKeyAlias=" + request.Credentials.HostKeyAlias, "-i\n" + request.Credentials.IdentityFile, "-p\n10022", "exec " + deployment.RemoteRunnerPath + " --handshake " + deployment.Nonce} {
		if !strings.Contains(sshFlags, required) {
			t.Errorf("SSH handshake lacks %q: %q", required, sshArgs)
		}
	}
	sshCommands, err := os.ReadFile(filepath.Join(request.RunDir, "runner-ssh-commands"))
	if err != nil {
		t.Fatal(err)
	}
	commands := strings.Split(strings.TrimSpace(string(sshCommands)), "\n")
	if len(commands) != 2 || commands[0] != "/usr/bin/codesign --force --sign - --timestamp=none "+deployment.RemoteRunnerPath+" && /usr/bin/codesign --verify --strict "+deployment.RemoteRunnerPath ||
		commands[1] != "exec "+deployment.RemoteRunnerPath+" --handshake "+deployment.Nonce {
		t.Fatalf("runner signing and handshake command order=%q", commands)
	}
}

func TestSFTPQuoteEscapesPathsAndRejectsControlCharacters(t *testing.T) {
	quoted, err := sftpQuote(`/private/run/guest "runner"`)
	if err != nil || quoted != `"/private/run/guest \"runner\""` {
		t.Fatalf("sftpQuote=%q err=%v", quoted, err)
	}
	if _, err := sftpQuote("/private/run/guest\nrunner"); err == nil {
		t.Fatal("sftpQuote accepted a newline")
	}
}

func TestDeployGuestRunnerRejectsBadBinaryAndHandshake(t *testing.T) {
	t.Run("digest mismatch before transfer", func(t *testing.T) {
		request := newProbeFixture(t, "")
		sftpPath := writeSFTPShim(t, request, "exit 0\n")
		binaryPath, _ := runnerBinaryFixture(t, request.RunDir)
		deployment, err := DeployGuestRunner(context.Background(), RunnerDeploymentRequest{
			SSHProgram: request.SSHProgram, SFTPProgram: sftpPath, Port: request.Port,
			Credentials: request.Credentials, RunDir: request.RunDir,
			RunnerBinaryPath: binaryPath, RunnerSHA256: strings.Repeat("0", 64), Timeout: request.Timeout,
		})
		if err == nil || !strings.Contains(err.Error(), "GUEST_RUNNER_BINARY_INVALID") {
			t.Fatalf("DeployGuestRunner(%+v,%v), want binary validation failure", deployment, err)
		}
		if _, err := os.Stat(filepath.Join(request.RunDir, "runner-sftp-batch")); !os.IsNotExist(err) {
			t.Fatalf("SFTP ran before digest validation: %v", err)
		}
	})
	t.Run("wrong handshake nonce", func(t *testing.T) {
		request := newProbeFixture(t, "")
		binaryPath, digest := runnerBinaryFixture(t, request.RunDir)
		sftpPath := writeSFTPShim(t, request, ":\n")
		sshScript := "#!/bin/sh\nlast=''\nfor arg do last=$arg; done\ncase \"$last\" in *'/usr/bin/codesign --force --sign - --timestamp=none '*) exit 0 ;; esac\nprintf '{\"protocol_version\":1,\"nonce\":\"" + strings.Repeat("0", 64) + "\"}\\n'\n"
		if err := os.WriteFile(request.SSHProgram, []byte(sshScript), 0o700); err != nil {
			t.Fatal(err)
		}
		deployment, err := DeployGuestRunner(context.Background(), RunnerDeploymentRequest{
			SSHProgram: request.SSHProgram, SFTPProgram: sftpPath, Port: request.Port,
			Credentials: request.Credentials, RunDir: request.RunDir,
			RunnerBinaryPath: binaryPath, RunnerSHA256: digest, Timeout: request.Timeout,
		})
		if err == nil || !strings.Contains(err.Error(), "GUEST_RUNNER_PROTOCOL_MISMATCH") {
			t.Fatalf("DeployGuestRunner(%+v,%v), want protocol mismatch", deployment, err)
		}
		batch, readErr := os.ReadFile(filepath.Join(request.RunDir, "runner-sftp-batch"))
		if readErr != nil || !strings.Contains(string(batch), "rmdir") {
			t.Fatalf("failed handshake did not attempt remote cleanup: batch=%q err=%v", batch, readErr)
		}
	})
	t.Run("wrong architecture", func(t *testing.T) {
		request := newProbeFixture(t, "")
		binaryPath, _ := runnerBinaryFixture(t, request.RunDir)
		binary := fixtureARM64MachO()
		binary[4] = 0x07
		if err := os.WriteFile(binaryPath, binary, 0o755); err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(binary)
		sftpPath := writeSFTPShim(t, request, ":\n")
		deployment, err := DeployGuestRunner(context.Background(), RunnerDeploymentRequest{
			SSHProgram: request.SSHProgram, SFTPProgram: sftpPath, Port: request.Port,
			Credentials: request.Credentials, RunDir: request.RunDir,
			RunnerBinaryPath: binaryPath, RunnerSHA256: hex.EncodeToString(hash[:]), Timeout: request.Timeout,
		})
		if err == nil || !strings.Contains(err.Error(), "GUEST_RUNNER_BINARY_INVALID") {
			t.Fatalf("DeployGuestRunner(%+v,%v), want architecture failure", deployment, err)
		}
	})
}

func TestDeployGuestRunnerClassifiesSFTPFailureAndTimeout(t *testing.T) {
	for _, test := range []struct {
		name, body, want string
		deadline         bool
	}{
		{name: "host key rejected", body: "printf '%s\\n' 'Host key verification failed' >&2\nexit 1\n", want: "SSH_HOST_KEY_REJECTED"},
		{name: "bounded timeout", body: "while :; do :; done\n", want: "GUEST_RUNNER_DEPLOY_TIMEOUT", deadline: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := newProbeFixture(t, "")
			sftpPath := writeSFTPShim(t, request, test.body)
			binaryPath, digest := runnerBinaryFixture(t, request.RunDir)
			timeout := request.Timeout
			if test.deadline {
				timeout = 30 * time.Millisecond
			}
			deployment, err := DeployGuestRunner(context.Background(), RunnerDeploymentRequest{
				SSHProgram: request.SSHProgram, SFTPProgram: sftpPath, Port: request.Port,
				Credentials: request.Credentials, RunDir: request.RunDir,
				RunnerBinaryPath: binaryPath, RunnerSHA256: digest, Timeout: timeout,
			})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("DeployGuestRunner(%+v,%v), want %s", deployment, err, test.want)
			}
		})
	}
}

func TestClassifyRunnerDeploymentFailureDistinguishesGuestPaths(t *testing.T) {
	for _, test := range []struct {
		name, phase, message, want string
	}{
		{name: "missing sftp parent", phase: "SFTP", message: "remote mkdir: No such file or directory", want: "GUEST_RUNNER_REMOTE_DIRECTORY_UNAVAILABLE"},
		{name: "unwritable sftp parent", phase: "SFTP", message: "Couldn't create directory: Permission denied", want: "GUEST_RUNNER_REMOTE_DIRECTORY_UNAVAILABLE"},
		{name: "ssh authentication", phase: "SFTP", message: "Permission denied (publickey)", want: "SSH_AUTHENTICATION_FAILED"},
		{name: "missing remote executable", phase: "SSH", message: "exec: No such file or directory", want: "GUEST_RUNNER_REMOTE_EXECUTABLE_UNAVAILABLE"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := classifyRunnerDeploymentFailure(context.Background(), context.Background(), test.phase, errors.New(test.message))
			if got == nil || got.Code != test.want {
				t.Fatalf("deployment failure=%v, want code %s", got, test.want)
			}
		})
	}
}

func TestClassifyGuestRunnerSigningFailure(t *testing.T) {
	for _, test := range []struct {
		name, message, want string
	}{
		{name: "codesign unavailable", message: "guest runner ad hoc signing command failed: exit status 127: /usr/bin/codesign: command not found", want: "GUEST_RUNNER_SIGNING_UNAVAILABLE"},
		{name: "signing rejected", message: "guest runner ad hoc signing command failed: exit status 1: code object is not signed at all", want: "GUEST_RUNNER_SIGNING_FAILED"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := classifyGuestRunnerSigningFailure(context.Background(), context.Background(), errors.New(test.message))
			if got == nil || got.Code != test.want {
				t.Fatalf("signing failure=%v, want code %s", got, test.want)
			}
		})
	}
}

func runnerBinaryFixture(t *testing.T, runDir string) (string, string) {
	t.Helper()
	binary := fixtureARM64MachO()
	hash := sha256.Sum256(binary)
	path := filepath.Join(runDir, "guest-runner-fixture")
	if err := os.WriteFile(path, binary, 0o755); err != nil {
		t.Fatal(err)
	}
	return path, hex.EncodeToString(hash[:])
}

func writeSFTPShim(t *testing.T, request Request, scriptBody string) string {
	t.Helper()
	path := filepath.Join(filepath.Dir(request.RunDir), "sftp-test-shim")
	script := "#!/bin/sh\nset -eu\nprintf '%s\\0' \"$@\" > \"$PWD/runner-sftp-args\"\ncat > \"$PWD/runner-sftp-batch\"\n" + scriptBody
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func readNULTerminatedArgs(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	trimmed := strings.TrimSuffix(string(data), "\x00")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\x00")
}
