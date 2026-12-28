package guestprobe

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProbeRequiresAuthenticatedGuestIdentityAndFileIO(t *testing.T) {
	request := newProbeFixture(t, "printf '%s\\n' '14.6.1' '23G93' 'arm64' '{ sec = 123, usec = 0 }'\n")
	got, err := Probe(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Authenticated || got.Host != "127.0.0.1" || got.Port != request.Port || !got.FileIOVerified {
		t.Fatalf("observation=%+v", got)
	}
	if got.GuestOSVersion != "14.6.1" || got.GuestOSBuild != "23G93" || got.GuestArchitecture != "arm64" || got.BootIdentity == "" {
		t.Fatalf("guest identity=%+v", got)
	}
	if len(got.IdentityFileSHA256) != 64 || len(got.KnownHostsSHA256) != 64 {
		t.Fatalf("credential evidence=%+v", got)
	}
}

func TestCommandArgsPinSSHIdentityAndDisableAmbientAuthentication(t *testing.T) {
	request := newProbeFixture(t, "exit 0\n")
	args := commandArgs(request, "0123456789abcdef0123456789abcdef")
	joined := strings.Join(args, "\n")
	for _, required := range []string{
		"/dev/null", "BatchMode=yes", "IdentitiesOnly=yes", "IdentityAgent=none", "IdentityFile=none",
		"PasswordAuthentication=no", "KbdInteractiveAuthentication=no", "PreferredAuthentications=publickey",
		"ForwardAgent=no", "ClearAllForwardings=yes", "StrictHostKeyChecking=yes", "HostKeyAlias=" + request.Credentials.HostKeyAlias, "-T",
		"GlobalKnownHostsFile=/dev/null", "UserKnownHostsFile=" + request.Credentials.KnownHostsFile,
		"ServerAliveInterval=15", "ServerAliveCountMax=4",
		"-i", request.Credentials.IdentityFile, "-p", "10022", "macemu@127.0.0.1",
	} {
		if !strings.Contains(joined, required) {
			t.Errorf("SSH args do not include %q: %q", required, args)
		}
	}
	script := args[len(args)-1]
	for _, required := range []string{"sw_vers -productVersion", "sw_vers -buildVersion", "uname -m", "sysctl -n kern.boottime", "$HOME/.macemu-os-ready-0123456789abcdef"} {
		if !strings.Contains(script, required) {
			t.Errorf("fixed remote probe script is missing %q: %q", required, script)
		}
	}
	if strings.Contains(script, "/private/tmp") {
		t.Fatalf("remote probe depends on /private/tmp, which is absent during early guest boot: %q", script)
	}
	if !strings.Contains(script, "[ \"$readback\" = '0123456789abcdef0123456789abcdef' ]") ||
		!strings.Contains(script, "trap '/bin/rm -f \"$probe_path\"' 0") {
		t.Fatalf("remote file round-trip is not verified and cleaned up: %q", script)
	}
}

func TestProbeClassifiesGuestAndSSHFailures(t *testing.T) {
	cases := []struct {
		name     string
		script   string
		wantCode string
		mutate   func(*Request)
	}{
		{
			name: "host key rejected", script: "printf '%s\\n' 'Host key verification failed' >&2\nexit 255\n",
			wantCode: "SSH_HOST_KEY_REJECTED",
		},
		{
			name: "authentication rejected", script: "printf '%s\\n' 'Permission denied (publickey).' >&2\nexit 255\n",
			wantCode: "SSH_AUTHENTICATION_FAILED",
		},
		{
			name: "forward unavailable", script: "printf '%s\\n' 'connect to host 127.0.0.1 port 10022: Connection refused' >&2\nexit 255\n",
			wantCode: "SSH_UNAVAILABLE",
		},
		{
			name: "wrong guest build", script: "printf '%s\\n' '14.6.1' '23G94' 'arm64' 'boot-1'\n",
			wantCode: "GUEST_IDENTITY_MISMATCH",
		},
		{
			name: "malformed response", script: "printf '%s\\n' '14.6.1' '23G93' 'arm64'\n",
			wantCode: "OS_PROBE_FAILED",
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request := newProbeFixture(t, test.script)
			if test.mutate != nil {
				test.mutate(&request)
			}
			_, err := Probe(context.Background(), request)
			var probeErr *ProbeError
			if !errors.As(err, &probeErr) || probeErr.Code != test.wantCode {
				t.Fatalf("Probe error=%v, want code %s", err, test.wantCode)
			}
		})
	}
}

func TestProbeHonorsDeadlineAndRejectsInsecureKeyFiles(t *testing.T) {
	t.Run("deadline", func(t *testing.T) {
		request := newProbeFixture(t, "sleep 5\n")
		request.Timeout = 25 * time.Millisecond
		_, err := Probe(context.Background(), request)
		var probeErr *ProbeError
		if !errors.As(err, &probeErr) || probeErr.Code != "OS_READY_TIMEOUT" {
			t.Fatalf("Probe error=%v, want OS_READY_TIMEOUT", err)
		}
	})
	t.Run("group readable identity", func(t *testing.T) {
		request := newProbeFixture(t, "exit 0\n")
		if err := os.Chmod(request.Credentials.IdentityFile, 0o640); err != nil {
			t.Fatal(err)
		}
		_, err := Probe(context.Background(), request)
		var probeErr *ProbeError
		if !errors.As(err, &probeErr) || probeErr.Code != "SSH_CREDENTIAL_UNAVAILABLE" {
			t.Fatalf("Probe error=%v, want SSH_CREDENTIAL_UNAVAILABLE", err)
		}
	})
	t.Run("identity symlink", func(t *testing.T) {
		request := newProbeFixture(t, "exit 0\n")
		link := filepath.Join(t.TempDir(), "id_ed25519")
		if err := os.Symlink(request.Credentials.IdentityFile, link); err != nil {
			t.Fatal(err)
		}
		request.Credentials.IdentityFile = link
		_, err := Probe(context.Background(), request)
		var probeErr *ProbeError
		if !errors.As(err, &probeErr) || probeErr.Code != "SSH_CREDENTIAL_UNAVAILABLE" {
			t.Fatalf("Probe error=%v, want SSH_CREDENTIAL_UNAVAILABLE", err)
		}
	})
}

func TestProbeRejectsUnsafeRequestValues(t *testing.T) {
	cases := []struct {
		name   string
		want   string
		mutate func(*Request)
	}{
		{name: "unsafe username", mutate: func(r *Request) { r.Credentials.Username = "user;id" }},
		{name: "non-loopback port", mutate: func(r *Request) { r.Port = 22 }},
		{name: "wrong architecture", mutate: func(r *Request) { r.ExpectedArchitecture = "x86_64" }},
		{name: "relative identity", want: "SSH_CREDENTIAL_UNAVAILABLE", mutate: func(r *Request) { r.Credentials.IdentityFile = "id_ed25519" }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request := newProbeFixture(t, "exit 0\n")
			test.mutate(&request)
			_, err := Probe(context.Background(), request)
			var probeErr *ProbeError
			want := test.want
			if want == "" {
				want = "SSH_PROBE_INVALID"
			}
			if !errors.As(err, &probeErr) || probeErr.Code != want {
				t.Fatalf("Probe error=%v, want %s", err, want)
			}
		})
	}
}

func TestValidateInputsRejectsEmptyAndInsecureSSHFiles(t *testing.T) {
	request := newProbeFixture(t, "exit 0\n")
	if err := ValidateInputs(request.SSHProgram, request.Credentials); err != nil {
		t.Fatalf("valid inputs rejected: %v", err)
	}
	if err := os.WriteFile(request.Credentials.KnownHostsFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateInputs(request.SSHProgram, request.Credentials); err == nil {
		t.Fatal("empty pinned host-key file was accepted")
	}
}

func newProbeFixture(t *testing.T, scriptBody string) Request {
	t.Helper()
	root := t.TempDir()
	runDir := filepath.Join(root, "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(root, "id_ed25519")
	if err := os.WriteFile(identity, []byte("synthetic private key material"), 0o600); err != nil {
		t.Fatal(err)
	}
	knownHosts := filepath.Join(root, "known_hosts")
	knownHostEntry := HostKeyAlias("hostkey://macemu/baseline") + " ssh-ed25519 c3ludGhldGlj\n"
	if err := os.WriteFile(knownHosts, []byte(knownHostEntry), 0o600); err != nil {
		t.Fatal(err)
	}
	ssh := filepath.Join(root, "ssh-test-shim")
	content := "#!/bin/sh\nset -eu\n" + scriptBody
	if err := os.WriteFile(ssh, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
	return Request{
		SSHProgram: ssh, Port: 10022,
		Credentials: Credentials{Username: "macemu", IdentityFile: identity, KnownHostsFile: knownHosts, HostKeyAlias: HostKeyAlias("hostkey://macemu/baseline")},
		RunDir:      runDir, ExpectedOSVersion: "14.6.1", ExpectedOSBuild: "23G93", ExpectedArchitecture: "arm64",
		Timeout: 2 * time.Second,
	}
}
