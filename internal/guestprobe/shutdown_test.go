package guestprobe

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRequestShutdownUsesPinnedSSHAndRequestsGuestHalt(t *testing.T) {
	fixture := newProbeFixture(t, "")
	argumentsPath := filepath.Join(fixture.RunDir, "shutdown-arguments")
	if err := os.WriteFile(fixture.SSHProgram, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > '"+argumentsPath+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	fixture.Timeout = 2 * time.Second
	if err := RequestShutdown(context.Background(), fixture); err != nil {
		t.Fatalf("RequestShutdown: %v", err)
	}
	data, err := os.ReadFile(argumentsPath)
	if err != nil {
		t.Fatal(err)
	}
	arguments := string(data)
	for _, want := range []string{
		"StrictHostKeyChecking=yes", "HostKeyAlias=" + fixture.Credentials.HostKeyAlias,
		"UserKnownHostsFile=" + fixture.Credentials.KnownHostsFile,
		fixture.Credentials.IdentityFile, fixture.Credentials.Username + "@127.0.0.1",
		"nohup /sbin/shutdown -h now >/dev/null 2>&1 </dev/null &",
	} {
		if !strings.Contains(arguments, want) {
			t.Errorf("SSH shutdown arguments do not include %q: %q", want, arguments)
		}
	}
}

func TestRequestShutdownRejectsInvalidPinnedInputs(t *testing.T) {
	fixture := newProbeFixture(t, "exit 0\n")
	fixture.Credentials.HostKeyAlias = "unverified"
	if err := RequestShutdown(context.Background(), fixture); err == nil || !strings.Contains(err.Error(), "GUEST_SHUTDOWN_INVALID") {
		t.Fatalf("RequestShutdown error=%v, want invalid pinned input", err)
	}
}
