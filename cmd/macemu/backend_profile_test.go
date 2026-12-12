package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackendProfileCreateAndVerifyCommands(t *testing.T) {
	fixture := newBackendProfileCLIState(t)
	createArgs := []string{
		"backend", "profile", "create",
		"--id", "ambrosia-vmapple-tcg-candidate",
		"--qemu", fixture.qemu,
		"--qemu-img", fixture.qemuImg,
		"--data-dir", fixture.dataDir,
		"--firmware", fixture.firmware,
		"--runtime-lib-dir", fixture.runtimeLibs,
		"--flush-evidence", fixture.flushEvidence,
		"--output", fixture.profile,
		"--json",
	}
	var createdOutput strings.Builder
	if code := run(context.Background(), createArgs, &createdOutput); code != 0 {
		t.Fatalf("create exit=%d output=%s", code, createdOutput.String())
	}
	if strings.Count(createdOutput.String(), "\n") != 1 {
		t.Fatalf("create emitted multiple JSON lines: %q", createdOutput.String())
	}
	var created backendProfileResponse
	if err := json.Unmarshal([]byte(createdOutput.String()), &created); err != nil {
		t.Fatal(err)
	}
	if created.SchemaVersion != cliSchemaVersion || created.Operation != "backend_profile_create" || created.OperationStatus != "succeeded" || created.ProfilePath != fixture.profile || created.ProfileSHA256 == "" || created.Backend == nil || created.Backend.QEMURuntimeLibDir == "" {
		t.Fatalf("create response=%+v", created)
	}
	profileInfo, err := os.Stat(fixture.profile)
	if err != nil || profileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("profile info=%v error=%v, want mode 0600", profileInfo, err)
	}

	var verifiedOutput strings.Builder
	if code := run(context.Background(), []string{"backend", "profile", "verify", "--profile", fixture.profile, "--json"}, &verifiedOutput); code != 0 {
		t.Fatalf("verify exit=%d output=%s", code, verifiedOutput.String())
	}
	if strings.Count(verifiedOutput.String(), "\n") != 1 {
		t.Fatalf("verify emitted multiple JSON lines: %q", verifiedOutput.String())
	}
	var verified backendProfileResponse
	if err := json.Unmarshal([]byte(verifiedOutput.String()), &verified); err != nil {
		t.Fatal(err)
	}
	if verified.Operation != "backend_profile_verify" || verified.OperationStatus != "succeeded" || verified.ProfileSHA256 != created.ProfileSHA256 || verified.Backend == nil || *verified.Backend != *created.Backend {
		t.Fatalf("verify response=%+v, want the created profile", verified)
	}
	var duplicateOutput strings.Builder
	if code := run(context.Background(), createArgs, &duplicateOutput); code != 2 {
		t.Fatalf("duplicate create exit=%d output=%s, want conflict code 2", code, duplicateOutput.String())
	}
	var missingOutput strings.Builder
	if code := run(context.Background(), []string{"backend", "profile", "verify", "--profile", filepath.Join(fixture.root, "missing.json"), "--json"}, &missingOutput); code != 3 {
		t.Fatalf("missing-profile verify exit=%d output=%s, want prerequisite code 3", code, missingOutput.String())
	}

	if err := os.Chmod(fixture.qemu, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.qemu, []byte("changed QEMU"), 0o700); err != nil {
		t.Fatal(err)
	}
	var changedOutput strings.Builder
	if code := run(context.Background(), []string{"backend", "profile", "verify", "--profile", fixture.profile, "--json"}, &changedOutput); code != 4 {
		t.Fatalf("tampered-profile verify exit=%d output=%s, want integrity error 4", code, changedOutput.String())
	}
}

func TestBackendProfileCLIRejectsInvalidArguments(t *testing.T) {
	cases := [][]string{
		{"backend", "profile", "create", "--id", "one", "--id", "two", "--json"},
		{"backend", "profile", "verify", "--profile", "relative.json", "--json"},
		{"backend", "profile", "verify", "--profile", "/tmp/profile.json"},
		{"backend", "profile", "create", "--id", "one", "--profile", "/tmp/profile.json", "--json"},
		{"backend", "profile", "create", "--id", "../escape", "--qemu", "/qemu", "--qemu-img", "/qemu-img", "--data-dir", "/data", "--firmware", "/firmware", "--output", "/private/backend.json", "--json"},
	}
	for i, args := range cases {
		t.Run(string(rune('a'+i)), func(t *testing.T) {
			var output strings.Builder
			if code := run(context.Background(), args, &output); code != 2 {
				t.Fatalf("run exit=%d output=%s, want input error", code, output.String())
			}
			if strings.Count(output.String(), "\n") != 1 {
				t.Fatalf("run emitted multiple JSON lines: %q", output.String())
			}
		})
	}
}

type backendProfileCLIState struct {
	root, qemu, qemuImg, dataDir, firmware, runtimeLibs, flushEvidence, profile string
}

func newBackendProfileCLIState(t *testing.T) backendProfileCLIState {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	qemu := write("qemu", []byte("synthetic qemu"), 0o700)
	qemuImg := write("qemu-img", []byte("synthetic qemu-img"), 0o700)
	firmware := write("firmware.bin", []byte("synthetic firmware"), 0o600)
	dataDir := filepath.Join(root, "qemu-data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "asset.bin"), []byte("synthetic asset"), 0o644); err != nil {
		t.Fatal(err)
	}
	runtimeLibs := filepath.Join(root, "runtime-libs")
	if err := os.Mkdir(runtimeLibs, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runtimeLibs, "libfixture.so"), []byte("synthetic library"), 0o600); err != nil {
		t.Fatal(err)
	}
	flushEvidence := filepath.Join(root, "flush-evidence.json")
	qemuSHA256, err := backendProfileDigest(qemu)
	if err != nil {
		t.Fatal(err)
	}
	flushReport := testFlushReport(qemuSHA256)
	if err := os.WriteFile(flushEvidence, flushReport, 0o600); err != nil {
		t.Fatal(err)
	}
	return backendProfileCLIState{
		root: root, qemu: qemu, qemuImg: qemuImg, dataDir: dataDir, firmware: firmware,
		runtimeLibs: runtimeLibs, flushEvidence: flushEvidence, profile: filepath.Join(root, "backend.json"),
	}
}

func testFlushReport(qemuSHA256 string) []byte {
	event := map[string]any{"event": "SHUTDOWN", "data": map[string]any{"guest": true, "reason": "guest-shutdown"},
		"timestamp": map[string]any{"seconds": 1, "microseconds": 2}}
	newCase := func(injected bool, exit int, stderr string) map[string]any {
		return map[string]any{"flush_error_injected": injected, "expected_exit_code": exit, "qemu_exit_code": exit,
			"qmp_shutdown_event": event, "guest_poweroff_marker_observed": true, "test_block_write_persisted": true,
			"serial_tail": "MACEMU_GUEST_POWEROFF_TEST\r\n", "qemu_stderr_tail": stderr}
	}
	report := map[string]any{"schema_version": 1, "qemu_sha256": qemuSHA256,
		"guest_kernel_sha256":    "1fd263aa52f56210dc314f4d128a31734faffd68bc9674b8b10f742488f42f83",
		"guest_initramfs_sha256": "3a15c5b9bdef86b3a4762d7988e61be9c78da4503a67f2c4ab56838742ee6470",
		"test_initramfs_sha256":  "d6a2cfb2cf035001741b3e655ab5c231cc0362897f68c41aad44d03f0593d53f",
		"guest":                  "Alpine Linux ARM64 test initramfs",
		"cases": map[string]any{"normal_flush": newCase(false, 0, ""),
			"injected_flush_error": newCase(true, 1, "VM shutdown failed with error -5")},
		"qualification_boundary":  "Linux guest poweroff and QEMU flush-error status only; no macOS guest, root/aux tuple, or T24/M2 acceptance",
		"pinned_kernel_sha256":    "1fd263aa52f56210dc314f4d128a31734faffd68bc9674b8b10f742488f42f83",
		"pinned_initramfs_sha256": "3a15c5b9bdef86b3a4762d7988e61be9c78da4503a67f2c4ab56838742ee6470", "outcome": "passed"}
	data, _ := json.Marshal(report)
	return data
}
