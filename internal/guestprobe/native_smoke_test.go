package guestprobe

import (
	"context"
	"crypto/sha256"
	"debug/macho"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/readiness"
)

func TestProbeNativeSmokeRunsFixedProfileAndReturnsGuestExecutable(t *testing.T) {
	request := newProbeFixture(t, "")
	binary := fixtureARM64MachO()
	response := nativeSmokeTestResponseWithToolchain(binary, readiness.NativeSmokeV1().SourceSHA256, readiness.NativeSmokeV1ToolchainID)
	shim := "#!/bin/sh\nset -eu\nprintf '%s\\0' \"$@\" > \"$PWD/native-smoke-ssh-args\"\ncat > \"$PWD/native-smoke-source\"\nprintf '%s' '" + response + "'\n"
	if err := os.WriteFile(request.SSHProgram, []byte(shim), 0o700); err != nil {
		t.Fatal(err)
	}

	got, err := ProbeNativeSmoke(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Evaluation.Passed || got.Observation.CompilerToolchainID != readiness.NativeSmokeV1ToolchainID ||
		got.Observation.ExecutionStdout != readiness.NativeSmokeV1SuccessText ||
		got.Observation.ExecutionStderr != "" || got.Observation.Compile.ExitCode == nil || *got.Observation.Compile.ExitCode != 0 {
		t.Fatalf("native smoke result=%+v", got)
	}
	if string(got.Executable) != string(binary) {
		t.Fatalf("returned executable differs: got %d bytes, want %d", len(got.Executable), len(binary))
	}
	source, err := os.ReadFile(filepath.Join(request.RunDir, "native-smoke-source"))
	if err != nil {
		t.Fatal(err)
	}
	if string(source) != string(readiness.NativeSmokeV1().Source) {
		t.Fatal("probe did not transfer the locked profile source on SSH stdin")
	}
	argsData, err := os.ReadFile(filepath.Join(request.RunDir, "native-smoke-ssh-args"))
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSuffix(string(argsData), "\x00"), "\x00")
	joined := strings.Join(args, "\n")
	for _, required := range []string{
		"BatchMode=yes", "IdentitiesOnly=yes", "IdentityAgent=none", "StrictHostKeyChecking=yes",
		"HostKeyAlias=" + request.Credentials.HostKeyAlias, "-i\n" + request.Credentials.IdentityFile,
		"-p\n10022", "macemu@127.0.0.1",
		"xcrun --toolchain '" + readiness.NativeSmokeV1ToolchainID + "' --find swiftc",
		"sdk_path='" + readiness.NativeSmokeV1SDKPath + "'",
		"Print :Version", "pinned macOS SDK version mismatch",
		"xcrun_toolchain swiftc -module-cache-path \"$module_cache_path\" -sdk \"$sdk_path\"", readiness.NativeSmokeV1Target,
		"/usr/bin/file -b", "TMPDIR=", "MACEMU_NATIVE_SMOKE_V1_RESULT",
	} {
		if !strings.Contains(joined, required) {
			t.Errorf("SSH request lacks %q: %q", required, args)
		}
	}
}

func TestProbeNativeSmokeIncludesBoundedGuestStderrOnExitFailure(t *testing.T) {
	request := newProbeFixture(t, "")
	shim := "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' 'linker could not find the pinned SDK runtime' >&2\nexit 1\n"
	if err := os.WriteFile(request.SSHProgram, []byte(shim), 0o700); err != nil {
		t.Fatal(err)
	}

	_, err := ProbeNativeSmoke(context.Background(), request)
	if err == nil || !strings.Contains(err.Error(), "linker could not find the pinned SDK runtime") {
		t.Fatalf("ProbeNativeSmoke error=%v, want bounded guest stderr", err)
	}
}

func TestProbeNativeSmokeFailsClosedOnSourceAndExecutableMismatch(t *testing.T) {
	for _, test := range []struct {
		name     string
		response string
	}{
		{name: "source digest mismatch", response: nativeSmokeTestResponse(fixtureARM64MachO(), strings.Repeat("0", 64))},
		{name: "wrong executable digest", response: nativeSmokeTestResponseWithDigest(fixtureARM64MachO(), readiness.NativeSmokeV1().SourceSHA256, strings.Repeat("0", 64))},
		{name: "non mach-o executable", response: nativeSmokeTestResponse([]byte("synthetic executable"), readiness.NativeSmokeV1().SourceSHA256)},
		{name: "unknown toolchain id", response: nativeSmokeTestResponseWithToolchain(fixtureARM64MachO(), readiness.NativeSmokeV1().SourceSHA256, "org.attacker.swift")},
		{name: "duplicate field", response: nativeSmokeTestResponse(fixtureARM64MachO(), readiness.NativeSmokeV1().SourceSHA256) + "\nsource_sha256=duplicate"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := newProbeFixture(t, "")
			shim := "#!/bin/sh\ncat >/dev/null\nprintf '%s' '" + test.response + "'\n"
			if err := os.WriteFile(request.SSHProgram, []byte(shim), 0o700); err != nil {
				t.Fatal(err)
			}
			got, err := ProbeNativeSmoke(context.Background(), request)
			if err == nil {
				if test.name == "source digest mismatch" && !got.Evaluation.Passed {
					return
				}
				t.Fatalf("ProbeNativeSmoke=%+v, want a closed failure", got)
			}
			if test.name == "source digest mismatch" {
				t.Fatalf("valid response with a mismatched source should return failed assertions, got %v", err)
			}
			if !strings.Contains(err.Error(), "NATIVE_SMOKE_PROTOCOL_INVALID") {
				t.Fatalf("ProbeNativeSmoke error=%v, want protocol failure", err)
			}
		})
	}
}

func TestProbeNativeSmokeRecordsDefaultToolchainFallback(t *testing.T) {
	request := newProbeFixture(t, "")
	response := nativeSmokeTestResponse(fixtureARM64MachO(), readiness.NativeSmokeV1().SourceSHA256)
	shim := "#!/bin/sh\ncat >/dev/null\nprintf '%s' '" + response + "'\n"
	if err := os.WriteFile(request.SSHProgram, []byte(shim), 0o700); err != nil {
		t.Fatal(err)
	}
	result, err := ProbeNativeSmoke(context.Background(), request)
	if err != nil || result.Observation.CompilerToolchainID != "default" {
		t.Fatalf("ProbeNativeSmoke() selected %q, error=%v", result.Observation.CompilerToolchainID, err)
	}
}

func TestProbeNativeSmokeAcceptsPinnedAppleCLTToolchain(t *testing.T) {
	request := newProbeFixture(t, "")
	binary := fixtureARM64MachO()
	response := nativeSmokeTestResponseWithToolchain(binary, readiness.NativeSmokeV1().SourceSHA256, readiness.NativeSmokeV1AppleCLTToolchainID)
	shim := "#!/bin/sh\ncat >/dev/null\nprintf '%s' '" + response + "'\n"
	if err := os.WriteFile(request.SSHProgram, []byte(shim), 0o700); err != nil {
		t.Fatal(err)
	}
	result, err := ProbeNativeSmoke(context.Background(), request)
	if err != nil || !result.Evaluation.Passed || result.Observation.CompilerToolchainID != readiness.NativeSmokeV1AppleCLTToolchainID {
		t.Fatalf("ProbeNativeSmoke() toolchain=%q passed=%v error=%v", result.Observation.CompilerToolchainID, result.Evaluation.Passed, err)
	}
}

func TestProbeNativeSmokeAllowsBoundedProvisioningPrewarmTimeout(t *testing.T) {
	request := newProbeFixture(t, "")
	request.Timeout = maximumNativeSmokeSSHTimeout
	response := nativeSmokeTestResponseWithToolchain(fixtureARM64MachO(), readiness.NativeSmokeV1().SourceSHA256, readiness.NativeSmokeV1AppleCLTToolchainID)
	shim := "#!/bin/sh\ncat >/dev/null\nprintf '%s' '" + response + "'\n"
	if err := os.WriteFile(request.SSHProgram, []byte(shim), 0o700); err != nil {
		t.Fatal(err)
	}
	result, err := ProbeNativeSmoke(context.Background(), request)
	if err != nil || !result.Evaluation.Passed {
		t.Fatalf("bounded provisioning prewarm failed: passed=%v err=%v", result.Evaluation.Passed, err)
	}
}

func TestProbeNativeSmokeReturnsStructuredCapabilityFailures(t *testing.T) {
	for _, test := range []struct {
		name          string
		compiler      string
		sdk           string
		compileStatus string
		failedAssert  string
	}{
		{name: "missing compiler", sdk: readiness.NativeSmokeV1SDKVersion, compileStatus: "127", failedAssert: "compiler_version_recorded"},
		{name: "missing SDK", compiler: "Apple Swift version fixture", compileStatus: "127", failedAssert: "sdk_identity_pinned"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := newProbeFixture(t, "")
			response := nativeSmokeCapabilityFailureResponse(test.compiler, test.sdk, test.compileStatus)
			shim := "#!/bin/sh\ncat >/dev/null\nprintf '%s' '" + response + "'\n"
			if err := os.WriteFile(request.SSHProgram, []byte(shim), 0o700); err != nil {
				t.Fatal(err)
			}
			result, err := ProbeNativeSmoke(context.Background(), request)
			if err != nil {
				t.Fatalf("ProbeNativeSmoke() error=%v, want structured blocked capability evidence", err)
			}
			if result.Evaluation.Passed || len(result.Executable) != 0 || result.Observation.Compile.ExitCode == nil || *result.Observation.Compile.ExitCode != 127 {
				t.Fatalf("missing capability result=%+v, executable_bytes=%d", result, len(result.Executable))
			}
			for _, assertion := range result.Evaluation.Assertions {
				if assertion.Name == test.failedAssert {
					if assertion.Passed || assertion.Reason == "" {
						t.Fatalf("assertion=%+v, want an explicit capability failure", assertion)
					}
					return
				}
			}
			t.Fatalf("evaluation omitted failed capability assertion %q", test.failedAssert)
		})
	}
}

func TestNativeSmokeScriptSelectsPinnedToolchainAndKeepsDefaultFallback(t *testing.T) {
	script := nativeSmokeScript(strings.Repeat("a", 24))
	if strings.Contains(script, "/private/tmp") || !strings.Contains(script, "run_dir='/Volumes/MacEmuBuild/macemu-native-smoke-v1-") ||
		!strings.Contains(script, "compiler_tmp_root='/Volumes/MacEmuBuild'") ||
		!strings.Contains(script, "native-smoke APFS build volume is unavailable or not writable") {
		t.Fatalf("native smoke workspace must require the bounded APFS build volume, script=%q", script)
	}
	for _, required := range []string{
		"if /usr/bin/xcrun --toolchain '" + readiness.NativeSmokeV1ToolchainID + "' --find swiftc",
		"selected_toolchain='" + readiness.NativeSmokeV1ToolchainID + "'",
		"clt_swiftc='" + readiness.NativeSmokeV1AppleCLTSwiftcPath + "'",
		"selected_toolchain='" + readiness.NativeSmokeV1AppleCLTToolchainID + "'",
		"xcrun_toolchain() { [ \"$1\" = swiftc ] || return 127; shift; \"$clt_swiftc\" \"$@\"; }",
		"selected_toolchain='default'",
		"sdk_path='" + readiness.NativeSmokeV1SDKPath + "'",
		"module_cache_root='/Volumes/MacEmuBuild/Library/Caches/MacEmu/native-smoke-v1'",
		"module_cache_path=\"$module_cache_root/${selected_toolchain}-sdk-" + readiness.NativeSmokeV1SDKVersion + "\"",
		"module_cache_seed_root='/Users/macemu/Library/Caches/MacEmu/native-smoke-v1-seed'",
		"module_cache_seed_path=\"$module_cache_seed_root/${selected_toolchain}-sdk-" + readiness.NativeSmokeV1SDKVersion + "\"",
		"seed_bytes=$(/usr/bin/du -sk \"$module_cache_seed_path\"",
		"seed_unsafe=$(/usr/bin/find \"$module_cache_seed_path\" ! -type d ! -type f -print -quit 2>/dev/null || true)",
		"/bin/cp -R \"$module_cache_seed_path\"/. \"$module_cache_path\"/",
		"/bin/cp -R \"$module_cache_path\"/. \"$seed_stage\"/",
		"seed_bytes=$(/usr/bin/du -sk \"$seed_stage\"",
		"seed_bytes=131073",
		"-le 131072",
		"/usr/sbin/chown -R macemu:staff \"$module_cache_root\"",
		"/var/root/Library/Caches/MacEmu/native-smoke-v1/${selected_toolchain}-sdk-" + readiness.NativeSmokeV1SDKVersion,
		"/Users/macemu/Library/Caches/MacEmu/native-smoke-v1/shared/${selected_toolchain}-sdk-" + readiness.NativeSmokeV1SDKVersion,
		"/Users/macemu/Library/Caches/MacEmu/native-smoke-v1/${selected_toolchain}-sdk-" + readiness.NativeSmokeV1SDKVersion,
		"xcrun_toolchain swiftc -module-cache-path \"$module_cache_path\" -sdk \"$sdk_path\"",
		"if /usr/bin/grep -Fq 'PCH was compiled with module cache path' \"$run_dir/compile.stderr\"; then",
		"if /bin/rm -rf \"$module_cache_path\" \"$module_cache_seed_path\" && /bin/mkdir -p \"$module_cache_path\"",
		"/bin/cp \"$run_dir/compile.stderr\" \"$run_dir/compile.retry-1.stderr\"",
		"/bin/rm -f \"$executable\"",
		": > \"$run_dir/compile.stderr\"",
		"if compiler_version=$(xcrun_toolchain swiftc --version 2>&1); then",
		"compiler_error=$compiler_version; compiler_version=''",
		"if sdk_identity=$(/usr/libexec/PlistBuddy -c 'Print :Version' \"$sdk_path/SDKSettings.plist\" 2>&1); then",
		"compile_status=$compiler_status",
		"compile_status=$sdk_status",
		"/usr/libexec/PlistBuddy", "pinned macOS SDK version mismatch",
		"toolchain_id=%s",
		"temporary_file=$(/usr/bin/find \"$run_dir\" -maxdepth 1 -type f -name '.macemu-native-smoke-v1-*' -print -quit)",
		"if [ -n \"$temporary_file\" ]; then",
	} {
		if !strings.Contains(script, required) {
			t.Errorf("native smoke script is missing %q", required)
		}
	}
	if got := strings.Count(script, "xcrun_toolchain swiftc -module-cache-path"); got != 2 {
		t.Fatalf("native smoke must retry exactly once after invalidating a cache with a mismatched embedded path; compile invocations=%d", got)
	}
	if strings.Contains(script, "for temporary_file in \"$run_dir\"/.macemu-native-smoke-v1-*") {
		t.Fatal("native smoke script uses a shell glob that fails under zsh when no temporary file remains")
	}
	command := exec.Command("/bin/sh", "-n")
	command.Stdin = strings.NewReader(script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("native smoke guest shell script is invalid: %v: %s", err, output)
	}
}

func TestProbeNativeSmokeRejectsTimeoutAndInsecureInputs(t *testing.T) {
	t.Run("over maximum native smoke timeout", func(t *testing.T) {
		request := newProbeFixture(t, "exit 0\n")
		request.Timeout = maximumNativeSmokeSSHTimeout + time.Nanosecond
		_, err := ProbeNativeSmoke(context.Background(), request)
		if err == nil || !strings.Contains(err.Error(), "NATIVE_SMOKE_INVALID") {
			t.Fatalf("ProbeNativeSmoke error=%v, want NATIVE_SMOKE_INVALID", err)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		request := newProbeFixture(t, "while :; do :; done\n")
		request.Timeout = 25 * time.Millisecond
		_, err := ProbeNativeSmoke(context.Background(), request)
		if err == nil || !strings.Contains(err.Error(), "NATIVE_SMOKE_TIMEOUT") {
			t.Fatalf("ProbeNativeSmoke error=%v, want NATIVE_SMOKE_TIMEOUT", err)
		}
	})
	t.Run("shared key", func(t *testing.T) {
		request := newProbeFixture(t, "exit 0\n")
		if err := os.Chmod(request.Credentials.IdentityFile, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := ProbeNativeSmoke(context.Background(), request)
		if err == nil || !strings.Contains(err.Error(), "SSH_CREDENTIAL_UNAVAILABLE") {
			t.Fatalf("ProbeNativeSmoke error=%v, want SSH_CREDENTIAL_UNAVAILABLE", err)
		}
	})
}

func nativeSmokeCapabilityFailureResponse(compilerVersion, sdkIdentity, compileStatus string) string {
	encode := func(value []byte) string { return base64.StdEncoding.EncodeToString(value) }
	return strings.Join([]string{
		"MACEMU_NATIVE_SMOKE_V1_RESULT",
		"source_sha256=" + readiness.NativeSmokeV1().SourceSHA256,
		"toolchain_id=default",
		"compiler_version_b64=" + encode([]byte(compilerVersion)),
		"sdk_identity_b64=" + encode([]byte(sdkIdentity)),
		"sdk_path_b64=" + encode([]byte(readiness.NativeSmokeV1SDKPath)),
		"compile_target=" + readiness.NativeSmokeV1Target,
		"compiler_output_b64=" + encode([]byte("toolchain or SDK unavailable\n")),
		"compile_exit_code=" + compileStatus,
		"executable_architecture=",
		"executable_sha256=",
		"executable_base64=",
		"execution_exit_code=-1",
		"execution_stdout_b64=",
		"execution_stderr_b64=",
		"",
	}, "\n")
}

func nativeSmokeTestResponse(executable []byte, sourceDigest string) string {
	digest := sha256.Sum256(executable)
	return nativeSmokeTestResponseWithDigest(executable, sourceDigest, hex.EncodeToString(digest[:]))
}

func nativeSmokeTestResponseWithDigest(executable []byte, sourceDigest, executableDigest string) string {
	return nativeSmokeTestResponseWithToolchainAndDigest(executable, sourceDigest, executableDigest, "default")
}

func nativeSmokeTestResponseWithToolchain(executable []byte, sourceDigest, toolchainID string) string {
	digest := sha256.Sum256(executable)
	return nativeSmokeTestResponseWithToolchainAndDigest(executable, sourceDigest, hex.EncodeToString(digest[:]), toolchainID)
}

func nativeSmokeTestResponseWithToolchainAndDigest(executable []byte, sourceDigest, executableDigest, toolchainID string) string {
	encode := func(value []byte) string { return base64.StdEncoding.EncodeToString(value) }
	compilerVersion := "Apple Swift version 5.9.2"
	switch toolchainID {
	case readiness.NativeSmokeV1ToolchainID:
		compilerVersion = "Apple Swift version 6.2.4"
	case readiness.NativeSmokeV1AppleCLTToolchainID:
		compilerVersion = "swift-driver version: 1.120.5 Apple Swift version 6.1.2 (swiftlang-6.1.2.1.2 clang-1700.0.13.5)"
	}
	return strings.Join([]string{
		"MACEMU_NATIVE_SMOKE_V1_RESULT",
		"source_sha256=" + sourceDigest,
		"toolchain_id=" + toolchainID,
		"compiler_version_b64=" + encode([]byte(compilerVersion)),
		"sdk_identity_b64=" + encode([]byte(readiness.NativeSmokeV1SDKVersion)),
		"sdk_path_b64=" + encode([]byte(readiness.NativeSmokeV1SDKPath)),
		"compile_target=" + readiness.NativeSmokeV1Target,
		"compiler_output_b64=" + encode([]byte("compile completed\n")),
		"compile_exit_code=0",
		"executable_architecture=arm64",
		"executable_sha256=" + executableDigest,
		"executable_base64=" + encode(executable),
		"execution_exit_code=0",
		"execution_stdout_b64=" + encode([]byte(readiness.NativeSmokeV1SuccessText)),
		"execution_stderr_b64=",
		"",
	}, "\n")
}

func fixtureARM64MachO() []byte {
	data := make([]byte, 32)
	binary.LittleEndian.PutUint32(data[0:4], uint32(macho.Magic64))
	binary.LittleEndian.PutUint32(data[4:8], uint32(macho.CpuArm64))
	binary.LittleEndian.PutUint32(data[8:12], 0)
	binary.LittleEndian.PutUint32(data[12:16], uint32(macho.TypeExec))
	return data
}
