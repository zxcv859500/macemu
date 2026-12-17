package readiness

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeSmokeV1ProfileSourceIsLockedAndImmutable(t *testing.T) {
	profile := NativeSmokeV1()
	if err := profile.Validate(); err != nil {
		t.Fatal(err)
	}
	if profile.ID != NativeSmokeV1ID || profile.Version != 1 || profile.Target != NativeSmokeV1Target || profile.SuccessText != "MACEMU_NATIVE_SMOKE_V1_OK\n" {
		t.Fatalf("profile=%+v", profile)
	}
	if !strings.Contains(string(profile.Source), "O_EXCL") || !strings.Contains(string(profile.Source), "func readAll(") ||
		!strings.Contains(string(profile.Source), "Darwin.unlink") || !strings.Contains(string(profile.Source), "MACEMU_NATIVE_SMOKE_V1_OK") {
		t.Fatal("locked source does not create, read, verify, remove, and then report the smoke file")
	}
	profile.Source[0] ^= 1
	if err := profile.Validate(); err == nil || !strings.Contains(err.Error(), "source digest mismatch") {
		t.Fatalf("mutated profile source error=%v, want digest mismatch", err)
	}
	if err := ValidateNativeSmokeV1(); err != nil {
		t.Fatalf("canonical profile after caller mutation: %v", err)
	}
}

func TestNativeSmokeV1CommandsUseFixedARM64Profile(t *testing.T) {
	runDir := filepath.Join(t.TempDir(), "run")
	compile, err := NativeSmokeV1CompileCommand(runDir)
	if err != nil {
		t.Fatal(err)
	}
	wantCompile := []string{"-sdk", NativeSmokeV1SDKPath, "-target", NativeSmokeV1Target,
		filepath.Join(runDir, "native-smoke-v1.swift"), "-o", filepath.Join(runDir, "native-smoke-v1")}
	if compile.Program != NativeSmokeV1AppleCLTSwiftcPath || !equalStrings(compile.Args, wantCompile) {
		t.Fatalf("compile command=%+v, want program=%q args=%q", compile, NativeSmokeV1AppleCLTSwiftcPath, wantCompile)
	}
	run, err := NativeSmokeV1RunCommand(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if run.Program != filepath.Join(runDir, "native-smoke-v1") || !equalStrings(run.Args, []string{runDir}) {
		t.Fatalf("run command=%+v", run)
	}
	if _, err := NativeSmokeV1CompileCommand("relative-run"); err == nil {
		t.Fatal("compile command accepted a relative run directory")
	}
	if _, err := NativeSmokeV1RunCommand("relative-run"); err == nil {
		t.Fatal("run command accepted a relative run directory")
	}
}

func TestEvaluateNativeSmokeV1RequiresEveryFixedAssertion(t *testing.T) {
	observation := validNativeSmokeObservation()
	evaluation := EvaluateNativeSmokeV1(observation)
	if !evaluation.Passed || evaluation.ProfileID != NativeSmokeV1ID || evaluation.ProfileVersion != 1 || len(evaluation.Assertions) != 15 {
		t.Fatalf("evaluation=%+v", evaluation)
	}
	for _, assertion := range evaluation.Assertions {
		if !assertion.Passed || assertion.Reason != "" {
			t.Errorf("passing assertion=%+v", assertion)
		}
	}

	cases := []struct {
		name   string
		mutate func(*Observation)
		check  string
	}{
		{name: "source digest", mutate: func(o *Observation) { o.SourceSHA256 = strings.Repeat("0", 64) }, check: "source_digest_matches"},
		{name: "compiler metadata", mutate: func(o *Observation) { o.CompilerVersion = " " }, check: "compiler_version_recorded"},
		{name: "SDK version", mutate: func(o *Observation) { o.SDKIdentity = "15.5.1" }, check: "sdk_identity_pinned"},
		{name: "SDK path", mutate: func(o *Observation) { o.SDKPath = "relative/SDK" }, check: "sdk_path_pinned"},
		{name: "other absolute SDK path", mutate: func(o *Observation) { o.SDKPath = "/Applications/Xcode.app/SDKs/MacOSX15.5.sdk" }, check: "sdk_path_pinned"},
		{name: "guest build", mutate: func(o *Observation) { o.GuestOSBuild = "" }, check: "guest_os_identity_recorded"},
		{name: "architecture", mutate: func(o *Observation) { o.GuestArchitecture = "x86_64" }, check: "guest_architecture_arm64"},
		{name: "compile target", mutate: func(o *Observation) { o.CompileTarget = "x86_64-apple-macosx14.0" }, check: "compile_target_arm64"},
		{name: "compile exit", mutate: func(o *Observation) { code := 1; o.Compile.ExitCode = &code }, check: "compile_exit_zero"},
		{name: "compile signal", mutate: func(o *Observation) { o.Compile.Signal = "SIGKILL" }, check: "compile_exit_zero"},
		{name: "executable architecture", mutate: func(o *Observation) { o.ExecutableArchitecture = "x86_64" }, check: "executable_architecture_arm64"},
		{name: "executable digest", mutate: func(o *Observation) { o.ExecutableSHA256 = "not-a-digest" }, check: "executable_digest_recorded"},
		{name: "execution exit", mutate: func(o *Observation) { o.Execution.ExitCode = nil }, check: "execution_exit_zero"},
		{name: "stdout", mutate: func(o *Observation) { o.ExecutionStdout += "extra" }, check: "success_token_exact"},
		{name: "stderr", mutate: func(o *Observation) { o.ExecutionStderr = "diagnostic" }, check: "stderr_empty"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			observation := validNativeSmokeObservation()
			test.mutate(&observation)
			got := EvaluateNativeSmokeV1(observation)
			if got.Passed {
				t.Fatal("invalid readiness observation passed")
			}
			for _, assertion := range got.Assertions {
				if assertion.Name == test.check {
					if assertion.Passed || assertion.Reason == "" {
						t.Fatalf("assertion=%+v, want explicit failure", assertion)
					}
					return
				}
			}
			t.Fatalf("evaluation omitted assertion %q: %+v", test.check, got)
		})
	}
}

func TestEvaluateNativeSmokeV1PinsAppleCLTToolchainVersion(t *testing.T) {
	observation := validNativeSmokeObservation()
	observation.CompilerToolchainID = NativeSmokeV1AppleCLTToolchainID
	observation.CompilerVersion = "swift-driver version: 1.120.5 Apple Swift version 6.1.2 (swiftlang-6.1.2.1.2 clang-1700.0.13.5)"
	if evaluation := EvaluateNativeSmokeV1(observation); !evaluation.Passed {
		t.Fatalf("matched Apple CLT toolchain did not pass: %+v", evaluation)
	}
	observation.CompilerVersion = "Apple Swift version 6.2.4"
	evaluation := EvaluateNativeSmokeV1(observation)
	for _, assertion := range evaluation.Assertions {
		if assertion.Name == "compiler_version_matches_toolchain" {
			if assertion.Passed {
				t.Fatal("mismatched compiler version passed the Apple CLT profile")
			}
			return
		}
	}
	t.Fatal("evaluation omitted compiler_version_matches_toolchain")
}

func TestNativeSmokeV1ProfileDigestMatchesSource(t *testing.T) {
	profile := NativeSmokeV1()
	digest := sha256.Sum256(profile.Source)
	if got := hex.EncodeToString(digest[:]); got != profile.SourceSHA256 {
		t.Fatalf("source digest=%s, locked digest=%s", got, profile.SourceSHA256)
	}
	if _, err := os.Stat(filepath.Join(".", "native_smoke_v1.swift")); err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(filepath.Join("..", "..", "scripts", "run-native-smoke-macos.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		nativeSmokeV1SourceSHA256, NativeSmokeV1Target, NativeSmokeV1SuccessText[:len(NativeSmokeV1SuccessText)-1],
		NativeSmokeV1ToolchainID, NativeSmokeV1SDKVersion, NativeSmokeV1SDKPath,
	} {
		if !strings.Contains(string(script), required) {
			t.Errorf("local macOS probe script is missing locked profile value %q", required)
		}
	}
}

func validNativeSmokeObservation() Observation {
	profile := NativeSmokeV1()
	executableDigest := sha256.Sum256([]byte("synthetic ARM64 Mach-O executable"))
	zero := 0
	return Observation{
		SourceSHA256: profile.SourceSHA256, CompilerVersion: "Apple Swift version fixture", CompilerToolchainID: "default", SDKIdentity: NativeSmokeV1SDKVersion,
		SDKPath: NativeSmokeV1SDKPath, GuestOSVersion: "14.6.1", GuestOSBuild: "23G93",
		GuestArchitecture: "arm64", CompileTarget: profile.Target, CompilerOutput: "compile success",
		Compile: CommandOutcome{ExitCode: &zero}, ExecutableArchitecture: "arm64", ExecutableSHA256: hex.EncodeToString(executableDigest[:]),
		Execution: CommandOutcome{ExitCode: &zero}, ExecutionStdout: profile.SuccessText, ExecutionStderr: "",
	}
}

func equalStrings(first, second []string) bool {
	if len(first) != len(second) {
		return false
	}
	for index := range first {
		if first[index] != second[index] {
			return false
		}
	}
	return true
}
