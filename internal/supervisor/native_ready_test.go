package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/readiness"
)

func validTestNativeReadinessEvidence() NativeReadinessEvidence {
	profile := readiness.NativeSmokeV1()
	executable := []byte("native-smoke-v1 fixture executable")
	executableHash := sha256.Sum256(executable)
	executableDigest := hex.EncodeToString(executableHash[:])
	zero := 0
	observation := readiness.Observation{
		SourceSHA256: profile.SourceSHA256, CompilerVersion: "Apple Swift version test",
		SDKIdentity: "14.6", SDKPath: "/Applications/Xcode.app/SDKs/MacOSX14.6.sdk",
		GuestOSVersion: "14.6.1", GuestOSBuild: "23G93", GuestArchitecture: "arm64",
		CompileTarget: profile.Target, CompilerOutput: "compiler completed\n",
		Compile: readiness.CommandOutcome{ExitCode: &zero}, ExecutableArchitecture: "arm64",
		ExecutableSHA256: executableDigest, Execution: readiness.CommandOutcome{ExitCode: &zero},
		ExecutionStdout: profile.SuccessText,
	}
	return NativeReadinessEvidence{
		Observation: observation, Evaluation: readiness.EvaluateNativeSmokeV1(observation),
		ExecutableArtifact: nativeSmokeArtifactName, ExecutableSizeBytes: int64(len(executable)), ExecutableSHA256: executableDigest,
	}
}

func writeTestNativeReadinessArtifact(t *testing.T, runDir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(runDir, nativeSmokeArtifactName), []byte("native-smoke-v1 fixture executable"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestNativeReadinessEvidenceRequiresFixedAssertionsAndCollectedArtifact(t *testing.T) {
	evidence := validTestNativeReadinessEvidence()
	if err := evidence.ValidatePassed(); err != nil {
		t.Fatalf("valid native readiness evidence: %v", err)
	}
	mutated := evidence
	mutated.Observation.ExecutionStdout += "extra"
	if err := mutated.Validate(); err == nil {
		t.Fatal("tampered observation passed with the old derived assertions")
	}
	mutated = evidence
	mutated.ExecutableArtifact = "../native-smoke-v1"
	if err := mutated.ValidatePassed(); err == nil {
		t.Fatal("path-traversing executable artifact was accepted")
	}
	mutated = evidence
	mutated.ExecutableArtifact = ""
	mutated.ExecutableSizeBytes = 0
	mutated.ExecutableSHA256 = ""
	if err := mutated.Validate(); err != nil {
		t.Fatalf("valid assertions without a collected artifact remain diagnostic evidence: %v", err)
	}
	if err := mutated.ValidatePassed(); err == nil {
		t.Fatal("VALIDATION_READY accepted assertions without a collected executable")
	}
}

func TestPersistNativeExecutableIsPrivateAndCreateOnly(t *testing.T) {
	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	executable := []byte("synthetic native-smoke artifact")
	digest, size, err := persistNativeExecutable(runDir, executable)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(executable)
	if digest != hex.EncodeToString(want[:]) || size != int64(len(executable)) {
		t.Fatalf("artifact digest=%s size=%d", digest, size)
	}
	path := filepath.Join(runDir, nativeSmokeArtifactName)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("artifact info=%v error=%v, want private regular file", info, err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(executable) {
		t.Fatalf("artifact bytes=%q error=%v", got, err)
	}
	if _, _, err := persistNativeExecutable(runDir, executable); err == nil {
		t.Fatal("artifact persistence overwrote an existing executable")
	}
}

func TestRunResultRetainsFailedNativeAssertions(t *testing.T) {
	root := privateJournalRoot(t)
	journal, err := NewJournal(root, "run-native-readiness-failed-001")
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []LifecycleState{StatePreflight, StateStopping} {
		if err := journal.Transition(state, "native readiness test"); err != nil {
			t.Fatal(err)
		}
	}
	failed := validTestNativeReadinessEvidence()
	failed.Observation.ExecutionStdout += "unexpected output"
	failed.Evaluation = readiness.EvaluateNativeSmokeV1(failed.Observation)
	failed.ExecutableArtifact = ""
	failed.ExecutableSizeBytes = 0
	failed.ExecutableSHA256 = ""
	evidence := RunResultEvidence{
		NativeReadiness:   &failed,
		Capabilities:      map[string]string{"native_toolchain": "failed"},
		PrimaryReasonCode: "NATIVE_SMOKE_ASSERTION_FAILED",
	}
	if err := journal.FinishWithEvidence(OutcomeBlocked, "native-smoke assertion failed", evidence); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	recovered, err := ReadJournal(root, "run-native-readiness-failed-001")
	if err != nil || recovered.Result == nil || recovered.Result.NativeReadiness == nil || recovered.Result.NativeReadiness.Evaluation.Passed {
		t.Fatalf("recovered=%+v error=%v; failed assertion evidence must remain inspectable", recovered, err)
	}
}

func TestWaitForNativeReadinessRunsFixedGuestProbeAndCollectsFailures(t *testing.T) {
	t.Run("passing guest observations", func(t *testing.T) {
		config := guestReadinessFixture(t, "")
		config.ValidationReadiness = &ValidationReadinessConfig{Profile: "native-smoke", Version: 1, TimeoutSeconds: 60}
		binary := testARM64MachO()
		writeNativeSmokeShim(t, config.GuestReadiness.SSHProgram, nativeSmokeSSHResponse(0, binary))
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		result, err := waitForNativeReadiness(ctx, config, validTestOSReadyEvidence(), 0)
		if err != nil || !result.Evaluation.Passed || result.Observation.GuestOSBuild != "23G93" || string(result.Executable) != string(binary) {
			t.Fatalf("result=%+v error=%v", result, err)
		}
		evidence, err := nativeReadinessEvidenceFromProbe(filepath.Dir(config.QEMU.QMPPath), result)
		if err != nil || evidence.ValidatePassed() != nil {
			t.Fatalf("evidence=%+v err=%v", evidence, err)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(config.QEMU.QMPPath), nativeSmokeArtifactName)); err != nil {
			t.Fatalf("native executable was not retained as a run artifact: %v", err)
		}
	})
	t.Run("failed compile is returned as failed assertions", func(t *testing.T) {
		config := guestReadinessFixture(t, "")
		config.ValidationReadiness = &ValidationReadinessConfig{Profile: "native-smoke", Version: 1, TimeoutSeconds: 60}
		writeNativeSmokeShim(t, config.GuestReadiness.SSHProgram, nativeSmokeSSHResponse(1, nil))
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		result, err := waitForNativeReadiness(ctx, config, validTestOSReadyEvidence(), 0)
		if err != nil || result.Evaluation.Passed {
			t.Fatalf("result=%+v error=%v; compiler failure must remain explicit failed evidence", result, err)
		}
		for _, assertion := range result.Evaluation.Assertions {
			if assertion.Name == "compile_exit_zero" && !assertion.Passed {
				return
			}
		}
		t.Fatalf("failed compile assertion missing: %+v", result.Evaluation)
	})
}

func writeNativeSmokeShim(t *testing.T, path, response string) {
	t.Helper()
	script := "#!/bin/sh\nset -eu\ncat >/dev/null\nprintf '%s' '" + response + "'\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

func nativeSmokeSSHResponse(compileCode int, executable []byte) string {
	profile := readiness.NativeSmokeV1()
	encode := func(value []byte) string { return base64.StdEncoding.EncodeToString(value) }
	executableDigest, architecture, executableText, executionCode, stdout, stderr := "", "", "", "-1", "", ""
	if compileCode == 0 {
		digest := sha256.Sum256(executable)
		executableDigest, architecture, executableText = hex.EncodeToString(digest[:]), "arm64", encode(executable)
		executionCode, stdout = "0", encode([]byte(profile.SuccessText))
	}
	return strings.Join([]string{
		"MACEMU_NATIVE_SMOKE_V1_RESULT",
		"source_sha256=" + profile.SourceSHA256,
		"compiler_version_b64=" + encode([]byte("Apple Swift version fixture")),
		"sdk_identity_b64=" + encode([]byte("14.6")),
		"sdk_path_b64=" + encode([]byte("/Applications/Xcode.app/SDKs/MacOSX14.6.sdk")),
		"compile_target=" + profile.Target,
		"compiler_output_b64=" + encode([]byte("compile output\n")),
		"compile_exit_code=" + strconv.Itoa(compileCode),
		"executable_architecture=" + architecture,
		"executable_sha256=" + executableDigest,
		"executable_base64=" + executableText,
		"execution_exit_code=" + executionCode,
		"execution_stdout_b64=" + stdout,
		"execution_stderr_b64=" + stderr,
		"",
	}, "\n")
}

func testARM64MachO() []byte {
	data := make([]byte, 32)
	binary.LittleEndian.PutUint32(data[0:4], 0xfeedfacf)
	binary.LittleEndian.PutUint32(data[4:8], uint32(0x0100000c))
	binary.LittleEndian.PutUint32(data[12:16], 2)
	return data
}
