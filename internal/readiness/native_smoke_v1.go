// Package readiness defines fixed, versioned guest-readiness profiles.
package readiness

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

const (
	NativeSmokeV1ID                    = "native-smoke"
	NativeSmokeV1Version               = 1
	NativeSmokeV1Target                = "arm64-apple-macosx14.0"
	NativeSmokeV1SuccessText           = "MACEMU_NATIVE_SMOKE_V1_OK\n"
	NativeSmokeV1ToolchainID           = "org.swift.624202602241a"
	NativeSmokeV1AppleCLTToolchainID   = "apple-cltools-swift-6.1.2-macos15.5"
	NativeSmokeV1AppleCLTSwiftcPath    = "/Library/Developer/CommandLineTools/usr/bin/swiftc"
	NativeSmokeV1SDKVersion            = "15.5"
	NativeSmokeV1SDKPath               = "/Library/Developer/CommandLineTools/SDKs/MacOSX15.5.sdk"
	nativeSmokeV1SourceSHA256          = "b8a5ffbc06386b43f3bdd64b076f2c8c624235e1526e49c01a053610fb8136f6"
)

//go:embed native_smoke_v1.swift
var nativeSmokeV1Source []byte

// Profile is a fixed, versioned profile. Source is copied when requested so a caller
// cannot mutate the package's canonical bytes.
type Profile struct {
	ID           string
	Version      int
	Target       string
	Source       []byte
	SourceSHA256 string
	SuccessText  string
}

// NativeSmokeV1 returns the built-in Swift native-readiness profile.
func NativeSmokeV1() Profile {
	return Profile{
		ID: NativeSmokeV1ID, Version: NativeSmokeV1Version, Target: NativeSmokeV1Target,
		Source: append([]byte(nil), nativeSmokeV1Source...), SourceSHA256: nativeSmokeV1SourceSHA256,
		SuccessText: NativeSmokeV1SuccessText,
	}
}

// NativeSmokeV1ToolchainVersion identifies the exact Swift major/minor/patch
// expected for a reported toolchain. The default selection remains supported
// for hosts whose active Xcode toolchain is managed outside this profile.
func NativeSmokeV1ToolchainVersion(id string) (string, bool) {
	switch id {
	case "", "default":
		return "", true
	case NativeSmokeV1ToolchainID:
		return "6.2.4", true
	case NativeSmokeV1AppleCLTToolchainID:
		return "6.1.2", true
	default:
		return "", false
	}
}

// Validate checks the embedded bytes against the digest locked into profile v1.
func (p Profile) Validate() error {
	if p.ID != NativeSmokeV1ID || p.Version != NativeSmokeV1Version || p.Target != NativeSmokeV1Target ||
		p.SourceSHA256 != nativeSmokeV1SourceSHA256 || p.SuccessText != NativeSmokeV1SuccessText {
		return errors.New("readiness: profile metadata differs from the locked native-smoke-v1 contract")
	}
	digest := sha256.Sum256(p.Source)
	if hex.EncodeToString(digest[:]) != p.SourceSHA256 {
		return errors.New("readiness: native-smoke-v1 source digest mismatch")
	}
	return nil
}

// Command is one fixed host-side invocation used to compile or run the guest profile.
type Command struct {
	Program string
	Args    []string
}

// NativeSmokeV1CompileCommand returns the pinned xcrun/swiftc invocation using
// the exact SDK installed by the combined native-smoke provisioning profile.
func NativeSmokeV1CompileCommand(runDir string) (Command, error) {
	if err := ValidateNativeSmokeV1(); err != nil {
		return Command{}, err
	}
	dir, err := cleanAbsoluteRunDir(runDir)
	if err != nil {
		return Command{}, err
	}
	source := filepath.Join(dir, "native-smoke-v1.swift")
	executable := filepath.Join(dir, "native-smoke-v1")
	return Command{
		Program: "/usr/bin/xcrun",
		Args:    []string{"swiftc", "-sdk", NativeSmokeV1SDKPath, "-target", NativeSmokeV1Target, source, "-o", executable},
	}, nil
}

// NativeSmokeV1RunCommand returns the built-in program invocation. The guest program
// receives only its run-owned directory and emits the fixed success token after file I/O.
func NativeSmokeV1RunCommand(runDir string) (Command, error) {
	dir, err := cleanAbsoluteRunDir(runDir)
	if err != nil {
		return Command{}, err
	}
	return Command{Program: filepath.Join(dir, "native-smoke-v1"), Args: []string{dir}}, nil
}

func cleanAbsoluteRunDir(runDir string) (string, error) {
	if !filepath.IsAbs(runDir) {
		return "", errors.New("readiness: run directory must be absolute")
	}
	return filepath.Clean(runDir), nil
}

// CommandOutcome distinguishes normal exit from signal termination.
type CommandOutcome struct {
	ExitCode *int   `json:"exit_code"`
	Signal   string `json:"termination_signal"`
}

// Observation contains the collected host and guest evidence for one fixed profile run.
// CompilerOutput is retained verbatim; only the explicit assertions determine readiness.
type Observation struct {
	SourceSHA256           string         `json:"source_sha256"`
	CompilerVersion        string         `json:"compiler_version"`
	CompilerToolchainID    string         `json:"compiler_toolchain_id,omitempty"`
	SDKIdentity            string         `json:"sdk_identity"`
	SDKPath                string         `json:"sdk_path"`
	GuestOSVersion         string         `json:"guest_os_version"`
	GuestOSBuild           string         `json:"guest_os_build"`
	GuestArchitecture      string         `json:"guest_architecture"`
	CompileTarget          string         `json:"compile_target"`
	CompilerOutput         string         `json:"compiler_output"`
	Compile                CommandOutcome `json:"compile"`
	ExecutableArchitecture string         `json:"executable_architecture"`
	ExecutableSHA256       string         `json:"executable_sha256"`
	Execution              CommandOutcome `json:"execution"`
	ExecutionStdout        string         `json:"execution_stdout"`
	ExecutionStderr        string         `json:"execution_stderr"`
}

// Assertion is one fixed profile check and its result.
type Assertion struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Reason string `json:"reason,omitempty"`
}

// Evaluation contains every fixed native-smoke-v1 assertion. Passed is true only when
// all required profile checks pass.
type Evaluation struct {
	ProfileID      string      `json:"profile_id"`
	ProfileVersion int         `json:"profile_version"`
	Passed         bool        `json:"passed"`
	Assertions     []Assertion `json:"assertions"`
}

// EvaluateNativeSmokeV1 applies the checked-in, non-user-configurable readiness assertions.
func EvaluateNativeSmokeV1(observation Observation) Evaluation {
	profile := NativeSmokeV1()
	expectedToolchainVersion, supportedToolchain := NativeSmokeV1ToolchainVersion(observation.CompilerToolchainID)
	assertions := []Assertion{
		check("compiler_version_recorded", strings.TrimSpace(observation.CompilerVersion) != "", "compiler version was not recorded"),
		check("compiler_toolchain_supported", supportedToolchain, "compiler toolchain is not in the pinned native-smoke profile"),
		check("compiler_version_matches_toolchain", expectedToolchainVersion == "" || strings.Contains(observation.CompilerVersion, expectedToolchainVersion), "compiler version does not match the selected toolchain"),
		check("sdk_identity_pinned", observation.SDKIdentity == NativeSmokeV1SDKVersion, "SDK version does not match the pinned macOS 15.5 SDK"),
		check("sdk_path_pinned", filepath.Clean(observation.SDKPath) == NativeSmokeV1SDKPath, "SDK path does not match the pinned Command Line Tools SDK"),
		check("guest_os_identity_recorded", strings.TrimSpace(observation.GuestOSVersion) != "" && strings.TrimSpace(observation.GuestOSBuild) != "", "guest OS version or build was not recorded"),
		check("guest_architecture_arm64", observation.GuestArchitecture == "arm64", "guest architecture is not arm64"),
		check("source_digest_matches", strings.EqualFold(observation.SourceSHA256, profile.SourceSHA256), "transferred source digest does not match the locked profile source"),
		check("compile_target_arm64", observation.CompileTarget == profile.Target, "compile target does not match the locked ARM64 target"),
		check("compile_exit_zero", normalExitZero(observation.Compile), "compiler did not exit normally with status 0"),
		check("executable_architecture_arm64", observation.ExecutableArchitecture == "arm64", "compiled executable architecture is not arm64"),
		check("executable_digest_recorded", validSHA256(observation.ExecutableSHA256), "compiled executable digest is missing or invalid"),
		check("execution_exit_zero", normalExitZero(observation.Execution), "native smoke executable did not exit normally with status 0"),
		check("success_token_exact", observation.ExecutionStdout == profile.SuccessText, "native smoke stdout differs from the exact success token"),
		check("stderr_empty", observation.ExecutionStderr == "", "native smoke stderr must be empty"),
	}
	passed := true
	for _, assertion := range assertions {
		passed = passed && assertion.Passed
	}
	return Evaluation{ProfileID: profile.ID, ProfileVersion: profile.Version, Passed: passed, Assertions: assertions}
}

func check(name string, passed bool, reason string) Assertion {
	assertion := Assertion{Name: name, Passed: passed}
	if !passed {
		assertion.Reason = reason
	}
	return assertion
}

func normalExitZero(outcome CommandOutcome) bool {
	return outcome.ExitCode != nil && *outcome.ExitCode == 0 && outcome.Signal == ""
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// Validate is provided as a focused error for callers checking profile metadata before use.
func ValidateNativeSmokeV1() error {
	if err := NativeSmokeV1().Validate(); err != nil {
		return fmt.Errorf("readiness: validate native-smoke-v1: %w", err)
	}
	return nil
}
