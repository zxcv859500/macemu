package guestprobe

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStreamApplePackagePreservesGuestExtractionFailure(t *testing.T) {
	probe := newProbeFixture(t, "")
	sshScript := "#!/bin/sh\n/bin/cat >/dev/null\n/bin/printf '%s\\n' 'tar: No space left on device' >&2\nexit 2\n"
	if err := os.WriteFile(probe.SSHProgram, []byte(sshScript), 0o700); err != nil {
		t.Fatal(err)
	}
	producerScript := filepath.Join(probe.RunDir, "package-producer.sh")
	if err := os.WriteFile(producerScript, []byte("#!/bin/sh\nprintf 'package bytes'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	request := AppleToolchainStreamRequest{
		SSHProgram: probe.SSHProgram, PythonProgram: "/bin/sh", ResourceRoot: probe.RunDir,
		Port: probe.Port, Credentials: probe.Credentials, RunDir: probe.RunDir, Timeout: time.Second,
	}
	err := streamApplePackage(context.Background(), request, probe, "/bin/sh", producerScript, "unused-profile.json", "tar -xzf -", "EXPECTED_OK")
	if err == nil || !strings.Contains(err.Error(), "guest tar extraction or marker verification failed") ||
		!strings.Contains(err.Error(), "tar: No space left on device") || strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("streamApplePackage error=%v; want the original bounded guest extraction diagnostic", err)
	}
}

func TestStreamApplePackagePreservesProducerFailureAfterGuestMarkerFailure(t *testing.T) {
	probe := newProbeFixture(t, "")
	sshScript := "#!/bin/sh\n/bin/cat >/dev/null\n/bin/printf '%s\\n' 'MACEMU_APPLE_STREAM_FAILURE step=check_marker status=1' >&2\nexit 1\n"
	if err := os.WriteFile(probe.SSHProgram, []byte(sshScript), 0o700); err != nil {
		t.Fatal(err)
	}
	producerScript := filepath.Join(probe.RunDir, "package-producer.sh")
	producer := "#!/bin/sh\nprintf 'package bytes'\nprintf '%s\\n' 'pinned package digest mismatch' >&2\nexit 7\n"
	if err := os.WriteFile(producerScript, []byte(producer), 0o700); err != nil {
		t.Fatal(err)
	}
	request := AppleToolchainStreamRequest{
		SSHProgram: probe.SSHProgram, PythonProgram: "/bin/sh", ResourceRoot: probe.RunDir,
		Port: probe.Port, Credentials: probe.Credentials, RunDir: probe.RunDir, Timeout: time.Second,
	}
	err := streamApplePackage(context.Background(), request, probe, "/bin/sh", producerScript, "unused-profile.json", "tar -xzf -", "EXPECTED_OK")
	if err == nil || !strings.Contains(err.Error(), "step=check_marker") ||
		!strings.Contains(err.Error(), "pinned range streamer: exit status 7") ||
		!strings.Contains(err.Error(), "pinned package digest mismatch") || strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("streamApplePackage error=%v; want both guest marker and original producer failures", err)
	}
}

func TestPinnedAppleToolchainStreamerResources(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cltScript, cltProfile, err := validateAppleStreamerResources(root,
		"scripts/stream-apple-cltools-subset.py", appleCLTStreamerSHA256,
		"profiles/toolchains/apple-cltools-swift-6.1.2-macos15.5.json", appleCLTProfileSHA256)
	if err != nil {
		t.Fatalf("validate pinned CLT resources: %v", err)
	}
	if !filepath.IsAbs(cltScript) || !filepath.IsAbs(cltProfile) {
		t.Fatalf("CLT resources are not absolute: %q %q", cltScript, cltProfile)
	}
	sdkScript, sdkProfile, err := validateAppleStreamerResources(root,
		"scripts/stream-macos-sdk-subset.py", appleSDKStreamerSHA256,
		"profiles/toolchains/apple-macos15.5-sdk.json", appleSDKProfileSHA256)
	if err != nil {
		t.Fatalf("validate pinned SDK resources: %v", err)
	}
	if !filepath.IsAbs(sdkScript) || !filepath.IsAbs(sdkProfile) {
		t.Fatalf("SDK resources are not absolute: %q %q", sdkScript, sdkProfile)
	}
	if _, _, err := validateAppleStreamerResources(root,
		"scripts/stream-macos-sdk-subset.py", appleSDKStreamerSHA256,
		"profiles/toolchains/apple-macos15.5-sdk.json", strings.Repeat("0", 64)); err == nil {
		t.Fatal("resource validation accepted a mismatched SDK profile digest")
	}
}

func TestAppleToolchainBuildVolumeCheckWaitsForBootMount(t *testing.T) {
	command := appleToolchainBuildVolumeCheckCommand()
	for _, expected := range []string{
		"while [ \"$attempt\" -lt 120 ]",
		"/sbin/mount | /usr/bin/grep -F 'on /Volumes/MacEmuBuild (apfs,'",
		"/bin/test -w '/Volumes/MacEmuBuild'",
		"/bin/sleep 1",
		"/bin/df -Pk '/Volumes/MacEmuBuild'",
		"MACEMU_BUILD_VOLUME_LOW_SPACE",
		"MACEMU_BUILD_VOLUME_NOT_MOUNTED",
		"MACEMU_BUILD_VOLUME_READY",
	} {
		if !strings.Contains(command, expected) {
			t.Fatalf("persistent APFS build volume check is missing boot wait condition %q: %s", expected, command)
		}
	}
}

func TestAppleToolchainBuildVolumeFailureReturnsOnlyBoundedReason(t *testing.T) {
	probe := newProbeFixture(t, "")
	if err := os.WriteFile(probe.SSHProgram, []byte("#!/bin/sh\n/bin/printf '%s\\n' MACEMU_BUILD_VOLUME_LOW_SPACE >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	err := runAppleToolchainSSH(context.Background(), probe, "unused", nil)
	if err == nil || err.Error() != "build volume has less than 1 GiB free" {
		t.Fatalf("runAppleToolchainSSH error=%v, want bounded low-space reason", err)
	}
}

func TestAppleToolchainStreamResultReportsSparseBuildVolumeStorage(t *testing.T) {
	result := AppleToolchainStreamResult{
		BuildVolume: appleToolchainBuildVolume, BuildVolumeMaxBytes: appleToolchainBuildVolumeMaxBytes,
		BuildVolumeStorage: appleToolchainBuildVolumeStorage,
	}
	if result.BuildVolume != "/Volumes/MacEmuBuild" || result.BuildVolumeMaxBytes != 2<<30 ||
		result.BuildVolumeStorage != "guest-root-apfs-sparse-image" {
		t.Fatalf("sparse build-volume result=%+v", result)
	}
}

func TestStreamAppleToolchainRejectsUnsupportedBuildVolumeStorage(t *testing.T) {
	_, err := StreamAppleToolchain(context.Background(), AppleToolchainStreamRequest{
		BuildVolumeStorage: "unbounded-host-disk",
	})
	if err == nil || !strings.Contains(err.Error(), "build-volume storage mode is invalid") {
		t.Fatalf("StreamAppleToolchain error=%v; want unsupported build-volume mode rejection", err)
	}
}

func TestAppleToolchainExtractCommandRequiresPackageAndTreeMarkers(t *testing.T) {
	command := appleToolchainExtractCommand(
		appleToolchainBuildVolume, "Library/Developer/CommandLineTools", ".",
		".macemu-cltools-swift-6.1.2-validated.json",
		appleCLTArtifactSHA256, appleCLTTreeSHA256,
		"usr/bin/swiftc", true,
		"MACEMU_APPLE_CLT_STREAM_V1_OK",
	)
	for _, expected := range []string{
		"/bin/rm -f",
		"/bin/rm -rf",
		"/usr/bin/mktemp -d",
		"trap failure_handler EXIT",
		"failure_handler() { exit_code=$?;",
		`if [ "$exit_code" -ne 0 ]`,
		`exit "$exit_code";`,
		"MACEMU_APPLE_STREAM_FAILURE step=%s status=%s",
		"step=extract_tar",
		"step=check_package_digest",
		"step=check_tree_digest",
		"/usr/bin/tar -xzf - -C \"$stage\"",
		appleCLTArtifactSHA256,
		appleCLTTreeSHA256,
		"/bin/test -x \"$stage/usr/bin/swiftc\"",
		"/bin/mv \"$stage\" '/Volumes/MacEmuBuild/Library/Developer/CommandLineTools'",
		"MACEMU_APPLE_CLT_STREAM_V1_OK",
	} {
		if !strings.Contains(command, expected) {
			t.Fatalf("extraction command %q does not check %q", command, expected)
		}
	}
	validateIndex := strings.Index(command, `/bin/test -x "$stage/usr/bin/swiftc"`)
	replaceIndex := strings.Index(command, "/bin/rm -rf '/Volumes/MacEmuBuild/Library/Developer/CommandLineTools'")
	if validateIndex < 0 || replaceIndex < validateIndex {
		t.Fatalf("extraction command replaces the installed CLT before validating the staged archive: %q", command)
	}
}

func TestAppleCLTRuntimeVerificationCommandIsPinned(t *testing.T) {
	command := appleCLTRuntimeVerificationCommand()
	for _, expected := range []string{
		"/Volumes/MacEmuBuild/Library/Developer/CommandLineTools",
		"/Volumes/MacEmuBuild/SDKs/MacOSX15.5.sdk",
		"/Volumes/MacEmuBuild/.macemu-cltools-swift-6.1.2-validated.json",
		appleCLTArtifactSHA256,
		appleCLTTreeSHA256,
		appleSDKArtifactSHA256,
		appleSDKTreeSHA256,
		"/usr/libexec/PlistBuddy -c 'Print :Version'",
		"\"$clt/usr/bin/swiftc\" --version",
		"MACEMU_APPLE_CLT_RUNTIME_FAILURE step=%s status=%s",
		"step=check_marker_presence",
		"step=check_package_digest",
		"step=check_tree_digest",
		"step=verify_sdk_marker",
		"step=verify_sdk_settings",
		"step=verify_swiftc_version",
		"grep -F 'Apple Swift version 6.1.2'",
		appleCLTRuntimeToken,
	} {
		if !strings.Contains(command, expected) {
			t.Fatalf("Apple CLT runtime verification command is missing %q: %s", expected, command)
		}
	}
	for _, forbidden := range []string{"xcode-select", "xcrun", "sudo", "DEVELOPER_DIR"} {
		if strings.Contains(command, forbidden) {
			t.Fatalf("runtime verification unexpectedly depends on %q: %s", forbidden, command)
		}
	}
}

func TestVerifyAppleCLTRuntimeValidatesPinnedGuestEvidence(t *testing.T) {
	compiler := filepath.Join(appleCLTStreamedPath, "usr/bin/swiftc")
	sdk := filepath.Join(appleToolchainBuildVolume, "SDKs/MacOSX15.5.sdk")
	version := "swift-driver version: 1.120.5 Apple Swift version 6.1.2 (swiftlang-6.1.2.1.2 clang-1700.0.13.5)"
	request := newProbeFixture(t, "printf '%s\\n' '"+appleCLTRuntimeToken+"' '"+compiler+"' '"+sdk+"' '"+version+"'\n")
	result, err := VerifyAppleCLTRuntime(context.Background(), request)
	if err != nil {
		t.Fatalf("verify streamed Apple CLT runtime: %v", err)
	}
	if result.SwiftCompilerPath != compiler || result.SDKPath != sdk || result.CompilerVersion != version {
		t.Fatalf("runtime evidence=%+v; want pinned compiler, SDK, and version", result)
	}
}

func TestVerifyAppleCLTRuntimeRejectsUnexpectedGuestEvidence(t *testing.T) {
	request := newProbeFixture(t, "printf '%s\\n' '"+appleCLTRuntimeToken+"' '/usr/bin/swiftc' '/Library/Developer/SDKs/MacOSX15.5.sdk' 'Apple Swift version 6.1.2'\n")
	if _, err := VerifyAppleCLTRuntime(context.Background(), request); err == nil ||
		!strings.Contains(err.Error(), "expected pinned Apple CLT compiler and SDK evidence") {
		t.Fatalf("runtime verification error=%v; want unexpected compiler/SDK rejection", err)
	}
}

func TestAppleToolchainSDKExtractRequiresNonemptySettings(t *testing.T) {
	command := appleToolchainExtractCommand(
		filepath.Join(appleToolchainBuildVolume, "SDKs"), "MacOSX15.5.sdk", "MacOSX15.5.sdk",
		"MacOSX15.5.sdk/.macemu-sdk-package-validated.json",
		appleSDKArtifactSHA256, appleSDKTreeSHA256,
		"SDKSettings.plist", false,
		"MACEMU_APPLE_SDK_STREAM_V1_OK",
	)
	for _, expected := range []string{
		"/usr/bin/mktemp -d",
		"trap failure_handler EXIT",
		"MACEMU_APPLE_STREAM_FAILURE step=%s status=%s",
		"step=extract_tar",
		"step=check_marker",
		"step=check_package_digest",
		"step=check_tree_digest",
		"step=check_required_asset",
		appleSDKArtifactSHA256,
		appleSDKTreeSHA256,
		"/bin/test -s \"$stage/MacOSX15.5.sdk/SDKSettings.plist\"",
		"/bin/mv \"$stage/MacOSX15.5.sdk\" '/Volumes/MacEmuBuild/SDKs/MacOSX15.5.sdk'",
	} {
		if !strings.Contains(command, expected) {
			t.Fatalf("SDK extraction command %q does not check %q", command, expected)
		}
	}
	validateIndex := strings.Index(command, `/bin/test -s "$stage/MacOSX15.5.sdk/SDKSettings.plist"`)
	replaceIndex := strings.Index(command, "/bin/rm -rf '/Volumes/MacEmuBuild/SDKs/MacOSX15.5.sdk'")
	if validateIndex < 0 || replaceIndex < validateIndex {
		t.Fatalf("extraction command replaces the installed SDK before validating the staged archive: %q", command)
	}
}
