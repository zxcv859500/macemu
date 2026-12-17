package guestprobe

import (
	"path/filepath"
	"strings"
	"testing"
)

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

func TestAppleToolchainExtractCommandRequiresPackageAndTreeMarkers(t *testing.T) {
	command := appleToolchainExtractCommand(
		appleToolchainRAMVolume, "Library/Developer/CommandLineTools",
		".macemu-cltools-swift-6.1.2-validated.json",
		appleCLTArtifactSHA256, appleCLTTreeSHA256,
		"Library/Developer/CommandLineTools/usr/bin/swiftc", true,
		"MACEMU_APPLE_CLT_STREAM_V1_OK",
	)
	for _, expected := range []string{
		"/bin/rm -f",
		"/bin/rm -rf",
		"/usr/bin/tar -xzf - -C",
		appleCLTArtifactSHA256,
		appleCLTTreeSHA256,
		"/bin/test -x '/Volumes/MacEmuBuild/Library/Developer/CommandLineTools/usr/bin/swiftc'",
		"MACEMU_APPLE_CLT_STREAM_V1_OK",
	} {
		if !strings.Contains(command, expected) {
			t.Fatalf("extraction command %q does not check %q", command, expected)
		}
	}
}

func TestAppleToolchainSDKExtractRequiresNonemptySettings(t *testing.T) {
	command := appleToolchainExtractCommand(
		filepath.Join(appleToolchainRAMVolume, "SDKs"), "MacOSX15.5.sdk",
		"MacOSX15.5.sdk/.macemu-sdk-package-validated.json",
		appleSDKArtifactSHA256, appleSDKTreeSHA256,
		"MacOSX15.5.sdk/SDKSettings.plist", false,
		"MACEMU_APPLE_SDK_STREAM_V1_OK",
	)
	if !strings.Contains(command, "/bin/test -s '/Volumes/MacEmuBuild/SDKs/MacOSX15.5.sdk/SDKSettings.plist'") {
		t.Fatalf("SDK extraction command does not require nonempty SDKSettings.plist: %q", command)
	}
}
