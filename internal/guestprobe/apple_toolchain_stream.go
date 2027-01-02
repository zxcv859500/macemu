package guestprobe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

const (
	appleToolchainStreamTimeout               = 20 * time.Minute
	appleToolchainBuildVolume                 = "/Volumes/MacEmuBuild"
	appleToolchainBuildVolumeReadyWaitSeconds = 120
	appleToolchainBuildVolumeMaxBytes         = uint64(2 << 30)
	appleToolchainBuildVolumeStorage          = "guest-root-apfs-sparse-image"
	appleCLTStreamedPath                      = "/Volumes/MacEmuBuild/Library/Developer/CommandLineTools"
	appleCLTRuntimeToken                      = "MACEMU_APPLE_CLT_RUNTIME_V1_OK"
	appleCLTProfileSHA256                     = "b7ddb7fb73f1d6b5b3c1fdf0d6bd6ee72f9be0b3aea4c363b7d9768f996a47df"
	appleSDKProfileSHA256                     = "cdc55cafa45e72007d754f8250d2d09c40c49c689a9c388142fb87ba36cfe7b2"
	appleCLTStreamerSHA256                    = "7424a1c282735cc97f36ee622aa1ec63723db382dc8205a99e7295efd9f221ec"
	appleSDKStreamerSHA256                    = "a43225947c8d5024190b2a918e152076035fc7b09ce962fb625d4c9aa3b15b12"
	appleCLTArtifactSHA256                    = "43c15c1f952c7a4c1a8f67c6b46350b83e217c610d7d3c14aa09e88bb251a4b6"
	appleSDKArtifactSHA256                    = "ba3453d62b3d2babf67f3a4a44e8073d6555c85f114856f4390a1f53bd76e24a"
	appleCLTTreeSHA256                        = "ab0148738632151dea4f46e76f0b625c02b518b1e1c20acfda3af61e87b2a461"
	appleSDKTreeSHA256                        = "b9c8890e393104735c7df3f0ae6f24a4f86feba27a1ab52606292ce7c3235f6f"
)

// AppleToolchainStreamRequest identifies the trusted in-repository range
// streamers and one host-key-pinned macOS guest. The producer's tar stream is
// piped directly to guest tar; no installer or subset archive is materialized
// on the Cloud host.
type AppleToolchainStreamRequest struct {
	SSHProgram           string
	PythonProgram        string
	ResourceRoot         string
	Port                 int
	Credentials          Credentials
	RunDir               string
	ExpectedOSVersion    string
	ExpectedOSBuild      string
	ExpectedArchitecture string
	BuildVolumeStorage   string
	Timeout              time.Duration
}

// AppleToolchainStreamResult reports only the pinned package/tree identities
// that were verified by the range streamers and guest validation markers.
type AppleToolchainStreamResult struct {
	ProfileID             string `json:"profile_id"`
	CompilerToolchainID   string `json:"compiler_toolchain_id"`
	CompilerPackageSHA256 string `json:"compiler_package_sha256"`
	CompilerTreeSHA256    string `json:"compiler_tree_sha256"`
	CompilerTreeBytes     uint64 `json:"compiler_tree_bytes"`
	SDKPackageSHA256      string `json:"sdk_package_sha256"`
	SDKTreeSHA256         string `json:"sdk_tree_sha256"`
	SDKTreeBytes          uint64 `json:"sdk_tree_bytes"`
	BuildVolume           string `json:"build_volume"`
	BuildVolumeMaxBytes   uint64 `json:"build_volume_max_bytes"`
	BuildVolumeStorage    string `json:"build_volume_storage"`
}

// AppleCLTRuntimeEvidence records the pinned compiler and SDK paths that
// managed jobs invoke directly with an explicit SDK.
type AppleCLTRuntimeEvidence struct {
	SwiftCompilerPath string `json:"swift_compiler_path"`
	SDKPath           string `json:"sdk_path"`
	CompilerVersion   string `json:"compiler_version"`
}

// VerifyAppleCLTRuntime confirms that the range-streamed compiler and SDK are
// usable from the guest build volume. It does not require a full Xcode or CLT
// developer-directory installation.
func VerifyAppleCLTRuntime(ctx context.Context, request Request) (AppleCLTRuntimeEvidence, error) {
	if ctx == nil {
		return AppleCLTRuntimeEvidence{}, probeError("APPLE_CLT_RUNTIME_INVALID", errors.New("context is required"))
	}
	if err := ctx.Err(); err != nil {
		return AppleCLTRuntimeEvidence{}, err
	}
	if request.Timeout <= 0 || request.Timeout > maximumSSHTimeout {
		return AppleCLTRuntimeEvidence{}, probeError("APPLE_CLT_RUNTIME_INVALID", errors.New("runtime verification timeout is outside the bounded SSH operation window"))
	}
	if err := validateRequest(request); err != nil {
		return AppleCLTRuntimeEvidence{}, probeError("APPLE_CLT_RUNTIME_INVALID", err)
	}

	operation, cancel := context.WithTimeout(ctx, request.Timeout)
	defer cancel()
	command := exec.CommandContext(operation, request.SSHProgram, sshCommandArgs(request, appleCLTRuntimeVerificationCommand())...)
	command.Dir = request.RunDir
	command.Env = []string{"HOME=" + request.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	stdout := &boundedBuffer{limit: 4096}
	stderr := &boundedBuffer{limit: 64 << 10}
	command.Stdout = stdout
	command.Stderr = stderr
	if err := command.Run(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return AppleCLTRuntimeEvidence{}, ctxErr
		}
		if errors.Is(operation.Err(), context.DeadlineExceeded) {
			return AppleCLTRuntimeEvidence{}, context.DeadlineExceeded
		}
		if stdout.Overflow || stderr.Overflow {
			return AppleCLTRuntimeEvidence{}, errors.New("Apple CLT runtime diagnostics exceeded the bounded output limit")
		}
		return AppleCLTRuntimeEvidence{}, fmt.Errorf("verify the pinned Apple CLT runtime: %w%s", err, formatAppleStreamDiagnostic(stderr.String()))
	}
	if stdout.Overflow || stderr.Overflow {
		return AppleCLTRuntimeEvidence{}, errors.New("Apple CLT runtime diagnostics exceeded the bounded output limit")
	}
	lines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
	expectedCompiler := filepath.Join(appleCLTStreamedPath, "usr/bin/swiftc")
	expectedSDK := filepath.Join(appleToolchainBuildVolume, "SDKs/MacOSX15.5.sdk")
	if len(lines) != 4 || lines[0] != appleCLTRuntimeToken || lines[1] != expectedCompiler ||
		lines[2] != expectedSDK || !strings.Contains(lines[3], "Apple Swift version 6.1.2") {
		return AppleCLTRuntimeEvidence{}, errors.New("guest did not return the expected pinned Apple CLT compiler and SDK evidence")
	}
	return AppleCLTRuntimeEvidence{SwiftCompilerPath: lines[1], SDKPath: lines[2], CompilerVersion: lines[3]}, nil
}

func appleCLTRuntimeVerificationCommand() string {
	return `set -eu
step=verify_clt_tree
failure_handler() {
	exit_code=$?
	if [ "$exit_code" -ne 0 ]; then
		/usr/bin/printf 'MACEMU_APPLE_CLT_RUNTIME_FAILURE step=%s status=%s\n' "$step" "$exit_code" >&2
	fi
	exit "$exit_code"
}
trap failure_handler EXIT
clt='/Volumes/MacEmuBuild/Library/Developer/CommandLineTools'
sdk='/Volumes/MacEmuBuild/SDKs/MacOSX15.5.sdk'
marker='/Volumes/MacEmuBuild/.macemu-cltools-swift-6.1.2-validated.json'
/bin/test -x "$clt/usr/bin/swiftc"
step=check_marker_presence
/bin/test -s "$marker"
step=check_package_digest
/usr/bin/grep -Fq '"artifact_sha256":"43c15c1f952c7a4c1a8f67c6b46350b83e217c610d7d3c14aa09e88bb251a4b6"' "$marker"
step=check_tree_digest
/usr/bin/grep -Fq '"selected_tree_sha256":"ab0148738632151dea4f46e76f0b625c02b518b1e1c20acfda3af61e87b2a461"' "$marker"
step=verify_sdk_marker
/bin/test -s "$sdk/.macemu-sdk-package-validated.json"
/usr/bin/grep -Fq '"artifact_sha256":"ba3453d62b3d2babf67f3a4a44e8073d6555c85f114856f4390a1f53bd76e24a"' "$sdk/.macemu-sdk-package-validated.json"
/usr/bin/grep -Fq '"selected_tree_sha256":"b9c8890e393104735c7df3f0ae6f24a4f86feba27a1ab52606292ce7c3235f6f"' "$sdk/.macemu-sdk-package-validated.json"
step=verify_sdk_settings
/bin/test -s "$sdk/SDKSettings.plist"
sdk_version=$(/usr/libexec/PlistBuddy -c 'Print :Version' "$sdk/SDKSettings.plist")
[ "$sdk_version" = 15.5 ]
step=verify_swiftc_version
if compiler_output=$("$clt/usr/bin/swiftc" --version 2>&1); then :; else exit 1; fi
compiler_version=$(/usr/bin/printf '%s\n' "$compiler_output" | /usr/bin/grep -F 'Apple Swift version 6.1.2' | /usr/bin/head -n 1 || true)
if [ -z "$compiler_version" ]; then
	/usr/bin/printf 'streamed compiler did not report pinned Apple Swift 6.1.2: %s\n' "$compiler_output" >&2
	exit 1
fi
step=report_success
/usr/bin/printf '%s\n%s\n%s\n%s\n' 'MACEMU_APPLE_CLT_RUNTIME_V1_OK' "$clt/usr/bin/swiftc" "$sdk" "$compiler_version"`
}

// StreamAppleToolchain validates the pinned local streamer/profile resources,
// requires the selected guest APFS build volume, and streams both
// selected Apple package subsets directly into that volume over strict SSH.
func StreamAppleToolchain(ctx context.Context, request AppleToolchainStreamRequest) (AppleToolchainStreamResult, error) {
	if ctx == nil {
		return AppleToolchainStreamResult{}, probeError("APPLE_TOOLCHAIN_STREAM_INVALID", errors.New("context is required"))
	}
	var err error
	if err := ctx.Err(); err != nil {
		return AppleToolchainStreamResult{}, err
	}
	if request.BuildVolumeStorage == "" {
		request.BuildVolumeStorage = appleToolchainBuildVolumeStorage
	}
	if request.BuildVolumeStorage != "guest-root-apfs-sparse-image" && request.BuildVolumeStorage != "guest-ram-apfs" {
		return AppleToolchainStreamResult{}, probeError("APPLE_TOOLCHAIN_STREAM_INVALID", errors.New("build-volume storage mode is invalid"))
	}
	if request.Timeout <= 0 || request.Timeout > appleToolchainStreamTimeout {
		return AppleToolchainStreamResult{}, probeError("APPLE_TOOLCHAIN_STREAM_INVALID", fmt.Errorf("stream timeout must be between 1ns and %s", appleToolchainStreamTimeout))
	}
	if request.PythonProgram == "" {
		request.PythonProgram, err = exec.LookPath("python3")
		if err != nil {
			return AppleToolchainStreamResult{}, probeError("APPLE_TOOLCHAIN_STREAM_INVALID", errors.New("Python 3 interpreter is unavailable"))
		}
	}
	request.PythonProgram, err = filepath.EvalSymlinks(request.PythonProgram)
	if err != nil {
		return AppleToolchainStreamResult{}, probeError("APPLE_TOOLCHAIN_STREAM_INVALID", errors.New("Python 3 interpreter path cannot be resolved"))
	}
	request.PythonProgram, err = filepath.Abs(request.PythonProgram)
	if err != nil {
		return AppleToolchainStreamResult{}, probeError("APPLE_TOOLCHAIN_STREAM_INVALID", errors.New("Python 3 interpreter path cannot be resolved"))
	}
	sshRequest := Request{
		SSHProgram: request.SSHProgram, Port: request.Port, Credentials: request.Credentials,
		RunDir: request.RunDir, ExpectedOSVersion: request.ExpectedOSVersion,
		ExpectedOSBuild: request.ExpectedOSBuild, ExpectedArchitecture: request.ExpectedArchitecture,
		Timeout: min(request.Timeout, maximumSSHTimeout),
	}
	if err := validateRequest(sshRequest); err != nil {
		return AppleToolchainStreamResult{}, probeError("APPLE_TOOLCHAIN_STREAM_INVALID", err)
	}
	if err := requireRegularExecutable(request.PythonProgram); err != nil {
		return AppleToolchainStreamResult{}, probeError("APPLE_TOOLCHAIN_STREAM_INVALID", errors.New("pinned Python interpreter is unavailable"))
	}
	root, err := filepath.Abs(request.ResourceRoot)
	if err != nil || filepath.Clean(root) != root {
		return AppleToolchainStreamResult{}, probeError("APPLE_TOOLCHAIN_STREAM_INVALID", errors.New("streamer resource root must be an absolute clean directory"))
	}
	rootInfo, err := os.Lstat(root)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return AppleToolchainStreamResult{}, probeError("APPLE_TOOLCHAIN_STREAM_INVALID", errors.New("streamer resource root is missing or unsafe"))
	}
	request.ResourceRoot = root
	if err := requirePrivateDirectory(request.RunDir); err != nil {
		return AppleToolchainStreamResult{}, probeError("APPLE_TOOLCHAIN_STREAM_INVALID", err)
	}
	cltScript, cltProfile, err := validateAppleStreamerResources(root,
		"scripts/stream-apple-cltools-subset.py", appleCLTStreamerSHA256,
		"profiles/toolchains/apple-cltools-swift-6.1.2-macos15.5.json", appleCLTProfileSHA256)
	if err != nil {
		return AppleToolchainStreamResult{}, probeError("APPLE_TOOLCHAIN_STREAM_INVALID", err)
	}
	sdkScript, sdkProfile, err := validateAppleStreamerResources(root,
		"scripts/stream-macos-sdk-subset.py", appleSDKStreamerSHA256,
		"profiles/toolchains/apple-macos15.5-sdk.json", appleSDKProfileSHA256)
	if err != nil {
		return AppleToolchainStreamResult{}, probeError("APPLE_TOOLCHAIN_STREAM_INVALID", err)
	}
	if _, err := secureFileSHA256(request.Credentials.IdentityFile); err != nil {
		return AppleToolchainStreamResult{}, probeError("SSH_CREDENTIAL_UNAVAILABLE", errors.New("inspect private key"))
	}
	if _, err := secureFileSHA256(request.Credentials.KnownHostsFile); err != nil {
		return AppleToolchainStreamResult{}, probeError("SSH_HOST_KEY_UNAVAILABLE", errors.New("inspect pinned host keys"))
	}
	volumeCheck := appleToolchainBuildVolumeCheckCommand()
	checkCtx, cancelCheck := context.WithTimeout(ctx, sshRequest.Timeout)
	checkErr := runAppleToolchainSSH(checkCtx, sshRequest, volumeCheck, nil)
	cancelCheck()
	if checkErr != nil {
		return AppleToolchainStreamResult{}, probeError("TOOLCHAIN_BUILD_VOLUME_UNAVAILABLE", fmt.Errorf("guest APFS sparse build volume check failed: %w", checkErr))
	}
	cltCommand := appleToolchainExtractCommand(
		appleToolchainBuildVolume, "Library/Developer/CommandLineTools", ".",
		".macemu-cltools-swift-6.1.2-validated.json",
		appleCLTArtifactSHA256, appleCLTTreeSHA256,
		"usr/bin/swiftc", true,
		"MACEMU_APPLE_CLT_STREAM_V1_OK",
	)
	if err := streamApplePackage(ctx, request, sshRequest, request.PythonProgram, cltScript, cltProfile, cltCommand, "MACEMU_APPLE_CLT_STREAM_V1_OK"); err != nil {
		return AppleToolchainStreamResult{}, probeError("APPLE_CLT_STREAM_FAILED", err)
	}
	sdkTarget := filepath.Join(appleToolchainBuildVolume, "SDKs")
	sdkCommand := appleToolchainExtractCommand(
		sdkTarget, "MacOSX15.5.sdk", "MacOSX15.5.sdk",
		"MacOSX15.5.sdk/.macemu-sdk-package-validated.json",
		appleSDKArtifactSHA256, appleSDKTreeSHA256,
		"SDKSettings.plist", false,
		"MACEMU_APPLE_SDK_STREAM_V1_OK",
	)
	if err := streamApplePackage(ctx, request, sshRequest, request.PythonProgram, sdkScript, sdkProfile, sdkCommand, "MACEMU_APPLE_SDK_STREAM_V1_OK"); err != nil {
		return AppleToolchainStreamResult{}, probeError("APPLE_SDK_STREAM_FAILED", err)
	}
	return AppleToolchainStreamResult{
		ProfileID:             "apple-clt-16.4-swift-6.1.2-sdk-15.5",
		CompilerToolchainID:   "apple-cltools-swift-6.1.2-macos15.5",
		CompilerPackageSHA256: appleCLTArtifactSHA256, CompilerTreeSHA256: appleCLTTreeSHA256,
		CompilerTreeBytes: 819223266, SDKPackageSHA256: appleSDKArtifactSHA256,
		SDKTreeSHA256: appleSDKTreeSHA256, SDKTreeBytes: 101476716,
		BuildVolume: appleToolchainBuildVolume, BuildVolumeMaxBytes: appleToolchainBuildVolumeMaxBytes,
		BuildVolumeStorage: request.BuildVolumeStorage,
	}, nil
}

func appleToolchainBuildVolumeCheckCommand() string {
	return fmt.Sprintf("set -eu; attempt=0; while [ \"$attempt\" -lt %d ]; do "+
		"if /sbin/mount | /usr/bin/grep -F 'on %s (apfs,' >/dev/null; then "+
		"if ! /bin/test -d '%s'; then /usr/bin/printf 'MACEMU_BUILD_VOLUME_PATH_MISSING\\n' >&2; exit 1; fi; "+
		"if ! /bin/test -w '%s'; then /usr/bin/printf 'MACEMU_BUILD_VOLUME_NOT_WRITABLE\\n' >&2; exit 1; fi; "+
		"available_kib=$(/bin/df -Pk '%s' | /usr/bin/awk 'NR == 2 { print $4 }'); "+
		"case \"$available_kib\" in ''|*[!0-9]*) /usr/bin/printf 'MACEMU_BUILD_VOLUME_DF_INVALID\\n' >&2; exit 1 ;; esac; "+
		"if [ \"$available_kib\" -lt 1048576 ]; then /usr/bin/printf 'MACEMU_BUILD_VOLUME_LOW_SPACE\\n' >&2; exit 1; fi; "+
		"/usr/bin/printf 'MACEMU_BUILD_VOLUME_READY\\n'; exit 0; fi; "+
		"attempt=$((attempt + 1)); /bin/sleep 1; done; "+
		"/usr/bin/printf 'MACEMU_BUILD_VOLUME_NOT_MOUNTED\\n' >&2; exit 1",
		appleToolchainBuildVolumeReadyWaitSeconds,
		appleToolchainBuildVolume, appleToolchainBuildVolume, appleToolchainBuildVolume,
		appleToolchainBuildVolume,
	)
}

func validateAppleStreamerResources(root, scriptRelative, scriptDigest, profileRelative, profileDigest string) (string, string, error) {
	paths := []string{scriptRelative, profileRelative}
	for index, relative := range paths {
		if filepath.IsAbs(relative) || filepath.Clean(relative) != relative || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return "", "", errors.New("Apple streamer resource path is invalid")
		}
		path := filepath.Join(root, relative)
		if filepath.Clean(path) != path || !pathWithin(root, path) {
			return "", "", errors.New("Apple streamer resource path is invalid")
		}
		current := root
		parts := strings.Split(relative, string(filepath.Separator))
		for partIndex, part := range parts {
			current = filepath.Join(current, part)
			info, err := os.Lstat(current)
			if err != nil || info.Mode()&os.ModeSymlink != 0 ||
				partIndex < len(parts)-1 && !info.IsDir() || partIndex == len(parts)-1 && !info.Mode().IsRegular() {
				return "", "", errors.New("pinned Apple streamer resource is missing or unsafe")
			}
		}
		want := scriptDigest
		if index == 1 {
			want = profileDigest
		}
		actual, err := pinnedResourceSHA256(path)
		if err != nil || actual != want {
			return "", "", errors.New("pinned Apple streamer resource digest mismatch")
		}
		paths[index] = path
	}
	return paths[0], paths[1], nil
}

// pinnedResourceSHA256 checks immutable public resources without applying the
// restrictive mode bits required for private SSH credentials. Repository
// scripts are intentionally executable and readable by other users.
func pinnedResourceSHA256(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", errors.New("pinned resource must be a regular non-symlink file")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !os.SameFile(info, opened) {
		return "", errors.New("pinned resource changed while opening")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func appleToolchainExtractCommand(destination, treeRoot, archiveRoot, marker, packageDigest, treeDigest, requiredPath string, requiredExecutable bool, successToken string) string {
	markerPath := filepath.Join(destination, marker)
	treePath := filepath.Join(destination, treeRoot)
	requiredCheck := "/bin/test -s "
	if requiredExecutable {
		requiredCheck = "/bin/test -x "
	}
	stageTemplate := filepath.Join(destination, ".macemu-stream.XXXXXX")
	stageMarker := filepath.Join("$stage", marker)
	stageRequired := filepath.Join("$stage", archiveRoot, requiredPath)
	// Validate the archive's selected root before replacing an installed tree.
	// CLT selection starts at usr/, while the SDK selection keeps its SDK folder.
	command := "set -eu; step=prepare_destination; " +
		`failure_handler() { exit_code=$?; if [ "$exit_code" -ne 0 ]; then /usr/bin/printf 'MACEMU_APPLE_STREAM_FAILURE step=%s status=%s\n' "$step" "$exit_code" >&2; fi; if [ -n "${stage:-}" ]; then /bin/rm -rf "$stage"; fi; exit "$exit_code"; }; trap failure_handler EXIT` +
		"; /bin/mkdir -p " + shellQuote(destination) +
		"; step=clear_validation_marker; /bin/rm -f " + shellQuote(markerPath) +
		"; step=create_stage; stage=$(/usr/bin/mktemp -d " + shellQuote(stageTemplate) + ")" +
		`; step=extract_tar; /usr/bin/tar -xzf - -C "$stage"` +
		`; step=check_marker; /bin/test -s "` + stageMarker + `"` +
		"; step=check_package_digest; /usr/bin/grep -Fq " + shellQuote(`"artifact_sha256":"`+packageDigest+`"`) + ` "` + stageMarker + `"` +
		"; step=check_tree_digest; /usr/bin/grep -Fq " + shellQuote(`"selected_tree_sha256":"`+treeDigest+`"`) + ` "` + stageMarker + `"` +
		"; step=check_required_asset; " + requiredCheck + `"` + stageRequired + `"` +
		"; step=replace_old_tree; /bin/rm -rf " + shellQuote(treePath) +
		"; step=prepare_install_parent; /bin/mkdir -p " + shellQuote(filepath.Dir(treePath))
	if archiveRoot == "." {
		command += `; step=install_marker; /bin/mv "` + stageMarker + `" ` + shellQuote(markerPath) +
			`; step=install_tree; /bin/mv "$stage" ` + shellQuote(treePath)
	} else {
		command += `; step=install_tree; /bin/mv "` + filepath.Join("$stage", archiveRoot) + `" ` + shellQuote(treePath)
	}
	return command + `; step=report_success; /usr/bin/printf '%s\n' ` + shellQuote(successToken)
}

func streamApplePackage(ctx context.Context, request AppleToolchainStreamRequest, sshRequest Request, python, script, profile, remoteCommand, successToken string) error {
	operation, cancel := context.WithTimeout(ctx, request.Timeout)
	defer cancel()
	consumer := exec.CommandContext(operation, request.SSHProgram, sshCommandArgs(sshRequest, remoteCommand)...)
	consumer.Dir = request.RunDir
	consumer.Env = []string{"HOME=" + request.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	consumerStdin, err := consumer.StdinPipe()
	if err != nil {
		return errors.New("open authenticated guest stream")
	}
	producer := exec.CommandContext(operation, python, script, "--profile", profile)
	producer.Dir = request.ResourceRoot
	producer.Env = appleStreamerEnvironment()
	producer.Stdout = consumerStdin
	producerStderr := &boundedBuffer{limit: 64 << 10}
	producer.Stderr = producerStderr
	consumerStdout := &boundedBuffer{limit: 4096}
	consumerStderr := &boundedBuffer{limit: 64 << 10}
	consumer.Stdout = consumerStdout
	consumer.Stderr = consumerStderr
	if err := consumer.Start(); err != nil {
		_ = consumerStdin.Close()
		return errors.New("start authenticated guest extraction")
	}
	if err := producer.Start(); err != nil {
		_ = consumerStdin.Close()
		_ = consumer.Wait()
		return errors.New("start pinned Apple range streamer")
	}
	producerDone := make(chan error, 1)
	go func() {
		err := producer.Wait()
		_ = consumerStdin.Close()
		producerDone <- err
	}()
	consumerErr := consumer.Wait()
	if consumerErr != nil {
		// Close only the guest's input pipe. Canceling the shared operation here
		// can kill the range producer before it reports its own failure (for
		// example, an incomplete SDK stream that made the guest marker check
		// fail). Waiting for the producer preserves the original source error;
		// a producer blocked on the pipe will observe the close and exit.
		_ = consumerStdin.Close()
	}
	producerErr := <-producerDone
	if err := ctx.Err(); err != nil {
		return err
	}
	if errors.Is(operation.Err(), context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	if producerStderr.Overflow || consumerStdout.Overflow || consumerStderr.Overflow {
		return errors.New("Apple package stream diagnostics exceeded the bounded output limit")
	}
	if consumerErr != nil {
		guestDiagnostic := formatAppleStreamDiagnostic(consumerStderr.String())
		if producerErr != nil {
			return fmt.Errorf("authenticated guest tar extraction or marker verification failed: %w%s; pinned range streamer: %v%s",
				consumerErr, guestDiagnostic, producerErr, formatAppleStreamDiagnostic(producerStderr.String()))
		}
		return fmt.Errorf("authenticated guest tar extraction or marker verification failed: %w%s",
			consumerErr, guestDiagnostic)
	}
	if producerErr != nil {
		return fmt.Errorf("pinned Apple range streamer failed before completing package verification: %w%s",
			producerErr, formatAppleStreamDiagnostic(producerStderr.String()))
	}
	if err := operation.Err(); err != nil {
		return err
	}
	if consumerStdout.String() != successToken+"\n" {
		return errors.New("guest did not return the expected streamed-package validation token")
	}
	return nil
}

func formatAppleStreamDiagnostic(output string) string {
	output = strings.ToValidUTF8(output, "�")
	output = strings.Map(func(value rune) rune {
		if unicode.IsControl(value) && !unicode.IsSpace(value) {
			return -1
		}
		if unicode.IsSpace(value) {
			return ' '
		}
		return value
	}, output)
	output = strings.Join(strings.Fields(output), " ")
	if len(output) > 1024 {
		output = strings.ToValidUTF8(output[:1024], "�") + "…"
	}
	if output == "" {
		return ""
	}
	return ": " + output
}

func runAppleToolchainSSH(ctx context.Context, request Request, remoteCommand string, stdin io.Reader) error {
	command := exec.CommandContext(ctx, request.SSHProgram, sshCommandArgs(request, remoteCommand)...)
	command.Dir = request.RunDir
	command.Env = []string{"HOME=" + request.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	command.Stdin = stdin
	stdout := &boundedBuffer{limit: 4096}
	stderr := &boundedBuffer{limit: 64 << 10}
	command.Stdout = stdout
	command.Stderr = stderr
	if err := command.Run(); err != nil || stdout.Overflow || stderr.Overflow {
		diagnostic := stderr.String()
		for marker, reason := range map[string]string{
			"MACEMU_BUILD_VOLUME_PATH_MISSING": "build-volume mount path is missing",
			"MACEMU_BUILD_VOLUME_NOT_WRITABLE": "build volume is not writable",
			"MACEMU_BUILD_VOLUME_DF_INVALID":   "build-volume free-space check returned invalid data",
			"MACEMU_BUILD_VOLUME_LOW_SPACE":    "build volume has less than 1 GiB free",
			"MACEMU_BUILD_VOLUME_NOT_MOUNTED":  "build volume did not mount before the boot wait expired",
		} {
			if strings.Contains(diagnostic, marker) {
				return errors.New(reason)
			}
		}
		return errors.New("authenticated guest command failed")
	}
	if stdout.String() != "MACEMU_BUILD_VOLUME_READY\n" {
		return errors.New("guest build-volume check did not return its ready token")
	}
	return nil
}

func appleStreamerEnvironment() []string {
	env := []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "PYTHONUNBUFFERED=1"}
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"} {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	return env
}

func pathWithin(root, path string) bool {
	relative, err := filepath.Rel(root, path)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative)
}
