package guestprobe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/macho"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/readiness"
)

const (
	maximumNativeSmokeSSHOutput          = 3 << 20
	maximumNativeSmokeText               = 128 << 10
	maximumNativeSmokeSSHFailure         = 4 << 10
	MaxNativeSmokeExecutableBytes        = 2 << 20
	maximumNativeSmokeSSHTimeout         = 4 * time.Hour
	maximumNativeSmokeModuleCacheSeedKiB = 128 << 10
)

// NativeSmokeResult holds the fixed-profile observation and the guest-built
// executable returned over the same authenticated SSH channel. The executable
// is kept separate from the journal observation so callers can persist it as
// a run artifact without embedding binary bytes in JSON.
type NativeSmokeResult struct {
	Observation readiness.Observation
	Evaluation  readiness.Evaluation
	Executable  []byte
}

// ProbeNativeSmoke transfers the locked Swift source to the authenticated
// guest, compiles and executes it there, and returns bounded machine-readable
// evidence plus the resulting executable. It does not mark a run ready; the
// supervisor must validate and durably record the returned evidence.
func ProbeNativeSmoke(ctx context.Context, request Request) (NativeSmokeResult, error) {
	if ctx == nil {
		return NativeSmokeResult{}, probeError("NATIVE_SMOKE_INVALID", errors.New("nil context"))
	}
	if request.Timeout > maximumNativeSmokeSSHTimeout {
		return NativeSmokeResult{}, probeError("NATIVE_SMOKE_INVALID", fmt.Errorf("native-smoke SSH timeout exceeds %s", maximumNativeSmokeSSHTimeout))
	}
	validationRequest := request
	if validationRequest.Timeout > maximumSSHTimeout {
		validationRequest.Timeout = maximumSSHTimeout
	}
	if err := validateRequest(validationRequest); err != nil {
		code := probeValidationCode(err)
		if code == "SSH_PROBE_INVALID" {
			code = "NATIVE_SMOKE_INVALID"
		}
		return NativeSmokeResult{}, probeError(code, err)
	}
	profile := readiness.NativeSmokeV1()
	if err := profile.Validate(); err != nil {
		return NativeSmokeResult{}, probeError("NATIVE_SMOKE_INVALID", err)
	}
	if _, err := secureFileSHA256(request.Credentials.IdentityFile); err != nil {
		return NativeSmokeResult{}, probeError("SSH_CREDENTIAL_UNAVAILABLE", fmt.Errorf("inspect private key: %w", err))
	}
	if _, err := secureFileSHA256(request.Credentials.KnownHostsFile); err != nil {
		return NativeSmokeResult{}, probeError("SSH_HOST_KEY_UNAVAILABLE", fmt.Errorf("inspect pinned host keys: %w", err))
	}
	nonce, err := probeNonce()
	if err != nil {
		return NativeSmokeResult{}, probeError("NATIVE_SMOKE_FAILED", fmt.Errorf("create probe nonce: %w", err))
	}
	probeCtx, cancel := context.WithTimeout(ctx, request.Timeout)
	defer cancel()
	stdout := &boundedBuffer{limit: maximumNativeSmokeSSHOutput}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	cmd := exec.CommandContext(probeCtx, request.SSHProgram, sshCommandArgs(request, nativeSmokeScript(nonce))...)
	cmd.Dir = request.RunDir
	cmd.Env = []string{"HOME=" + request.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(profile.Source)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return NativeSmokeResult{}, classifyNativeSmokeSSHFailure(ctx, probeCtx, err, stderr.String())
	}
	if stdout.Overflow || stderr.Overflow {
		return NativeSmokeResult{}, probeError("NATIVE_SMOKE_OUTPUT_TOO_LARGE", errors.New("native-smoke SSH response exceeded its output limit"))
	}
	fields, err := parseNativeSmokeResponse(stdout.String())
	if err != nil {
		return NativeSmokeResult{}, probeError("NATIVE_SMOKE_PROTOCOL_INVALID", err)
	}
	observation, executable, err := decodeNativeSmokeObservation(fields, request)
	if err != nil {
		return NativeSmokeResult{}, probeError("NATIVE_SMOKE_PROTOCOL_INVALID", err)
	}
	evaluation := readiness.EvaluateNativeSmokeV1(observation)
	return NativeSmokeResult{Observation: observation, Evaluation: evaluation, Executable: executable}, nil
}

func nativeSmokeScript(nonce string) string {
	// nonce is generated locally as lowercase hex; it is the only dynamic value
	// interpolated into this fixed shell program.
	dir := "/Volumes/MacEmuBuild/macemu-native-smoke-v1-" + nonce
	source := dir + "/native-smoke-v1.swift"
	return "set -eu\n" +
		"export LC_ALL=C\n" +
		"umask 077\n" +
		"if [ ! -d '/Volumes/MacEmuBuild' ] || [ ! -w '/Volumes/MacEmuBuild' ]; then printf '%s\\n' 'native-smoke APFS build volume is unavailable or not writable' >&2; exit 1; fi\n" +
		"run_dir='" + dir + "'\n" +
		"source='" + source + "'\n" +
		"/bin/mkdir \"$run_dir\"\n" +
		"trap '/bin/rm -rf \"$run_dir\"; if [ -n \"${compiler_tmp_dir:-}\" ]; then /bin/rm -rf \"$compiler_tmp_dir\"; fi' 0\n" +
		"compiler_tmp_root='/Volumes/MacEmuBuild'\n" +
		"compiler_tmp_dir=$(/usr/bin/mktemp -d \"$compiler_tmp_root/.macemu-native-smoke-tmp.XXXXXX\")\n" +
		"executable=\"$compiler_tmp_dir/native-smoke-v1\"\n" +
		"export TMPDIR=\"$compiler_tmp_dir\"\n" +
		"/bin/cat > \"$source\"\n" +
		"source_sha256=$(/usr/bin/shasum -a 256 \"$source\" | /usr/bin/awk '{print $1}')\n" +
		"clt_swiftc='" + readiness.NativeSmokeV1AppleCLTSwiftcPath + "'\n" +
		"if /usr/bin/xcrun --toolchain '" + readiness.NativeSmokeV1ToolchainID + "' --find swiftc >/dev/null 2>&1; then\n" +
		"  selected_toolchain='" + readiness.NativeSmokeV1ToolchainID + "'\n" +
		"  xcrun_toolchain() { /usr/bin/xcrun --toolchain '" + readiness.NativeSmokeV1ToolchainID + "' \"$@\"; }\n" +
		"elif [ -x \"$clt_swiftc\" ]; then\n" +
		"  selected_toolchain='" + readiness.NativeSmokeV1AppleCLTToolchainID + "'\n" +
		"  xcrun_toolchain() { [ \"$1\" = swiftc ] || return 127; shift; \"$clt_swiftc\" \"$@\"; }\n" +
		"else\n" +
		"  selected_toolchain='default'\n" +
		"  xcrun_toolchain() { /usr/bin/xcrun \"$@\"; }\n" +
		"fi\n" +
		"compiler_status=0\n" +
		"compiler_error=''\n" +
		"if compiler_version=$(xcrun_toolchain swiftc --version 2>&1); then :; else compiler_status=$?; compiler_error=$compiler_version; compiler_version=''; fi\n" +
		"sdk_path='" + readiness.NativeSmokeV1SDKPath + "'\n" +
		"sdk_status=0\n" +
		"sdk_error=''\n" +
		"if sdk_identity=$(/usr/libexec/PlistBuddy -c 'Print :Version' \"$sdk_path/SDKSettings.plist\" 2>&1); then\n" +
		"  if [ \"$sdk_identity\" != '" + readiness.NativeSmokeV1SDKVersion + "' ]; then sdk_status=1; sdk_error='pinned macOS SDK version mismatch'; fi\n" +
		"else sdk_status=$?; sdk_error=$sdk_identity; sdk_identity=''; fi\n" +
		"module_cache_root='/Volumes/MacEmuBuild/Library/Caches/MacEmu/native-smoke-v1'\n" +
		"module_cache_path=\"$module_cache_root/${selected_toolchain}-sdk-" + readiness.NativeSmokeV1SDKVersion + "\"\n" +
		"module_cache_status=0\n" +
		"if /bin/mkdir -p \"$module_cache_path\" 2> \"$run_dir/module-cache.stderr\"; then :; else module_cache_status=$?; fi\n" +
		"module_cache_seed_root='/Users/macemu/Library/Caches/MacEmu/native-smoke-v1-seed'\n" +
		"module_cache_seed_path=\"$module_cache_seed_root/${selected_toolchain}-sdk-" + readiness.NativeSmokeV1SDKVersion + "\"\n" +
		"if [ \"$module_cache_status\" -eq 0 ] && [ -d \"$module_cache_seed_root\" ] && [ ! -L \"$module_cache_seed_root\" ] && [ -d \"$module_cache_seed_path\" ] && [ ! -L \"$module_cache_seed_path\" ]; then\n" +
		"  module_cache_files=$(/usr/bin/find \"$module_cache_path\" -type f -print -quit 2>/dev/null || true)\n" +
		"  seed_bytes=$(/usr/bin/du -sk \"$module_cache_seed_path\" 2>/dev/null | /usr/bin/awk 'NR == 1 { print $1 }')\n" +
		"  case \"$seed_bytes\" in ''|*[!0-9]*) seed_bytes=" + strconv.Itoa(maximumNativeSmokeModuleCacheSeedKiB+1) + " ;; esac\n" +
		"  seed_unsafe=$(/usr/bin/find \"$module_cache_seed_path\" ! -type d ! -type f -print -quit 2>/dev/null || true)\n" +
		"  if [ -z \"$module_cache_files\" ] && [ -z \"$seed_unsafe\" ] && [ \"$seed_bytes\" -le " + strconv.Itoa(maximumNativeSmokeModuleCacheSeedKiB) + " ]; then\n" +
		"    if ! /bin/cp -R \"$module_cache_seed_path\"/. \"$module_cache_path\"/ 2> \"$run_dir/module-cache-seed.stderr\"; then if /bin/rm -rf \"$module_cache_path\"; then /bin/mkdir -p \"$module_cache_path\" || true; fi; fi\n" +
		"  fi\n" +
		"fi\n" +
		"compile_target='" + readiness.NativeSmokeV1Target + "'\n" +
		"compile_status=0\n" +
		": > \"$run_dir/compile.stdout\"\n" +
		": > \"$run_dir/compile.stderr\"\n" +
		"if [ \"$compiler_status\" -ne 0 ]; then compile_status=$compiler_status; printf '%s\\n' \"$compiler_error\" >> \"$run_dir/compile.stderr\"\n" +
		"elif [ \"$sdk_status\" -ne 0 ]; then compile_status=$sdk_status; printf '%s\\n' \"$sdk_error\" >> \"$run_dir/compile.stderr\"\n" +
		"elif [ \"$module_cache_status\" -ne 0 ]; then compile_status=$module_cache_status; /bin/cat \"$run_dir/module-cache.stderr\" >> \"$run_dir/compile.stderr\"\n" +
		"elif xcrun_toolchain swiftc -module-cache-path \"$module_cache_path\" -sdk \"$sdk_path\" -target \"$compile_target\" \"$source\" -o \"$executable\" > \"$run_dir/compile.stdout\" 2> \"$run_dir/compile.stderr\"; then compile_status=0; else\n" +
		"  compile_status=$?\n" +
		"  if /usr/bin/grep -Fq 'PCH was compiled with module cache path' \"$run_dir/compile.stderr\"; then\n" +
		"    if /bin/rm -rf \"$module_cache_path\" \"$module_cache_seed_path\" && /bin/mkdir -p \"$module_cache_path\" 2> \"$run_dir/module-cache.stderr\"; then\n" +
		"      /bin/cp \"$run_dir/compile.stdout\" \"$run_dir/compile.retry-1.stdout\" 2>/dev/null || true\n" +
		"      /bin/cp \"$run_dir/compile.stderr\" \"$run_dir/compile.retry-1.stderr\" 2>/dev/null || true\n" +
		"      /bin/rm -f \"$executable\"\n" +
		"      : > \"$run_dir/compile.stdout\"\n" +
		"      : > \"$run_dir/compile.stderr\"\n" +
		"      if xcrun_toolchain swiftc -module-cache-path \"$module_cache_path\" -sdk \"$sdk_path\" -target \"$compile_target\" \"$source\" -o \"$executable\" > \"$run_dir/compile.stdout\" 2> \"$run_dir/compile.stderr\"; then compile_status=0; else compile_status=$?; fi\n" +
		"    else compile_status=$?; /bin/cat \"$run_dir/module-cache.stderr\" >> \"$run_dir/compile.stderr\"; fi\n" +
		"  fi\n" +
		"fi\n" +
		"if [ \"$compile_status\" -eq 0 ]; then\n" +
		"  if /usr/sbin/chown -R macemu:staff \"$module_cache_root\" 2> \"$run_dir/module-cache-owner.stderr\"; then\n" +
		"    seed_stage=''\n" +
		"    if /bin/mkdir -p \"$module_cache_seed_root\" && [ -d \"$module_cache_seed_root\" ] && [ ! -L \"$module_cache_seed_root\" ] && seed_stage=$(/usr/bin/mktemp -d \"$module_cache_seed_root/.stage.XXXXXX\" 2>/dev/null); then\n" +
		"      if /bin/cp -R \"$module_cache_path\"/. \"$seed_stage\"/ 2>/dev/null; then\n" +
		"        seed_bytes=$(/usr/bin/du -sk \"$seed_stage\" 2>/dev/null | /usr/bin/awk 'NR == 1 { print $1 }')\n" +
		"        case \"$seed_bytes\" in ''|*[!0-9]*) seed_bytes=" + strconv.Itoa(maximumNativeSmokeModuleCacheSeedKiB+1) + " ;; esac\n" +
		"        if [ \"$seed_bytes\" -le " + strconv.Itoa(maximumNativeSmokeModuleCacheSeedKiB) + " ]; then if /bin/rm -rf \"$module_cache_seed_path\" && /bin/mv \"$seed_stage\" \"$module_cache_seed_path\"; then seed_stage=''; fi; fi\n" +
		"      fi\n" +
		"      if [ -n \"$seed_stage\" ]; then /bin/rm -rf \"$seed_stage\" 2>/dev/null || true; fi\n" +
		"    fi\n" +
		"    for legacy_cache_path in \"/var/root/Library/Caches/MacEmu/native-smoke-v1/${selected_toolchain}-sdk-" + readiness.NativeSmokeV1SDKVersion + "\" \"/Users/macemu/Library/Caches/MacEmu/native-smoke-v1/shared/${selected_toolchain}-sdk-" + readiness.NativeSmokeV1SDKVersion + "\" \"/Users/macemu/Library/Caches/MacEmu/native-smoke-v1/${selected_toolchain}-sdk-" + readiness.NativeSmokeV1SDKVersion + "\"; do\n" +
		"      if [ \"$legacy_cache_path\" != \"$module_cache_path\" ] && [ -d \"$legacy_cache_path\" ]; then /bin/rm -rf \"$legacy_cache_path\" 2>/dev/null || true; fi\n" +
		"    done\n" +
		"  else compile_status=$?; /bin/cat \"$run_dir/module-cache-owner.stderr\" >> \"$run_dir/compile.stderr\"; fi\n" +
		"fi\n" +
		"/bin/cat \"$run_dir/compile.stdout\" \"$run_dir/compile.stderr\" > \"$run_dir/compile.output\"\n" +
		"executable_architecture=''\n" +
		"executable_sha256=''\n" +
		"executable_base64=''\n" +
		"execution_status=-1\n" +
		"if [ \"$compile_status\" -eq 0 ]; then\n" +
		"  executable_description=$(/usr/bin/file -b \"$executable\")\n" +
		"  case \"$executable_description\" in\n" +
		"    'Mach-O 64-bit executable arm64') executable_architecture='arm64' ;;\n" +
		"    *) printf 'unexpected native-smoke executable format: %s\\n' \"$executable_description\" >&2; exit 1 ;;\n" +
		"  esac\n" +
		"  executable_sha256=$(/usr/bin/shasum -a 256 \"$executable\" | /usr/bin/awk '{print $1}')\n" +
		"  if \"$executable\" \"$run_dir\" > \"$run_dir/execution.stdout\" 2> \"$run_dir/execution.stderr\"; then execution_status=0; else execution_status=$?; fi\n" +
		"  temporary_file=$(/usr/bin/find \"$run_dir\" -maxdepth 1 -type f -name '.macemu-native-smoke-v1-*' -print -quit)\n" +
		"  if [ -n \"$temporary_file\" ]; then\n" +
		"    execution_status=1\n" +
		"    printf '%s' 'native-smoke left a temporary file behind' >> \"$run_dir/execution.stderr\"\n" +
		"    /bin/rm -f \"$temporary_file\"\n" +
		"  fi\n" +
		"  executable_base64=$(/usr/bin/base64 < \"$executable\" | /usr/bin/tr -d '\\r\\n')\n" +
		"fi\n" +
		"emit_b64() { /usr/bin/printf '%s' \"$1\" | /usr/bin/base64 | /usr/bin/tr -d '\\r\\n'; }\n" +
		"emit_file_b64() { /usr/bin/base64 < \"$1\" | /usr/bin/tr -d '\\r\\n'; }\n" +
		"/usr/bin/printf '%s\\n' 'MACEMU_NATIVE_SMOKE_V1_RESULT'\n" +
		"/usr/bin/printf 'source_sha256=%s\\n' \"$source_sha256\"\n" +
		"/usr/bin/printf 'toolchain_id=%s\\n' \"$selected_toolchain\"\n" +
		"/usr/bin/printf 'compiler_version_b64='; emit_b64 \"$compiler_version\"; /usr/bin/printf '\\n'\n" +
		"/usr/bin/printf 'sdk_identity_b64='; emit_b64 \"$sdk_identity\"; /usr/bin/printf '\\n'\n" +
		"/usr/bin/printf 'sdk_path_b64='; emit_b64 \"$sdk_path\"; /usr/bin/printf '\\n'\n" +
		"/usr/bin/printf 'compile_target=%s\\n' \"$compile_target\"\n" +
		"/usr/bin/printf 'compiler_output_b64='; emit_file_b64 \"$run_dir/compile.output\"; /usr/bin/printf '\\n'\n" +
		"/usr/bin/printf 'compile_exit_code=%s\\n' \"$compile_status\"\n" +
		"/usr/bin/printf 'executable_architecture=%s\\n' \"$executable_architecture\"\n" +
		"/usr/bin/printf 'executable_sha256=%s\\n' \"$executable_sha256\"\n" +
		"/usr/bin/printf 'executable_base64=%s\\n' \"$executable_base64\"\n" +
		"/usr/bin/printf 'execution_exit_code=%s\\n' \"$execution_status\"\n" +
		"/usr/bin/printf 'execution_stdout_b64='; if [ -f \"$run_dir/execution.stdout\" ]; then emit_file_b64 \"$run_dir/execution.stdout\"; fi; /usr/bin/printf '\\n'\n" +
		"/usr/bin/printf 'execution_stderr_b64='; if [ -f \"$run_dir/execution.stderr\" ]; then emit_file_b64 \"$run_dir/execution.stderr\"; fi; /usr/bin/printf '\\n'\n"
}

func parseNativeSmokeResponse(output string) (map[string]string, error) {
	lines := strings.Split(output, "\n")
	if len(lines) != 16 || lines[0] != "MACEMU_NATIVE_SMOKE_V1_RESULT" || lines[len(lines)-1] != "" {
		return nil, errors.New("guest native-smoke response has an invalid envelope")
	}
	allowed := map[string]bool{
		"source_sha256": true, "toolchain_id": true, "compiler_version_b64": true, "sdk_identity_b64": true, "sdk_path_b64": true,
		"compile_target": true, "compiler_output_b64": true, "compile_exit_code": true,
		"executable_architecture": true, "executable_sha256": true, "executable_base64": true,
		"execution_exit_code": true, "execution_stdout_b64": true, "execution_stderr_b64": true,
	}
	fields := make(map[string]string, len(allowed))
	for _, line := range lines[1 : len(lines)-1] {
		key, value, ok := strings.Cut(line, "=")
		if !ok || !allowed[key] {
			return nil, errors.New("guest native-smoke response contains an unknown or malformed field")
		}
		if _, exists := fields[key]; exists {
			return nil, errors.New("guest native-smoke response repeats a field")
		}
		fields[key] = value
	}
	if len(fields) != len(allowed) {
		return nil, errors.New("guest native-smoke response omits a required field")
	}
	if fields["toolchain_id"] == "" {
		return nil, errors.New("guest native-smoke response omits its compiler toolchain")
	}
	if _, ok := readiness.NativeSmokeV1ToolchainVersion(fields["toolchain_id"]); !ok {
		return nil, errors.New("guest native-smoke response names an unrecognized compiler toolchain")
	}
	return fields, nil
}

func decodeNativeSmokeObservation(fields map[string]string, request Request) (readiness.Observation, []byte, error) {
	decode := func(name string, limit int) (string, error) {
		encoded := fields[name]
		if len(encoded) > base64.StdEncoding.EncodedLen(limit) {
			return "", fmt.Errorf("guest native-smoke field %s exceeds its size limit", name)
		}
		value, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(value) > limit {
			return "", fmt.Errorf("guest native-smoke field %s is not bounded base64", name)
		}
		if bytes.IndexByte(value, 0) >= 0 {
			return "", fmt.Errorf("guest native-smoke field %s contains NUL", name)
		}
		return string(value), nil
	}
	compilerVersion, err := decode("compiler_version_b64", maximumNativeSmokeText)
	if err != nil {
		return readiness.Observation{}, nil, err
	}
	sdkIdentity, err := decode("sdk_identity_b64", maximumNativeSmokeText)
	if err != nil {
		return readiness.Observation{}, nil, err
	}
	sdkPath, err := decode("sdk_path_b64", maximumNativeSmokeText)
	if err != nil {
		return readiness.Observation{}, nil, err
	}
	compilerOutput, err := decode("compiler_output_b64", maximumNativeSmokeText)
	if err != nil {
		return readiness.Observation{}, nil, err
	}
	executionStdout, err := decode("execution_stdout_b64", maximumNativeSmokeText)
	if err != nil {
		return readiness.Observation{}, nil, err
	}
	executionStderr, err := decode("execution_stderr_b64", maximumNativeSmokeText)
	if err != nil {
		return readiness.Observation{}, nil, err
	}
	if !validSHA256(fields["source_sha256"]) {
		return readiness.Observation{}, nil, errors.New("guest native-smoke source digest is invalid")
	}
	compileCode, err := parseNativeExitCode(fields["compile_exit_code"])
	if err != nil {
		return readiness.Observation{}, nil, fmt.Errorf("guest native-smoke compile status: %w", err)
	}
	executionCode, err := parseNativeExitCode(fields["execution_exit_code"])
	if err != nil {
		return readiness.Observation{}, nil, fmt.Errorf("guest native-smoke execution status: %w", err)
	}
	executableText := fields["executable_base64"]
	if len(executableText) > base64.StdEncoding.EncodedLen(MaxNativeSmokeExecutableBytes) {
		return readiness.Observation{}, nil, errors.New("guest native-smoke executable exceeds its size limit")
	}
	executable, err := base64.StdEncoding.Strict().DecodeString(executableText)
	if err != nil || len(executable) > MaxNativeSmokeExecutableBytes {
		return readiness.Observation{}, nil, errors.New("guest native-smoke executable is not bounded base64")
	}
	if len(executable) > 0 {
		digest := sha256.Sum256(executable)
		if hex.EncodeToString(digest[:]) != fields["executable_sha256"] {
			return readiness.Observation{}, nil, errors.New("guest native-smoke executable digest does not match returned bytes")
		}
		if err := verifyARM64MachO(executable); err != nil {
			return readiness.Observation{}, nil, err
		}
	} else if fields["executable_sha256"] != "" || fields["executable_architecture"] != "" || executionCode != nil {
		return readiness.Observation{}, nil, errors.New("guest native-smoke returned incomplete executable evidence")
	}
	return readiness.Observation{
		SourceSHA256: fields["source_sha256"], CompilerVersion: compilerVersion,
		CompilerToolchainID: fields["toolchain_id"],
		SDKIdentity:         sdkIdentity, SDKPath: sdkPath,
		GuestOSVersion: request.ExpectedOSVersion, GuestOSBuild: request.ExpectedOSBuild,
		GuestArchitecture: request.ExpectedArchitecture, CompileTarget: fields["compile_target"],
		CompilerOutput: compilerOutput, Compile: readiness.CommandOutcome{ExitCode: compileCode},
		ExecutableArchitecture: fields["executable_architecture"], ExecutableSHA256: fields["executable_sha256"],
		Execution:       readiness.CommandOutcome{ExitCode: executionCode},
		ExecutionStdout: executionStdout, ExecutionStderr: executionStderr,
	}, executable, nil
}

func verifyARM64MachO(executable []byte) error {
	file, err := macho.NewFile(bytes.NewReader(executable))
	if err == nil {
		if file.Cpu != macho.CpuArm64 || file.Type != macho.TypeExec {
			return errors.New("guest native-smoke artifact is not an ARM64 Mach-O executable")
		}
		return nil
	}
	fat, fatErr := macho.NewFatFile(bytes.NewReader(executable))
	if fatErr != nil {
		return errors.New("guest native-smoke artifact is not a valid Mach-O executable")
	}
	if len(fat.Arches) != 1 || fat.Arches[0].Cpu != macho.CpuArm64 || fat.Arches[0].File.Type != macho.TypeExec {
		return errors.New("guest native-smoke artifact is not a single-slice ARM64 Mach-O executable")
	}
	return nil
}

func parseNativeExitCode(value string) (*int, error) {
	if value == "-1" {
		return nil, nil
	}
	code, err := strconv.Atoi(value)
	if err != nil || code < 0 || code > 255 {
		return nil, errors.New("exit code is outside 0..255 or the -1 unavailable marker")
	}
	return &code, nil
}

func classifyNativeSmokeSSHFailure(parent, probe context.Context, err error, stderr string) *ProbeError {
	message := strings.ToLower(stderr)
	switch {
	case errors.Is(parent.Err(), context.Canceled):
		return probeError("NATIVE_SMOKE_CANCELLED", context.Canceled)
	case errors.Is(probe.Err(), context.DeadlineExceeded):
		return probeError("NATIVE_SMOKE_TIMEOUT", context.DeadlineExceeded)
	case strings.Contains(message, "host key verification failed"), strings.Contains(message, "remote host identification has changed"):
		return probeError("SSH_HOST_KEY_REJECTED", errors.New("OpenSSH rejected the guest host key"))
	case strings.Contains(message, "permission denied"):
		return probeError("SSH_AUTHENTICATION_FAILED", errors.New("public-key authentication was rejected"))
	case strings.Contains(message, "connection refused"), strings.Contains(message, "connection timed out"), strings.Contains(message, "no route to host"):
		return probeError("SSH_UNAVAILABLE", errors.New("loopback SSH forwarding is not reachable"))
	case strings.Contains(message, "no such file"), strings.Contains(message, "bad owner or permissions"), strings.Contains(message, "invalid format"):
		return probeError("SSH_CREDENTIAL_UNAVAILABLE", errors.New("OpenSSH could not use the configured identity or host-key file"))
	default:
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			detail := strings.TrimSpace(stderr)
			if len(detail) > maximumNativeSmokeSSHFailure {
				detail = detail[:maximumNativeSmokeSSHFailure] + "…"
			}
			if detail != "" {
				return probeError("NATIVE_SMOKE_FAILED", fmt.Errorf("guest native-smoke command exited with status %d: %s", exitErr.ExitCode(), detail))
			}
			return probeError("NATIVE_SMOKE_FAILED", fmt.Errorf("guest native-smoke command exited with status %d", exitErr.ExitCode()))
		}
		return probeError("SSH_CLIENT_UNAVAILABLE", errors.New("could not execute the OpenSSH client"))
	}
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
