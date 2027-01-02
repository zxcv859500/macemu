#!/bin/bash
set -euo pipefail

clt="/Volumes/MacEmuBuild/Library/Developer/CommandLineTools"
sdk="/Volumes/MacEmuBuild/SDKs/MacOSX15.5.sdk"
swiftc="${clt}/usr/bin/swiftc"
module_cache="/Volumes/MacEmuBuild/Library/Caches/MacEmu/native-smoke-v1/apple-cltools-swift-6.1.2-macos15.5-sdk-15.5"
target="arm64-apple-macosx14.0"
expected_source_sha256="c30e445e67b01e67f6a695ca36f16ac8c75d7a2ed3f664f23521e2379a464327"

repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
source_file="${repo_dir}/internal/readiness/native_smoke_v1.swift"
tmp_root="${TMPDIR:-/tmp}"

if [[ ! -x "${swiftc}" || ! -f "${sdk}/SDKSettings.plist" || ! -d "${module_cache}" ]]; then
	printf '%s\n' 'pinned Swift compiler, SDK, or prewarmed module cache is missing' >&2
	exit 1
fi

actual_source_sha256="$(/usr/bin/shasum -a 256 "${source_file}" | /usr/bin/awk '{print $1}')"
if [[ "${actual_source_sha256}" != "${expected_source_sha256}" ]]; then
	printf 'native-smoke source digest mismatch: %s\n' "${actual_source_sha256}" >&2
	exit 1
fi

sdk_identity="$(/usr/libexec/PlistBuddy -c 'Print :Version' "${sdk}/SDKSettings.plist")"
if [[ "${sdk_identity}" != '15.5' ]]; then
	printf 'pinned SDK identity is %s, want 15.5\n' "${sdk_identity}" >&2
	exit 1
fi

/bin/mkdir -p "${tmp_root}"
run_dir="$(/usr/bin/mktemp -d "${tmp_root}/macemu-managed-native-smoke.XXXXXX")"
/bin/chmod 700 "${run_dir}"
trap '/bin/rm -rf "${run_dir}"' EXIT

executable="${run_dir}/native-smoke-v1"
compile_stdout="${run_dir}/compile.stdout"
compile_stderr="${run_dir}/compile.stderr"
execution_stdout="${run_dir}/execution.stdout"
execution_stderr="${run_dir}/execution.stderr"

xcrun_path="${clt}/usr/bin/xcrun"
remove_xcrun_link=0
sdk_dir="${clt}/SDKs"
remove_sdk_link=0
cleanup() {
	if [[ "${remove_sdk_link}" -eq 1 ]]; then
		/bin/rm -f "${sdk_dir}"
	fi
	if [[ "${remove_xcrun_link}" -eq 1 ]]; then
		/bin/rm -f "${xcrun_path}"
	fi
	/bin/rm -rf "${run_dir}"
}
trap cleanup EXIT
if [[ -e "${xcrun_path}" || -L "${xcrun_path}" ]]; then
	if [[ ! -x "${xcrun_path}" ]]; then
		printf 'pinned xcrun path exists but is not executable: %s\n' "${xcrun_path}" >&2
		exit 1
	fi
else
	/bin/ln -s /usr/bin/xcrun "${xcrun_path}"
	remove_xcrun_link=1
fi
if [[ -e "${sdk_dir}" || -L "${sdk_dir}" ]]; then
	if [[ ! -d "${sdk_dir}" ]]; then
		printf 'pinned SDK directory path exists but is not a directory: %s\n' "${sdk_dir}" >&2
		exit 1
	fi
else
	/bin/ln -s /Volumes/MacEmuBuild/SDKs "${sdk_dir}"
	remove_sdk_link=1
fi
export DEVELOPER_DIR="${clt}"
if ! /usr/bin/xcrun --find swiftc >"${run_dir}/xcrun.stdout" 2>"${run_dir}/xcrun.stderr"; then
	cat "${run_dir}/xcrun.stdout" "${run_dir}/xcrun.stderr" >&2
	exit 1
fi
resolved_swiftc="$(/usr/bin/awk 'NR == 1 { print; exit }' "${run_dir}/xcrun.stdout")"
if [[ ! -x "${resolved_swiftc}" ]]; then
	printf 'xcrun returned a missing Swift compiler: %s\n' "${resolved_swiftc}" >&2
	exit 1
fi

if ! "${swiftc}" -module-cache-path "${module_cache}" -sdk "${sdk}" -target "${target}" "${source_file}" -o "${executable}" >"${compile_stdout}" 2>"${compile_stderr}"; then
	cat "${compile_stdout}" "${compile_stderr}" >&2
	exit 1
fi

architecture="$(/usr/bin/lipo -archs "${executable}")"
if [[ "${architecture}" != 'arm64' ]]; then
	printf 'native-smoke executable architecture is %s, want arm64\n' "${architecture}" >&2
	exit 1
fi

set +e
"${executable}" "${run_dir}" >"${execution_stdout}" 2>"${execution_stderr}"
execution_status=$?
set -e
if [[ "${execution_status}" -ne 0 ]]; then
	cat "${execution_stdout}" "${execution_stderr}" >&2
	printf 'native-smoke executable exited with status %s\n' "${execution_status}" >&2
	exit 1
fi
printf '%s\n' 'MACEMU_NATIVE_SMOKE_V1_OK' | /usr/bin/cmp -s - "${execution_stdout}"
if [[ -s "${execution_stderr}" ]]; then
	cat "${execution_stderr}" >&2
	printf '%s\n' 'native-smoke stderr was not empty' >&2
	exit 1
fi
temporary_file="$(/usr/bin/find "${run_dir}" -maxdepth 1 -type f -name '.macemu-native-smoke-v1-*' -print -quit)"
if [[ -n "${temporary_file}" ]]; then
	printf '%s\n' 'native-smoke left a temporary file behind' >&2
	exit 1
fi

executable_sha256="$(/usr/bin/shasum -a 256 "${executable}" | /usr/bin/awk '{print $1}')"
executable_size_bytes="$(/usr/bin/stat -f '%z' "${executable}")"
printf 'source_sha256=%s\n' "${actual_source_sha256}"
printf 'sdk_identity=%s\n' "${sdk_identity}"
printf 'compile_target=%s\n' "${target}"
printf 'executable_architecture=%s\n' "${architecture}"
printf 'executable_size_bytes=%s\n' "${executable_size_bytes}"
printf 'executable_sha256=%s\n' "${executable_sha256}"
printf 'execution_status=%s\n' "${execution_status}"
printf '%s\n' 'MACEMU_NATIVE_JOB_V1_OK'
