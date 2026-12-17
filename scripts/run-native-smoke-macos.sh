#!/bin/bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo_dir="$(cd -- "${script_dir}/.." && pwd -P)"
source_file="${repo_dir}/internal/readiness/native_smoke_v1.swift"
expected_sha256="c30e445e67b01e67f6a695ca36f16ac8c75d7a2ed3f664f23521e2379a464327"
expected_toolchain_id="org.swift.624202602241a"
expected_sdk_version="15.5"
expected_sdk_path="/Library/Developer/CommandLineTools/SDKs/MacOSX15.5.sdk"

if [[ "$(/usr/bin/uname -m)" != "arm64" ]]; then
	printf '%s\n' 'native-smoke local probe requires an Apple Silicon host (arm64)' >&2
	exit 3
fi

actual_sha256="$(/usr/bin/shasum -a 256 "${source_file}" | /usr/bin/awk '{print $1}')"
if [[ "${actual_sha256}" != "${expected_sha256}" ]]; then
	printf 'native-smoke profile source digest mismatch: %s\n' "${actual_sha256}" >&2
	exit 2
fi

run_dir="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/macemu-native-smoke.XXXXXX")"
/bin/chmod 700 "${run_dir}"
trap '/bin/rm -rf "${run_dir}"' EXIT

source_copy="${run_dir}/native-smoke-v1.swift"
executable="${run_dir}/native-smoke-v1"
/bin/cp "${source_file}" "${source_copy}"

if /usr/bin/xcrun --toolchain "${expected_toolchain_id}" --find swiftc >/dev/null 2>&1; then
	selected_toolchain="${expected_toolchain_id}"
	xcrun_toolchain() { /usr/bin/xcrun --toolchain "${expected_toolchain_id}" "$@"; }
else
	selected_toolchain="default"
	xcrun_toolchain() { /usr/bin/xcrun "$@"; }
fi

sdk_path="${expected_sdk_path}"
if [[ ! -d "${sdk_path}" || ! -f "${sdk_path}/SDKSettings.plist" ]]; then
	printf 'pinned macOS SDK is missing: %s\n' "${sdk_path}" >&2
	exit 1
fi
sdk_identity="$(/usr/libexec/PlistBuddy -c 'Print :Version' "${sdk_path}/SDKSettings.plist")"
if [[ "${sdk_identity}" != "${expected_sdk_version}" ]]; then
	printf 'pinned macOS SDK version is %s, want %s\n' "${sdk_identity}" "${expected_sdk_version}" >&2
	exit 1
fi
compiler_version="$(xcrun_toolchain swiftc --version)"
compile_stdout="${run_dir}/compile.stdout"
compile_stderr="${run_dir}/compile.stderr"
if ! xcrun_toolchain swiftc -sdk "${sdk_path}" -target arm64-apple-macosx14.0 "${source_copy}" -o "${executable}" >"${compile_stdout}" 2>"${compile_stderr}"; then
	cat "${compile_stdout}" "${compile_stderr}" >&2
	exit 1
fi

binary_architectures="$(/usr/bin/lipo -archs "${executable}")"
if [[ "${binary_architectures}" != "arm64" ]]; then
	printf 'native-smoke executable architecture is %s, want arm64\n' "${binary_architectures}" >&2
	exit 1
fi

execution_stdout="${run_dir}/execution.stdout"
execution_stderr="${run_dir}/execution.stderr"
set +e
"${executable}" "${run_dir}" >"${execution_stdout}" 2>"${execution_stderr}"
execution_status=$?
set -e

if [[ "${execution_status}" -ne 0 ]]; then
	cat "${execution_stdout}" "${execution_stderr}" >&2
	printf 'native-smoke executable exited with status %s\n' "${execution_status}" >&2
	exit 1
fi
printf 'MACEMU_NATIVE_SMOKE_V1_OK\n' | /usr/bin/cmp -s - "${execution_stdout}"
if [[ -s "${execution_stderr}" ]]; then
	cat "${execution_stderr}" >&2
	printf '%s\n' 'native-smoke stderr was not empty' >&2
	exit 1
fi
for temporary_file in "${run_dir}"/.macemu-native-smoke-v1-*; do
	[[ -e "${temporary_file}" ]] || continue
	printf '%s\n' 'native-smoke left its temporary file behind' >&2
	exit 1
done

printf 'profile=native-smoke-v1\nsource_sha256=%s\narchitecture=%s\ntoolchain_id=%s\nsdk_identity=%s\nsdk_path=%s\n' \
	"${actual_sha256}" "${binary_architectures}" "${selected_toolchain}" "${sdk_identity}" "${sdk_path}"
printf 'compiler_version=%s\n' "${compiler_version//$'\n'/ }"
printf 'execution_status=%s\nstdout=MACEMU_NATIVE_SMOKE_V1_OK\nstderr=empty\n' "${execution_status}"
