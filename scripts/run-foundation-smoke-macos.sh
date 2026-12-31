#!/bin/bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
clt="/Volumes/MacEmuBuild/Library/Developer/CommandLineTools"
sdk="/Volumes/MacEmuBuild/SDKs/MacOSX15.5.sdk"
resource_dir="${clt}/usr/lib/clang/17"
source_file="${script_dir}/foundation-smoke-v1.swift"
module_cache="/Volumes/MacEmuBuild/Library/Caches/MacEmu/native-smoke-v1/apple-cltools-swift-6.1.2-macos15.5-sdk-15.5"
output="${MACEMU_FOUNDATION_OUTPUT:-${PWD}/foundation-smoke-v1}"
expected_token="MACEMU_FOUNDATION_SMOKE_V1_OK"
expected_sdk_version="15.5"
expected_compiler_version="Apple Swift version 6.1.2"
module_feature="found_incompatible_headers__check_search_paths"

if [[ "$(/usr/bin/uname -m)" != "arm64" ]]; then
	printf '%s\n' 'Foundation smoke requires an arm64 macOS guest' >&2
	exit 3
fi
if [[ ! -x "${clt}/usr/bin/swiftc" || ! -x "${clt}/usr/bin/clang" ]]; then
	printf 'pinned Swift compiler or Clang is missing under %s\n' "${clt}" >&2
	exit 1
fi
if [[ ! -f "${sdk}/SDKSettings.plist" || ! -f "${resource_dir}/include/stdarg.h" ]]; then
	printf '%s\n' 'pinned SDK settings or Clang resource headers are missing' >&2
	exit 1
fi
sdk_version="$(/usr/libexec/PlistBuddy -c 'Print :Version' "${sdk}/SDKSettings.plist")"
if [[ "${sdk_version}" != "${expected_sdk_version}" ]]; then
	printf 'pinned SDK is %s, want %s\n' "${sdk_version}" "${expected_sdk_version}" >&2
	exit 1
fi
compiler_version="$("${clt}/usr/bin/swiftc" --version 2>&1)"
if [[ "${compiler_version}" != *"${expected_compiler_version}"* ]]; then
	printf 'unexpected Swift compiler version: %s\n' "${compiler_version}" >&2
	exit 1
fi

mkdir -p "${TMPDIR:?TMPDIR must point to writable guest storage}" "${module_cache}"
compile_stdout="${TMPDIR}/macemu-foundation-compile.stdout"
compile_stderr="${TMPDIR}/macemu-foundation-compile.stderr"
if ! "${clt}/usr/bin/swiftc" \
	-parse-as-library \
	-module-cache-path "${module_cache}" \
	-sdk "${sdk}" \
	-target arm64-apple-macosx14.0 \
	-Xcc -Xclang -Xcc -fmodule-feature -Xcc -Xclang -Xcc "${module_feature}" \
	-Xcc -resource-dir -Xcc "${resource_dir}" \
	-Xcc -isystem -Xcc "${resource_dir}/include" \
	"${source_file}" -o "${output}" >"${compile_stdout}" 2>"${compile_stderr}"; then
	cat "${compile_stdout}" "${compile_stderr}" >&2
	exit 1
fi

architectures="$(/usr/bin/lipo -archs "${output}")"
if [[ "${architectures}" != "arm64" ]]; then
	printf 'Foundation executable architectures are %s, want arm64\n' "${architectures}" >&2
	exit 1
fi
execution_output="$("${output}")"
if [[ "${execution_output##*$'\n'}" != "${expected_token}" ]]; then
	printf 'Foundation executable output did not end with %s\n' "${expected_token}" >&2
	exit 1
fi

source_sha256="$(/usr/bin/shasum -a 256 "${source_file}" | /usr/bin/awk '{print $1}')"
printf 'FOUNDATION_SMOKE_V1_OK\n'
printf 'compiler_version=%s\n' "${compiler_version//$'\n'/ }"
printf 'sdk_version=%s\n' "${sdk_version}"
printf 'target=arm64-apple-macosx14.0\narchitecture=%s\n' "${architectures}"
printf 'source_sha256=%s\nstdout_token=%s\n' "${source_sha256}" "${expected_token}"
