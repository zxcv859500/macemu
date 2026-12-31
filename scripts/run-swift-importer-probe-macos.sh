#!/bin/bash
set -euo pipefail

clt="/Volumes/MacEmuBuild/Library/Developer/CommandLineTools"
sdk="/Volumes/MacEmuBuild/SDKs/MacOSX15.5.sdk"
swiftc="${clt}/usr/bin/swiftc"
resource_dir="${clt}/usr/lib/clang/17"
module_feature="found_incompatible_headers__check_search_paths"
probe_dir="${TMPDIR:?TMPDIR must point to writable guest storage}/macemu-swift-importer-probe"
module_cache="${MACEMU_SWIFT_MODULE_CACHE:-/Volumes/MacEmuBuild/Library/Caches/MacEmu/native-smoke-v1/apple-cltools-swift-6.1.2-macos15.5-sdk-15.5}"

if [[ ! -x "${swiftc}" || ! -f "${sdk}/SDKSettings.plist" ]]; then
	printf '%s\n' 'pinned Swift compiler or SDK is missing' >&2
	exit 1
fi
if [[ ! -f "${resource_dir}/include/stdarg.h" ]]; then
	printf 'Clang resource header is missing: %s/include/stdarg.h\n' "${resource_dir}" >&2
	exit 1
fi
if [[ ! -d "${module_cache}" ]]; then
	printf 'prewarmed native-smoke module cache is missing: %s\n' "${module_cache}" >&2
	exit 1
fi

mkdir -p "${probe_dir}"
printf 'MACEMU_SWIFT_IMPORTER_CACHE=%s\n' "${module_cache}"

run_stage() {
	local stage="$1"
	local module_name="$2"
	local include_line="$3"
	local c_declaration="$4"
	local swift_declaration="$5"
	local stage_dir="${probe_dir}/${stage}"
	local module_map="${stage_dir}/module.modulemap"
	local header="${stage_dir}/probe.h"
	local source="${stage_dir}/probe.swift"
	local driver_jobs="${stage_dir}/driver-jobs.txt"
	local compile_stdout="${stage_dir}/compile.stdout"
	local compile_stderr="${stage_dir}/compile.stderr"
	local start_seconds end_seconds

	mkdir -p "${stage_dir}"
	cat >"${module_map}" <<EOF
module ${module_name} {
	header "probe.h"
	export *
}
EOF
	cat >"${header}" <<EOF
${include_line}
${c_declaration}
EOF
	cat >"${source}" <<EOF
import ${module_name}
${swift_declaration}
EOF

	local swift_args=(
		-typecheck
		-module-cache-path "${module_cache}"
		-sdk "${sdk}"
		-target arm64-apple-macosx14.0
		-Xcc -fmodules
		-Xcc "-fmodule-map-file=${module_map}"
		-Xcc -Xclang -Xcc -fmodule-feature -Xcc -Xclang -Xcc "${module_feature}"
		-Xcc -resource-dir -Xcc "${resource_dir}"
		-Xcc -isystem -Xcc "${resource_dir}/include"
		"${source}"
	)

	"${swiftc}" -### "${swift_args[@]}" >"${driver_jobs}" 2>&1
	if [[ "${stage}" == "stddef" ]]; then
		printf '%s\n' 'SWIFT_DRIVER_FRONTEND_JOBS_BEGIN'
		cat "${driver_jobs}"
		printf '%s\n' 'SWIFT_DRIVER_FRONTEND_JOBS_END'
	fi

	printf 'MACEMU_SWIFT_IMPORTER_STAGE_BEGIN=%s\n' "${stage}"
	start_seconds=$(/bin/date +%s)
	if ! "${swiftc}" "${swift_args[@]}" >"${compile_stdout}" 2>"${compile_stderr}"; then
		cat "${compile_stdout}" "${compile_stderr}" >&2
		printf 'MACEMU_SWIFT_IMPORTER_STAGE_FAILED=%s\n' "${stage}" >&2
		return 1
	fi
	end_seconds=$(/bin/date +%s)
	cat "${compile_stdout}" "${compile_stderr}"
	printf 'MACEMU_SWIFT_IMPORTER_STAGE_OK=%s elapsed_seconds=%s\n' "${stage}" "$((end_seconds - start_seconds))"
}

run_stage stddef MacEmuSwiftImporterStddef '#include <stddef.h>' 'typedef size_t MacEmuImporterSize;' 'let _: MacEmuImporterSize = 0'
run_stage sys_types MacEmuSwiftImporterSysTypes '#include <sys/types.h>' 'typedef uid_t MacEmuImporterUID;' 'let _: MacEmuImporterUID = 0'
run_stage stdarg MacEmuSwiftImporterStdarg '#include <stdarg.h>' 'typedef va_list MacEmuImporterVaList;' 'let _: MacEmuImporterVaList.Type = MacEmuImporterVaList.self'

printf '%s\n' 'MACEMU_SWIFT_IMPORTER_PREFLIGHT_OK'
