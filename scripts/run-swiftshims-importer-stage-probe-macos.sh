#!/bin/bash
set -euo pipefail

clt="/Volumes/MacEmuBuild/Library/Developer/CommandLineTools"
sdk="/Volumes/MacEmuBuild/SDKs/MacOSX15.5.sdk"
swiftc="${clt}/usr/bin/swiftc"
clang="${clt}/usr/bin/clang"
resource_dir="${clt}/usr/lib/clang/17"
resource_module_map="${resource_dir}/include/module.modulemap"
swift_shims_dir="${sdk}/usr/lib/swift/shims"
probe_root="${TMPDIR:?TMPDIR must point to writable guest storage}/macemu-swiftshims-importer-stage-probe"
stage="${SWIFT_IMPORTER_STAGE:-stddef}"
module_feature="found_incompatible_headers__check_search_paths"

case "${stage}" in
	stddef)
		module_name="MacEmuSwiftImporterStddef"
		include_line='#include <stddef.h>'
		c_declaration='typedef size_t MacEmuImporterSize;'
		swift_declaration='let _: MacEmuImporterSize = 0'
		;;
	sys_types)
		module_name="MacEmuSwiftImporterSysTypes"
		include_line='#include <sys/types.h>'
		c_declaration='typedef uid_t MacEmuImporterUID;'
		swift_declaration='let _: MacEmuImporterUID = 0'
		;;
	stdarg)
		module_name="MacEmuSwiftImporterStdarg"
		include_line='#include <stdarg.h>'
		c_declaration='typedef va_list MacEmuImporterVaList;'
		swift_declaration='let _: MacEmuImporterVaList.Type = MacEmuImporterVaList.self'
		;;
	*)
		printf 'unsupported Swift importer stage: %s\n' "${stage}" >&2
		exit 2
		;;
esac

module_cache="${SWIFT_MODULE_CACHE:-/Volumes/MacEmuBuild/Library/Caches/MacEmu/swiftshims-importer-stage-${stage}}"
stage_dir="${probe_root}/${stage}"
module_map="${stage_dir}/module.modulemap"
header="${stage_dir}/probe.h"
source="${stage_dir}/probe.swift"
driver_jobs="${stage_dir}/driver-jobs.txt"
compile_stdout="${stage_dir}/compile.stdout"
compile_stderr="${stage_dir}/compile.stderr"

if [[ ! -x "${swiftc}" || ! -x "${clang}" || ! -f "${sdk}/SDKSettings.plist" ]]; then
	printf '%s\n' 'pinned Swift compiler, Clang, or SDK is missing' >&2
	exit 1
fi
if [[ ! -f "${resource_dir}/include/stdarg.h" || ! -f "${resource_module_map}" ]]; then
	printf 'Clang resource headers or module map are missing: %s\n' "${resource_dir}" >&2
	exit 1
fi
if [[ ! -f "${swift_shims_dir}/module.modulemap" || ! -f "${swift_shims_dir}/SwiftStddef.h" ]]; then
	printf 'SwiftShims module map or header is missing from the pinned SDK: %s\n' "${swift_shims_dir}" >&2
	exit 1
fi

mkdir -p "${stage_dir}" "${module_cache}"
if /usr/bin/find "${module_cache}" -type f -name 'SwiftShims-*.pcm' -print -quit | /usr/bin/grep -q .; then
	printf 'SwiftShims stage cache was expected to start without a PCM: %s\n' "${module_cache}" >&2
	exit 1
fi

cat >"${module_map}" <<EOF
module ${module_name} {
	header "probe.h"
	export *
}
EOF
cat >"${header}" <<EOF
#pragma clang module import SwiftShims
${include_line}
${c_declaration}
EOF
cat >"${source}" <<EOF
import ${module_name}
${swift_declaration}
EOF

swift_args=(
	-typecheck
	-module-cache-path "${module_cache}"
	-sdk "${sdk}"
	-target arm64-apple-macosx14.0
	-Xcc -fmodules
	-Xcc -D__swift__
	-Xcc -std=c17
	-Xcc -Rmodule-build
	-Xcc -Rmodule-import
	-Xcc "-fmodule-map-file=${module_map}"
	-Xcc -Xclang
	-Xcc -fmodule-feature
	-Xcc -Xclang
	-Xcc "${module_feature}"
	-Xcc "-fmodule-map-file=${swift_shims_dir}/module.modulemap"
	-Xcc "-fmodule-map-file=${resource_module_map}"
	-Xcc -I
	-Xcc "${swift_shims_dir}"
	-Xcc -resource-dir
	-Xcc "${resource_dir}"
	-Xcc -isystem
	-Xcc "${resource_dir}/include"
	"${source}"
)

if ! "${swiftc}" -### "${swift_args[@]}" >"${driver_jobs}" 2>&1; then
	cat "${driver_jobs}" >&2
	exit 1
fi
if ! grep -Fq -- "-fmodule-map-file=${resource_module_map}" "${driver_jobs}"; then
	printf '%s\n' 'Clang resource module map was not forwarded to swift-frontend' >&2
	exit 1
fi
if ! grep -Fq -- '-fmodule-feature' "${driver_jobs}" || ! grep -Fq -- "${module_feature}" "${driver_jobs}"; then
	printf '%s\n' 'Clang module feature was not forwarded to swift-frontend' >&2
	exit 1
fi
if grep -Fq -- '-direct-clang-cc1-module-build' "${driver_jobs}"; then
	printf '%s\n' 'direct Clang module-build mode was unexpectedly forwarded to swift-frontend' >&2
	exit 1
fi

printf 'MACEMU_SWIFTSHIMS_PREBUILD_PCM_PRESENT=false\n'
printf 'MACEMU_SWIFTSHIMS_IMPORTER_STAGE_BEGIN=%s\n' "${stage}"
printf '%s\n' 'SWIFT_CC1_MODULE_BUILD_FRONTEND_JOBS_BEGIN'
cat "${driver_jobs}"
printf '%s\n' 'SWIFT_CC1_MODULE_BUILD_FRONTEND_JOBS_END'
compile_status=0
"${swiftc}" "${swift_args[@]}" >"${compile_stdout}" 2>"${compile_stderr}" || compile_status=$?
cat "${compile_stdout}" "${compile_stderr}"
pcm_list="$(/usr/bin/find "${module_cache}" -type f -name 'SwiftShims-*.pcm' -print)"
pcm_count="$(printf '%s\n' "${pcm_list}" | /usr/bin/awk 'NF { n++ } END { print n+0 }')"
printf 'MACEMU_SWIFTSHIMS_PCM_COUNT=%s\n' "${pcm_count}"
if [[ -n "${pcm_list}" ]]; then
	while IFS= read -r pcm; do
		[[ -n "${pcm}" ]] || continue
		"${clang}" -cc1 -module-file-info "${pcm}" || true
	done <<<"${pcm_list}"
fi
if [[ "${compile_status}" -ne 0 ]]; then
	printf 'MACEMU_SWIFTSHIMS_IMPORTER_STAGE_FAILED=%s exit=%s\n' "${stage}" "${compile_status}" >&2
	exit "${compile_status}"
fi
if [[ "${pcm_count}" -lt 1 ]]; then
	printf 'SwiftShims importer stage succeeded without emitting a PCM: %s\n' "${stage}" >&2
	exit 1
fi
printf 'MACEMU_SWIFTSHIMS_IMPORTER_STAGE_OK=%s\n' "${stage}"
