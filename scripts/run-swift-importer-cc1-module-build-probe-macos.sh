#!/bin/bash
set -euo pipefail

clt="/Volumes/MacEmuBuild/Library/Developer/CommandLineTools"
sdk="/Volumes/MacEmuBuild/SDKs/MacOSX15.5.sdk"
swiftc="${clt}/usr/bin/swiftc"
resource_dir="${clt}/usr/lib/clang/17"
resource_module_map="${resource_dir}/include/module.modulemap"
swift_shims_dir="${sdk}/usr/lib/swift/shims"
probe_dir="${TMPDIR:?TMPDIR must point to writable guest storage}/macemu-swift-cc1-module-build-probe"
module_cache="${MACEMU_SWIFT_MODULE_CACHE:-/Volumes/MacEmuBuild/Library/Caches/MacEmu/native-smoke-v1/apple-cltools-swift-6.1.2-macos15.5-sdk-15.5}"
module_feature="found_incompatible_headers__check_search_paths"
module_name="MacEmuSwiftImporterCC1ModuleBuild"
stage_dir="${probe_dir}/sys-types"
module_map="${stage_dir}/module.modulemap"
header="${stage_dir}/probe.h"
source="${stage_dir}/probe.swift"
driver_jobs="${stage_dir}/driver-jobs.txt"
compile_stdout="${stage_dir}/compile.stdout"
compile_stderr="${stage_dir}/compile.stderr"

if [[ ! -x "${swiftc}" || ! -f "${sdk}/SDKSettings.plist" ]]; then
	printf '%s\n' 'pinned Swift compiler or SDK is missing' >&2
	exit 1
fi
if [[ ! -f "${resource_dir}/include/stdarg.h" ]]; then
	printf 'Clang resource header is missing: %s/include/stdarg.h\n' "${resource_dir}" >&2
	exit 1
fi
if [[ ! -f "${resource_module_map}" ]]; then
	printf 'Clang resource module map is missing: %s\n' "${resource_module_map}" >&2
	exit 1
fi
if [[ ! -f "${swift_shims_dir}/module.modulemap" || ! -f "${swift_shims_dir}/SwiftStddef.h" ]]; then
	printf 'SwiftShims module map or header is missing from the pinned SDK: %s\n' "${swift_shims_dir}" >&2
	exit 1
fi
if [[ ! -d "${module_cache}" ]]; then
	printf 'prewarmed native-smoke module cache is missing: %s\n' "${module_cache}" >&2
	exit 1
fi

mkdir -p "${stage_dir}"
cat >"${module_map}" <<EOF
module ${module_name} {
	header "probe.h"
	export *
}
EOF
cat >"${header}" <<'EOF'
#include <sys/types.h>
typedef uid_t MacEmuImporterUID;
EOF
cat >"${source}" <<EOF
import ${module_name}
let _: MacEmuImporterUID = 0
EOF

swift_args=(
	-typecheck
	-module-cache-path "${module_cache}"
	-sdk "${sdk}"
	-target arm64-apple-macosx14.0
	-Xfrontend -direct-clang-cc1-module-build
	-Xcc -fmodules
	-Xcc "-fmodule-map-file=${module_map}"
	-Xcc -fmodule-feature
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
printf '%s\n' 'SWIFT_CC1_MODULE_BUILD_FRONTEND_JOBS_BEGIN'
cat "${driver_jobs}"
printf '%s\n' 'SWIFT_CC1_MODULE_BUILD_FRONTEND_JOBS_END'
if ! grep -Fq -- "-fmodule-map-file=${resource_module_map}" "${driver_jobs}"; then
	printf '%s\n' 'Clang resource module map was not forwarded to swift-frontend' >&2
	exit 1
fi
printf '%s\n' 'MACEMU_RESOURCE_MODULE_MAP_FORWARDED=true'
if grep -Fq -- '-direct-clang-cc1-module-build' "${driver_jobs}"; then
	printf '%s\n' 'MACEMU_SWIFT_CC1_MODULE_BUILD_MODE_FORWARDED=true'
else
	printf '%s\n' 'MACEMU_SWIFT_CC1_MODULE_BUILD_MODE_FORWARDED=false'
fi

printf '%s\n' 'MACEMU_SWIFT_CC1_MODULE_BUILD_STAGE_BEGIN=sys_types'
start_seconds=$(/bin/date +%s)
if ! "${swiftc}" "${swift_args[@]}" >"${compile_stdout}" 2>"${compile_stderr}"; then
	cat "${compile_stdout}" "${compile_stderr}" >&2
	printf '%s\n' 'MACEMU_SWIFT_CC1_MODULE_BUILD_STAGE_FAILED=sys_types' >&2
	exit 1
fi
end_seconds=$(/bin/date +%s)
cat "${compile_stdout}" "${compile_stderr}"
printf 'MACEMU_SWIFT_CC1_MODULE_BUILD_STAGE_OK=sys_types elapsed_seconds=%s\n' "$((end_seconds - start_seconds))"
printf '%s\n' 'MACEMU_SWIFT_CC1_MODULE_BUILD_PROBE_OK'
