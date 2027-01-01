#!/bin/bash
set -euo pipefail

clt="/Volumes/MacEmuBuild/Library/Developer/CommandLineTools"
sdk="/Volumes/MacEmuBuild/SDKs/MacOSX15.5.sdk"
swiftc="${clt}/usr/bin/swiftc"
clang="${clt}/usr/bin/clang"
resource_dir="${clt}/usr/lib/clang/17"
resource_module_map="${resource_dir}/include/module.modulemap"
swift_shims_dir="${sdk}/usr/lib/swift/shims"
swift_shims_module_map="${swift_shims_dir}/module.modulemap"
target="arm64-apple-macosx14.0"
module_feature="found_incompatible_headers__check_search_paths"
probe_root="${TMPDIR:?TMPDIR must point to writable guest storage}/macemu-swiftshims-prebuilt-pcm-probe"
stage="${SWIFT_IMPORTER_STAGE:-stddef}"
execution_mode="${1:-${SWIFT_IMPORTER_EXECUTION_MODE:-driver}}"
printf 'MACEMU_SWIFT_IMPORTER_EXECUTION_MODE=%s\n' "${execution_mode}"
clang_cache="${probe_root}/clang-module-cache"
swift_cache="${SWIFT_MODULE_CACHE:-/Volumes/MacEmuBuild/Library/Caches/MacEmu/swiftshims-prebuilt-pcm-${stage}}"
stage_dir="${probe_root}/${stage}"
clang_source="${stage_dir}/build-swiftshims.c"
clang_stdout="${stage_dir}/clang-build.stdout"
clang_stderr="${stage_dir}/clang-build.stderr"
module_info="${stage_dir}/module-file-info.txt"
module_map="${stage_dir}/module.modulemap"
header="${stage_dir}/probe.h"
source="${stage_dir}/probe.swift"
driver_jobs="${stage_dir}/driver-jobs.txt"
swift_stdout="${stage_dir}/swift-import.stdout"
swift_stderr="${stage_dir}/swift-import.stderr"

case "${stage}" in
	stddef)
		include_line='#include <stddef.h>'
		c_declaration='typedef size_t MacEmuImporterSize;'
		swift_declaration='let _: MacEmuImporterSize = 0'
		;;
	*)
		printf 'unsupported Swift importer stage: %s\n' "${stage}" >&2
		exit 2
		;;
esac

if [[ ! -x "${swiftc}" || ! -x "${clang}" || ! -f "${sdk}/SDKSettings.plist" ]]; then
	printf '%s\n' 'pinned Swift compiler, Clang, or SDK is missing' >&2
	exit 1
fi
if [[ ! -f "${swift_shims_module_map}" || ! -f "${swift_shims_dir}/SwiftStddef.h" || ! -f "${resource_module_map}" ]]; then
	printf '%s\n' 'SwiftShims or Clang resource module map is missing' >&2
	exit 1
fi
case "${swift_cache}" in
	/Volumes/MacEmuBuild/*) ;;
	*)
		printf 'Swift module cache must be on /Volumes/MacEmuBuild: %s\n' "${swift_cache}" >&2
		exit 2
		;;
esac

mkdir -p "${stage_dir}"
rm -rf "${clang_cache}" "${swift_cache}"
mkdir -p "${clang_cache}" "${swift_cache}"
cat >"${clang_source}" <<'C'
#include <SwiftStddef.h>
typedef __swift_ssize_t MacEmuSwiftShimsSignedSize;
static MacEmuSwiftShimsSignedSize probe_value;
C

clang_args=(
	-fmodules
	-fmodules-cache-path="${clang_cache}"
	-fmodule-map-file="${swift_shims_module_map}"
	-fmodule-map-file="${resource_module_map}"
	-resource-dir "${resource_dir}"
	-target "${target}"
	-x c
	-std=c17
	-D__swift__
	-Xclang -fmodule-feature
	-Xclang "${module_feature}"
	-Rmodule-build
	-Rmodule-import
	-I "${swift_shims_dir}"
	-isystem "${resource_dir}/include"
	-include "${resource_dir}/include/stddef.h"
	-isysroot "${sdk}"
	-fsyntax-only
	"${clang_source}"
)
printf '%s\n' 'MACEMU_SWIFTSHIMS_EXPLICIT_PCM_BUILD_BEGIN'
clang_status=0
"${clang}" "${clang_args[@]}" >"${clang_stdout}" 2>"${clang_stderr}" || clang_status=$?
cat "${clang_stdout}" "${clang_stderr}"
if [[ "${clang_status}" -ne 0 ]]; then
	printf 'Clang SwiftShims PCM build failed: exit=%s\n' "${clang_status}" >&2
	exit "${clang_status}"
fi

pcm_list="$(find "${clang_cache}" -type f -name 'SwiftShims-*.pcm' -print)"
pcm_count="$(printf '%s\n' "${pcm_list}" | awk 'NF { n++ } END { print n+0 }')"
if [[ "${pcm_count}" != '1' ]]; then
	printf 'expected exactly one SwiftShims PCM, found %s\n' "${pcm_count}" >&2
	find "${clang_cache}" -type f -name '*.pcm' -print >&2
	exit 1
fi
swift_shims_pcm="${pcm_list}"
"${clang}" -cc1 -module-file-info "${swift_shims_pcm}" >"${module_info}" 2>"${stage_dir}/module-file-info.stderr"
cat "${module_info}"
if ! grep -Eq '^[[:space:]]*Triple: arm64-apple-macosx14\.0(\.0)?$' "${module_info}"; then
	printf 'SwiftShims PCM does not target %s\n' "${target}" >&2
	exit 1
fi
printf 'MACEMU_SWIFTSHIMS_PCM=%s\n' "${swift_shims_pcm}"
printf 'MACEMU_SWIFTSHIMS_PCM_TARGET_MATCH=%s\n' "${target}"

cat >"${module_map}" <<EOF
module MacEmuSwiftImporterPrebuiltPCM {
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
import MacEmuSwiftImporterPrebuiltPCM
${swift_declaration}
EOF

swift_args=(
	-typecheck
	-module-cache-path "${swift_cache}"
	-sdk "${sdk}"
	-target "${target}"
	-Xcc -fmodules
	-Xcc -D__swift__
	-Xcc -std=c17
	-Xcc -Rmodule-build
	-Xcc -Rmodule-import
	-Xcc "-fmodule-file=SwiftShims=${swift_shims_pcm}"
	-Xcc "-fmodule-map-file=${module_map}"
	-Xcc "-fmodule-map-file=${swift_shims_module_map}"
	-Xcc "-fmodule-map-file=${resource_module_map}"
	-Xcc -Xclang
	-Xcc -fmodule-feature
	-Xcc -Xclang
	-Xcc "${module_feature}"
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
if ! grep -Fq -- "-fmodule-file=SwiftShims=${swift_shims_pcm}" "${driver_jobs}"; then
	printf '%s\n' 'prebuilt SwiftShims PCM path was not forwarded to swift-frontend' >&2
	exit 1
fi
if grep -Fq -- '-direct-clang-cc1-module-build' "${driver_jobs}"; then
	printf '%s\n' 'direct Clang module-build mode was unexpectedly forwarded to swift-frontend' >&2
	exit 1
fi
printf '%s\n' 'SWIFT_PREBUILT_PCM_FRONTEND_JOBS_BEGIN'
cat "${driver_jobs}"
printf '%s\n' 'SWIFT_PREBUILT_PCM_FRONTEND_JOBS_END'

printf '%s\n' 'MACEMU_SWIFTSHIMS_PREBUILT_PCM_IMPORT_BEGIN'
start_seconds=$(/bin/date +%s)
swift_status=0
case "${execution_mode}" in
	driver)
		printf '%s\n' 'MACEMU_SWIFT_IMPORTER_EXECUTION_BRANCH=driver'
		"${swiftc}" "${swift_args[@]}" >"${swift_stdout}" 2>"${swift_stderr}" || swift_status=$?
		;;
	frontend|driver-frontend)
		printf 'MACEMU_SWIFT_IMPORTER_EXECUTION_BRANCH=%s\n' "${execution_mode}"
		if [[ "${execution_mode}" == 'frontend' ]]; then
			command_label='SWIFT_DIRECT_FRONTEND'
		else
			command_label='SWIFT_DRIVER_FRONTEND'
		fi
		direct_command_file="${stage_dir}/${execution_mode}-command.sh"
		python3 - "${driver_jobs}" "${direct_command_file}" "${swiftc}" "${execution_mode}" <<'PY'
import os
import shlex
import sys

source_path, command_path, swiftc_path, execution_mode = sys.argv[1:]
for line in open(source_path, encoding="utf-8", errors="replace"):
    try:
        argv = shlex.split(line)
    except ValueError:
        continue
    if (
        argv
        and os.path.basename(argv[0]) == "swift-frontend"
        and "-frontend" in argv
        and "-typecheck" in argv
        and "-primary-file" in argv
    ):
        if execution_mode == "driver-frontend":
            argv[0] = swiftc_path
        with open(command_path, "w", encoding="utf-8") as command_file:
            command_file.write(" ".join(shlex.quote(argument) for argument in argv))
            command_file.write("\n")
        break
else:
    raise SystemExit("could not locate the swift-frontend typecheck command")
PY
		direct_command="$(cat "${direct_command_file}")"
		printf '%s_COMMAND_BEGIN\n' "${command_label}"
		cat "${direct_command_file}"
		printf '%s_COMMAND_END\n' "${command_label}"
		export DEVELOPER_DIR="${clt}"
		eval "${direct_command}" >"${swift_stdout}" 2>"${swift_stderr}" || swift_status=$?
		;;
	*)
		printf 'unsupported Swift importer execution mode: %s\n' "${execution_mode}" >&2
		exit 2
		;;
esac
end_seconds=$(/bin/date +%s)
cat "${swift_stdout}" "${swift_stderr}"
if [[ "${swift_status}" -ne 0 ]]; then
	printf 'Swift importer rejected prebuilt SwiftShims PCM: exit=%s\n' "${swift_status}" >&2
	exit "${swift_status}"
fi
printf 'MACEMU_SWIFTSHIMS_PREBUILT_PCM_IMPORT_OK elapsed_seconds=%s\n' "$((end_seconds - start_seconds))"
