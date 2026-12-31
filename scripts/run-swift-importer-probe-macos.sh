#!/bin/bash
set -euo pipefail

clt="/Volumes/MacEmuBuild/Library/Developer/CommandLineTools"
sdk="/Volumes/MacEmuBuild/SDKs/MacOSX15.5.sdk"
swiftc="${clt}/usr/bin/swiftc"
resource_dir="${clt}/usr/lib/clang/17"
module_feature="found_incompatible_headers__check_search_paths"
probe_dir="${TMPDIR:?TMPDIR must point to writable guest storage}/macemu-swift-importer-probe"
module_cache="${probe_dir}/module-cache"
driver_jobs="${probe_dir}/driver-jobs.txt"

if [[ ! -x "${swiftc}" || ! -f "${sdk}/SDKSettings.plist" ]]; then
	printf '%s\n' 'pinned Swift compiler or SDK is missing' >&2
	exit 1
fi
if [[ ! -f "${resource_dir}/include/stdarg.h" ]]; then
	printf 'Clang resource header is missing: %s/include/stdarg.h\n' "${resource_dir}" >&2
	exit 1
fi

mkdir -p "${module_cache}"
cat >"${probe_dir}/module.modulemap" <<'EOF'
module MacEmuSwiftImporterProbe {
	header "probe.h"
	export *
}
EOF
cat >"${probe_dir}/probe.h" <<'EOF'
#include <sys/types.h>
#include <stddef.h>
#include <stdarg.h>
typedef va_list MacEmuImporterVaList;
size_t macemu_swift_importer_probe(void);
EOF
cat >"${probe_dir}/probe.swift" <<'EOF'
import MacEmuSwiftImporterProbe
EOF

swift_args=(
	-typecheck
	-module-cache-path "${module_cache}"
	-sdk "${sdk}"
	-target arm64-apple-macosx14.0
	-Xcc -fmodules
	-Xcc "-fmodule-map-file=${probe_dir}/module.modulemap"
	-Xcc -Xclang -Xcc -fmodule-feature -Xcc -Xclang -Xcc "${module_feature}"
	-Xcc -resource-dir -Xcc "${resource_dir}"
	-Xcc -isystem -Xcc "${resource_dir}/include"
	"${probe_dir}/probe.swift"
)

"${swiftc}" -### "${swift_args[@]}" >"${driver_jobs}" 2>&1
printf '%s\n' 'SWIFT_DRIVER_FRONTEND_JOBS_BEGIN'
cat "${driver_jobs}"
printf '%s\n' 'SWIFT_DRIVER_FRONTEND_JOBS_END'

compile_stdout="${probe_dir}/compile.stdout"
compile_stderr="${probe_dir}/compile.stderr"
if ! "${swiftc}" "${swift_args[@]}" >"${compile_stdout}" 2>"${compile_stderr}"; then
	cat "${compile_stdout}" "${compile_stderr}" >&2
	exit 1
fi

printf '%s\n' 'MACEMU_SWIFT_IMPORTER_PREFLIGHT_OK'
