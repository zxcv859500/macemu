#!/usr/bin/env bash
set -euo pipefail
umask 077

# Build a private native Apple Silicon QEMU/Ambrosia backend from pinned sources.

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "${repo_root}"
lock_file="${repo_root}/sources.lock.json"
output_dir="${MACEMU_VMAPPLE_BACKEND_DIR:-}"
scratch_root="${MACEMU_BUILD_SCRATCH:-${TMPDIR:-/tmp}}"
build_jobs="${MACEMU_BUILD_JOBS:-2}"

if [[ "$(uname -s)" != "Darwin" || "$(uname -m)" != "arm64" ]]; then
  echo "Build the native VMapple backend on an Apple Silicon Mac (Darwin arm64)." >&2
  exit 2
fi
if [[ -z "${output_dir}" || "${output_dir}" != /* || "${output_dir}" == */ ]]; then
  echo "Set MACEMU_VMAPPLE_BACKEND_DIR to a new absolute bundle path without a trailing slash." >&2
  exit 2
fi
if [[ -e "${output_dir}" || -L "${output_dir}" ]]; then
  echo "Backend bundle path must not already exist: ${output_dir}" >&2
  exit 2
fi
output_parent="$(dirname "${output_dir}")"
output_name="$(basename "${output_dir}")"
if [[ "${output_name}" == . || "${output_name}" == .. ]]; then
  echo "Backend bundle path must name a new child directory." >&2
  exit 2
fi
if [[ ! -d "${output_parent}" || ! -w "${output_parent}" ]]; then
  echo "Backend bundle parent must already exist and be writable: ${output_parent}" >&2
  exit 2
fi
output_parent="$(cd "${output_parent}" && pwd -P)"
output_dir="${output_parent}/${output_name}"
if [[ -e "${output_dir}" || -L "${output_dir}" ]]; then
  echo "Backend bundle path resolves to an existing entry: ${output_dir}" >&2
  exit 2
fi
if [[ ! -d "${scratch_root}" || ! -w "${scratch_root}" ]]; then
  echo "Build scratch directory must exist and be writable: ${scratch_root}" >&2
  exit 2
fi
if ! [[ "${build_jobs}" =~ ^[1-9][0-9]*$ ]]; then
  echo "MACEMU_BUILD_JOBS must be a positive integer." >&2
  exit 2
fi

python="$(command -v python3.12 || true)"
for command in curl shasum tar patch awk grep wc pkg-config ninja rustup make go lipo xcrun sysctl find cp install chmod df jq; do
  if ! command -v "${command}" >/dev/null 2>&1; then
    echo "Missing required command: ${command}" >&2
    exit 2
  fi
done
if [[ -z "${python}" ]]; then
  echo "Install Python 3.12 (for example, brew install python@3.12)." >&2
  exit 2
fi
"${python}" - "${output_parent}" <<'PY'
import os
import stat
import sys

info = os.lstat(sys.argv[1])
if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
    raise SystemExit("Backend bundle parent must be a real directory")
if info.st_uid != os.getuid() or info.st_mode & 0o077:
    raise SystemExit("Backend bundle parent must be owned by the current user and mode 0700")
PY
if ! pkg-config --exists glib-2.0 gnutls slirp pixman-1 libzstd; then
  echo "Install QEMU build libraries (for example: brew install glib gnutls libslirp pixman zstd pkg-config)." >&2
  exit 2
fi
clang="$(xcrun --find clang)"
clangxx="$(xcrun --find clang++)"

go_version="$(go version)"
case "${go_version}" in
  *"go1.26.5 "*) ;;
  *) echo "This repository requires Go 1.26.5; select the pinned toolchain before building." >&2; exit 2 ;;
esac

lock_values="$("${python}" - "${lock_file}" <<'PY'
import json
import re
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    lock = json.load(stream)
qemu = lock["backend"]["qemu"]
firmware = lock["backend"]["ambrosia"]
patch = qemu["local_patches"]
expected_patches = [
    "patches/qemu-clean-shutdown-flush-status.patch",
    "patches/qemu-vmapple-barrier-flush.patch",
]
if [entry["path"] for entry in patch] != expected_patches:
    raise SystemExit("sources.lock.json does not identify the expected QEMU patch set")
values = [
    qemu["commit"], qemu["archive_url"], qemu["archive_sha256"], str(qemu["archive_bytes"]),
    qemu["version"], patch[0]["sha256"], patch[1]["sha256"], firmware["commit"], firmware["archive_url"],
    firmware["archive_sha256"], str(firmware["archive_bytes"]), firmware["rust_channel"],
    firmware["rustc_commit"], firmware["firmware_sha256"], firmware["rust_toolchain_file_sha256"],
    firmware["cargo_lock_sha256"],
]
if not re.fullmatch(r"[0-9a-f]{40}", values[0]) or not re.fullmatch(r"[0-9a-f]{40}", values[7]):
    raise SystemExit("sources.lock.json contains an invalid source commit")
if not all(re.fullmatch(r"[0-9a-f]{64}", value) for value in (values[2], values[5], values[6], values[9], values[13])):
    raise SystemExit("sources.lock.json contains an invalid SHA-256")
if not all(value.isdigit() and int(value) > 0 for value in (values[3], values[10])):
    raise SystemExit("sources.lock.json contains an invalid source archive length")
if values[4] != "11.1.50" or not values[1].endswith(values[0]) or not values[8].endswith(values[7]):
    raise SystemExit("sources.lock.json source archive metadata is inconsistent")
print("\t".join(values))
PY
)"
IFS=$'\t' read -r qemu_commit qemu_url qemu_archive_sha qemu_archive_bytes qemu_version qemu_patch_sha qemu_barrier_patch_sha \
  ambrosia_commit ambrosia_url ambrosia_archive_sha ambrosia_archive_bytes rust_channel rust_commit firmware_sha \
  rust_toolchain_sha cargo_lock_sha <<< "${lock_values}"

patch_file="${repo_root}/patches/qemu-clean-shutdown-flush-status.patch"
if [[ "$(shasum -a 256 "${patch_file}" | awk '{print $1}')" != "${qemu_patch_sha}" ]]; then
  echo "The QEMU flush patch differs from sources.lock.json." >&2
  exit 1
fi
barrier_patch_file="${repo_root}/patches/qemu-vmapple-barrier-flush.patch"
if [[ "$(shasum -a 256 "${barrier_patch_file}" | awk '{print $1}')" != "${qemu_barrier_patch_sha}" ]]; then
  echo "The QEMU VMApple barrier patch differs from sources.lock.json." >&2
  exit 1
fi

rustc_info="$(rustup run "${rust_channel}" rustc -vV)"
if ! grep -Fxq "release: ${rust_channel}" <<< "${rustc_info}" || ! grep -Fxq "commit-hash: ${rust_commit}" <<< "${rustc_info}"; then
  echo "Install the pinned Rust ${rust_channel} toolchain (commit ${rust_commit}) with llvm-tools and aarch64-unknown-none." >&2
  exit 2
fi
if ! rustup target list --toolchain "${rust_channel}" --installed | grep -Fxq aarch64-unknown-none; then
  echo "Rust ${rust_channel} target aarch64-unknown-none is not installed." >&2
  exit 2
fi
if ! rustup component list --toolchain "${rust_channel}" --installed | grep -q '^llvm-tools'; then
  echo "Rust ${rust_channel} component llvm-tools is not installed." >&2
  exit 2
fi

available_kb="$(df -Pk "${scratch_root}" | awk 'NR == 2 {print $4}')"
if ! [[ "${available_kb}" =~ ^[0-9]+$ ]] || (( available_kb < 8 * 1024 * 1024 )); then
  echo "Build scratch needs at least 8 GiB free for pinned sources and native QEMU outputs." >&2
  exit 2
fi

work="$(mktemp -d "${scratch_root%/}/macemu-vmapple-build.XXXXXX")"
published=0
cleanup() {
  rm -rf -- "${work}"
  if (( published )); then
    rm -rf -- "${output_dir}"
  fi
}
trap cleanup EXIT

qemu_archive="${work}/qemu.tar.gz"
ambrosia_archive="${work}/ambrosia.tar.gz"
qemu_extract="${work}/qemu-source"
ambrosia_extract="${work}/ambrosia-source"
qemu_build="${work}/qemu-build"
mkdir "${qemu_extract}" "${ambrosia_extract}" "${qemu_build}"

verify_archive() {
  local filename="$1" expected_bytes="$2" expected_sha="$3" label="$4"
  local actual_bytes actual_sha
  actual_bytes="$(wc -c < "${filename}" | awk '{print $1}')"
  actual_sha="$(shasum -a 256 "${filename}" | awk '{print $1}')"
  if [[ "${actual_bytes}" != "${expected_bytes}" || "${actual_sha}" != "${expected_sha}" ]]; then
    echo "Pinned ${label} source archive length or SHA-256 mismatch." >&2
    exit 1
  fi
}
archive_root() {
  tar -tzf "$1" | awk 'NR == 1 { sub(/\/.*/, ""); print; exit }'
}

curl --fail --location --retry 3 --output "${qemu_archive}" "${qemu_url}"
verify_archive "${qemu_archive}" "${qemu_archive_bytes}" "${qemu_archive_sha}" QEMU
qemu_top="$(archive_root "${qemu_archive}")"
if [[ -z "${qemu_top}" || "${qemu_top}" == . || "${qemu_top}" == .. ]]; then
  echo "Could not determine the pinned QEMU archive root." >&2
  exit 1
fi
tar -xzf "${qemu_archive}" -C "${qemu_extract}"
qemu_source="${qemu_extract}/${qemu_top}"
if [[ ! -x "${qemu_source}/configure" || "$(<"${qemu_source}/VERSION")" != "${qemu_version}" ]]; then
  echo "Pinned QEMU archive does not contain the expected ${qemu_version} source tree." >&2
  exit 1
fi
patch --dry-run --silent -p1 -d "${qemu_source}" < "${patch_file}"
patch --dry-run --silent -p1 -d "${qemu_source}" < "${barrier_patch_file}"
patch --silent -p1 -d "${qemu_source}" < "${patch_file}"
patch --silent -p1 -d "${qemu_source}" < "${barrier_patch_file}"

curl --fail --location --retry 3 --output "${ambrosia_archive}" "${ambrosia_url}"
verify_archive "${ambrosia_archive}" "${ambrosia_archive_bytes}" "${ambrosia_archive_sha}" Ambrosia
ambrosia_top="$(archive_root "${ambrosia_archive}")"
if [[ -z "${ambrosia_top}" || "${ambrosia_top}" == . || "${ambrosia_top}" == .. ]]; then
  echo "Could not determine the pinned Ambrosia archive root." >&2
  exit 1
fi
tar -xzf "${ambrosia_archive}" -C "${ambrosia_extract}"
ambrosia_source="${ambrosia_extract}/${ambrosia_top}"
if [[ "$(shasum -a 256 "${ambrosia_source}/Cargo.lock" | awk '{print $1}')" != "${cargo_lock_sha}" ]]; then
  echo "Pinned Ambrosia Cargo.lock digest mismatch." >&2
  exit 1
fi
if [[ "$(shasum -a 256 "${ambrosia_source}/rust-toolchain.toml" | awk '{print $1}')" != "${rust_toolchain_sha}" ]]; then
  echo "Pinned Ambrosia rust-toolchain.toml digest mismatch." >&2
  exit 1
fi

if find "${qemu_source}/pc-bios" -type l -print -quit | grep -q .; then
  echo "Pinned QEMU pc-bios data contains symlinks; refusing to create a backend profile." >&2
  exit 1
fi

(
  cd "${qemu_build}"
  "${qemu_source}/configure" \
    --prefix="${output_dir}" \
    --target-list=aarch64-softmmu \
    --enable-tcg \
    --disable-kvm \
    --disable-hvf \
    --enable-slirp \
    --enable-gnutls \
    --disable-reims-vgpu \
    --disable-gtk \
    --disable-sdl \
    --disable-spice \
    --disable-opengl \
    --disable-docs \
    --cc="${clang}" \
    --cxx="${clangxx}" \
    --python="${python}" \
    --ninja="$(command -v ninja)" \
    -Dzstd=enabled
)
ninja -C "${qemu_build}" -j "${build_jobs}" qemu-system-aarch64 qemu-img qemu-io

firmware_source="${ambrosia_source}/target/ambrosia.bin"
(
  cd "${ambrosia_source}"
  make image CARGO_FLAGS=--locked
)
if [[ ! -f "${firmware_source}" || "$(shasum -a 256 "${firmware_source}" | awk '{print $1}')" != "${firmware_sha}" ]]; then
  echo "Native Ambrosia firmware build does not match the pinned firmware digest." >&2
  exit 1
fi

for tool in "${qemu_build}/qemu-system-aarch64" "${qemu_build}/qemu-img" "${qemu_build}/qemu-io"; do
  if [[ ! -x "${tool}" ]] || ! "${tool}" --version | grep -Fq "${qemu_version}"; then
    echo "Pinned QEMU executable was not built correctly: ${tool}" >&2
    exit 1
  fi
  architectures="$(lipo -archs "${tool}")"
  if [[ " ${architectures} " != *" arm64 "* ]]; then
    echo "QEMU output lacks a native arm64 slice: ${tool} (${architectures})" >&2
    exit 1
  fi
done
if ! LC_ALL=C "${qemu_build}/qemu-system-aarch64" -machine help | grep -Eq '(^|[[:space:]])vmapple([[:space:]]|$)'; then
  echo "Native QEMU build does not advertise the vmapple machine." >&2
  exit 1
fi

if [[ -e "${output_dir}" || -L "${output_dir}" ]]; then
  echo "Backend bundle path appeared during the build: ${output_dir}" >&2
  exit 1
fi
mkdir -m 700 "${output_dir}"
published=1
mkdir -m 700 "${output_dir}/bin" "${output_dir}/firmware" "${output_dir}/qemu-data" "${output_dir}/evidence"
install -m 700 "${qemu_build}/qemu-system-aarch64" "${output_dir}/bin/qemu-system-aarch64"
install -m 700 "${qemu_build}/qemu-img" "${output_dir}/bin/qemu-img"
install -m 700 "${qemu_build}/qemu-io" "${output_dir}/bin/qemu-io"
install -m 600 "${firmware_source}" "${output_dir}/firmware/ambrosia.bin"
cp -R "${qemu_source}/pc-bios/." "${output_dir}/qemu-data/"
if find "${output_dir}/qemu-data" -type l -print -quit | grep -q .; then
  echo "Copied QEMU data unexpectedly contains symlinks." >&2
  exit 1
fi
"${python}" scripts/sparsify_qemu_firmware.py "${output_dir}/qemu-data"

qemu_path="${output_dir}/bin/qemu-system-aarch64"
qemu_img_path="${output_dir}/bin/qemu-img"
qemu_io_path="${output_dir}/bin/qemu-io"
firmware_path="${output_dir}/firmware/ambrosia.bin"
data_dir="${output_dir}/qemu-data"
flush_report="${output_dir}/evidence/qemu-flush-probe.json"
"${python}" scripts/probe-qemu-guest-poweroff.py "${qemu_path}" --timeout 90 > "${flush_report}"

qemu_sha="$(shasum -a 256 "${qemu_path}" | awk '{print $1}')"
qemu_img_sha="$(shasum -a 256 "${qemu_img_path}" | awk '{print $1}')"
qemu_io_sha="$(shasum -a 256 "${qemu_io_path}" | awk '{print $1}')"
MACEMU_QEMU_BINARY="${qemu_path}" \
MACEMU_QEMU_IMG="${qemu_img_path}" \
MACEMU_QEMU_IO="${qemu_io_path}" \
MACEMU_AMBROSIA_FIRMWARE="${firmware_path}" \
MACEMU_QEMU_DATA_DIR="${data_dir}" \
MACEMU_QEMU_EXPECTED_SHA256="${qemu_sha}" \
MACEMU_QEMU_IMG_EXPECTED_SHA256="${qemu_img_sha}" \
MACEMU_QEMU_IO_EXPECTED_SHA256="${qemu_io_sha}" \
  go test -race ./internal/vmapple -run '^TestQCOW2OverlayVMapplePrelaunch$' -count=1

go run ./cmd/macemu backend profile create \
  --id "$(jq -r '.backend.id' "${lock_file}")" \
  --qemu "${qemu_path}" \
  --qemu-img "${qemu_img_path}" \
  --data-dir "${data_dir}" \
  --firmware "${firmware_path}" \
  --flush-evidence "${flush_report}" \
  --output "${output_dir}/backend.json" \
  --json > "${output_dir}/evidence/profile-create.json"
go run ./cmd/macemu backend profile verify --profile "${output_dir}/backend.json" --json > "${output_dir}/evidence/profile-verify.json"

"${python}" - "${lock_file}" "${output_dir}" "${qemu_sha}" "${qemu_img_sha}" "${qemu_io_sha}" \
  "$("${python}" --version 2>&1)" "$(ninja --version)" "$("${clang}" --version | head -1)" \
  "$(pkg-config --modversion glib-2.0)" "$(pkg-config --modversion gnutls)" \
  "$(pkg-config --modversion slirp)" "$(pkg-config --modversion pixman-1)" \
  "$(pkg-config --modversion libzstd)" <<'PY'
import hashlib
import json
import os
import platform
import sys

(
    lock_path, bundle, qemu_sha, qemu_img_sha, qemu_io_sha, python_version, ninja_version,
    clang_version, glib_version, gnutls_version, slirp_version, pixman_version, zstd_version,
) = sys.argv[1:]
with open(lock_path, encoding="utf-8") as stream:
    lock = json.load(stream)
qemu = lock["backend"]["qemu"]
ambrosia = lock["backend"]["ambrosia"]
def digest(path):
    result = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()

report = {
    "schema_version": 1,
    "host_os": platform.system(),
    "host_architecture": platform.machine(),
    "source_revisions_known": True,
    "build_tools": {
        "python": python_version,
        "ninja": ninja_version,
        "clang": clang_version,
        "glib": glib_version,
        "gnutls": gnutls_version,
        "libslirp": slirp_version,
        "pixman": pixman_version,
        "zstd": zstd_version,
    },
    "qemu": {
        "repository": qemu["repository"],
        "commit": qemu["commit"],
        "archive_sha256": qemu["archive_sha256"],
        "patches": [
            {"path": item["path"], "sha256": item["sha256"]}
            for item in qemu["local_patches"]
        ],
        "version": qemu["version"],
        "target": "aarch64-softmmu",
        "accelerator": "tcg",
        "features": ["slirp", "gnutls", "zstd", "headless", "no-hvf", "no-kvm"],
        "qemu_system_aarch64_sha256": qemu_sha,
        "qemu_img_sha256": qemu_img_sha,
        "qemu_io_sha256": qemu_io_sha,
    },
    "ambrosia": {
        "repository": ambrosia["repository"],
        "commit": ambrosia["commit"],
        "archive_sha256": ambrosia["archive_sha256"],
        "rustc_version": ambrosia["rust_channel"],
        "rustc_commit": ambrosia["rustc_commit"],
        "rust_toolchain_file_sha256": ambrosia["rust_toolchain_file_sha256"],
        "cargo_lock_sha256": ambrosia["cargo_lock_sha256"],
        "firmware_sha256": digest(os.path.join(bundle, "firmware", "ambrosia.bin")),
    },
    "flush_probe_report_sha256": digest(os.path.join(bundle, "evidence", "qemu-flush-probe.json")),
    "qualification_boundary": "Native Apple Silicon QEMU/Ambrosia prelaunch plus synthetic Alpine poweroff/flush probe only; no macOS guest boot, restore tuple, SSH bootstrap, or license assessment.",
}
path = os.path.join(bundle, "build-manifest.json")
with open(path, "x", encoding="utf-8") as stream:
    json.dump(report, stream, indent=2, sort_keys=True)
    stream.write("\n")
os.chmod(path, 0o600)
PY

published=0
printf 'Native backend bundle: %s\n' "${output_dir}"
printf 'Backend profile: %s/backend.json\n' "${output_dir}"
printf 'QEMU SHA-256: %s\n' "${qemu_sha}"
printf 'qemu-img SHA-256: %s\n' "${qemu_img_sha}"
printf 'qemu-io SHA-256: %s\n' "${qemu_io_sha}"
printf 'Ambrosia SHA-256: %s\n' "${firmware_sha}"
printf 'Build manifest: %s/build-manifest.json\n' "${output_dir}"
