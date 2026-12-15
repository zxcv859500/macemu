#!/usr/bin/env bash
set -euo pipefail

# Build and run the pinned range-backed macOS 14.6.1 restore on Apple Silicon.
# The full IPSW body is never saved; the restore CLI requests bounded HTTP ranges.
# QCOW2 preflight is a lower bound: live allocation monitoring may abort if the
# compressed output would consume the configured retained free-space floor.

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source_commit="a096219de829868f33d649270a6c69d62907efa1"
source_url="https://codeload.github.com/steelbrain/reims-vgpu/tar.gz/${source_commit}"
source_sha256="a199f63c557447f17a1971cd48f0bb963162f8c21c2b969888bc6ac97680fdc2"
ipsw_url="https://updates.cdn-apple.com/2024SummerFCS/fullrestores/062-52859/932E0A8F-6644-4759-82DA-F8FA8DEA806A/UniversalMac_14.6.1_23G93_Restore.ipsw"
ipsw_length="14790601661"
ipsw_etag='"4a28235d44e83fb53c986b9f8d2383af-1764"'
output_dir="${MACEMU_RESTORE_OUTPUT_DIR:-}"
disk_format="${MACEMU_RESTORE_DISK_FORMAT:-qcow2}"
scratch_root="${TMPDIR:-/tmp}"
qemu_tools_dir="${MACEMU_QEMU_TOOLS_DIR:-}"

patch_names=(
  reims-restore-conditional-range.patch
  reims-restore-extra-tss-ca.patch
  reims-restore-qcow2-nbd.patch
  reims-restore-qcow2-output.patch
  reims-restore-preflight-overflow.patch
  reims-restore-storage-progress.patch
  reims-restore-output-floor.patch
  reims-restore-qcow2-adaptive-space-preflight.patch
)
patch_hashes=(
  13734f3a62ad7326b731a5af65f96be81c9a24158244d9483f93d86fb44fd9eb
  a52768f669ce120ad55091281d16f6984c2f02a46f93fd3d9f20e34d980f2c87
  e6a69909de81dd28bc4f76d4e36b67f93e44366eab946b590baa13b3293d2c9b
  8d9d6e5a69f22189dcb901b25576d451f0d6532a1a2c0d67b253e62f70cf23aa
  2e1721192d36e2f4db797ba54ab17767c02133aaea6bffe3010ccbc20f0eaaf1
  a1851b18fb661c0068c98a25f3afefc330f40059dcad6dfeb0223fe7e6f65f74
  2c2a9cc5fcbc9f214f729ffbc749922aa2c3fa54eb0c8c757d85a3a6c4655cbe
  4317aeafe47034c95b46be187814de3e55255324049d2b165ff0eb217bc9c659
)

if [[ "$(uname -s)" != "Darwin" || "$(uname -m)" != "arm64" ]]; then
  echo "Run this restore on an Apple Silicon Mac (Darwin arm64)." >&2
  exit 2
fi
if [[ -z "${output_dir}" || "${output_dir}" != /* ]]; then
  echo "Set MACEMU_RESTORE_OUTPUT_DIR to an absolute, empty output path." >&2
  exit 2
fi
if [[ "${disk_format}" != "qcow2" && "${disk_format}" != "raw" ]]; then
  echo "MACEMU_RESTORE_DISK_FORMAT must be qcow2 or raw." >&2
  exit 2
fi
if [[ -L "${output_dir}" ]]; then
  echo "Restore output must not be a symlink: ${output_dir}" >&2
  exit 2
fi
if [[ -e "${output_dir}" && ! -d "${output_dir}" ]]; then
  echo "Restore output exists and is not a directory: ${output_dir}" >&2
  exit 2
fi
if [[ -d "${output_dir}" ]] && [[ -n "$(ls -A "${output_dir}")" ]]; then
  echo "Restore output directory must be empty: ${output_dir}" >&2
  exit 2
fi
storage_target="${output_dir}"
if [[ ! -e "${storage_target}" ]]; then
  storage_target="$(dirname "${output_dir}")"
fi
if [[ ! -d "${storage_target}" || ! -w "${storage_target}" ]]; then
  echo "Restore output parent must exist and be writable: ${storage_target}" >&2
  exit 2
fi
if [[ ! -d "${scratch_root}" || ! -w "${scratch_root}" ]]; then
  echo "Scratch directory must exist and be writable: ${scratch_root}" >&2
  exit 2
fi
case "${disk_format}" in
  qcow2) minimum_free_bytes=3288334336 ;;
  raw) minimum_free_bytes=23038750538 ;;
esac
extra_retained_free_bytes="${MACEMU_RESTORE_EXTRA_RETAINED_FREE_BYTES:-0}"

if [[ -n "${CARGO_HOME:-}" ]]; then
  PATH="${CARGO_HOME}/bin:${PATH}"
  export PATH
fi
for command in cargo rustup curl shasum tar patch awk df grep ls xcrun python3; do
  if ! command -v "${command}" >/dev/null 2>&1; then
    echo "Missing required command: ${command}" >&2
    exit 2
  fi
done
xcrun --find clang >/dev/null
minimum_free_bytes="$(python3 - "${minimum_free_bytes}" "${extra_retained_free_bytes}" <<'PY'
import re
import sys

minimum, extra = sys.argv[1:]
if not re.fullmatch(r"[0-9]+", extra):
    raise SystemExit("MACEMU_RESTORE_EXTRA_RETAINED_FREE_BYTES must be an unsigned decimal byte count")
total = int(minimum) + int(extra)
if total > (1 << 64) - 1:
    raise SystemExit("restore free-space preflight requirement overflows uint64")
print(total)
PY
)"
export MACEMU_RESTORE_EXTRA_RETAINED_FREE_BYTES="${extra_retained_free_bytes}"
if [[ -n "${MACEMU_TSS_EXTRA_CA_FILE:-}" && ! -f "${MACEMU_TSS_EXTRA_CA_FILE}" ]]; then
  echo "MACEMU_TSS_EXTRA_CA_FILE must name a readable PEM certificate file." >&2
  exit 2
fi
if [[ "${disk_format}" == "qcow2" ]]; then
  if [[ -z "${qemu_tools_dir}" || "${qemu_tools_dir}" != /* || ! -d "${qemu_tools_dir}" || -L "${qemu_tools_dir}" ]]; then
    echo "Build pinned Apple Silicon QEMU tools and set MACEMU_QEMU_TOOLS_DIR." >&2
    echo "Run scripts/build-restore-qemu-tools-macos.sh first." >&2
    exit 2
  fi
  qemu_img="${qemu_tools_dir}/qemu-img"
  qemu_nbd="${qemu_tools_dir}/qemu-nbd"
  build_manifest="${qemu_tools_dir}/build-manifest.json"
  for tool in "${qemu_img}" "${qemu_nbd}"; do
    if [[ ! -f "${tool}" || -L "${tool}" || ! -x "${tool}" ]]; then
      echo "Pinned QEMU tool is missing, unsafe, or not executable: ${tool}" >&2
      exit 2
    fi
  done
  if [[ ! -f "${build_manifest}" || -L "${build_manifest}" ]]; then
    echo "Missing or unsafe QEMU build manifest: ${build_manifest}" >&2
    exit 2
  fi
  python3 - "${build_manifest}" "${lock_file}" "${qemu_img}" "${qemu_nbd}" <<'PY'
import hashlib
import json
import sys

manifest_path, lock_path, img_path, nbd_path = sys.argv[1:]
with open(lock_path, encoding="utf-8") as f:
    qemu = json.load(f)["backend"]["qemu"]
with open(manifest_path, encoding="utf-8") as f:
    manifest = json.load(f)
if manifest.get("schema_version") != 1:
    raise SystemExit("unsupported QEMU build manifest schema")
expected = {
    "source_repository": qemu["repository"],
    "source_commit": qemu["commit"],
    "source_archive_url": qemu["archive_url"],
    "source_archive_sha256": qemu["archive_sha256"],
    "source_archive_bytes": qemu["archive_bytes"],
    "qemu_version": "11.1.50",
    "host_os": "Darwin",
    "host_architecture": "arm64",
    "configured_target": "aarch64-softmmu",
    "enabled_tool_features": ["tools", "zstd"],
}
for key, value in expected.items():
    if manifest.get(key) != value:
        raise SystemExit(f"QEMU build manifest does not match sources.lock.json: {key}")
for path, key in ((img_path, "qemu_img_sha256"), (nbd_path, "qemu_nbd_sha256")):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
    if digest.hexdigest() != manifest.get(key):
        raise SystemExit(f"QEMU binary digest does not match its build manifest: {path}")
PY
  if ! "${qemu_img}" --version | grep -q 'version 11\.1\.50'; then
    echo "Pinned qemu-img must be QEMU 11.1.50." >&2
    exit 2
  fi
  if ! "${qemu_nbd}" --version | grep -q '11\.1\.50'; then
    echo "MACEMU_QEMU_TOOLS_DIR/qemu-nbd must be QEMU 11.1.50." >&2
    exit 2
  fi
  printf 'qemu_img_sha256='
  shasum -a 256 "${qemu_img}" | awk '{print $1}'
  printf 'qemu_nbd_sha256='
  shasum -a 256 "${qemu_nbd}" | awk '{print $1}'
fi

rustup toolchain install nightly-2026-11-03 --profile minimal --component rustfmt
tmp="$(mktemp -d "${scratch_root%/}/macemu-live-restore.XXXXXX")"
trap 'rm -rf -- "${tmp}"' EXIT
archive="${tmp}/reims-vgpu.tar.gz"
curl --fail --location --retry 3 --output "${archive}" "${source_url}"
actual_source_sha256="$(shasum -a 256 "${archive}" | awk '{print $1}')"
if [[ "${actual_source_sha256}" != "${source_sha256}" ]]; then
  echo "Pinned reims-vgpu source archive digest mismatch." >&2
  exit 1
fi
tar -xzf "${archive}" -C "${tmp}"
source_dir="${tmp}/reims-vgpu-${source_commit}"
for index in "${!patch_names[@]}"; do
  patch_file="${repo_root}/patches/${patch_names[${index}]}"
  actual_patch_sha256="$(shasum -a 256 "${patch_file}" | awk '{print $1}')"
  if [[ "${actual_patch_sha256}" != "${patch_hashes[${index}]}" ]]; then
    echo "Pinned restore patch digest mismatch: ${patch_names[${index}]}" >&2
    exit 1
  fi
  patch --batch --forward -p1 -d "${source_dir}" < "${patch_file}"
done
export CARGO_TARGET_DIR="${tmp}/target"
cargo +nightly-2026-11-03 build \
  --manifest-path "${source_dir}/crates/reims-restore/Cargo.toml" \
  --locked --release
restore_bin="${tmp}/reims-restore"
cp "${CARGO_TARGET_DIR}/release/reims-restore" "${restore_bin}"
rm -rf -- "${CARGO_TARGET_DIR}" "${source_dir}" "${archive}"

available_bytes="$(df -Pk "${storage_target}" | awk 'NR == 2 { printf "%.0f", $4 * 1024 }')"
if [[ ! "${available_bytes}" =~ ^[0-9]+$ ]]; then
  echo "Could not read free bytes for ${storage_target}." >&2
  exit 2
fi
if (( available_bytes < minimum_free_bytes )); then
  echo "Restore needs at least ${minimum_free_bytes} free bytes on ${storage_target}; found ${available_bytes}." >&2
  exit 1
fi
if [[ -d "${output_dir}" ]] && [[ -n "$(ls -A "${output_dir}")" ]]; then
  echo "Restore output directory is no longer empty: ${output_dir}" >&2
  exit 2
fi

printf 'Restore format: %s\n' "${disk_format}"
printf 'Output: %s\n' "${output_dir}"
printf 'Available bytes: %s (minimum lower bound: %s)\n' "${available_bytes}" "${minimum_free_bytes}"
if [[ "${disk_format}" == "qcow2" ]]; then
  echo "QCOW2 size is content-dependent; live monitoring preserves the configured retained-space floor."
  MACEMU_QEMU_IMG="${qemu_img}" MACEMU_QEMU_NBD="${qemu_nbd}" \
    "${restore_bin}" restore "${ipsw_url}" "${output_dir}" \
      --ipsw-length "${ipsw_length}" --ipsw-etag "${ipsw_etag}" --disk-format qcow2
else
  "${restore_bin}" restore "${ipsw_url}" "${output_dir}" \
    --ipsw-length "${ipsw_length}" --ipsw-etag "${ipsw_etag}" --disk-format raw
fi
