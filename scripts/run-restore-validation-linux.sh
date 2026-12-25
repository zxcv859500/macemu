#!/usr/bin/env bash
set -euo pipefail

# Rebuild and verify the pinned ranged restore, compressed QCOW2, striped-NBD, and sparse source-map
# patches on Linux. This uses only synthetic QCOW2 data; it never downloads or restores an IPSW.

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source_commit="a096219de829868f33d649270a6c69d62907efa1"
source_url="https://codeload.github.com/steelbrain/reims-vgpu/tar.gz/${source_commit}"
source_sha256="a199f63c557447f17a1971cd48f0bb963162f8c21c2b969888bc6ac97680fdc2"
qemu_img_sha256="d1b0e38b676adad62e45e0b2362e2c679958a93c7767ee267e1a5a7a44223d80"
qemu_nbd_sha256="62c00417efe12337dc3f093d59246adb88297c34f953504594257cc07bcfb51d"
scratch_root="${MACEMU_CLOUD_TMP:-${TMPDIR:-/tmp}}"
restore_binary_output="${MACEMU_RESTORE_BINARY_OUTPUT:-}"
build_binary_only="${MACEMU_RESTORE_BUILD_ONLY:-0}"
if [[ -n "${CARGO_HOME:-}" ]]; then
  PATH="${CARGO_HOME}/bin:${PATH}"
  export PATH
fi

declare -a patch_names=(
  reims-restore-conditional-range.patch
  reims-restore-extra-tss-ca.patch
  reims-restore-qcow2-nbd.patch
  reims-restore-qcow2-output.patch
  reims-restore-preflight-overflow.patch
  reims-restore-storage-progress.patch
  reims-restore-output-floor.patch
  reims-restore-qcow2-adaptive-space-preflight.patch
  reims-restore-striped-nbd-output.patch
  reims-restore-tss-http-endpoint.patch
  reims-restore-source-map.patch
  reims-restore-sparse-source-data.patch
  reims-restore-streamed-seal-hashes.patch
  reims-restore-rate-limited-storage-events.patch
  reims-restore-managed-eacs.patch
)
declare -a patch_hashes=(
  13734f3a62ad7326b731a5af65f96be81c9a24158244d9483f93d86fb44fd9eb
  a52768f669ce120ad55091281d16f6984c2f02a46f93fd3d9f20e34d980f2c87
  e6a69909de81dd28bc4f76d4e36b67f93e44366eab946b590baa13b3293d2c9b
  8d9d6e5a69f22189dcb901b25576d451f0d6532a1a2c0d67b253e62f70cf23aa
  2e1721192d36e2f4db797ba54ab17767c02133aaea6bffe3010ccbc20f0eaaf1
  a1851b18fb661c0068c98a25f3afefc330f40059dcad6dfeb0223fe7e6f65f74
  2c2a9cc5fcbc9f214f729ffbc749922aa2c3fa54eb0c8c757d85a3a6c4655cbe
  4317aeafe47034c95b46be187814de3e55255324049d2b165ff0eb217bc9c659
  a1bd22a830f1ab39867710e1e725c845c98147b85853f058402eb72293299fee
  ec2f9c59d312822de8f00c5762d3104cf6fda0a2d270e4c19cdaa6897f90cab8
  e85f0074ca6730c19aefdffd2e5853751b5e52dd88a1826eb71edcb2d2749819
  c5ae8efe5c07f8c2cd46f36033d43ce4faa4c72d8c26949792a6f89d261faaea
  19ced8b5c75363f73efb24cb1de4328ad1faea10c3c9d72f599d6e8210360df5
  d3b4c6092d4373da6a7f463b7c4e1e2521266edc6eab64afed65d63d555d6b6f
  f8d780f701f9eb4cc7da6958a2fd50b215ef30aceb3b3eb0d3199db0fe4c8cf2
)

if [[ "$(uname -s)" != "Linux" || "$(uname -m)" != "x86_64" ]]; then
  echo "Run this verification on Linux x86_64." >&2
  exit 2
fi
build_cache_root=""
if [[ -n "${MACEMU_BUILD_CACHE_ROOT:-}" ]]; then
  build_cache_root="${MACEMU_BUILD_CACHE_ROOT}"
  if [[ "${build_cache_root}" != /* || "${build_cache_root}" == *$'\n'* || "${build_cache_root}" == *$'\r'* || ! -d "${build_cache_root}" || -L "${build_cache_root}" || ! -w "${build_cache_root}" ]]; then
    echo "MACEMU_BUILD_CACHE_ROOT must name an existing writable private directory." >&2
    exit 2
  fi
  build_cache_root="$(cd "${build_cache_root}" && pwd -P)"
  build_cache_mode="$(stat -c '%a' -- "${build_cache_root}")"
  if (( (8#${build_cache_mode} & 077) != 0 )); then
    echo "MACEMU_BUILD_CACHE_ROOT must not be accessible by group or other users." >&2
    exit 2
  fi
  if [[ -z "${CARGO_HOME:-}" ]]; then
    export CARGO_HOME="${build_cache_root}/build/reims-restore/cargo-home"
  fi
  mkdir -p "${CARGO_HOME}"
fi
if [[ ! -d "${scratch_root}" || ! -w "${scratch_root}" ]]; then
  echo "Scratch directory must exist and be writable: ${scratch_root}" >&2
  exit 2
fi
if [[ -n "${restore_binary_output}" ]]; then
  if [[ "${restore_binary_output}" != /* || "${restore_binary_output}" == *$'\n'* || "${restore_binary_output}" == *$'\r'* ]]; then
    echo "MACEMU_RESTORE_BINARY_OUTPUT must be an absolute file path." >&2
    exit 2
  fi
  restore_binary_parent="$(dirname -- "${restore_binary_output}")"
  if [[ ! -d "${restore_binary_parent}" || ! -w "${restore_binary_parent}" || -e "${restore_binary_output}" ]]; then
    echo "Binary output parent must be writable and the output path must not exist." >&2
    exit 2
  fi
fi
if [[ "${build_binary_only}" != "0" && "${build_binary_only}" != "1" ]]; then
  echo "MACEMU_RESTORE_BUILD_ONLY must be 0 or 1." >&2
  exit 2
fi
if [[ "${build_binary_only}" == "1" && -z "${restore_binary_output}" ]]; then
  echo "MACEMU_RESTORE_BUILD_ONLY=1 requires MACEMU_RESTORE_BINARY_OUTPUT." >&2
  exit 2
fi
for command in curl sha256sum tar patch grep; do
  if ! command -v "${command}" >/dev/null 2>&1; then
    echo "Missing required command: ${command}" >&2
    exit 2
  fi
done
if [[ "${build_binary_only}" == "0" ]]; then
  for name in MACEMU_QEMU_IMG MACEMU_QEMU_NBD; do
    if [[ -z "${!name:-}" || ! -x "${!name}" ]]; then
      echo "Set ${name} to an executable pinned QEMU tool." >&2
      exit 2
    fi
  done
fi

if command -v rustup >/dev/null 2>&1; then
  rustup toolchain install nightly-2026-11-03 --profile minimal --component rustfmt
else
  rustup_home="${RUSTUP_HOME:-${HOME}/.rustup}"
  pinned_toolchain_bin="${rustup_home}/toolchains/nightly-2026-11-03-x86_64-unknown-linux-gnu/bin"
  if [[ ! -x "${pinned_toolchain_bin}/cargo" || ! -x "${pinned_toolchain_bin}/rustc" || ! -x "${pinned_toolchain_bin}/rustfmt" ]]; then
    echo "Install rustup or provide the nightly-2026-11-03 Cargo, rustc, and rustfmt toolchain." >&2
    exit 2
  fi
  PATH="${pinned_toolchain_bin}:${PATH}"
  export PATH
  if ! rustc --version | grep -q '^rustc 1\.101\.0-nightly'; then
    echo "The available pinned toolchain does not report rustc 1.101.0-nightly." >&2
    exit 2
  fi
  cargo() {
    if [[ "${1:-}" == "+nightly-2026-11-03" ]]; then
      shift
    fi
    "${pinned_toolchain_bin}/cargo" "$@"
  }
fi
if ! command -v cargo >/dev/null 2>&1; then
  echo "Install Cargo for nightly-2026-11-03." >&2
  exit 2
fi
if [[ "${build_binary_only}" == "0" ]]; then
  printf '%s  %s\n' "${qemu_img_sha256}" "${MACEMU_QEMU_IMG}" | sha256sum --check --status
  printf '%s  %s\n' "${qemu_nbd_sha256}" "${MACEMU_QEMU_NBD}" | sha256sum --check --status
  if ! "${MACEMU_QEMU_IMG}" --version | grep -q 'version 11\.1\.50'; then
    echo "MACEMU_QEMU_IMG must be QEMU 11.1.50." >&2
    exit 2
  fi
  if ! "${MACEMU_QEMU_NBD}" --version | grep -q '11\.1\.50'; then
    echo "MACEMU_QEMU_NBD must be QEMU 11.1.50." >&2
    exit 2
  fi
fi

work="$(mktemp -d "${scratch_root%/}/macemu-restore-linux.XXXXXX")"
restore_binary_temporary=""
cleanup() {
  if [[ -n "${restore_binary_temporary}" ]]; then
    rm -f -- "${restore_binary_temporary}"
  fi
  rm -rf -- "${work}"
}
trap cleanup EXIT
archive="${work}/reims-vgpu.tar.gz"
curl --fail --location --retry 3 --output "${archive}" "${source_url}"
printf '%s  %s\n' "${source_sha256}" "${archive}" | sha256sum --check --status
tar -xzf "${archive}" -C "${work}"
source="${work}/reims-vgpu-${source_commit}"

for index in "${!patch_names[@]}"; do
  patch_file="${repo_root}/patches/${patch_names[${index}]}"
  printf '%s  %s\n' "${patch_hashes[${index}]}" "${patch_file}" | sha256sum --check --status
  patch --batch --forward -p1 -d "${source}" < "${patch_file}"
done

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${build_cache_root:+${build_cache_root}/build/reims-restore/target}}"
if [[ -z "${CARGO_TARGET_DIR}" ]]; then
  export CARGO_TARGET_DIR="${work}/cargo-target"
fi
export TMPDIR="${scratch_root}"
restore_manifest="${source}/crates/reims-restore/Cargo.toml"
ctl_manifest="${source}/crates/reims-ctl/Cargo.toml"
if [[ "${build_binary_only}" == "0" ]]; then
  cargo +nightly-2026-11-03 fmt --manifest-path "${restore_manifest}" --all -- --check
  cargo +nightly-2026-11-03 test --manifest-path "${restore_manifest}" --locked --lib -- --test-threads=1

  export MACEMU_QEMU_IMG MACEMU_QEMU_NBD
  cargo +nightly-2026-11-03 test --manifest-path "${restore_manifest}" --locked --lib qemu_compressed_nbd_export_round_trips_when_configured -- --nocapture
  cargo +nightly-2026-11-03 test --manifest-path "${restore_manifest}" --locked --lib compressed_disk_file_round_trips_when_qemu_is_configured -- --nocapture
  cargo +nightly-2026-11-03 test --manifest-path "${restore_manifest}" --locked --lib qcow2_image_and_eacs_snapshot_round_trip_on_raw_nbd_when_qemu_is_configured -- --nocapture
  cargo +nightly-2026-11-03 test --manifest-path "${restore_manifest}" --locked --lib qcow2_apfs_source_reads_eacs_state_when_qemu_is_configured -- --nocapture
  cargo +nightly-2026-11-03 check --manifest-path "${restore_manifest}" --locked --all-targets
  cargo +nightly-2026-11-03 check --manifest-path "${ctl_manifest}" --locked --all-targets
else
  echo "Build-only mode skips QEMU utility checks, formatting, tests, and all-target checks." >&2
fi

if [[ -n "${restore_binary_output}" ]]; then
  cargo +nightly-2026-11-03 build --manifest-path "${restore_manifest}" --locked --release --bin reims-restore
  restore_binary_temporary="$(mktemp "${restore_binary_parent}/.macemu-restore.XXXXXX")"
  install -m 0700 "${CARGO_TARGET_DIR}/release/reims-restore" "${restore_binary_temporary}"
  ln -- "${restore_binary_temporary}" "${restore_binary_output}"
  rm -f -- "${restore_binary_temporary}"
  restore_binary_temporary=""
  sha256sum "${restore_binary_output}"
fi
