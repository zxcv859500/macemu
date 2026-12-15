#!/usr/bin/env bash
set -euo pipefail

# Run the pinned reims-restore live Apple-service and restore-input diagnostics on an Apple
# Silicon Mac. The IPSW itself is never downloaded: tests read its manifest and image data via
# conditional ranges, open the restore OS/APFS path, and request TSS tickets. This is not a restore.
# TSS trusts Apple's pinned root by default. Set MACEMU_TSS_EXTRA_CA_FILE only when the network
# requires an explicitly supplied proxy CA; TLS certificate verification remains enabled.

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source_commit="a096219de829868f33d649270a6c69d62907efa1"
source_url="https://codeload.github.com/steelbrain/reims-vgpu/tar.gz/${source_commit}"
source_sha256="a199f63c557447f17a1971cd48f0bb963162f8c21c2b969888bc6ac97680fdc2"
range_patch_file="${repo_root}/patches/reims-restore-conditional-range.patch"
range_patch_sha256="$(shasum -a 256 "${range_patch_file}" | awk '{print $1}')"
expected_range_patch_sha256="13734f3a62ad7326b731a5af65f96be81c9a24158244d9483f93d86fb44fd9eb"
tss_patch_file="${repo_root}/patches/reims-restore-extra-tss-ca.patch"
tss_patch_sha256="$(shasum -a 256 "${tss_patch_file}" | awk '{print $1}')"
expected_tss_patch_sha256="a52768f669ce120ad55091281d16f6984c2f02a46f93fd3d9f20e34d980f2c87"
nbd_patch_file="${repo_root}/patches/reims-restore-qcow2-nbd.patch"
nbd_patch_sha256="$(shasum -a 256 "${nbd_patch_file}" | awk '{print $1}')"
expected_nbd_patch_sha256="e6a69909de81dd28bc4f76d4e36b67f93e44366eab946b590baa13b3293d2c9b"
output_patch_file="${repo_root}/patches/reims-restore-qcow2-output.patch"
output_patch_sha256="$(shasum -a 256 "${output_patch_file}" | awk '{print $1}')"
expected_output_patch_sha256="8d9d6e5a69f22189dcb901b25576d451f0d6532a1a2c0d67b253e62f70cf23aa"
overflow_patch_file="${repo_root}/patches/reims-restore-preflight-overflow.patch"
overflow_patch_sha256="$(shasum -a 256 "${overflow_patch_file}" | awk '{print $1}')"
expected_overflow_patch_sha256="2e1721192d36e2f4db797ba54ab17767c02133aaea6bffe3010ccbc20f0eaaf1"
storage_patch_file="${repo_root}/patches/reims-restore-storage-progress.patch"
storage_patch_sha256="$(shasum -a 256 "${storage_patch_file}" | awk '{print $1}')"
expected_storage_patch_sha256="a1851b18fb661c0068c98a25f3afefc330f40059dcad6dfeb0223fe7e6f65f74"
output_floor_patch_file="${repo_root}/patches/reims-restore-output-floor.patch"
output_floor_patch_sha256="$(shasum -a 256 "${output_floor_patch_file}" | awk '{print $1}')"
expected_output_floor_patch_sha256="2c2a9cc5fcbc9f214f729ffbc749922aa2c3fa54eb0c8c757d85a3a6c4655cbe"
adaptive_space_patch_file="${repo_root}/patches/reims-restore-qcow2-adaptive-space-preflight.patch"
adaptive_space_patch_sha256="$(shasum -a 256 "${adaptive_space_patch_file}" | awk '{print $1}')"
expected_adaptive_space_patch_sha256="4317aeafe47034c95b46be187814de3e55255324049d2b165ff0eb217bc9c659"

if [[ "$(uname -s)" != "Darwin" || "$(uname -m)" != "arm64" ]]; then
  echo "Run this diagnostic on an Apple Silicon Mac (Darwin arm64)." >&2
  exit 2
fi

for name in REIMS_RESTORE_LIVE_URL REIMS_RESTORE_LIVE_LENGTH REIMS_RESTORE_LIVE_ETAG; do
  if [[ -z "${!name:-}" ]]; then
    echo "Set ${name} to the pinned Apple IPSW source value." >&2
    exit 2
  fi
done
if [[ ! "${REIMS_RESTORE_LIVE_LENGTH}" =~ ^[1-9][0-9]*$ ]]; then
  echo "REIMS_RESTORE_LIVE_LENGTH must be a positive integer." >&2
  exit 2
fi
if [[ "${range_patch_sha256}" != "${expected_range_patch_sha256}" ]]; then
  echo "The tracked range patch does not match the tested digest." >&2
  exit 2
fi
if [[ "${tss_patch_sha256}" != "${expected_tss_patch_sha256}" ]]; then
  echo "The tracked TSS trust patch does not match the tested digest." >&2
  exit 2
fi
if [[ "${nbd_patch_sha256}" != "${expected_nbd_patch_sha256}" ]]; then
  echo "The tracked QCOW2 NBD adapter patch does not match the tested digest." >&2
  exit 2
fi
if [[ "${output_patch_sha256}" != "${expected_output_patch_sha256}" ]]; then
  echo "The tracked QCOW2 restore output patch does not match the tested digest." >&2
  exit 2
fi
if [[ "${overflow_patch_sha256}" != "${expected_overflow_patch_sha256}" ]]; then
  echo "The tracked restore preflight patch does not match the tested digest." >&2
  exit 2
fi
if [[ "${storage_patch_sha256}" != "${expected_storage_patch_sha256}" ]]; then
  echo "The tracked restore storage-progress patch does not match the tested digest." >&2
  exit 2
fi
if [[ "${output_floor_patch_sha256}" != "${expected_output_floor_patch_sha256}" ]]; then
  echo "The tracked restore output-floor patch does not match the tested digest." >&2
  exit 2
fi

if [[ "${adaptive_space_patch_sha256}" != "${expected_adaptive_space_patch_sha256}" ]]; then
  echo "The tracked adaptive QCOW2 preflight patch does not match the tested digest." >&2
  exit 2
fi

for command in cargo rustup curl shasum tar patch xcrun; do
  if ! command -v "${command}" >/dev/null 2>&1; then
    echo "Missing required command: ${command}" >&2
    exit 2
  fi
done
xcrun --find clang >/dev/null
rustup toolchain install nightly-2026-11-03 --profile minimal --component rustfmt

tmp="$(mktemp -d "${TMPDIR:-/tmp}/macemu-live-restore-probes.XXXXXX")"
trap 'rm -rf "${tmp}"' EXIT
archive="${tmp}/reims-vgpu.tar.gz"
curl --fail --location --retry 3 --output "${archive}" "${source_url}"
actual_source_sha256="$(shasum -a 256 "${archive}" | awk '{print $1}')"
if [[ "${actual_source_sha256}" != "${source_sha256}" ]]; then
  echo "Pinned reims-vgpu source archive digest mismatch." >&2
  exit 1
fi

tar -xzf "${archive}" -C "${tmp}"
source_dir="${tmp}/reims-vgpu-${source_commit}"
patch --batch --forward -p1 -d "${source_dir}" < "${range_patch_file}"
patch --batch --forward -p1 -d "${source_dir}" < "${tss_patch_file}"
patch --batch --forward -p1 -d "${source_dir}" < "${nbd_patch_file}"
patch --batch --forward -p1 -d "${source_dir}" < "${output_patch_file}"
patch --batch --forward -p1 -d "${source_dir}" < "${overflow_patch_file}"
patch --batch --forward -p1 -d "${source_dir}" < "${storage_patch_file}"
patch --batch --forward -p1 -d "${source_dir}" < "${output_floor_patch_file}"
patch --batch --forward -p1 -d "${source_dir}" < "${adaptive_space_patch_file}"
export CARGO_TARGET_DIR="${tmp}/target"
cargo +nightly-2026-11-03 test \
  --manifest-path "${source_dir}/crates/reims-restore/Cargo.toml" \
  --locked --lib live_ -- --ignored --nocapture
