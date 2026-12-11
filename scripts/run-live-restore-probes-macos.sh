#!/usr/bin/env bash
set -euo pipefail

# Run the pinned reims-restore live Apple-service and restore-input diagnostics on an Apple
# Silicon Mac. The IPSW itself is never downloaded: tests read its manifest and image data via
# conditional ranges, open the restore OS/APFS path, and request TSS tickets. This is not a restore.

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source_commit="a096219de829868f33d649270a6c69d62907efa1"
source_url="https://codeload.github.com/steelbrain/reims-vgpu/tar.gz/${source_commit}"
source_sha256="a199f63c557447f17a1971cd48f0bb963162f8c21c2b969888bc6ac97680fdc2"
patch_file="${repo_root}/patches/reims-restore-conditional-range.patch"
patch_sha256="$(shasum -a 256 "${patch_file}" | awk '{print $1}')"
expected_patch_sha256="1c08667213917f4fe0694eafc66c8267df11d901a671907a9678451bf858406c"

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
if [[ "${patch_sha256}" != "${expected_patch_sha256}" ]]; then
  echo "The tracked range patch does not match the tested digest." >&2
  exit 2
fi

for command in cargo rustup curl shasum tar patch xcrun; do
  if ! command -v "${command}" >/dev/null 2>&1; then
    echo "Missing required command: ${command}" >&2
    exit 2
  fi
done
xcrun --find clang >/dev/null
rustup toolchain install 1.99.1 --profile minimal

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
patch --batch --forward -p1 -d "${source_dir}" < "${patch_file}"
export CARGO_TARGET_DIR="${tmp}/target"
cargo +1.99.1 test \
  --manifest-path "${source_dir}/crates/reims-restore/Cargo.toml" \
  --locked --lib live_ -- --ignored --nocapture
