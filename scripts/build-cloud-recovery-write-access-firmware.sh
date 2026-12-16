#!/usr/bin/env bash
set -euo pipefail
umask 077

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
lock_file="${repo_root}/sources.lock.json"
patch_file="${repo_root}/patches/ambrosia-cloud-recovery-write-access.patch"
output_dir="${MACEMU_AMBROSIA_CANDIDATE_DIR:?set MACEMU_AMBROSIA_CANDIDATE_DIR to a new private output directory}"
scratch_root="${MACEMU_AMBROSIA_SCRATCH_ROOT:-/dev/shm}"
allow_unpinned="${MACEMU_ALLOW_UNPINNED_RUST:-0}"
min_scratch_mib="${MACEMU_AMBROSIA_MIN_FREE_MIB:-256}"

if [[ "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ]]; then
  echo "This Cloud candidate builder requires Linux x86_64." >&2
  exit 2
fi
if [[ "${output_dir}" != /* || "${scratch_root}" != /* ]]; then
  echo "Candidate output and scratch paths must be absolute." >&2
  exit 2
fi
if [[ -e "${output_dir}" || -L "${output_dir}" ]]; then
  echo "Candidate output already exists: ${output_dir}" >&2
  exit 2
fi
output_parent="$(dirname -- "${output_dir}")"
if [[ ! -d "${output_parent}" || -L "${output_parent}" ]]; then
  echo "Candidate output parent must be an existing non-symlink directory." >&2
  exit 2
fi
parent_mode="$(stat -c '%a' "${output_parent}")"
parent_owner="$(stat -c '%u' "${output_parent}")"
if (( (8#${parent_mode} & 077) != 0 )) || [[ "${parent_owner}" != "$(id -u)" ]]; then
  echo "Candidate output parent must be private and owned by the current user." >&2
  exit 2
fi
if [[ ! -d "${scratch_root}" || -L "${scratch_root}" ]]; then
  echo "Candidate scratch root must be a non-symlink directory." >&2
  exit 2
fi
for tool in curl sha256sum tar patch python3 make cargo rustc; do
  command -v "${tool}" >/dev/null || { echo "Missing build tool: ${tool}" >&2; exit 2; }
done

if ! [[ "${min_scratch_mib}" =~ ^[0-9]+$ ]] || (( 10#${min_scratch_mib} < 48 )); then
  echo "MACEMU_AMBROSIA_MIN_FREE_MIB must be an integer of at least 48." >&2
  exit 2
fi
min_scratch_kb=$((10#${min_scratch_mib} * 1024))
free_kb="$(df -Pk "${scratch_root}" | awk 'NR == 2 {print $4}')"
if ! [[ "${free_kb}" =~ ^[0-9]+$ ]] || (( free_kb < min_scratch_kb )); then
  echo "Cloud firmware build needs at least ${min_scratch_mib} MiB free in ${scratch_root}." >&2
  exit 2
fi

mapfile -t pin < <(python3 - "${lock_file}" <<'PY'
import json, sys
p = json.load(open(sys.argv[1], encoding="utf-8"))["backend"]["ambrosia"]
for key in ("commit", "archive_url", "archive_sha256", "archive_bytes", "cargo_lock_sha256", "rust_toolchain_file_sha256", "rust_channel", "rustc_commit"):
    print(p[key])
PY
)
if [[ "${#pin[@]}" -ne 8 ]]; then
  echo "Could not read all pinned Ambrosia inputs from sources.lock.json." >&2
  exit 2
fi
source_commit="${pin[0]}"
archive_url="${pin[1]}"
archive_sha="${pin[2]}"
archive_bytes="${pin[3]}"
lock_sha="${pin[4]}"
toolchain_file_sha="${pin[5]}"
expected_rust="${pin[6]}"
expected_rust_commit="${pin[7]}"

rust_info="$(rustc -vV)"
actual_rust="$(awk -F': ' '$1 == "release" {print $2}' <<<"${rust_info}")"
actual_rust_commit="$(awk -F': ' '$1 == "commit-hash" {print $2}' <<<"${rust_info}")"
if [[ "${actual_rust}" != "${expected_rust}" || "${actual_rust_commit}" != "${expected_rust_commit}" ]]; then
  if [[ "${allow_unpinned}" != "1" ]]; then
    echo "Pinned Rust ${expected_rust} (${expected_rust_commit}) is required; found ${actual_rust} (${actual_rust_commit})." >&2
    echo "Set MACEMU_ALLOW_UNPINNED_RUST=1 only for an explicitly unqualified Cloud candidate." >&2
    exit 2
  fi
fi
target_libdir="$(rustc --print target-libdir --target aarch64-unknown-none)"
if [[ ! -d "${target_libdir}" ]]; then
  echo "Rust target aarch64-unknown-none is not installed." >&2
  exit 2
fi
rust_sysroot="$(rustc --print sysroot)"
rust_host="$(awk -F': ' '$1 == "host" {print $2}' <<<"${rust_info}")"
objcopy="${MACEMU_OBJCOPY:-${MACEMU_LLVM_OBJCOPY:-${rust_sysroot}/lib/rustlib/${rust_host}/bin/llvm-objcopy}}"
if [[ ! -x "${objcopy}" ]]; then
  objcopy="$(command -v llvm-objcopy || true)"
fi
if [[ -z "${objcopy}" || ! -x "${objcopy}" ]]; then
  echo "an object-copy tool is required; install llvm-tools or set MACEMU_OBJCOPY." >&2
  exit 2
fi

work="$(mktemp -d "${scratch_root%/}/macemu-ambrosia-cloud.XXXXXX")"
stage="$(mktemp -d "${output_parent%/}/.ambrosia-cloud-candidate.XXXXXX")"
published=0
cleanup() {
  rm -rf -- "${work}"
  if (( published == 0 )); then rm -rf -- "${stage}"; fi
}
trap cleanup EXIT
archive="${work}/ambrosia.tar.gz"
source_extract="${work}/source"
mkdir -m 0700 "${source_extract}"
curl --fail --location --retry 3 --output "${archive}" "${archive_url}"
actual_bytes="$(wc -c < "${archive}" | awk '{print $1}')"
actual_sha="$(sha256sum "${archive}" | awk '{print $1}')"
if [[ "${actual_bytes}" != "${archive_bytes}" || "${actual_sha}" != "${archive_sha}" ]]; then
  echo "Pinned Ambrosia archive length or SHA-256 mismatch." >&2
  exit 1
fi
archive_root="$(tar -tzf "${archive}" | sed -n '1p' | cut -d/ -f1)"
if [[ -z "${archive_root}" || "${archive_root}" == . || "${archive_root}" == .. ]]; then
  echo "Could not determine the Ambrosia archive root." >&2
  exit 1
fi
tar -xzf "${archive}" -C "${source_extract}"
source_dir="${source_extract}/${archive_root}"
if [[ "$(sha256sum "${source_dir}/Cargo.lock" | awk '{print $1}')" != "${lock_sha}" ||
      "$(sha256sum "${source_dir}/rust-toolchain.toml" | awk '{print $1}')" != "${toolchain_file_sha}" ]]; then
  echo "Pinned Ambrosia Cargo.lock or rust-toolchain.toml digest mismatch." >&2
  exit 1
fi
patch --dry-run --silent -p1 -d "${source_dir}" < "${patch_file}"
patch --silent -p1 -d "${source_dir}" < "${patch_file}"

export CARGO_TARGET_DIR="${work}/cargo-target"
export CARGO_HOME="${CARGO_HOME:-${HOME}/.cargo}"
mkdir -m 0700 "${source_dir}/target"
elf="${CARGO_TARGET_DIR}/aarch64-unknown-none/release/ambrosia"
make -C "${source_dir}" image ELF="${elf}" OBJCOPY="${objcopy}" CARGO_FLAGS="--locked --features cloud-recovery-write-access"
firmware="${source_dir}/target/ambrosia.bin"
if [[ ! -s "${firmware}" ]]; then
  echo "Ambrosia did not produce target/ambrosia.bin." >&2
  exit 1
fi
install -m 0600 "${firmware}" "${stage}/ambrosia.bin"

MACEMU_SOURCE_COMMIT="${source_commit}" \
MACEMU_ARCHIVE_SHA="${archive_sha}" \
MACEMU_PATCH_SHA="$(sha256sum "${patch_file}" | awk '{print $1}')" \
MACEMU_OBJCOPY_SHA="$(sha256sum "${objcopy}" | awk '{print $1}')" \
MACEMU_RUST_STD_COMPONENT_SHA256="${MACEMU_RUST_STD_COMPONENT_SHA256:-}" \
MACEMU_LLVM_TOOLS_COMPONENT_SHA256="${MACEMU_LLVM_TOOLS_COMPONENT_SHA256:-}" \
MACEMU_EXPECTED_RUST="${expected_rust}" \
MACEMU_EXPECTED_RUST_COMMIT="${expected_rust_commit}" \
MACEMU_ACTUAL_RUST="${actual_rust}" \
MACEMU_ACTUAL_RUST_COMMIT="${actual_rust_commit}" \
MACEMU_UNPINNED="$( [[ "${actual_rust}" == "${expected_rust}" && "${actual_rust_commit}" == "${expected_rust_commit}" ]] && echo false || echo true )" \
python3 - "${stage}/build-manifest.json" "${stage}/ambrosia.bin" <<'PY'
import hashlib, json, os, sys
manifest_path, firmware_path = sys.argv[1:]
def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()
firmware = {"path": "ambrosia.bin", "bytes": os.path.getsize(firmware_path), "sha256": digest(firmware_path)}
manifest = {
    "schema_version": 1,
    "candidate_status": "unqualified_cloud_candidate",
    "security_profile": "cloud_recovery_write_access",
    "source_commit": os.environ["MACEMU_SOURCE_COMMIT"],
    "source_archive_sha256": os.environ["MACEMU_ARCHIVE_SHA"],
    "patch_sha256": os.environ["MACEMU_PATCH_SHA"],
    "objcopy_sha256": os.environ["MACEMU_OBJCOPY_SHA"],
    "rust_target_component_sha256": os.environ.get("MACEMU_RUST_STD_COMPONENT_SHA256") or None,
    "llvm_tools_component_sha256": os.environ.get("MACEMU_LLVM_TOOLS_COMPONENT_SHA256") or None,
    "toolchain": {
        "expected_release": os.environ["MACEMU_EXPECTED_RUST"],
        "expected_commit": os.environ["MACEMU_EXPECTED_RUST_COMMIT"],
        "actual_release": os.environ["MACEMU_ACTUAL_RUST"],
        "actual_commit": os.environ["MACEMU_ACTUAL_RUST_COMMIT"],
        "unpinned": os.environ["MACEMU_UNPINNED"] == "true",
    },
    "firmware": firmware,
}
with open(manifest_path, "x", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2, sort_keys=True)
    f.write("\n")
os.chmod(manifest_path, 0o600)
PY
if [[ -e "${output_dir}" || -L "${output_dir}" ]]; then
  echo "Candidate output path appeared during build: ${output_dir}" >&2
  exit 1
fi
mv -- "${stage}" "${output_dir}"
published=1
printf 'Built unqualified Cloud firmware candidate: %s\n' "${output_dir}/ambrosia.bin"
printf 'Firmware SHA-256: %s\n' "$(sha256sum "${output_dir}/ambrosia.bin" | awk '{print $1}')"
