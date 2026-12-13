#!/usr/bin/env bash
set -euo pipefail

# Run the pinned range-backed restore on Apple Silicon and import its output as
# a private, unverified MacEmu image tuple. The IPSW body is not saved.

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
restore_output="${MACEMU_RESTORE_OUTPUT_DIR:-}"
image_store="${MACEMU_IMAGE_STORE_DIR:-}"
image_id="${MACEMU_IMAGE_ID:-}"
qemu_tools_dir="${MACEMU_QEMU_TOOLS_DIR:-}"
disk_format="${MACEMU_RESTORE_DISK_FORMAT:-qcow2}"
max_image_data_bytes="${MACEMU_MAX_IMAGE_ALLOCATION_BYTES:-67108864}"
retained_free_bytes="${MACEMU_RETAINED_FREE_BYTES:-1073741824}"
guest_version="${MACEMU_GUEST_VERSION:-14.6.1}"
guest_build="${MACEMU_GUEST_BUILD:-23G93}"
usage_review_ref="${MACEMU_USAGE_REVIEW_REF:-}"

if [[ "$(uname -s)" != "Darwin" || "$(uname -m)" != "arm64" ]]; then
  echo "Run the live restore and import on an Apple Silicon Mac (Darwin arm64)." >&2
  exit 2
fi
for name in MACEMU_RESTORE_OUTPUT_DIR MACEMU_IMAGE_STORE_DIR MACEMU_IMAGE_ID; do
  if [[ -z "${!name:-}" ]]; then
    echo "Set ${name} before running the restore-and-import workflow." >&2
    exit 2
  fi
done
if [[ "${disk_format}" != "qcow2" && "${disk_format}" != "raw" ]]; then
  echo "MACEMU_RESTORE_DISK_FORMAT must be qcow2 or raw." >&2
  exit 2
fi
if [[ ! "${image_id}" =~ ^[A-Za-z0-9._-]{1,128}$ || "${image_id}" == "." || "${image_id}" == ".." ]]; then
  echo "MACEMU_IMAGE_ID must be a path-safe identifier of at most 128 bytes." >&2
  exit 2
fi
for value_name in max_image_data_bytes retained_free_bytes; do
  value="${!value_name}"
  if [[ ! "${value}" =~ ^[1-9][0-9]*$ ]]; then
    echo "${value_name} must be a positive decimal byte count." >&2
    exit 2
  fi
done
if [[ -z "${guest_version}" || -z "${guest_build}" ]]; then
  echo "Guest version and build must be non-empty." >&2
  exit 2
fi

for command in python3 go; do
  if ! command -v "${command}" >/dev/null 2>&1; then
    echo "Missing required command: ${command}." >&2
    exit 2
  fi
done
go_version="$(go version)"
case "${go_version}" in
  *"go1.26.5 "*) ;;
  *)
    echo "MacEmu validation requires Go 1.26.5; selected: ${go_version}." >&2
    exit 2
    ;;
esac

restore_extra_retained_bytes="$(python3 - "${restore_output}" "${image_store}" "${qemu_tools_dir}" "${max_image_data_bytes}" "${retained_free_bytes}" "${guest_version}" "${guest_build}" "${usage_review_ref}" <<'PY'
import os
import re
import sys

restore, store, qemu, max_bytes, retained, guest_version, guest_build, review_ref = sys.argv[1:]
for label, path in (("restore output", restore), ("image store", store)):
    if not os.path.isabs(path) or os.path.normpath(path) != path:
        raise SystemExit(f"{label} path must be absolute and clean")
if qemu and (not os.path.isabs(qemu) or os.path.normpath(qemu) != qemu):
    raise SystemExit("QEMU tools path must be absolute and clean")
for label, value in (("image allocation limit", max_bytes), ("retained free-space margin", retained)):
    if not re.fullmatch(r"[0-9]+", value):
        raise SystemExit(f"{label} must be an unsigned decimal integer")
    amount = int(value, 10)
    if amount < 1 or amount > (1 << 64) - 1:
        raise SystemExit(f"{label} must fit in a positive uint64")
if not guest_version.strip() or not guest_build.strip():
    raise SystemExit("guest version and build must be non-empty")
if review_ref and (len(review_ref.encode()) > 2048 or any(c in review_ref for c in "\x00\r\n")):
    raise SystemExit("usage review reference must be at most 2048 bytes without control line breaks")
for candidate in (qemu,) if qemu else ():
    if os.path.commonpath((candidate, restore)) in (candidate, restore) or os.path.commonpath((candidate, store)) in (candidate, store):
        raise SystemExit("QEMU tools path must not overlap the restore output or image store")
base_floor = 1 << 30
max_allocation = int(max_bytes, 10)
retained_floor = int(retained, 10)
extra_reserve = max_allocation + max(0, retained_floor - base_floor)
if base_floor + extra_reserve > (1 << 64) - 1:
    raise SystemExit("restore plus import free-space reserve overflows uint64")
print(extra_reserve)
PY
)"

umask 077
restore_parent="$(dirname "${restore_output}")"
if [[ -L "${restore_output}" || -L "${image_store}" ]]; then
  echo "Restore output and image store must not be symlinks." >&2
  exit 2
fi
mkdir -p "${restore_parent}"
if [[ ! -e "${restore_output}" ]]; then
  mkdir -m 700 "${restore_output}"
fi
mkdir -p -m 700 "${image_store}"
python3 - "${restore_output}" "${image_store}" <<'PY'
import os
import stat
import sys

restore, store = sys.argv[1:]
for path in (restore, store):
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise SystemExit(f"path must be an owner-only real directory: {path}")
if os.listdir(restore):
    raise SystemExit(f"restore output must be empty: {restore}")
common = os.path.commonpath((restore, store))
if common in (restore, store):
    raise SystemExit("restore output and image store must not overlap")
if os.stat(restore).st_dev != os.stat(store).st_dev:
    raise SystemExit("restore output and image store must share a filesystem for consume mode")
PY

if [[ "${disk_format}" == "qcow2" ]]; then
  if [[ -z "${qemu_tools_dir}" || "${qemu_tools_dir}" != /* ]]; then
    echo "Set MACEMU_QEMU_TOOLS_DIR to a private absolute build path." >&2
    exit 2
  fi
  if [[ ! -e "${qemu_tools_dir}" && ! -L "${qemu_tools_dir}" ]]; then
    mkdir -p "$(dirname "${qemu_tools_dir}")"
    MACEMU_QEMU_TOOLS_DIR="${qemu_tools_dir}" "${repo_root}/scripts/build-restore-qemu-tools-macos.sh"
  elif [[ -L "${qemu_tools_dir}" || ! -d "${qemu_tools_dir}" ]]; then
    echo "MACEMU_QEMU_TOOLS_DIR must be a real directory: ${qemu_tools_dir}" >&2
    exit 2
  fi
fi

export MACEMU_RESTORE_OUTPUT_DIR="${restore_output}"
export MACEMU_QEMU_TOOLS_DIR="${qemu_tools_dir}"
export MACEMU_RESTORE_EXTRA_RETAINED_FREE_BYTES="${restore_extra_retained_bytes}"
"${repo_root}/scripts/run-live-restore-macos.sh"

source_uri="$(python3 - "${repo_root}/sources.lock.json" <<'PY'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as source:
    print(json.load(source)["m0_apple_cdn_ipsw_digest_metadata"]["url"])
PY
)"
import_args=(
  image import-restore
  --restore-output "${restore_output}"
  --image-store "${image_store}"
  --image-id "${image_id}"
  --guest-version "${guest_version}"
  --guest-build "${guest_build}"
  --source-uri "${source_uri}"
  --max-image-data-bytes "${max_image_data_bytes}"
  --retained-free-bytes "${retained_free_bytes}"
  --consume
  --json
)
if [[ -n "${usage_review_ref}" ]]; then
  import_args+=(--usage-review-ref "${usage_review_ref}")
fi
cd "${repo_root}"
export GOTOOLCHAIN=local
go run ./cmd/macemu "${import_args[@]}"
