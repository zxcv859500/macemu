#!/usr/bin/env bash
set -euo pipefail

# Build the pinned QEMU QCOW2 tools for a local Apple Silicon restore run.

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lock_file="${repo_root}/sources.lock.json"
output_dir="${MACEMU_QEMU_TOOLS_DIR:-}"
scratch_root="${TMPDIR:-/tmp}"

if [[ "$(uname -s)" != "Darwin" || "$(uname -m)" != "arm64" ]]; then
  echo "Build restore QEMU tools on an Apple Silicon Mac (Darwin arm64)." >&2
  exit 2
fi
if [[ -z "${output_dir}" || "${output_dir}" != /* ]]; then
  echo "Set MACEMU_QEMU_TOOLS_DIR to an absolute path that does not exist yet." >&2
  exit 2
fi
if [[ -e "${output_dir}" || -L "${output_dir}" ]]; then
  echo "QEMU tools output path must not already exist: ${output_dir}" >&2
  exit 2
fi
output_parent="$(dirname "${output_dir}")"
if [[ ! -d "${output_parent}" || ! -w "${output_parent}" ]]; then
  echo "QEMU tools output parent must exist and be writable: ${output_parent}" >&2
  exit 2
fi
if [[ ! -d "${scratch_root}" || ! -w "${scratch_root}" ]]; then
  echo "Scratch directory must exist and be writable: ${scratch_root}" >&2
  exit 2
fi

for command in curl shasum tar awk grep wc python3 xcrun ninja pkg-config lipo; do
  if ! command -v "${command}" >/dev/null 2>&1; then
    echo "Missing required command: ${command}" >&2
    exit 2
  fi
done
clang="$(xcrun --find clang)"
clangxx="$(xcrun --find clang++)"
if ! pkg-config --exists glib-2.0 libzstd; then
  echo "Install glib, zstd, and pkg-config (for example: brew install glib zstd pkg-config)." >&2
  exit 2
fi

lock_values="$(python3 - "${lock_file}" <<'PY'
import json
import re
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    qemu = json.load(f)["backend"]["qemu"]
commit = qemu["commit"]
archive_url = qemu["archive_url"]
archive_sha256 = qemu["archive_sha256"]
archive_bytes = qemu["archive_bytes"]
if not re.fullmatch(r"[0-9a-f]{40}", commit):
    raise SystemExit("sources.lock.json has an invalid QEMU commit")
if not re.fullmatch(r"[0-9a-f]{64}", archive_sha256):
    raise SystemExit("sources.lock.json has an invalid QEMU archive digest")
if not archive_url.endswith(commit) or archive_bytes <= 0:
    raise SystemExit("sources.lock.json QEMU archive metadata is inconsistent")
print("\t".join((commit, archive_url, archive_sha256, str(archive_bytes))))
PY
)"
IFS=$'\t' read -r source_commit source_url source_sha256 source_bytes <<< "${lock_values}"

tmp="$(mktemp -d "${scratch_root%/}/macemu-qemu-tools.XXXXXX")"
stage=""
cleanup() {
  if [[ -n "${stage}" && -d "${stage}" ]]; then
    rm -rf -- "${stage}"
  fi
  rm -rf -- "${tmp}"
}
trap cleanup EXIT
archive="${tmp}/qemu.tar.gz"
source_root="${tmp}/source"
build_dir="${tmp}/build"
mkdir "${source_root}" "${build_dir}"
curl --fail --location --retry 3 --output "${archive}" "${source_url}"
actual_bytes="$(wc -c < "${archive}" | awk '{print $1}')"
actual_sha256="$(shasum -a 256 "${archive}" | awk '{print $1}')"
if [[ "${actual_bytes}" != "${source_bytes}" || "${actual_sha256}" != "${source_sha256}" ]]; then
  echo "Pinned QEMU source archive length or SHA-256 mismatch." >&2
  exit 1
fi
top_level="$(tar -tzf "${archive}" | awk 'NR == 1 { sub(/\/.*/, ""); print; exit }')"
if [[ -z "${top_level}" || "${top_level}" == "." || "${top_level}" == ".." ]]; then
  echo "Could not determine the pinned QEMU archive root." >&2
  exit 1
fi
tar -xzf "${archive}" -C "${source_root}"
source_dir="${source_root}/${top_level}"
if [[ ! -x "${source_dir}/configure" || "$(<"${source_dir}/VERSION")" != "11.1.50" ]]; then
  echo "Pinned QEMU archive does not contain the expected 11.1.50 source tree." >&2
  exit 1
fi

(
  cd "${build_dir}"
  "${source_dir}/configure" \
    --target-list=aarch64-softmmu \
    --without-default-features \
    --without-default-devices \
    --disable-docs \
    --cc="${clang}" \
    --cxx="${clangxx}" \
    --python="$(command -v python3)" \
    --ninja="$(command -v ninja)" \
    -Dtools=enabled \
    -Dzstd=enabled
)
ninja -C "${build_dir}" qemu-img qemu-nbd

qemu_img="${build_dir}/qemu-img"
qemu_nbd="${build_dir}/qemu-nbd"
for tool in "${qemu_img}" "${qemu_nbd}"; do
  if [[ ! -x "${tool}" ]] || ! "${tool}" --version | grep -q '11\.1\.50'; then
    echo "Pinned QEMU tool was not built correctly: ${tool}" >&2
    exit 1
  fi
  architectures="$(lipo -archs "${tool}")"
  if [[ " ${architectures} " != *" arm64 "* ]]; then
    echo "QEMU tool does not contain a native arm64 slice: ${tool} (${architectures})" >&2
    exit 1
  fi
done

# Check that the build has the zstd QCOW2 format and NBD write path needed by
# reims-restore. The NBD client talks directly to a Unix socket; no host NBD
# device is attached.
smoke_dir="${tmp}/smoke"
mkdir "${smoke_dir}"
smoke_image="${smoke_dir}/restore-tools-smoke.qcow2"
socket_path="${smoke_dir}/nbd.sock"
nbd_log="${smoke_dir}/qemu-nbd.log"
"${qemu_img}" create -f qcow2 -o cluster_size=65536,compression_type=zstd "${smoke_image}" 16M
"${qemu_img}" check -f qcow2 "${smoke_image}"
(
  cd "${smoke_dir}"
  "${qemu_nbd}" --persistent --discard=unmap --socket "${socket_path}" --shared=1 \
    --image-opts "driver=compress,file.driver=qcow2,file.file.driver=file,file.file.filename=restore-tools-smoke.qcow2"
) > "${nbd_log}" 2>&1 &
nbd_pid=$!
stop_nbd() {
  if [[ -z "${nbd_pid:-}" ]]; then
    return 0
  fi
  if kill -0 "${nbd_pid}" 2>/dev/null; then
    kill -INT "${nbd_pid}" 2>/dev/null || true
  fi
  if ! wait "${nbd_pid}"; then
    cat "${nbd_log}" >&2
    return 1
  fi
  nbd_pid=""
}
trap 'stop_nbd || true; cleanup' EXIT
python3 - "${socket_path}" "${nbd_pid}" "${nbd_log}" <<'PY'
import os
import socket
import struct
import sys
import time

path, pid_text, log_path = sys.argv[1:]
pid = int(pid_text)
deadline = time.monotonic() + 10
last_error = None
while time.monotonic() < deadline:
    if not os.path.exists(path):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            with open(log_path, encoding="utf-8", errors="replace") as f:
                raise SystemExit("qemu-nbd exited before creating its socket:\n" + f.read())
        time.sleep(0.02)
        continue
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(10)
        sock.connect(path)
        break
    except OSError as error:
        last_error = error
        time.sleep(0.02)
else:
    raise SystemExit(f"qemu-nbd did not accept a Unix-socket client: {last_error}")

def read_exact(size):
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise SystemExit("qemu-nbd closed during fixed-newstyle negotiation")
        result.extend(chunk)
    return bytes(result)

def simple_reply(handle):
    magic, error, returned_handle = struct.unpack(">IIQ", read_exact(16))
    if magic != 0x67446698 or error != 0 or returned_handle != handle:
        raise SystemExit(f"qemu-nbd returned an invalid reply for handle {handle}")

try:
    magic, option_magic, server_flags = struct.unpack(">QQH", read_exact(18))
    if magic != 0x4E42444D41474943 or option_magic != 0x49484156454F5054:
        raise SystemExit("qemu-nbd returned an invalid NBD greeting")
    if server_flags & 1 == 0:
        raise SystemExit("qemu-nbd did not offer fixed-newstyle negotiation")
    sock.sendall(struct.pack(">I", 1))  # NBD_FLAG_C_FIXED_NEWSTYLE
    sock.sendall(struct.pack(">QII", 0x49484156454F5054, 1, 0))  # NBD_OPT_EXPORT_NAME
    size, _transmission_flags = struct.unpack(">QH", read_exact(10))
    if size != 16 * 1024 * 1024:
        raise SystemExit(f"qemu-nbd exported {size} bytes, expected 16777216")
    read_exact(124)  # NBD_FLAG_C_NO_ZEROES was not negotiated.

    cluster = bytes([0xA5]) * 65536
    sock.sendall(struct.pack(">IHHQQI", 0x25609513, 0, 1, 1, 0, len(cluster)) + cluster)
    simple_reply(1)  # NBD_CMD_WRITE
    sock.sendall(struct.pack(">IHHQQI", 0x25609513, 0, 3, 2, 0, 0))
    simple_reply(2)  # NBD_CMD_FLUSH
    sock.sendall(struct.pack(">IHHQQI", 0x25609513, 0, 0, 3, 0, len(cluster)))
    simple_reply(3)  # NBD_CMD_READ
    if read_exact(len(cluster)) != cluster:
        raise SystemExit("qemu-nbd readback did not match the compressed write")
    sock.sendall(struct.pack(">IHHQQI", 0x25609513, 0, 2, 4, 0, 0))
finally:
    sock.close()
PY
if ! stop_nbd; then
  exit 1
fi
trap cleanup EXIT
"${qemu_img}" check -f qcow2 "${smoke_image}"

qemu_img_sha256="$(shasum -a 256 "${qemu_img}" | awk '{print $1}')"
qemu_nbd_sha256="$(shasum -a 256 "${qemu_nbd}" | awk '{print $1}')"
stage="$(mktemp -d "${output_parent%/}/.macemu-qemu-tools.XXXXXX")"
cp -p "${qemu_img}" "${stage}/qemu-img"
cp -p "${qemu_nbd}" "${stage}/qemu-nbd"
python3 - "${stage}/build-manifest.json" "${source_commit}" "${source_url}" "${source_sha256}" "${source_bytes}" "${qemu_img_sha256}" "${qemu_nbd_sha256}" <<'PY'
import json
import platform
import sys

path, commit, archive_url, archive_sha256, archive_bytes, img_sha256, nbd_sha256 = sys.argv[1:]
manifest = {
    "schema_version": 1,
    "source_repository": "https://github.com/steelbrain/qemu-reims-vgpu",
    "source_commit": commit,
    "source_archive_url": archive_url,
    "source_archive_sha256": archive_sha256,
    "source_archive_bytes": int(archive_bytes),
    "qemu_version": "11.1.50",
    "host_os": platform.system(),
    "host_architecture": platform.machine(),
    "configured_target": "aarch64-softmmu",
    "enabled_tool_features": ["tools", "zstd"],
    "qemu_img_sha256": img_sha256,
    "qemu_nbd_sha256": nbd_sha256,
    "smoke_checks": [
        "qemu-img creates and checks a zstd-compressed QCOW2",
        "qemu-nbd negotiates fixed-newstyle, writes, flushes, and reads back a cluster over a Unix socket",
    ],
}
with open(path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2, sort_keys=True)
    f.write("\n")
PY
chmod 700 "${stage}/qemu-img" "${stage}/qemu-nbd"
if [[ -e "${output_dir}" || -L "${output_dir}" ]]; then
  echo "QEMU tools output path appeared during the build: ${output_dir}" >&2
  exit 1
fi
mv "${stage}" "${output_dir}"
stage=""
printf 'QEMU source commit: %s\n' "${source_commit}"
printf 'qemu-img: %s/qemu-img (%s)\n' "${output_dir}" "${qemu_img_sha256}"
printf 'qemu-nbd: %s/qemu-nbd (%s)\n' "${output_dir}" "${qemu_nbd_sha256}"
printf 'Build manifest: %s/build-manifest.json\n' "${output_dir}"
