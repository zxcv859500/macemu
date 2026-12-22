#!/usr/bin/env python3
"""Restore wiped macOS BootPolicy NVRAM fields into a new private AUX image.

EACS can clear ``boop-storage-nonces`` and ``boop-storage-misc`` while
creating the first Data volume. The next boot then panics in Apple BootPolicy.
This helper copies only those two restore-produced values from a matching
normalized AUX image into the active NVRAM state, writes the updated state to
the inactive CHRP bank, and creates a separate output file. It never changes
either input.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import pathlib
import stat
import struct
import sys
import tempfile
import zlib


_CHRP_PATH = pathlib.Path(__file__).with_name("set-macos-recovery-nvram.py")
_CHRP_SPEC = importlib.util.spec_from_file_location("macemu_chrp_nvram", _CHRP_PATH)
if _CHRP_SPEC is None or _CHRP_SPEC.loader is None:
    raise RuntimeError("could not load the shared CHRP NVRAM validator")
_CHRP = importlib.util.module_from_spec(_CHRP_SPEC)
_CHRP_SPEC.loader.exec_module(_CHRP)

POLICY_KEYS = (b"boop-storage-nonces", b"boop-storage-misc")


class BootPolicyNvramError(Exception):
    """The source or target AUX does not support a safe policy repair."""


def _validate_private_source(path: pathlib.Path) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise BootPolicyNvramError("AUX input must be an owned private regular file")
    return path.read_bytes()


def _write_new_private_sparse_file(path: pathlib.Path, data: bytes) -> None:
    if path.exists() or path.is_symlink():
        raise BootPolicyNvramError("output path already exists")
    parent = path.parent
    if not parent.is_dir() or parent.is_symlink():
        raise BootPolicyNvramError("output parent must be an existing real directory")
    parent_stat = parent.stat()
    if parent_stat.st_uid != os.getuid() or parent_stat.st_mode & 0o077:
        raise BootPolicyNvramError("output parent must be owned by the current user and private")

    fd, temporary = tempfile.mkstemp(prefix=".macemu-bootpolicy-aux-", dir=parent)
    temporary_path = pathlib.Path(temporary)
    linked = False
    try:
        os.fchmod(fd, 0o600)
        os.ftruncate(fd, len(data))
        chunk_bytes = 64 << 10
        for offset in range(0, len(data), chunk_bytes):
            chunk = data[offset : offset + chunk_bytes]
            if not any(chunk):
                continue
            written = 0
            while written < len(chunk):
                count = os.pwrite(fd, chunk[written:], offset + written)
                if count <= 0:
                    raise OSError("short write while creating sparse AUX")
                written += count
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.link(temporary_path, path, follow_symlinks=False)
        linked = True
        temporary_path.unlink()
        directory_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            temporary_path.unlink()
        except FileNotFoundError:
            pass
        if linked:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
        raise


def _restore_policy_values(current: bytes, source: bytes) -> tuple[bytes, dict[str, int]]:
    try:
        current_banks = _CHRP._valid_banks(current)
        source_banks = _CHRP._valid_banks(source)
    except _CHRP.NvramError as exc:
        raise BootPolicyNvramError(str(exc)) from exc

    active = max(current_banks, key=lambda bank: bank[1])
    inactive = next(bank for bank in current_banks if bank[0] != active[0])
    source_active = max(source_banks, key=lambda bank: bank[1])
    source_entries = dict(_CHRP._parse_entries(source_active[2][_CHRP.SYSTEM_OFFSET :], "system"))
    policy_values: dict[bytes, bytes] = {}
    for key in POLICY_KEYS:
        value = source_entries.get(key)
        if not value:
            raise BootPolicyNvramError(f"source AUX is missing required {key.decode('ascii')}")
        policy_values[key] = value

    if active[1] == 0xFFFFFFFF:
        raise BootPolicyNvramError("NVRAM generation counter is exhausted")
    active_system = bytes(active[2][_CHRP.SYSTEM_OFFSET :])
    active_entries = _CHRP._parse_entries(active_system, "system")
    seen: set[bytes] = set()
    updated_entries: list[tuple[bytes, bytes]] = []
    for key, value in active_entries:
        seen.add(key)
        updated_entries.append((key, policy_values.get(key, value)))
    for key in POLICY_KEYS:
        if key not in seen:
            updated_entries.append((key, policy_values[key]))

    next_generation = active[1] + 1
    new_bank = bytearray(active[2])
    try:
        new_bank[_CHRP.SYSTEM_OFFSET :] = _CHRP._encode_entries(
            active_system, updated_entries, "system"
        )
    except _CHRP.NvramError as exc:
        raise BootPolicyNvramError(str(exc)) from exc
    struct.pack_into("<I", new_bank, 0x14, next_generation)
    struct.pack_into("<I", new_bank, 0x10, zlib.adler32(new_bank[0x14:]))
    try:
        _CHRP._validate_bank(new_bank)
    except _CHRP.NvramError as exc:
        raise BootPolicyNvramError(str(exc)) from exc

    result = bytearray(current)
    target_at = _CHRP.NVRAM_OFFSET + inactive[0] * _CHRP.BANK_BYTES
    result[target_at : target_at + _CHRP.BANK_BYTES] = new_bank
    try:
        verified_banks = _CHRP._valid_banks(bytes(result))
    except _CHRP.NvramError as exc:
        raise BootPolicyNvramError(str(exc)) from exc
    verified_active = max(verified_banks, key=lambda bank: bank[1])
    verified_entries = dict(_CHRP._parse_entries(verified_active[2][_CHRP.SYSTEM_OFFSET :], "system"))
    if verified_active[0] != inactive[0] or verified_active[1] != next_generation:
        raise BootPolicyNvramError("updated NVRAM did not select the new CHRP bank")
    if any(verified_entries.get(key) != value for key, value in policy_values.items()):
        raise BootPolicyNvramError("restored BootPolicy values did not round-trip")
    return bytes(result), {
        "active_bank_before": active[0],
        "generation_before": active[1],
        "inactive_bank_written": inactive[0],
        "generation_after": next_generation,
    }


def restore_files(input_path: pathlib.Path, source_path: pathlib.Path, output_path: pathlib.Path) -> dict[str, object]:
    input_path = input_path.absolute()
    source_path = source_path.absolute()
    output_path = output_path.absolute()
    if len({input_path, source_path, output_path}) != 3:
        raise BootPolicyNvramError("input, source, and output paths must all differ")
    current = _validate_private_source(input_path)
    source = _validate_private_source(source_path)
    try:
        transformed, generations = _restore_policy_values(current, source)
    except BootPolicyNvramError as exc:
        raise BootPolicyNvramError(f"cannot restore BootPolicy NVRAM: {exc}") from exc
    _write_new_private_sparse_file(output_path, transformed)
    return {
        "status": "restored",
        "input_sha256": _CHRP._sha256(current),
        "source_sha256": _CHRP._sha256(source),
        "output_sha256": _CHRP._sha256(transformed),
        "variables_restored": [key.decode("ascii") for key in POLICY_KEYS],
        **generations,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-aux", required=True, type=pathlib.Path, help="current private post-EACS AUX")
    parser.add_argument("--source-aux", required=True, type=pathlib.Path, help="matching restore AUX containing BootPolicy values")
    parser.add_argument("--output-aux", required=True, type=pathlib.Path, help="new private AUX path; must not exist")
    args = parser.parse_args()
    try:
        result = restore_files(args.input_aux, args.source_aux, args.output_aux)
    except (BootPolicyNvramError, _CHRP.NvramError, OSError) as exc:
        print(json.dumps({"status": "failed", "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
