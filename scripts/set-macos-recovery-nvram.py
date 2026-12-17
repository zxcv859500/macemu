#!/usr/bin/env python3
"""Atomically set the Cloud recovery selector in a normalized Apple AUX disk.

This helper changes only the inactive valid CHRP NVRAM bank. The original AUX
is never overwritten; the caller must provide a new output path and preserve
the source until the guest validates the selected recovery mode.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import stat
import struct
import sys
import tempfile
import uuid
import zlib

AUX_BYTES = 32 << 20
NVRAM_OFFSET = 0x00A00000
BANK_BYTES = 0x00080000
COMMON_OFFSET = 0x20
SYSTEM_OFFSET = 0x60000
RECOVERY_MODE = b"ssv-seal-broken"


class NvramError(Exception):
    """The input does not match the supported normalized CHRP layout."""


def _header_checksum(header: bytes) -> bool:
    if len(header) != 16:
        return False
    total = header[0]
    for value in header[2:16]:
        total += value
        total = (total & 0xFF) + (total >> 8)
    return (total & 0xFF) == header[1]


def _check_header(header: bytes, signature: int, length: int, name: bytes) -> None:
    if len(header) != 16 or header[0] != signature:
        raise NvramError(f"invalid CHRP {name.decode('ascii')} header signature")
    if struct.unpack_from("<H", header, 2)[0] * 16 != length:
        raise NvramError(f"invalid CHRP {name.decode('ascii')} header length")
    if header[4:16] != name.ljust(12, b"\0") or not _header_checksum(header):
        raise NvramError(f"invalid CHRP {name.decode('ascii')} header checksum or name")


def _make_header(signature: int, length: int, name: bytes) -> bytes:
    header = bytearray(16)
    header[0] = signature
    struct.pack_into("<H", header, 2, length // 16)
    header[4:16] = name.ljust(12, b"\0")
    total = header[0]
    for value in header[2:16]:
        total += value
        total = (total & 0xFF) + (total >> 8)
    header[1] = total & 0xFF
    return bytes(header)


def _parse_entries(partition: bytes, name: str) -> list[tuple[bytes, bytes]]:
    if len(partition) < 16:
        raise NvramError(f"short CHRP {name} partition")
    entries: list[tuple[bytes, bytes]] = []
    seen: set[bytes] = set()
    offset = 16
    while offset < len(partition):
        if partition[offset] == 0:
            if any(partition[offset:]):
                raise NvramError(f"nonzero data after CHRP {name} padding")
            return entries
        end = partition.find(b"\0", offset)
        if end < 0:
            raise NvramError(f"unterminated CHRP {name} entry")
        entry = partition[offset:end]
        split = entry.find(b"=")
        if split < 1:
            raise NvramError(f"malformed CHRP {name} entry")
        key, value = bytes(entry[:split]), bytes(entry[split + 1 :])
        if not re.fullmatch(rb"[A-Za-z0-9_.-]+", key):
            raise NvramError(f"invalid CHRP {name} key")
        if key in seen:
            raise NvramError(f"duplicate CHRP {name} key {key.decode('ascii')}")
        seen.add(key)
        index = 0
        while index < len(value):
            if value[index] != 0xFF:
                index += 1
                continue
            if index + 1 >= len(value) or value[index + 1] & 0x7F == 0:
                raise NvramError(f"invalid CHRP escape in {name} entry {key.decode('ascii')}")
            index += 2
        entries.append((key, value))
        offset = end + 1
    raise NvramError(f"CHRP {name} partition has no padding terminator")


def _encode_entries(partition: bytes, entries: list[tuple[bytes, bytes]], name: str) -> bytes:
    encoded = b"".join(key + b"=" + value + b"\0" for key, value in entries) + b"\0"
    if len(encoded) > len(partition) - 16:
        raise NvramError(f"updated CHRP {name} partition is full")
    return partition[:16] + encoded + bytes(len(partition) - 16 - len(encoded))


def _validate_bank(bank: bytes) -> int:
    if len(bank) != BANK_BYTES:
        raise NvramError("NVRAM bank has the wrong size")
    _check_header(bank[:16], 0x5A, 0x20, b"nvram")
    stored_adler = struct.unpack_from("<I", bank, 0x10)[0]
    if stored_adler != zlib.adler32(bank[0x14:]):
        raise NvramError("NVRAM bank Adler-32 mismatch")
    generation = struct.unpack_from("<I", bank, 0x14)[0]
    if generation == 0:
        raise NvramError("NVRAM bank has generation zero")
    common_len = SYSTEM_OFFSET - COMMON_OFFSET
    common = bank[COMMON_OFFSET:SYSTEM_OFFSET]
    system = bank[SYSTEM_OFFSET:]
    _check_header(common[:16], 0x71, common_len, b"common")
    _check_header(system[:16], 0x70, len(system), b"system")
    _parse_entries(common, "common")
    system_entries = dict(_parse_entries(system, "system"))
    # The restore-only common keys are cleared by macOS after its first boot;
    # their absence is therefore expected in the EACS resume state this helper
    # edits. The bank, partition, and per-entry checksums still have to pass.
    if not system_entries:
        raise NvramError("NVRAM system partition has no variables")
    return generation


def _valid_banks(aux: bytes) -> list[tuple[int, int, bytes]]:
    if len(aux) != AUX_BYTES:
        raise NvramError(f"AUX size is {len(aux)} bytes; expected exactly {AUX_BYTES}")
    banks = []
    for index in range(2):
        start = NVRAM_OFFSET + index * BANK_BYTES
        bank = aux[start : start + BANK_BYTES]
        banks.append((index, _validate_bank(bank), bank))
    if banks[0][1] == banks[1][1]:
        raise NvramError("NVRAM bank generations are ambiguous")
    return banks


def _with_recovery_mode(aux: bytes, system_uuid: str) -> tuple[bytes, dict[str, int]]:
    banks = _valid_banks(aux)
    active = max(banks, key=lambda bank: bank[1])
    inactive = next(bank for bank in banks if bank[0] != active[0])
    if active[1] == 0xFFFFFFFF:
        raise NvramError("NVRAM generation counter is exhausted")
    next_generation = active[1] + 1
    new_bank = bytearray(active[2])
    system = bytes(new_bank[SYSTEM_OFFSET:])
    old_entries = _parse_entries(system, "system")
    updates = {
        b"recovery-boot-mode": RECOVERY_MODE,
        b"recovery-broken-seal-uuid": system_uuid.encode("ascii"),
    }
    updated_entries = [(key, updates.pop(key, value)) for key, value in old_entries]
    updated_entries.extend(updates.items())
    new_bank[SYSTEM_OFFSET:] = _encode_entries(system, updated_entries, "system")
    struct.pack_into("<I", new_bank, 0x14, next_generation)
    struct.pack_into("<I", new_bank, 0x10, zlib.adler32(new_bank[0x14:]))
    _validate_bank(new_bank)

    result = bytearray(aux)
    target_at = NVRAM_OFFSET + inactive[0] * BANK_BYTES
    result[target_at : target_at + BANK_BYTES] = new_bank
    final_banks = _valid_banks(bytes(result))
    final_active = max(final_banks, key=lambda bank: bank[1])
    final_system = dict(_parse_entries(final_active[2][SYSTEM_OFFSET:], "system"))
    for key, value in updates.items():
        if final_system.get(key) != value:
            raise NvramError("updated NVRAM does not select the requested recovery values")
    if final_system.get(b"recovery-boot-mode") != RECOVERY_MODE or final_system.get(
        b"recovery-broken-seal-uuid"
    ) != system_uuid.encode("ascii"):
        raise NvramError("updated NVRAM recovery values did not round-trip")
    return bytes(result), {
        "active_bank_before": active[0],
        "active_generation_before": active[1],
        "inactive_bank_written": inactive[0],
        "generation_written": next_generation,
        "active_bank_after": final_active[0],
        "generation_after": final_active[1],
    }


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_new_private_file(path: pathlib.Path, data: bytes) -> None:
    if path.exists() or path.is_symlink():
        raise NvramError("output path already exists")
    parent = path.parent
    if not parent.is_dir() or parent.is_symlink():
        raise NvramError("output parent must be an existing real directory")
    parent_stat = parent.stat()
    if parent_stat.st_uid != os.getuid() or parent_stat.st_mode & 0o077:
        raise NvramError("output parent must be owned by the current user and private")
    fd, temporary = tempfile.mkstemp(prefix=".macemu-aux-", dir=parent)
    temporary_path = pathlib.Path(temporary)
    linked = False
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary_path, path, follow_symlinks=False)
        linked = True
        temporary_path.unlink()
        directory_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=pathlib.Path, help="private normalized 32 MiB AUX file")
    parser.add_argument("--output", required=True, type=pathlib.Path, help="new private AUX path; must not exist")
    parser.add_argument("--system-volume-uuid", required=True, help="UUID selected by recovery-broken-seal-uuid")
    args = parser.parse_args()
    source = args.input.absolute()
    output = args.output.absolute()
    try:
        parsed_uuid = uuid.UUID(args.system_volume_uuid)
        if str(parsed_uuid).upper() != args.system_volume_uuid.upper():
            raise ValueError("UUID is not in canonical form")
        system_uuid = str(parsed_uuid).upper()
        if source == output:
            raise NvramError("input and output paths must differ")
        source_stat = source.lstat()
        if (
            not stat.S_ISREG(source_stat.st_mode)
            or source_stat.st_uid != os.getuid()
            or source_stat.st_mode & 0o077
        ):
            raise NvramError("input must be an owned private regular file")
        data = source.read_bytes()
        transformed, generations = _with_recovery_mode(data, system_uuid)
        _write_new_private_file(output, transformed)
        print(
            json.dumps(
                {
                    "operation": "set_cloud_recovery_selector",
                    "status": "written",
                    "input": str(source),
                    "output": str(output),
                    "source_sha256": _sha256(data),
                    "output_sha256": _sha256(transformed),
                    "recovery_boot_mode": RECOVERY_MODE.decode("ascii"),
                    "recovery_broken_seal_uuid": system_uuid,
                    **generations,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        return 0
    except (OSError, ValueError, NvramError) as exc:
        print(f"macemu recovery NVRAM: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
