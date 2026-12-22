#!/usr/bin/env python3
"""Set boot-args in a new, sparse, normalized Apple AUX file."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import stat
import struct
import sys
import tempfile
import zlib


BASE_SCRIPT = pathlib.Path(__file__).with_name("set-macos-recovery-nvram.py")
BASE_SPEC = importlib.util.spec_from_file_location("macemu_recovery_nvram", BASE_SCRIPT)
if BASE_SPEC is None or BASE_SPEC.loader is None:
	raise RuntimeError("could not load the normalized AUX validation helpers")
BASE = importlib.util.module_from_spec(BASE_SPEC)
BASE_SPEC.loader.exec_module(BASE)

AUX_BYTES = BASE.AUX_BYTES
NVRAM_OFFSET = BASE.NVRAM_OFFSET
BANK_BYTES = BASE.BANK_BYTES
SYSTEM_OFFSET = BASE.SYSTEM_OFFSET


class BootArgsError(ValueError):
	"""The AUX file or boot-args value is not safe to update."""


def with_boot_args(aux: bytes, boot_args: str) -> tuple[bytes, dict[str, int]]:
	if not boot_args or len(boot_args) > 1024 or not boot_args.isascii() or any(
		ord(char) < 0x20 or ord(char) > 0x7E for char in boot_args
	):
		raise BootArgsError("boot-args must be 1–1024 printable ASCII bytes")

	banks = BASE._valid_banks(aux)
	active = max(banks, key=lambda bank: bank[1])
	inactive = next(bank for bank in banks if bank[0] != active[0])
	if active[1] == 0xFFFFFFFF:
		raise BootArgsError("NVRAM generation counter is exhausted")

	new_bank = bytearray(active[2])
	system = bytes(new_bank[SYSTEM_OFFSET:])
	old_entries = BASE._parse_entries(system, "system")
	value = boot_args.encode("ascii")
	updated_entries = [(key, value if key == b"boot-args" else old_value) for key, old_value in old_entries]
	if not any(key == b"boot-args" for key, _ in old_entries):
		updated_entries.append((b"boot-args", value))
	new_bank[SYSTEM_OFFSET:] = BASE._encode_entries(system, updated_entries, "system")
	next_generation = active[1] + 1
	struct.pack_into("<I", new_bank, 0x14, next_generation)
	struct.pack_into("<I", new_bank, 0x10, zlib.adler32(new_bank[0x14:]))
	BASE._validate_bank(new_bank)

	result = bytearray(aux)
	target_at = NVRAM_OFFSET + inactive[0] * BANK_BYTES
	result[target_at : target_at + BANK_BYTES] = new_bank
	final_banks = BASE._valid_banks(bytes(result))
	final_active = max(final_banks, key=lambda bank: bank[1])
	final_system = dict(BASE._parse_entries(final_active[2][SYSTEM_OFFSET:], "system"))
	if final_system.get(b"boot-args") != value:
		raise BootArgsError("updated NVRAM boot-args did not round-trip")
	if final_banks[active[0]][2] != active[2]:
		raise BootArgsError("source active NVRAM bank changed during boot-args update")
	return bytes(result), {
		"active_bank_before": active[0],
		"active_generation_before": active[1],
		"inactive_bank_written": inactive[0],
		"generation_written": next_generation,
		"active_bank_after": final_active[0],
		"generation_after": final_active[1],
	}


def write_new_sparse_private_file(path: pathlib.Path, data: bytes) -> None:
	"""Create a new private AUX path while leaving verified zero ranges sparse."""
	if path.exists() or path.is_symlink():
		raise BootArgsError("output path already exists")
	parent = path.parent
	if not parent.is_dir() or parent.is_symlink():
		raise BootArgsError("output parent must be an existing real directory")
	parent_stat = parent.stat()
	if parent_stat.st_uid != os.getuid() or parent_stat.st_mode & 0o077:
		raise BootArgsError("output parent must be owned by the current user and private")

	fd, temporary = tempfile.mkstemp(prefix=".macemu-boot-args-", dir=parent)
	temporary_path = pathlib.Path(temporary)
	linked = False
	try:
		os.fchmod(fd, 0o600)
		os.ftruncate(fd, len(data))
		with os.fdopen(fd, "r+b") as stream:
			for offset in range(0, len(data), 4096):
				block = data[offset : offset + 4096]
				if any(block):
					stream.seek(offset)
					stream.write(block)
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


def sha256(data: bytes) -> str:
	return hashlib.sha256(data).hexdigest()


def main() -> int:
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--input", required=True, type=pathlib.Path, help="private normalized 32 MiB AUX file")
	parser.add_argument("--output", required=True, type=pathlib.Path, help="new private AUX path; must not exist")
	parser.add_argument("--boot-args", required=True, help="printable ASCII macOS boot argument string")
	args = parser.parse_args()
	source = args.input.absolute()
	output = args.output.absolute()
	try:
		if source == output:
			raise BootArgsError("input and output paths must differ")
		source_stat = source.lstat()
		if (
			not stat.S_ISREG(source_stat.st_mode)
			or source_stat.st_uid != os.getuid()
			or source_stat.st_mode & 0o077
		):
			raise BootArgsError("input must be an owned private regular file")
		before = source.read_bytes()
		updated, generations = with_boot_args(before, args.boot_args)
		write_new_sparse_private_file(output, updated)
		after = output.read_bytes()
		if after != updated:
			output.unlink(missing_ok=True)
			raise BootArgsError("new AUX output differs from the validated NVRAM bytes")
		print(
			json.dumps(
				{
					"status": "updated",
					"logical_bytes": len(after),
					"allocated_bytes": output.stat().st_blocks * 512,
					"source_sha256": sha256(before),
					"output_sha256": sha256(after),
					"boot_args": args.boot_args,
					"generations": generations,
				},
				sort_keys=True,
			)
		)
		return 0
	except (OSError, BootArgsError, BASE.NvramError) as exc:
		print(f"set macOS boot-args: {exc}", file=sys.stderr)
		return 1


if __name__ == "__main__":
	raise SystemExit(main())
