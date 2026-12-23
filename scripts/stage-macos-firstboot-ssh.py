#!/usr/bin/env python3
"""Stage a one-shot SSH enablement job into a mounted macOS Data volume."""

from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
from pathlib import PurePosixPath
import re
import secrets
import subprocess
import sys
import time


REPO_ROOT = Path(__file__).resolve().parents[1]
GUEST_ROOT = Path("/System/Volumes/Data")
# The early single-user shell drops commands at its 256-byte input limit.
# Leave room for the destination path, shell syntax, and completion marker.
CHUNK_SIZE = 64
MAX_SHELL_COMMAND_BYTES = 240
EARLY_BOOT_EXTRA_DATA_PATHS = (
	"private/etc",
	"private/tmp",
	# kernelmanagerd asks launchd for a per-user temporary directory before
	# dirhelper has populated this tree on a pristine restored Data volume.
	"private/var/folders",
	"private/var/tmp",
	# OpenSSH's privilege-separation sandbox requires this path before sshd starts.
	"private/var/empty",
	"private/var/run",
	"private/var/db/timezone",
	"private/var/log/com.apple.xpc.launchd",
	# Fresh EACS Data lacked this nested tree; seed it before logd's UUID harvest.
	"Library/Preferences/Logging/Subsystems",
)


def shell_marker(marker: bytes) -> str:
	"""Quote-split a marker so terminal echo cannot satisfy its own wait."""
	text = marker.decode("ascii")
	if (
		not text.startswith("MACEMU_")
		or not text[7:]
		or any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_" for ch in text)
	):
		raise ValueError("guest completion marker is not a safe MACEMU token")
	return f"MACEMU_'{text[7:]}'"


def vm_input(cli: str, run_id: str, run_root: Path, serial_log: Path, command: str) -> int:
	command_bytes = command.encode("ascii")
	if len(command_bytes) > MAX_SHELL_COMMAND_BYTES:
		raise RuntimeError(
			f"guest shell command is {len(command_bytes)} bytes; limit is {MAX_SHELL_COMMAND_BYTES}"
		)
	start_offset = serial_log.stat().st_size
	env = os.environ.copy()
	env.setdefault("MACEMU_RUN_ROOT", str(run_root))
	result = subprocess.run(
		[cli, "vm", "input", "--run", run_id, "--text", command + "\r", "--json"],
		check=True,
		capture_output=True,
		text=True,
		env=env,
	)
	try:
		response = json.loads(result.stdout)
	except json.JSONDecodeError as exc:
		raise RuntimeError(f"vm input returned invalid JSON: {result.stdout!r}") from exc
	if response.get("operation_status") != "succeeded":
		raise RuntimeError(f"vm input failed: {result.stdout.strip()}")
	return start_offset


def wait_for_marker(serial_log: Path, marker: bytes, start_offset: int, timeout_seconds: float = 20.0) -> None:
	deadline = time.monotonic() + timeout_seconds
	while time.monotonic() < deadline:
		with serial_log.open("rb") as stream:
			stream.seek(start_offset)
			if marker in stream.read():
				return
		time.sleep(0.25)
	raise RuntimeError(f"guest did not report {marker.decode('ascii')} within {timeout_seconds:g}s")


def wait_for_either(serial_log: Path, success: bytes, failure: bytes, start_offset: int, timeout_seconds: float) -> None:
	deadline = time.monotonic() + timeout_seconds
	while time.monotonic() < deadline:
		with serial_log.open("rb") as stream:
			stream.seek(start_offset)
			output = stream.read()
		if success in output:
			return
		if failure in output:
			raise RuntimeError(f"guest reported {failure.decode('ascii')}")
		time.sleep(0.25)
	raise RuntimeError(f"guest did not report {success.decode('ascii')} within {timeout_seconds:g}s")


def parse_firmlink_targets(data: bytes) -> tuple[str, ...]:
	"""Return safe Data-volume-relative target paths from macOS firmlinks."""
	try:
		text = data.decode("ascii")
	except UnicodeDecodeError as exc:
		raise RuntimeError("guest firmlink table is not ASCII") from exc
	targets: list[str] = []
	seen: set[str] = set()
	for line in text.splitlines():
		fields = line.split()
		if not fields or fields[0].startswith("#"):
			continue
		if len(fields) != 2:
			raise RuntimeError("guest firmlink table contains an unexpected row")
		target = fields[1]
		if target.startswith("./"):
			target = target[2:]
		if target.startswith("/") or not target or "//" in target:
			raise RuntimeError("guest firmlink target is not relative to the Data volume")
		raw_parts = target.split("/")
		if any(part in ("", ".", "..") for part in raw_parts):
			raise RuntimeError("guest firmlink target contains a traversal component")
		path = PurePosixPath(target)
		if any(part in (".", "..") or re.fullmatch(r"[A-Za-z0-9._-]+", part) is None for part in path.parts):
			raise RuntimeError("guest firmlink target contains an unsafe path component")
		target = path.as_posix()
		if target not in seen:
			seen.add(target)
			targets.append(target)
	if len(targets) < 8:
		raise RuntimeError("guest firmlink table is unexpectedly small")
	return tuple(targets)


def run_marked_guest_command(
	cli: str,
	run_id: str,
	run_root: Path,
	serial_log: Path,
	command: str,
	label: str,
) -> None:
	marker = f"MACEMU_BOOTPATHS_{secrets.token_hex(10).upper()}_{label}".encode("ascii")
	full_command = f"{command} && echo {shell_marker(marker)}"
	if len(full_command.encode("ascii")) > MAX_SHELL_COMMAND_BYTES:
		raise RuntimeError(f"guest boot-path command exceeds the {MAX_SHELL_COMMAND_BYTES}-byte limit")
	start = vm_input(cli, run_id, run_root, serial_log, full_command)
	wait_for_marker(serial_log, marker, start)


def ensure_early_boot_data_paths(cli: str, run_id: str, run_root: Path, serial_log: Path) -> None:
	"""Seed Data firmlink targets and timezone links before first-boot migration."""
	token = secrets.token_hex(12).upper()
	table_begin = f"MACEMU_BOOTPATHS_{token}_BEGIN".encode("ascii")
	table_end = f"MACEMU_BOOTPATHS_{token}_END".encode("ascii")
	start = vm_input(
		cli,
		run_id,
		run_root,
		serial_log,
		f"echo {shell_marker(table_begin)}; /bin/cat /usr/share/firmlinks; echo {shell_marker(table_end)}",
	)
	wait_for_marker(serial_log, table_end, start)
	with serial_log.open("rb") as stream:
		stream.seek(start)
		output = stream.read()
	try:
		firmlink_data = output.split(table_begin, 1)[1].split(table_end, 1)[0]
	except IndexError as exc:
		raise RuntimeError("guest did not return its firmlink table") from exc
	targets = list(parse_firmlink_targets(firmlink_data))
	# These nested paths are needed before Data template migration populates the
	# broader private firmlink and the usual first-boot service layout.
	for target in EARLY_BOOT_EXTRA_DATA_PATHS:
		if target not in targets:
			targets.append(target)
	for target in targets:
		directory = GUEST_ROOT / target
		run_marked_guest_command(
			cli,
			run_id,
			run_root,
			serial_log,
			f"mkdir -p {directory}",
			"DIR_READY",
		)
	for directory, mode in (
		("private/tmp", "1777"),
		("private/var/tmp", "1777"),
		("private/var/folders", "755"),
		("private/var/empty", "755"),
		("private/var/run", "755"),
		("private/var/log/com.apple.xpc.launchd", "755"),
	):
		run_marked_guest_command(
			cli,
			run_id,
			run_root,
			serial_log,
			f"cd /System/Volumes/Data && chmod {mode} {directory}",
			"MODE_SET",
		)
	run_marked_guest_command(
		cli,
		run_id,
		run_root,
		serial_log,
		"test -f /usr/share/zoneinfo.default/America/Los_Angeles",
		"ZONEINFO_SOURCE_READY",
	)
	run_marked_guest_command(
		cli,
		run_id,
		run_root,
		serial_log,
		"cd /System/Volumes/Data/private/var/db/timezone && "
		"(test -e zoneinfo || ln -s /usr/share/zoneinfo.default zoneinfo)",
		"ZONEINFO_CREATED",
	)
	run_marked_guest_command(
		cli,
		run_id,
		run_root,
		serial_log,
		"cd /System/Volumes/Data/private/var/db/timezone && "
		"test -L zoneinfo && test \"$(readlink zoneinfo)\" = /usr/share/zoneinfo.default",
		"ZONEINFO_READY",
	)
	run_marked_guest_command(
		cli,
		run_id,
		run_root,
		serial_log,
		"cd /System/Volumes/Data/private/etc && "
		"(test -e localtime || ln -s /var/db/timezone/zoneinfo/America/Los_Angeles localtime)",
		"LOCALTIME_CREATED",
	)
	run_marked_guest_command(
		cli,
		run_id,
		run_root,
		serial_log,
		"cd /System/Volumes/Data/private/etc && "
		"test -L localtime && readlink localtime | grep -E -q '^/var/db/timezone/zoneinfo/'",
		"LOCALTIME_TARGET",
	)
	run_marked_guest_command(
		cli,
		run_id,
		run_root,
		serial_log,
		"test -f \"$(readlink /System/Volumes/Data/private/etc/localtime)\"",
		"LOCALTIME_READY",
	)


def dslocal_copy_command() -> str:
	"""Build an idempotent command that seeds macOS's default local node."""
	source = "/System/Library/DirectoryServices/DefaultLocalDB/Default"
	destination = GUEST_ROOT / "private/var/db/dslocal/nodes/Default"
	return (
		f"s={source}; d={destination}; "
		'if test -e "$d"; then :; '
		'else /bin/cp -pR "$s" "$d"; fi'
	)


def unmount_data_command() -> str:
	"""Flush staged Data writes, then let normal boot mount the Data volume."""
	return f"sync && /sbin/umount {GUEST_ROOT}"


def ensure_early_boot_dslocal_node(cli: str, run_id: str, run_root: Path, serial_log: Path) -> None:
	"""Copy sealed system defaults to Data when the writable local node is absent."""
	nodes = GUEST_ROOT / "private/var/db/dslocal/nodes"
	destination = nodes / "Default"
	run_marked_guest_command(cli, run_id, run_root, serial_log, f"mkdir -p {nodes}", "DSP")
	run_marked_guest_command(cli, run_id, run_root, serial_log, dslocal_copy_command(), "DSC")
	verify = (
		f"d={destination}; test -f \"$d/users/root.plist\" && "
		"test -f \"$d/groups/admin.plist\""
	)
	run_marked_guest_command(cli, run_id, run_root, serial_log, verify, "DSV")


def clear_stale_completion_marker(cli: str, run_id: str, run_root: Path, serial_log: Path) -> str:
	"""Make a newly staged SSH identity eligible for the one-shot bootstrap."""
	marker_dir = GUEST_ROOT / "Library/MacEmu"
	marker_name = "firstboot-ssh.done"
	token = secrets.token_hex(4).upper()
	removed = f"MACEMU_MR_{token}".encode("ascii")
	absent = f"MACEMU_MA_{token}".encode("ascii")
	failed = f"MACEMU_MF_{token}".encode("ascii")
	ready = f"MACEMU_RD_{token}".encode("ascii")
	command = (
		f"cd {marker_dir} && if test -e {marker_name}; then "
		f"rm -f {marker_name} && echo {shell_marker(removed)} || echo {shell_marker(failed)}; "
		f"else echo {shell_marker(absent)}; fi && echo {shell_marker(ready)}"
	)
	start = vm_input(cli, run_id, run_root, serial_log, command)
	wait_for_marker(serial_log, ready, start)
	with serial_log.open("rb") as stream:
		stream.seek(start)
		output = stream.read()
	if failed in output:
		raise RuntimeError("guest could not remove the stale first-boot SSH completion marker")
	if removed in output:
		return "removed"
	if absent in output:
		return "absent"
	raise RuntimeError("guest did not report the first-boot SSH completion marker state")


def stage_bytes(
	cli: str,
	run_id: str,
	run_root: Path,
	serial_log: Path,
	data: bytes,
	target: Path,
	mode: str,
	stage_name: str,
) -> None:
	encoded = base64.b64encode(data).decode("ascii")
	temporary = Path(f"{target}.macemu-b64")
	stage_slug = "".join(ch if ch.isalnum() else "_" for ch in stage_name).upper()
	stage_token = f"MACEMU_{stage_slug}_{secrets.token_hex(12).upper()}"
	begin_marker = f"{stage_token}_BEGIN".encode("ascii")
	start = vm_input(cli, run_id, run_root, serial_log, f": > {temporary} && echo {shell_marker(begin_marker)}")
	wait_for_marker(serial_log, begin_marker, start)
	for index, offset in enumerate(range(0, len(encoded), CHUNK_SIZE)):
		marker = f"{stage_token}_PART_{index:02d}".encode("ascii")
		chunk = encoded[offset : offset + CHUNK_SIZE]
		command = f"printf %s {chunk} >> {temporary} && echo {shell_marker(marker)}"
		start = vm_input(cli, run_id, run_root, serial_log, command)
		wait_for_marker(serial_log, marker, start)
	decode_marker = f"{stage_token}_DECODED".encode("ascii")
	command = f"base64 -D -i {temporary} -o {target} && echo {shell_marker(decode_marker)}"
	start = vm_input(cli, run_id, run_root, serial_log, command)
	wait_for_marker(serial_log, decode_marker, start)
	mode_marker = f"{stage_token}_MODE_SET".encode("ascii")
	command = f"chmod {mode} {target} && echo {shell_marker(mode_marker)}"
	start = vm_input(cli, run_id, run_root, serial_log, command)
	wait_for_marker(serial_log, mode_marker, start)
	complete_marker = f"{stage_token}_COMPLETE".encode("ascii")
	command = f"rm -f {temporary} && echo {shell_marker(complete_marker)}"
	start = vm_input(cli, run_id, run_root, serial_log, command)
	wait_for_marker(serial_log, complete_marker, start)


def main() -> int:
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--run-id", required=True)
	parser.add_argument("--cli", default=os.environ.get("MACEMU_CLI", "macemu"))
	parser.add_argument("--run-root", type=Path, default=Path(os.environ.get("MACEMU_RUN_ROOT", "/dev/shm/macemu-runs")))
	parser.add_argument("--root-public-key", type=Path, required=True)
	parser.add_argument(
		"--unmount-data-after-stage",
		action="store_true",
		help="diagnostic: unmount Data after syncing staged files so normal boot remounts it",
	)
	args = parser.parse_args()

	if not args.run_id.startswith("run-") or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for ch in args.run_id):
		parser.error("--run-id must be a safe MacEmu run identifier")
	serial_log = args.run_root / args.run_id / "serial.log"
	if not serial_log.is_file():
		parser.error(f"run serial log does not exist: {serial_log}")
	if not serial_log.read_bytes()[-8192:].rstrip().endswith(b"-sh-3.2#"):
		parser.error("guest is not at the single-user shell prompt; refusing to send bootstrap files")

	public_key = args.root_public_key.read_text(encoding="utf-8").strip()
	if len(public_key.split()) < 2 or not public_key.startswith("ssh-"):
		parser.error("root public key file is not a supported SSH public key")
	key_validation = subprocess.run(
		["ssh-keygen", "-l", "-f", str(args.root_public_key)],
		capture_output=True,
		text=True,
	)
	if key_validation.returncode != 0:
		parser.error("root public key file failed host-side SSH key validation")

	mount_token = secrets.token_hex(12).upper()
	mount_ready = f"MACEMU_DATA_{mount_token}_READY".encode("ascii")
	mount_missing = f"MACEMU_DATA_{mount_token}_MISSING".encode("ascii")
	# SEP-enabled guests need the data-protection setup before partition 2;
	# other guests mount the available filesystems with the normal fstab.
	for index, mount_step in enumerate(
		[
			"/sbin/mount -uw /",
			"/sbin/mount -P 1 >/dev/null 2>&1",
			"/usr/libexec/init_data_protection >/dev/null 2>&1",
			"/sbin/mount -P 2 >/dev/null 2>&1",
			"/sbin/mount -vat nonfs >/dev/null 2>&1",
		]
	):
		step_marker = f"MACEMU_DATA_{mount_token}_STEP_{index}".encode("ascii")
		start = vm_input(
			args.cli,
			args.run_id,
			args.run_root,
			serial_log,
			f"{mount_step} || true; echo {shell_marker(step_marker)}",
		)
		wait_for_marker(serial_log, step_marker, start)
	mount_command = (
		f"if /sbin/mount | /usr/bin/grep -Fq ' on /System/Volumes/Data (apfs,'; "
		f"then echo {shell_marker(mount_ready)}; else echo {shell_marker(mount_missing)}; fi"
	)
	start = vm_input(args.cli, args.run_id, args.run_root, serial_log, mount_command)
	wait_for_either(serial_log, mount_ready, mount_missing, start, timeout_seconds=30.0)
	ensure_early_boot_data_paths(args.cli, args.run_id, args.run_root, serial_log)
	ensure_early_boot_dslocal_node(args.cli, args.run_id, args.run_root, serial_log)
	macemu_dir = GUEST_ROOT / "Library/MacEmu"
	launch_daemons = GUEST_ROOT / "Library/LaunchDaemons"
	dir_token = secrets.token_hex(12).upper()
	dir_marker = f"MACEMU_DIRS_{dir_token}_READY".encode("ascii")
	start = vm_input(args.cli, args.run_id, args.run_root, serial_log, f"mkdir -p {macemu_dir} {launch_daemons} && echo {shell_marker(dir_marker)}")
	wait_for_marker(serial_log, dir_marker, start)
	marker_state = clear_stale_completion_marker(args.cli, args.run_id, args.run_root, serial_log)
	stage_bytes(
		args.cli,
		args.run_id,
		args.run_root,
		serial_log,
		(REPO_ROOT / "scripts/bootstrap-macos-account.sh").read_bytes(),
		macemu_dir / "bootstrap-macos-account.sh",
		"755",
		"account_script",
	)
	stage_bytes(
		args.cli,
		args.run_id,
		args.run_root,
		serial_log,
		(REPO_ROOT / "scripts/bootstrap-macos-toolchain-ramdisk.sh").read_bytes(),
		macemu_dir / "bootstrap-macos-toolchain-ramdisk.sh",
		"755",
		"ramdisk_script",
	)
	stage_bytes(
		args.cli,
		args.run_id,
		args.run_root,
		serial_log,
		(REPO_ROOT / "scripts/bootstrap-macos-firstboot-ssh.sh").read_bytes(),
		macemu_dir / "bootstrap-macos-firstboot-ssh.sh",
		"755",
		"script",
	)
	stage_bytes(
		args.cli,
		args.run_id,
		args.run_root,
		serial_log,
		(REPO_ROOT / "scripts/com.macemu.firstboot-ssh.plist").read_bytes(),
		launch_daemons / "com.macemu.firstboot-ssh.plist",
		"644",
		"plist",
	)
	stage_bytes(
		args.cli,
		args.run_id,
		args.run_root,
		serial_log,
		(REPO_ROOT / "scripts/com.macemu.sshd.plist").read_bytes(),
		macemu_dir / "com.macemu.sshd.plist",
		"644",
		"standalone_sshd_plist",
	)
	stage_bytes(
		args.cli,
		args.run_id,
		args.run_root,
		serial_log,
		(REPO_ROOT / "scripts/macos-sshd_config").read_bytes(),
		macemu_dir / "sshd_config",
		"600",
		"standalone_sshd_config",
	)
	stage_bytes(
		args.cli,
		args.run_id,
		args.run_root,
		serial_log,
		(public_key + "\n").encode("utf-8"),
		macemu_dir / "root-authorized-key.pub",
		"644",
		"public_key",
	)
	final_marker = f"MACEMU_STAGED_{secrets.token_hex(12).upper()}_READY".encode("ascii")
	start = vm_input(args.cli, args.run_id, args.run_root, serial_log, f"sync && echo {shell_marker(final_marker)}")
	wait_for_marker(serial_log, final_marker, start)
	if args.unmount_data_after_stage:
		run_marked_guest_command(
			args.cli,
			args.run_id,
			args.run_root,
			serial_log,
			unmount_data_command(),
			"DUM",
		)
		print("synced staged files and unmounted Data for the normal-boot remount")
	print(f"staged first-boot SSH job into {args.run_id}; stale marker {marker_state}")
	return 0


if __name__ == "__main__":
	try:
		raise SystemExit(main())
	except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
		print(f"stage macOS first-boot SSH: {exc}", file=sys.stderr)
		raise SystemExit(1)
