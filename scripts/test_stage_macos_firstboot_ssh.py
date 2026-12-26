#!/usr/bin/env python3
"""Regression checks for first-boot Data volume staging."""

import importlib.util
from pathlib import Path
import unittest


SCRIPT_PATH = Path(__file__).with_name("stage-macos-firstboot-ssh.py")
SPEC = importlib.util.spec_from_file_location("stage_macos_firstboot_ssh", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
stage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stage)


class FirstBootDataPathTests(unittest.TestCase):
	def test_seeds_kernelmanagerd_temporary_directories_with_standard_modes(self) -> None:
		self.assertIn("private/var/folders", stage.EARLY_BOOT_EXTRA_DATA_PATHS)
		self.assertIn("private/var/tmp", stage.EARLY_BOOT_EXTRA_DATA_PATHS)
		self.assertIn("private/var/empty", stage.EARLY_BOOT_EXTRA_DATA_PATHS)
		source = SCRIPT_PATH.read_text(encoding="utf-8")
		self.assertIn('("private/var/tmp", "1777")', source)
		self.assertIn('("private/var/folders", "755")', source)
		self.assertIn('("private/var/empty", "755")', source)
		self.assertIn('f"cd /System/Volumes/Data && chmod {mode} {directory}"', source)

	def test_seeds_nested_logd_subsystems_path(self) -> None:
		self.assertIn("Library/Preferences/Logging/Subsystems", stage.EARLY_BOOT_EXTRA_DATA_PATHS)

	def test_seeds_default_dslocal_node_without_overwriting_existing_data(self) -> None:
		command = stage.dslocal_copy_command()
		self.assertIn("/System/Library/DirectoryServices/DefaultLocalDB/Default", command)
		self.assertIn('if test -e "$d"; then :;', command)
		self.assertIn('/bin/cp -pR "$s" "$d"', command)
		marker = b"MACEMU_BOOTPATHS_" + b"A" * 20 + b"_DSC"
		full_command = f"{command} && echo {stage.shell_marker(marker)}"
		self.assertLessEqual(len(full_command.encode("ascii")), stage.MAX_SHELL_COMMAND_BYTES)

	def test_diagnostic_unmount_flushes_data_before_normal_boot_remount(self) -> None:
		command = stage.unmount_data_command()
		self.assertEqual(command, "sync && /sbin/umount /System/Volumes/Data")
		marker = b"MACEMU_BOOTPATHS_" + b"B" * 20 + b"_DUM"
		full_command = f"{command} && echo {stage.shell_marker(marker)}"
		self.assertLessEqual(len(full_command.encode("ascii")), stage.MAX_SHELL_COMMAND_BYTES)


class FirstBootSSHBootstrapTests(unittest.TestCase):
	def test_requests_qemu_dhcp_before_waiting_for_default_route(self) -> None:
		source = (SCRIPT_PATH.parent / "bootstrap-macos-firstboot-ssh.sh").read_text(encoding="utf-8")
		self.assertIn("/usr/sbin/ipconfig set en0 DHCP", source)
		self.assertLess(source.index("/usr/sbin/ipconfig set en0 DHCP"), source.index("route_ready=false"))

	def test_releases_socket_activated_sshd_before_starting_standalone_daemon(self) -> None:
		source = (SCRIPT_PATH.parent / "bootstrap-macos-firstboot-ssh.sh").read_text(encoding="utf-8")
		fallback_start = source.index('if [[ -f "$direct_sshd_plist" ]]')
		fallback_end = source.index("\n\tif [[ \"$sshd_banner\" != SSH-2.0-* ]]; then\n\t\tfail", fallback_start)
		fallback = source[fallback_start:fallback_end]
		disable = fallback.index("launchctl disable system/com.openssh.sshd")
		bootout = fallback.index("launchctl bootout system/com.openssh.sshd")
		standalone = fallback.index('launchctl bootstrap system "$direct_sshd_daemon"')
		self.assertLess(disable, standalone)
		self.assertLess(bootout, standalone)


if __name__ == "__main__":
	unittest.main()
