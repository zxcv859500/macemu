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
		self.assertIn("chmod 1777 private/var/tmp", source)
		self.assertIn("chmod 755 private/var/folders", source)
		self.assertIn("private/var/folders private/var/empty", source)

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


if __name__ == "__main__":
	unittest.main()
