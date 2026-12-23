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
	def test_seeds_nested_logd_subsystems_path(self) -> None:
		self.assertIn("Library/Preferences/Logging/Subsystems", stage.EARLY_BOOT_EXTRA_DATA_PATHS)


if __name__ == "__main__":
	unittest.main()
