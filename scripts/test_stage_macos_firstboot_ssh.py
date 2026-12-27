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
	def test_ignores_serial_diagnostics_before_firmlink_rows(self) -> None:
		rows = [
			"apfs_get_firmlink_target_vnode_internal:2582: vnode_lookupat(private) failed with error 2",
			"apfs_get_firmlink_target_vnode_internal:2582: vnode_lookupat(private) failed with error 2",
			"/AppleInternal AppleInternal",
			"/Applications Applications",
			"/Library Library",
			"/System/Library/Caches System/Library/Caches",
			"/System/Library/Assets System/Library/Assets",
			"/System/Library/PreinstalledAssets System/Library/PreinstalledAssets",
			"/Users Users",
			"/Volumes Volumes",
			"/private private",
		]
		self.assertEqual(
			stage.parse_firmlink_targets("\n".join(rows).encode("ascii")),
			("AppleInternal", "Applications", "Library", "System/Library/Caches", "System/Library/Assets", "System/Library/PreinstalledAssets", "Users", "Volumes", "private"),
		)

	def test_rejects_malformed_firmlink_record(self) -> None:
		rows = ["/AppleInternal AppleInternal unexpected"] + [f"/source{index} target{index}" for index in range(8)]
		with self.assertRaisesRegex(RuntimeError, "unexpected row"):
			stage.parse_firmlink_targets("\n".join(rows).encode("ascii"))

	def test_seeds_kernelmanagerd_temporary_directories_with_standard_modes(self) -> None:
		self.assertIn("private/var/folders", stage.EARLY_BOOT_EXTRA_DATA_PATHS)
		self.assertIn("private/var/tmp", stage.EARLY_BOOT_EXTRA_DATA_PATHS)
		self.assertNotIn("private/var/empty", stage.EARLY_BOOT_EXTRA_DATA_PATHS)
		source = SCRIPT_PATH.read_text(encoding="utf-8")
		self.assertIn('("private/var/tmp", "1777")', source)
		self.assertIn('("private/var/folders", "755")', source)
		self.assertNotIn('("private/var/empty", "755")', source)
		self.assertIn('f"cd /System/Volumes/Data && chmod {mode} {directory}"', source)

	def test_seeds_nested_logd_subsystems_path(self) -> None:
		self.assertIn("Library/Preferences/Logging/Subsystems", stage.EARLY_BOOT_EXTRA_DATA_PATHS)

	def test_leaves_protected_dslocal_path_to_normal_boot(self) -> None:
		source = SCRIPT_PATH.read_text(encoding="utf-8")
		self.assertNotIn("ensure_early_boot_dslocal_node", source)
		self.assertNotIn("DefaultLocalDB/Default", source)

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
