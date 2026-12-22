import importlib.util
import pathlib
import struct
import tempfile
import unittest
import zlib

FIXTURE_SCRIPT = pathlib.Path(__file__).with_name("test_set_macos_recovery_nvram.py")
FIXTURE_SPEC = importlib.util.spec_from_file_location("macemu_recovery_nvram_test_fixture", FIXTURE_SCRIPT)
FIXTURE = importlib.util.module_from_spec(FIXTURE_SPEC)
assert FIXTURE_SPEC.loader is not None
FIXTURE_SPEC.loader.exec_module(FIXTURE)
aux_image = FIXTURE.aux_image

SCRIPT = pathlib.Path(__file__).with_name("set-macos-boot-args.py")
SPEC = importlib.util.spec_from_file_location("macemu_boot_args_nvram", SCRIPT)
NVRAM = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(NVRAM)


class BootArgsNvramTests(unittest.TestCase):
	def test_changes_only_inactive_bank_and_preserves_other_variables(self):
		before = aux_image()
		after, generations = NVRAM.with_boot_args(before, "serial=3 -v -s")
		self.assertEqual(len(after), NVRAM.AUX_BYTES)
		self.assertEqual(generations["active_bank_before"], 0)
		self.assertEqual(generations["active_generation_before"], 44)
		self.assertEqual(generations["inactive_bank_written"], 1)
		self.assertEqual(generations["generation_written"], 45)
		self.assertEqual(generations["active_bank_after"], 1)
		active = NVRAM.BASE._valid_banks(after)[1]
		entries = dict(NVRAM.BASE._parse_entries(active[2][NVRAM.SYSTEM_OFFSET:], "system"))
		self.assertEqual(entries[b"boot-args"], b"serial=3 -v -s")
		self.assertEqual(entries[b"boop-storage-nonces"], b"a" * 48)
		self.assertEqual(entries[b"boop-storage-misc"], b"111")
		self.assertEqual(entries[b"unrelated"], b"keep-this")

	def test_adds_missing_boot_args_and_rejects_unsafe_values(self):
		before = bytearray(aux_image())
		active = NVRAM.BASE._valid_banks(bytes(before))[0]
		system = bytes(active[2][NVRAM.SYSTEM_OFFSET:])
		entries = [(key, value) for key, value in NVRAM.BASE._parse_entries(system, "system") if key != b"boot-args"]
		new_bank = bytearray(active[2])
		new_bank[NVRAM.SYSTEM_OFFSET:] = NVRAM.BASE._encode_entries(system, entries, "system")
		struct.pack_into("<I", new_bank, 0x10, zlib.adler32(new_bank[0x14:]))
		start = NVRAM.NVRAM_OFFSET
		before[start : start + NVRAM.BANK_BYTES] = new_bank
		struct.pack_into("<I", before, start + 0x10, zlib.adler32(before[start + 0x14 : start + NVRAM.BANK_BYTES]))
		with_args, _ = NVRAM.with_boot_args(bytes(before), "-s")
		active_after = max(NVRAM.BASE._valid_banks(with_args), key=lambda bank: bank[1])
		entries_after = dict(NVRAM.BASE._parse_entries(active_after[2][NVRAM.SYSTEM_OFFSET:], "system"))
		self.assertEqual(entries_after[b"boot-args"], b"-s")
		for bad in ("", "-s\x00-v", "-s\n-v", "x" * 1025):
			with self.subTest(bad=repr(bad)), self.assertRaises(NVRAM.BootArgsError):
				NVRAM.with_boot_args(aux_image(), bad)

	def test_sparse_private_output_preserves_bytes_and_uses_holes(self):
		data = aux_image()
		with tempfile.TemporaryDirectory() as temp:
			root = pathlib.Path(temp)
			root.chmod(0o700)
			output = root / "aux.boot-args.img"
			NVRAM.write_new_sparse_private_file(output, data)
			self.assertEqual(output.read_bytes(), data)
			self.assertEqual(output.stat().st_mode & 0o777, 0o600)
			self.assertLess(output.stat().st_blocks * 512, len(data))
			with self.assertRaises(NVRAM.BootArgsError):
				NVRAM.write_new_sparse_private_file(output, data)


if __name__ == "__main__":
	unittest.main()
