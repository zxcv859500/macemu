import importlib.util
import pathlib
import struct
import tempfile
import unittest
import zlib

SCRIPT = pathlib.Path(__file__).with_name("restore-macos-bootpolicy-nvram.py")
SPEC = importlib.util.spec_from_file_location("macemu_restore_bootpolicy_nvram", SCRIPT)
RESTORE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(RESTORE)
CHRP = RESTORE._CHRP


def partition(signature, name, length, entries):
    header = CHRP._make_header(signature, length, name)
    body = b"".join(key + b"=" + value + b"\0" for key, value in entries) + b"\0"
    return header + body + bytes(length - len(header) - len(body))


def bank(generation, entries):
    common_len = CHRP.SYSTEM_OFFSET - CHRP.COMMON_OFFSET
    common = partition(0x71, b"common", common_len, [(b"restore-outcome", b"initial_engine_success")])
    system_len = CHRP.BANK_BYTES - CHRP.SYSTEM_OFFSET
    system = partition(0x70, b"system", system_len, entries)
    result = bytearray(CHRP.BANK_BYTES)
    result[:16] = CHRP._make_header(0x5A, 0x20, b"nvram")
    struct.pack_into("<I", result, 0x14, generation)
    result[CHRP.COMMON_OFFSET : CHRP.SYSTEM_OFFSET] = common
    result[CHRP.SYSTEM_OFFSET :] = system
    struct.pack_into("<I", result, 0x10, zlib.adler32(result[0x14:]))
    return bytes(result)


def aux(active_generation, inactive_generation, active_entries, inactive_entries=None):
    if inactive_entries is None:
        inactive_entries = active_entries
    result = bytearray(CHRP.AUX_BYTES)
    first = CHRP.NVRAM_OFFSET
    second = first + CHRP.BANK_BYTES
    result[first : first + CHRP.BANK_BYTES] = bank(active_generation, active_entries)
    result[second : second + CHRP.BANK_BYTES] = bank(inactive_generation, inactive_entries)
    return bytes(result)


class RestoreMacOSBootPolicyNvramTests(unittest.TestCase):
    def test_restores_only_policy_values_into_new_active_bank(self):
        source_entries = [
            (b"auto-boot", b"true"),
            (b"boop-storage-nonces", b"source-policy-nonce"),
            (b"boop-storage-misc", b"source-policy-misc"),
            (b"boot-volume", b"source-volume"),
        ]
        current_entries = [
            (b"auto-boot", b"true"),
            (b"boot-volume", b"post-eacs-volume"),
            (b"SystemAudioVolume", b"keep-current"),
        ]
        current = aux(68, 69, current_entries)
        source = aux(2, 1, source_entries)

        result, generation = RESTORE._restore_policy_values(current, source)
        banks = CHRP._valid_banks(result)
        active = max(banks, key=lambda value: value[1])
        entries = dict(CHRP._parse_entries(active[2][CHRP.SYSTEM_OFFSET :], "system"))

        self.assertEqual(generation["active_bank_before"], 1)
        self.assertEqual(generation["generation_before"], 69)
        self.assertEqual(generation["inactive_bank_written"], 0)
        self.assertEqual(generation["generation_after"], 70)
        self.assertEqual(active[0], 0)
        self.assertEqual(entries[b"boop-storage-nonces"], b"source-policy-nonce")
        self.assertEqual(entries[b"boop-storage-misc"], b"source-policy-misc")
        self.assertEqual(entries[b"boot-volume"], b"post-eacs-volume")
        self.assertEqual(entries[b"SystemAudioVolume"], b"keep-current")
        self.assertEqual(
            result[CHRP.NVRAM_OFFSET + CHRP.BANK_BYTES : CHRP.NVRAM_OFFSET + 2 * CHRP.BANK_BYTES],
            current[CHRP.NVRAM_OFFSET + CHRP.BANK_BYTES : CHRP.NVRAM_OFFSET + 2 * CHRP.BANK_BYTES],
        )

    def test_rejects_source_without_policy_nonce(self):
        current = aux(5, 4, [(b"auto-boot", b"true")])
        source = aux(2, 1, [(b"auto-boot", b"true"), (b"boop-storage-misc", b"1")])
        with self.assertRaisesRegex(RESTORE.BootPolicyNvramError, "boop-storage-nonces"):
            RESTORE._restore_policy_values(current, source)

    def test_rejects_invalid_bank_checksum_without_mutation(self):
        current = bytearray(aux(5, 4, [(b"auto-boot", b"true")]))
        source = aux(2, 1, [(b"boop-storage-nonces", b"nonce"), (b"boop-storage-misc", b"1")])
        current[CHRP.NVRAM_OFFSET + 0x70000] ^= 1
        before = bytes(current)
        with self.assertRaises(RESTORE.BootPolicyNvramError):
            RESTORE._restore_policy_values(before, source)
        self.assertEqual(bytes(current), before)

    def test_file_output_is_exclusive_and_both_inputs_are_preserved(self):
        source = aux(
            2,
            1,
            [(b"auto-boot", b"true"), (b"boop-storage-nonces", b"nonce"), (b"boop-storage-misc", b"1")],
        )
        current = aux(5, 4, [(b"auto-boot", b"true")])
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            root.chmod(0o700)
            current_path = root / "current.aux"
            source_path = root / "source.aux"
            output_path = root / "repaired.aux"
            current_path.write_bytes(current)
            source_path.write_bytes(source)
            current_path.chmod(0o600)
            source_path.chmod(0o600)

            result = RESTORE.restore_files(current_path, source_path, output_path)

            self.assertEqual(current_path.read_bytes(), current)
            self.assertEqual(source_path.read_bytes(), source)
            self.assertEqual(output_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(result["status"], "restored")
            self.assertEqual(result["variables_restored"], ["boop-storage-nonces", "boop-storage-misc"])
            self.assertLess(output_path.stat().st_blocks * 512, 4 << 20)
            with self.assertRaises(RESTORE.BootPolicyNvramError):
                RESTORE._write_new_private_sparse_file(output_path, source)


if __name__ == "__main__":
    unittest.main()
