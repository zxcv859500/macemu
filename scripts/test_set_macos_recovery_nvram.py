import importlib.util
import pathlib
import struct
import tempfile
import unittest
import zlib

SCRIPT = pathlib.Path(__file__).with_name("set-macos-recovery-nvram.py")
SPEC = importlib.util.spec_from_file_location("macemu_recovery_nvram", SCRIPT)
NVRAM = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(NVRAM)


def chrp_header(signature, length, name):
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


def partition(signature, name, length, entries):
    header = chrp_header(signature, length, name)
    body = b"".join(key + b"=" + value + b"\0" for key, value in entries) + b"\0"
    return header + body + bytes(length - len(header) - len(body))


def bank(generation):
    common_len = NVRAM.SYSTEM_OFFSET - NVRAM.COMMON_OFFSET
    common = partition(0x71, b"common", common_len, [(b"restore-perform-shutdown", b"SHUTDOWN"), (b"restore-outcome", b"initial_engine_success")])
    system_len = NVRAM.BANK_BYTES - NVRAM.SYSTEM_OFFSET
    system = partition(
        0x70,
        b"system",
        system_len,
        [
            (b"auto-boot", b"true"),
            (b"boop-storage-nonces", b"a" * 48),
            (b"boop-storage-misc", b"111"),
            (b"boot-volume", b"container:group:system"),
            (b"boot-args", b"serial=3 -v"),
            (b"bootdelay", b"0"),
            (b"unrelated", b"keep-this"),
        ],
    )
    result = bytearray(NVRAM.BANK_BYTES)
    result[:16] = chrp_header(0x5A, 0x20, b"nvram")
    struct.pack_into("<I", result, 0x14, generation)
    result[NVRAM.COMMON_OFFSET:NVRAM.SYSTEM_OFFSET] = common
    result[NVRAM.SYSTEM_OFFSET:] = system
    struct.pack_into("<I", result, 0x10, zlib.adler32(result[0x14:]))
    return bytes(result)


def aux_image(generation_a=44, generation_b=31):
    result = bytearray(NVRAM.AUX_BYTES)
    result[NVRAM.NVRAM_OFFSET : NVRAM.NVRAM_OFFSET + NVRAM.BANK_BYTES] = bank(generation_a)
    start = NVRAM.NVRAM_OFFSET + NVRAM.BANK_BYTES
    result[start : start + NVRAM.BANK_BYTES] = bank(generation_b)
    return bytes(result)


class RecoveryNvramTests(unittest.TestCase):
    def test_changes_only_inactive_bank_and_preserves_other_variables(self):
        before = aux_image()
        uuid = "40A0DDD2-77F8-4392-B4A3-1E7304206516"
        after, generations = NVRAM._with_recovery_mode(before, uuid)

        self.assertEqual(len(after), NVRAM.AUX_BYTES)
        self.assertEqual(generations["active_bank_before"], 0)
        self.assertEqual(generations["active_generation_before"], 44)
        self.assertEqual(generations["inactive_bank_written"], 1)
        self.assertEqual(generations["generation_written"], 45)
        self.assertEqual(generations["active_bank_after"], 1)
        self.assertEqual(generations["generation_after"], 45)

        active_start = NVRAM.NVRAM_OFFSET
        self.assertEqual(
            after[active_start : active_start + NVRAM.BANK_BYTES],
            before[active_start : active_start + NVRAM.BANK_BYTES],
        )
        active = NVRAM._valid_banks(after)[1]
        entries = dict(NVRAM._parse_entries(active[2][NVRAM.SYSTEM_OFFSET:], "system"))
        self.assertEqual(entries[b"recovery-boot-mode"], b"ssv-seal-broken")
        self.assertEqual(entries[b"recovery-broken-seal-uuid"], uuid.encode("ascii"))
        self.assertEqual(entries[b"unrelated"], b"keep-this")

    def test_invalid_bank_checksum_is_rejected_without_mutating_input(self):
        source = bytearray(aux_image())
        source[NVRAM.NVRAM_OFFSET + 0x70000] ^= 1
        original = bytes(source)
        with self.assertRaises(NVRAM.NvramError):
            NVRAM._with_recovery_mode(original, "40A0DDD2-77F8-4392-B4A3-1E7304206516")
        self.assertEqual(bytes(source), original)

    def test_output_is_private_exclusive_and_source_is_unchanged(self):
        source_bytes = aux_image()
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            root.chmod(0o700)
            source = root / "aux.img.trimmed"
            output = root / "aux.recovery.img.trimmed"
            source.write_bytes(source_bytes)
            source.chmod(0o600)
            transformed, _ = NVRAM._with_recovery_mode(source_bytes, "40A0DDD2-77F8-4392-B4A3-1E7304206516")
            NVRAM._write_new_private_file(output, transformed)
            self.assertEqual(source.read_bytes(), source_bytes)
            self.assertEqual(output.read_bytes(), transformed)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(NVRAM.NvramError):
                NVRAM._write_new_private_file(output, transformed)

    def test_wrong_size_or_ambiguous_generations_are_rejected(self):
        with self.assertRaises(NVRAM.NvramError):
            NVRAM._valid_banks(bytes(NVRAM.AUX_BYTES - 1))
        with self.assertRaises(NVRAM.NvramError):
            NVRAM._with_recovery_mode(aux_image(7, 7), "40A0DDD2-77F8-4392-B4A3-1E7304206516")


if __name__ == "__main__":
    unittest.main()
