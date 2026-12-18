import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from scripts.sparsify_qemu_firmware import sparsify_tree


class SparseFirmwareTests(unittest.TestCase):
    def test_sparse_replacement_preserves_length_mode_and_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "qemu-data"
            root.mkdir(mode=0o700)
            firmware = root / "edk2-aarch64-code.fd"
            data = bytearray(16 << 20)
            data[1 << 20 : (1 << 20) + 4096] = b"A" * 4096
            data[(8 << 20) : (8 << 20) + 8192] = b"B" * 8192
            firmware.write_bytes(data)
            firmware.chmod(0o600)
            digest_before = hashlib.sha256(data).hexdigest()
            allocated_before = firmware.stat().st_blocks * 512

            results = sparsify_tree(root)

            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["status"], "sparsified")
            self.assertEqual(results[0]["sha256"], digest_before)
            self.assertGreater(results[0]["saved_bytes"], 0)
            self.assertEqual(firmware.stat().st_size, len(data))
            self.assertEqual(firmware.stat().st_mode & 0o777, 0o600)
            self.assertEqual(hashlib.sha256(firmware.read_bytes()).hexdigest(), digest_before)
            self.assertLess(firmware.stat().st_blocks * 512, allocated_before)

    def test_tree_rejects_symlinked_firmware(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "qemu-data"
            root.mkdir(mode=0o700)
            outside = Path(temporary) / "outside.fd"
            outside.write_bytes(b"private")
            (root / "firmware.fd").symlink_to(outside)

            with self.assertRaisesRegex(ValueError, "regular file"):
                sparsify_tree(root)

    def test_tree_rejects_shared_firmware_inode(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "qemu-data"
            root.mkdir(mode=0o700)
            firmware = root / "firmware.fd"
            firmware.write_bytes(bytes(8 << 20))
            os.link(firmware, root / "firmware-copy.fd")

            with self.assertRaisesRegex(ValueError, "hard-linked"):
                sparsify_tree(root)


if __name__ == "__main__":
    unittest.main()
