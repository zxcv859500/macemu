#!/usr/bin/env python3
"""Tests for the private single-user image tuple derivation helper."""

import hashlib
import importlib.util
import json
import os
import plistlib
import stat
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("prepare-singleuser-image.py")
SPEC = importlib.util.spec_from_file_location("prepare_singleuser_image", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
singleuser = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(singleuser)


def private_write(path: Path, data: bytes, mode: int) -> None:
    path.write_bytes(data)
    os.chmod(path, mode)


def fixture_cpio(boot_args: str = "serial=3 -v") -> bytes:
    config = plistlib.dumps({"BootArgs": boot_args, "Other": "preserved"}, fmt=plistlib.FMT_BINARY)
    fields = [1, stat.S_IFREG | 0o400, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]
    return singleuser.pack_newc([{"fields": fields, "name": "config.plist", "payload": config}])


class SingleUserImageTests(unittest.TestCase):
    def test_single_user_config_preserves_boot_args_and_adds_flag_once(self) -> None:
        updated, boot_args = singleuser.single_user_config(fixture_cpio())
        entries = singleuser.parse_newc(updated)
        config = plistlib.loads(bytes(entries[0]["payload"]))
        self.assertEqual(boot_args, "serial=3 -v -s")
        self.assertEqual(config["BootArgs"], boot_args)
        self.assertEqual(config["Other"], "preserved")

        repeated, repeated_args = singleuser.single_user_config(updated)
        self.assertEqual(repeated_args, boot_args)
        self.assertEqual(plistlib.loads(bytes(singleuser.parse_newc(repeated)[0]["payload"]))["BootArgs"], boot_args)

    def test_copy_tuple_updates_manifest_and_hardlinks_immutable_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            root = Path(temporary_root)
            os.chmod(root, 0o700)
            source = root / "source-image"
            destination = root / "building"
            source.mkdir(mode=0o700)
            destination.mkdir(mode=0o700)
            config = fixture_cpio()
            private_write(source / "config.cpio", config, 0o400)
            private_write(source / "disk.raw", b"immutable-root-fixture", 0o400)
            private_write(source / "restore.idx", b"immutable-index-fixture", 0o600)
            manifest = {
                "image_id": "source-image",
                "restore_config": {"path": "config.cpio", "sha256": hashlib.sha256(config).hexdigest()},
            }
            private_write(source / "manifest.json", json.dumps(manifest).encode(), 0o600)

            boot_args, linked, copied = singleuser.copy_tuple(source, destination, "source-image", "singleuser-image")

            result = json.loads((destination / "manifest.json").read_text())
            self.assertEqual(result["image_id"], "singleuser-image")
            self.assertEqual(boot_args, "serial=3 -v -s")
            self.assertEqual(linked, 1)
            self.assertEqual(copied, 1)
            self.assertEqual(os.stat(source / "disk.raw").st_ino, os.stat(destination / "disk.raw").st_ino)
            self.assertNotEqual(os.stat(source / "restore.idx").st_ino, os.stat(destination / "restore.idx").st_ino)
            self.assertEqual((destination / "restore.idx").read_bytes(), b"immutable-index-fixture")
            self.assertEqual(stat.S_IMODE((destination / "restore.idx").stat().st_mode), 0o400)
            self.assertEqual(stat.S_IMODE((source / "restore.idx").stat().st_mode), 0o600)
            rewritten = (destination / "config.cpio").read_bytes()
            self.assertEqual(result["restore_config"]["sha256"], hashlib.sha256(rewritten).hexdigest())

    def test_rejects_truncated_cpio(self) -> None:
        with self.assertRaises(ValueError):
            singleuser.parse_newc(b"070701")


if __name__ == "__main__":
    unittest.main()
