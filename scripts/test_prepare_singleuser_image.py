#!/usr/bin/env python3
"""Tests for the private single-user image tuple derivation helper."""

import hashlib
import importlib.util
import json
import os
import plistlib
import shutil
import stat
import subprocess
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

    def test_config_without_boot_args_adds_serial_and_single_user_flags_to_cpio(self) -> None:
        config = plistlib.dumps({"Kernel": {"Patch": []}}, fmt=plistlib.FMT_BINARY)
        fields = [1, stat.S_IFREG | 0o400, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]
        config_cpio = singleuser.pack_newc([{"fields": fields, "name": "config.plist", "payload": config}])

        updated, boot_args = singleuser.single_user_config(config_cpio)
        self.assertEqual(boot_args, "serial=3 -v -s")
        entry = singleuser.parse_newc(updated)[0]
        result = plistlib.loads(bytes(entry["payload"]))
        self.assertEqual(result["BootArgs"], boot_args)
        self.assertEqual(result["Kernel"], {"Patch": []})

    def test_normal_boot_removes_single_user_flag_and_adds_serial_args_when_missing(self) -> None:
        updated, boot_args = singleuser.single_user_config(fixture_cpio("serial=3 -v -s"), single_user=False)
        config = plistlib.loads(bytes(singleuser.parse_newc(updated)[0]["payload"]))
        self.assertEqual(boot_args, "serial=3 -v")
        self.assertEqual(config["BootArgs"], boot_args)

        fields = [1, stat.S_IFREG | 0o400, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]
        cpio = singleuser.pack_newc(
            [{"fields": fields, "name": "config.plist", "payload": plistlib.dumps({"Kernel": {}}, fmt=plistlib.FMT_BINARY)}]
        )
        normal, normal_args = singleuser.single_user_config(cpio, single_user=False)
        normal_config = plistlib.loads(bytes(singleuser.parse_newc(normal)[0]["payload"]))
        self.assertEqual(normal_args, "serial=3 -v")
        self.assertEqual(normal_config["BootArgs"], normal_args)

    def test_copy_tuple_adds_boot_args_to_config_and_keeps_aux_immutable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            root = Path(temporary_root)
            os.chmod(root, 0o700)
            source = root / "source-image"
            destination = root / "building"
            source.mkdir(mode=0o700)
            destination.mkdir(mode=0o700)
            config = plistlib.dumps({"Kernel": {"Patch": []}}, fmt=plistlib.FMT_BINARY)
            fields = [1, stat.S_IFREG | 0o400, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]
            config_cpio = singleuser.pack_newc([{"fields": fields, "name": "config.plist", "payload": config}])
            original_aux = b"immutable-aux-fixture"
            private_write(source / "config.cpio", config_cpio, 0o400)
            private_write(source / "aux.img.trimmed", original_aux, 0o400)
            private_write(source / "disk.raw", b"immutable-root-fixture", 0o400)
            manifest = {
                "image_id": "source-image",
                "restore_config": {"path": "config.cpio", "sha256": hashlib.sha256(config_cpio).hexdigest()},
                "aux": {"path": "aux.img.trimmed", "sha256": hashlib.sha256(original_aux).hexdigest()},
            }
            private_write(source / "manifest.json", json.dumps(manifest).encode(), 0o600)

            boot_args, linked, copied = singleuser.copy_tuple(source, destination, "source-image", "singleuser-image")

            result = json.loads((destination / "manifest.json").read_text())
            self.assertEqual(boot_args, "serial=3 -v -s")
            self.assertEqual((linked, copied), (2, 0))
            self.assertEqual((source / "aux.img.trimmed").read_bytes(), original_aux)
            self.assertEqual(os.stat(source / "aux.img.trimmed").st_ino, os.stat(destination / "aux.img.trimmed").st_ino)
            self.assertEqual(result["aux"]["sha256"], hashlib.sha256(original_aux).hexdigest())
            self.assertEqual(result["restore_config"]["sha256"], hashlib.sha256((destination / "config.cpio").read_bytes()).hexdigest())

    def test_copy_tuple_can_create_normal_boot_variant(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            root = Path(temporary_root)
            os.chmod(root, 0o700)
            source, destination = root / "source-image", root / "building"
            source.mkdir(mode=0o700)
            destination.mkdir(mode=0o700)
            config = fixture_cpio("serial=3 -v -s")
            private_write(source / "config.cpio", config, 0o400)
            private_write(source / "disk.raw", b"immutable-root-fixture", 0o400)
            private_write(source / "manifest.json", json.dumps({
                "image_id": "source-image",
                "restore_config": {"path": "config.cpio", "sha256": hashlib.sha256(config).hexdigest()},
            }).encode(), 0o600)

            boot_args, _, _ = singleuser.copy_tuple(source, destination, "source-image", "normal-image", single_user=False)

            result = json.loads((destination / "manifest.json").read_text())
            cpio = (destination / "config.cpio").read_bytes()
            config = plistlib.loads(bytes(singleuser.parse_newc(cpio)[0]["payload"]))
            self.assertEqual(boot_args, "serial=3 -v")
            self.assertEqual(config["BootArgs"], boot_args)
            self.assertEqual(result["restore_config"]["sha256"], hashlib.sha256(cpio).hexdigest())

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

    def test_copy_tuple_hardlinks_digest_pinned_range_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            root = Path(temporary_root)
            os.chmod(root, 0o700)
            shared = root / "shared-base"
            shared.mkdir(mode=0o700)
            source = root / "source-image"
            destination = root / "building"
            source.mkdir(mode=0o700)
            destination.mkdir(mode=0o700)
            config = fixture_cpio()
            zstd = shutil.which("zstd")
            if zstd is None:
                self.skipTest("the zstd executable is required for the compressed-index fixture")
            index_bytes = b"immutable indexed-deflate checkpoint fixture"
            compressed_index = subprocess.run(
                [zstd, "--quiet", "--stdout"], input=index_bytes, check=True, capture_output=True
            ).stdout
            index_digest = hashlib.sha256(index_bytes).hexdigest()
            range_map_bytes = json.dumps(
                {
                    "schema_version": 1,
                    "local_roots": [{"id": "restore-source", "path": str(shared)}],
                    "sources": [
                        {
                            "id": "cryptex-system",
                            "deflate": {
                                "index_root_id": "restore-source",
                                "index_path": "restore-deflate-cryptex.idx.zst",
                                "index_sha256": index_digest,
                            },
                        }
                    ],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
            range_map_digest = hashlib.sha256(range_map_bytes).hexdigest()
            private_write(source / "config.cpio", config, 0o400)
            private_write(source / "disk.raw", b"immutable-root-fixture", 0o400)
            private_write(source / "range-map.json", range_map_bytes, 0o600)
            private_write(source / "restore-deflate-cryptex.idx.zst", compressed_index, 0o600)
            private_write(shared / "range-map.json", range_map_bytes, 0o600)
            private_write(shared / "restore-deflate-cryptex.idx.zst", compressed_index, 0o600)
            manifest = {
                "image_id": "source-image",
                "root": {
                    "range_backed_manifest_path": "range-map.json",
                    "range_backed_manifest_sha256": range_map_digest,
                },
                "restore_config": {"path": "config.cpio", "sha256": hashlib.sha256(config).hexdigest()},
            }
            private_write(source / "manifest.json", json.dumps(manifest).encode(), 0o600)

            _, linked, copied = singleuser.copy_tuple(source, destination, "source-image", "singleuser-image")

            self.assertEqual((linked, copied), (3, 0))
            canonical_sources = {
                "disk.raw": source / "disk.raw",
                "range-map.json": shared / "range-map.json",
                "restore-deflate-cryptex.idx.zst": shared / "restore-deflate-cryptex.idx.zst",
            }
            for name, canonical_source in canonical_sources.items():
                source_info = os.stat(canonical_source)
                target_info = os.stat(destination / name)
                self.assertEqual((source_info.st_dev, source_info.st_ino), (target_info.st_dev, target_info.st_ino))
                self.assertEqual(stat.S_IMODE(source_info.st_mode), 0o400)
                self.assertEqual(stat.S_IMODE(target_info.st_mode), 0o400)
            self.assertEqual(stat.S_IMODE((source / "range-map.json").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((source / "restore-deflate-cryptex.idx.zst").stat().st_mode), 0o600)
            result = json.loads((destination / "manifest.json").read_text())
            self.assertEqual(result["root"]["range_backed_manifest_sha256"], range_map_digest)

    def test_copy_tuple_rejects_tampered_deflate_index(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            root = Path(temporary_root)
            os.chmod(root, 0o700)
            source = root / "source-image"
            destination = root / "building"
            source.mkdir(mode=0o700)
            destination.mkdir(mode=0o700)
            config = fixture_cpio()
            range_map_bytes = json.dumps(
                {
                    "local_roots": [{"id": "restore-source", "path": "."}],
                    "sources": [
                        {
                            "id": "cryptex-system",
                            "deflate": {
                                "index_root_id": "restore-source",
                                "index_path": "restore-deflate-cryptex.idx",
                                "index_sha256": hashlib.sha256(b"expected index").hexdigest(),
                            },
                        }
                    ],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
            private_write(source / "config.cpio", config, 0o400)
            private_write(source / "disk.raw", b"immutable-root-fixture", 0o400)
            private_write(source / "range-map.json", range_map_bytes, 0o600)
            private_write(source / "restore-deflate-cryptex.idx", b"tampered index", 0o600)
            manifest = {
                "image_id": "source-image",
                "root": {
                    "range_backed_manifest_path": "range-map.json",
                    "range_backed_manifest_sha256": hashlib.sha256(range_map_bytes).hexdigest(),
                },
                "restore_config": {"path": "config.cpio", "sha256": hashlib.sha256(config).hexdigest()},
            }
            private_write(source / "manifest.json", json.dumps(manifest).encode(), 0o600)

            with self.assertRaisesRegex(ValueError, "failed SHA-256 verification"):
                singleuser.copy_tuple(source, destination, "source-image", "singleuser-image")
            original_index_inode = os.stat(source / "restore-deflate-cryptex.idx").st_ino
            with self.assertRaisesRegex(ValueError, "failed SHA-256 verification"):
                singleuser.deduplicate_tuple_metadata(source, "source-image")
            self.assertEqual(os.stat(source / "restore-deflate-cryptex.idx").st_ino, original_index_inode)

    def test_deduplicate_tuple_metadata_reclaims_verified_duplicate_allocations(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            root = Path(temporary_root)
            os.chmod(root, 0o700)
            shared = root / "shared-base"
            image = root / "singleuser-image"
            shared.mkdir(mode=0o700)
            image.mkdir(mode=0o700)
            index_bytes = b"immutable indexed-deflate checkpoint fixture"
            index_digest = hashlib.sha256(index_bytes).hexdigest()
            range_map_bytes = json.dumps(
                {
                    "local_roots": [{"id": "restore-source", "path": str(shared)}],
                    "sources": [
                        {
                            "id": "cryptex-system",
                            "deflate": {
                                "index_root_id": "restore-source",
                                "index_path": "restore-deflate-cryptex.idx",
                                "index_sha256": index_digest,
                            },
                        }
                    ],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
            range_map_digest = hashlib.sha256(range_map_bytes).hexdigest()
            for directory in (shared, image):
                private_write(directory / "range-map.json", range_map_bytes, 0o400)
                private_write(directory / "restore-deflate-cryptex.idx", index_bytes, 0o400)
            manifest = {
                "image_id": "singleuser-image",
                "root": {
                    "range_backed_manifest_path": "range-map.json",
                    "range_backed_manifest_sha256": range_map_digest,
                },
            }
            private_write(image / "manifest.json", json.dumps(manifest).encode(), 0o600)
            before = sum((image / name).stat().st_blocks * 512 for name in ("range-map.json", "restore-deflate-cryptex.idx"))

            linked, reclaimed = singleuser.deduplicate_tuple_metadata(image, "singleuser-image")

            self.assertEqual(linked, 2)
            self.assertEqual(reclaimed, before)
            for name in ("range-map.json", "restore-deflate-cryptex.idx"):
                shared_info = os.stat(shared / name)
                image_info = os.stat(image / name)
                self.assertEqual((shared_info.st_dev, shared_info.st_ino), (image_info.st_dev, image_info.st_ino))
                self.assertEqual(stat.S_IMODE(image_info.st_mode), 0o400)

    def test_rejects_truncated_cpio(self) -> None:
        with self.assertRaises(ValueError):
            singleuser.parse_newc(b"070701")


if __name__ == "__main__":
    unittest.main()
