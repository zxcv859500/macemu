#!/usr/bin/env python3
"""Focused regressions for serial-proven first-boot SSH host-key enrollment."""

import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

SCRIPT_PATH = Path(__file__).with_name("enroll-macos-firstboot-host-key.py")
SPEC = importlib.util.spec_from_file_location("enroll_macos_firstboot_host_key", SCRIPT_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load first-boot host-key enrollment script")
enroll_script = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(enroll_script)


def public_key() -> bytes:
    key_type = b"ssh-ed25519"
    blob = struct.pack(">I", len(key_type)) + key_type + struct.pack(">I", 32) + bytes(range(32))
    return key_type + b" " + base64.b64encode(blob)


class FirstBootHostKeyEnrollmentTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "secrets"
        self.root.mkdir(mode=0o700)
        os.chmod(self.root, 0o700)
        self.hostkeys = self.root / "hostkeys"
        self.hostkeys.mkdir(mode=0o700)
        os.chmod(self.hostkeys, 0o700)
        self.reference = "hostkey://macemu/cloud-firstboot-test-run"
        self.target = "hostkeys/cloud-firstboot-test-run"
        self.index = self.root / "index.json"
        self.index.write_text(
            json.dumps({"schema_version": 1, "credentials": {}, "host_keys": {self.reference: self.target}}),
            encoding="utf-8",
        )
        os.chmod(self.index, 0o600)
        self.serial = Path(self.temp.name) / "serial.log"
        self.serial.write_bytes(b"launchd: first boot\n" + enroll_script.MARKER + public_key() + b"\n")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_enrolls_exact_console_key_under_reference_derived_alias(self) -> None:
        alias, fingerprint, status = enroll_script.enroll(self.serial, self.root, self.index, self.reference)
        expected_alias = "macemu-hk-" + hashlib.sha256(self.reference.encode()).hexdigest()
        self.assertEqual(alias, expected_alias)
        self.assertTrue(fingerprint.startswith("SHA256:"))
        self.assertEqual(status, "enrolled")
        pin = self.root / self.target
        self.assertEqual(pin.read_bytes(), alias.encode() + b" " + public_key() + b"\n")
        self.assertEqual(pin.stat().st_mode & 0o777, 0o600)
        self.assertEqual(enroll_script.enroll(self.serial, self.root, self.index, self.reference)[2], "already_enrolled")

    def test_rejects_conflicting_console_host_keys(self) -> None:
        other_type = b"ssh-ed25519"
        other_blob = struct.pack(">I", len(other_type)) + other_type + struct.pack(">I", 32) + bytes(reversed(range(32)))
        self.serial.write_bytes(
            enroll_script.MARKER + public_key() + b"\n" + enroll_script.MARKER + other_type + b" " + base64.b64encode(other_blob) + b"\n"
        )
        with self.assertRaisesRegex(enroll_script.EnrollmentError, "conflicting"):
            enroll_script.enroll(self.serial, self.root, self.index, self.reference)
        self.assertFalse((self.root / self.target).exists())

    def test_refuses_to_replace_an_existing_different_pin(self) -> None:
        target = self.root / self.target
        target.write_bytes(b"macemu-hk-old ssh-ed25519 AAAA\n")
        os.chmod(target, 0o600)
        with self.assertRaisesRegex(enroll_script.EnrollmentError, "different pin"):
            enroll_script.enroll(self.serial, self.root, self.index, self.reference)
        self.assertEqual(target.read_bytes(), b"macemu-hk-old ssh-ed25519 AAAA\n")

    def test_rejects_symlink_destination(self) -> None:
        target = self.root / self.target
        target.symlink_to(self.index)
        with self.assertRaisesRegex(enroll_script.EnrollmentError, "regular file"):
            enroll_script.enroll(self.serial, self.root, self.index, self.reference)

    def test_rejects_unmapped_or_traversing_reference(self) -> None:
        with self.assertRaisesRegex(enroll_script.EnrollmentError, "invalid"):
            enroll_script.enroll(self.serial, self.root, self.index, "hostkey://macemu/../escape")
        with self.assertRaisesRegex(enroll_script.EnrollmentError, "not mapped"):
            enroll_script.enroll(self.serial, self.root, self.index, "hostkey://macemu/other-run")

    def test_rejects_missing_or_malformed_console_proof(self) -> None:
        self.serial.write_bytes(b"SSH is ready\n")
        with self.assertRaisesRegex(enroll_script.EnrollmentError, "no first-boot"):
            enroll_script.enroll(self.serial, self.root, self.index, self.reference)
        self.serial.write_bytes(enroll_script.MARKER + b"ssh-ed25519 !!!\n")
        with self.assertRaisesRegex(enroll_script.EnrollmentError, "base64"):
            enroll_script.enroll(self.serial, self.root, self.index, self.reference)


if __name__ == "__main__":
    unittest.main()
