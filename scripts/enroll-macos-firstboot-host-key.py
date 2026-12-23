#!/usr/bin/env python3
"""Enroll the first-boot SSH host key proven by a MacEmu guest serial log."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys


MARKER = b"MACEMU_FIRSTBOOT_SSH_HOSTKEY "
REFERENCE = re.compile(r"^hostkey://[A-Za-z0-9][A-Za-z0-9._/-]*$")
KEY_TYPE = b"ssh-ed25519"


class EnrollmentError(RuntimeError):
    pass


def _private_mode(info: os.stat_result, description: str) -> None:
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise EnrollmentError(f"{description} must not be accessible by group or other")


def _host_key_blob(public_line: bytes) -> bytes:
    fields = public_line.strip().split()
    if len(fields) != 2 or fields[0] != KEY_TYPE:
        raise EnrollmentError("serial host key must be one ssh-ed25519 public key")
    try:
        blob = base64.b64decode(fields[1], validate=True)
    except ValueError as exc:
        raise EnrollmentError("serial host key has invalid base64 data") from exc
    if len(blob) < 4:
        raise EnrollmentError("serial host key blob is truncated")
    type_length = int.from_bytes(blob[:4], "big")
    if type_length != len(KEY_TYPE) or blob[4 : 4 + type_length] != KEY_TYPE:
        raise EnrollmentError("serial host key blob has the wrong key type")
    offset = 4 + type_length
    if len(blob) < offset + 4:
        raise EnrollmentError("serial host key blob is truncated")
    key_length = int.from_bytes(blob[offset : offset + 4], "big")
    if key_length != 32 or len(blob) != offset + 4 + key_length:
        raise EnrollmentError("serial Ed25519 host key blob has an invalid length")
    return blob


def _read_serial_key(serial_log: Path) -> tuple[bytes, str]:
    try:
        data = serial_log.read_bytes()
    except OSError as exc:
        raise EnrollmentError(f"cannot read guest serial log: {exc}") from exc
    keys = []
    for line in data.splitlines():
        marker_at = line.find(MARKER)
        if marker_at >= 0:
            key = line[marker_at + len(MARKER) :].strip()
            _host_key_blob(key)
            keys.append(key)
    if not keys:
        raise EnrollmentError("guest serial log has no first-boot host-key proof")
    if any(key != keys[0] for key in keys[1:]):
        raise EnrollmentError("guest serial log contains conflicting first-boot host keys")
    blob = _host_key_blob(keys[0])
    fingerprint = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return keys[0], "SHA256:" + fingerprint


def _resolve_host_key_path(root: Path, index_path: Path, reference: str) -> Path:
    if not REFERENCE.fullmatch(reference) or any(part == ".." for part in reference.split("/")):
        raise EnrollmentError("host-key reference is invalid")
    try:
        root_info = root.lstat()
        index_info = index_path.lstat()
    except OSError as exc:
        raise EnrollmentError(f"cannot inspect private secret root or index: {exc}") from exc
    if not stat.S_ISDIR(root_info.st_mode) or stat.S_ISLNK(root_info.st_mode):
        raise EnrollmentError("secret root must be a real directory")
    _private_mode(root_info, "secret root")
    if not stat.S_ISREG(index_info.st_mode) or stat.S_ISLNK(index_info.st_mode):
        raise EnrollmentError("secret index must be a regular file")
    _private_mode(index_info, "secret index")
    try:
        index_relative = index_path.relative_to(root)
    except ValueError as exc:
        raise EnrollmentError("secret index must be beneath the secret root") from exc
    secret_root = root
    for component in index_relative.parts[:-1]:
        directory = secret_root / component
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise EnrollmentError("secret index path must not traverse a symlink")
        _private_mode(info, "secret index directory")
        secret_root = directory
    try:
        index = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise EnrollmentError(f"cannot read secret index: {exc}") from exc
    if not isinstance(index, dict) or index.get("schema_version") != 1:
        raise EnrollmentError("secret index schema is unsupported")
    host_keys = index.get("host_keys")
    if not isinstance(host_keys, dict) or not isinstance(host_keys.get(reference), str):
        raise EnrollmentError("host-key reference is not mapped by the selected secret index")
    relative = PurePosixPath(host_keys[reference])
    if relative.is_absolute() or not relative.parts or any(part in ("", ".", "..") for part in relative.parts):
        raise EnrollmentError("host-key path must be a private relative path")
    target = root
    for component in relative.parts[:-1]:
        target = target / component
        info = target.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise EnrollmentError("host-key path must not traverse a symlink")
        _private_mode(info, "host-key directory")
    target = target / relative.parts[-1]
    try:
        info = target.lstat()
    except FileNotFoundError:
        return target
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise EnrollmentError("host-key destination must be a regular file")
    _private_mode(info, "host-key file")
    return target


def enroll(serial_log: Path, root: Path, index_path: Path, reference: str) -> tuple[str, str, str]:
    public_key, fingerprint = _read_serial_key(serial_log)
    target = _resolve_host_key_path(root, index_path, reference)
    alias = "macemu-hk-" + hashlib.sha256(reference.encode("utf-8")).hexdigest()
    entry = alias.encode("ascii") + b" " + public_key + b"\n"
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except FileExistsError:
        try:
            info = target.lstat()
            if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise EnrollmentError("host-key destination must be a regular file")
            _private_mode(info, "host-key file")
            content = target.read_bytes()
        except OSError as exc:
            raise EnrollmentError(f"cannot inspect existing host-key pin: {exc}") from exc
        if content != entry:
            raise EnrollmentError("host-key destination already contains a different pin")
        return alias, fingerprint, "already_enrolled"
    except OSError as exc:
        raise EnrollmentError(f"cannot create private host-key pin: {exc}") from exc
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(entry)
            stream.flush()
            os.fsync(stream.fileno())
        directory_fd = os.open(target.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except OSError as exc:
        try:
            target.unlink()
        except OSError:
            pass
        raise EnrollmentError(f"cannot persist private host-key pin: {exc}") from exc
    return alias, fingerprint, "enrolled"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial-log", type=Path, required=True)
    parser.add_argument("--secret-root", type=Path, required=True)
    parser.add_argument("--secret-index", type=Path, required=True)
    parser.add_argument("--host-key-reference", required=True)
    args = parser.parse_args(argv)
    try:
        alias, fingerprint, status = enroll(
            args.serial_log, args.secret_root, args.secret_index, args.host_key_reference
        )
    except EnrollmentError as exc:
        print(f"host-key enrollment failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"status": status, "host_key_alias": alias, "fingerprint": fingerprint}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
