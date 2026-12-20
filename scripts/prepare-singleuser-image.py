#!/usr/bin/env python3
"""Create a private image-tuple variant that enters macOS single-user mode."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import re
import shutil
import stat
import sys
import tempfile
from pathlib import Path, PurePosixPath


RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
CPIO_HEADER_BYTES = 110
MAX_CPIO_BYTES = 4 << 20
MAX_CPIO_MEMBER_BYTES = 2 << 20


def require_private_directory(path: Path, label: str) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o077:
        raise ValueError(f"{label} must be a private real directory")


def safe_manifest_path(root: Path, relative: str) -> Path:
    path = PurePosixPath(relative)
    if path.is_absolute() or not path.parts or any(part in ("", ".", "..") for part in path.parts):
        raise ValueError("manifest artifact path is not a safe relative path")
    result = root.joinpath(*path.parts)
    if not result.is_relative_to(root):
        raise ValueError("manifest artifact path escapes the image tuple")
    return result


def parse_newc(data: bytes) -> list[dict[str, object]]:
    if len(data) > MAX_CPIO_BYTES:
        raise ValueError("restore configuration archive exceeds the size limit")
    entries: list[dict[str, object]] = []
    offset = 0
    trailer_end = 0
    seen: set[str] = set()
    trailer_found = False
    while offset + CPIO_HEADER_BYTES <= len(data):
        header = data[offset : offset + CPIO_HEADER_BYTES]
        if header[:6] != b"070701":
            raise ValueError("restore configuration is not a valid newc CPIO archive")
        fields = [int(header[6 + index * 8 : 14 + index * 8], 16) for index in range(13)]
        file_size, name_size = fields[6], fields[11]
        if name_size < 1 or name_size > 4096 or file_size > MAX_CPIO_MEMBER_BYTES:
            raise ValueError("restore configuration contains an oversized CPIO member")
        name_start = offset + CPIO_HEADER_BYTES
        name_end = name_start + name_size
        if name_end > len(data):
            raise ValueError("restore configuration contains a truncated CPIO name")
        name_bytes = data[name_start:name_end]
        if name_bytes[-1:] != b"\0":
            raise ValueError("restore configuration contains an unterminated CPIO name")
        name = name_bytes[:-1].decode("utf-8", "strict")
        payload_start = (name_end + 3) & ~3
        payload_end = payload_start + file_size
        if payload_end > len(data):
            raise ValueError("restore configuration contains a truncated CPIO payload")
        payload = data[payload_start:payload_end]
        if name == "TRAILER!!!":
            trailer_found = True
            if file_size != 0:
                raise ValueError("restore configuration has a nonempty CPIO trailer")
            trailer_end = (payload_end + 3) & ~3
            break
        if name in seen or name.startswith("/") or any(part in ("", ".", "..") for part in name.split("/")):
            raise ValueError("restore configuration contains a duplicate or unsafe CPIO path")
        seen.add(name)
        entries.append({"fields": fields, "name": name, "payload": payload})
        offset = (payload_end + 3) & ~3
    if not trailer_found or "config.plist" not in seen:
        raise ValueError("restore configuration must contain config.plist and a CPIO trailer")
    if any(data[trailer_end:]):
        raise ValueError("restore configuration has unexpected data after the CPIO trailer")
    return entries


def pack_newc(entries: list[dict[str, object]]) -> bytes:
    output = bytearray()
    for entry in [*entries, {"fields": [0] * 13, "name": "TRAILER!!!", "payload": b""}]:
        fields = list(entry["fields"])
        name = str(entry["name"]).encode("utf-8") + b"\0"
        payload = bytes(entry["payload"])
        fields[6] = len(payload)
        fields[11] = len(name)
        if any(value < 0 or value > 0xFFFFFFFF for value in fields):
            raise ValueError("restore configuration metadata exceeds the newc field limits")
        output.extend(b"070701")
        output.extend("".join(f"{value:08x}" for value in fields).encode("ascii"))
        output.extend(name)
        output.extend(b"\0" * ((-len(output)) & 3))
        output.extend(payload)
        output.extend(b"\0" * ((-len(output)) & 3))
    return bytes(output)


def single_user_config(config_cpio: bytes) -> tuple[bytes, str]:
    entries = parse_newc(config_cpio)
    for entry in entries:
        if entry["name"] != "config.plist":
            continue
        original = bytes(entry["payload"])
        config = plistlib.loads(original)
        if not isinstance(config, dict) or not isinstance(config.get("BootArgs"), str):
            raise ValueError("restore configuration plist is missing string BootArgs")
        boot_args = config["BootArgs"].split()
        if "-s" not in boot_args:
            boot_args.append("-s")
        config["BootArgs"] = " ".join(boot_args)
        fmt = plistlib.FMT_BINARY if original.startswith(b"bplist00") else plistlib.FMT_XML
        entry["payload"] = plistlib.dumps(config, fmt=fmt, sort_keys=False)
        return pack_newc(entries), config["BootArgs"]
    raise ValueError("restore configuration has no config.plist")


def copy_private_readonly(source: Path, destination: Path) -> None:
    """Copy to an immutable file, verifying both streams with bounded memory."""
    source_digest = hashlib.sha256()
    with source.open("rb") as input_stream, destination.open("xb") as output_stream:
        while chunk := input_stream.read(1 << 20):
            source_digest.update(chunk)
            output_stream.write(chunk)
        output_stream.flush()
        os.fsync(output_stream.fileno())
    destination_digest = hashlib.sha256()
    with destination.open("rb") as input_stream:
        while chunk := input_stream.read(1 << 20):
            destination_digest.update(chunk)
    if destination_digest.digest() != source_digest.digest():
        raise OSError(f"copied image artifact failed SHA-256 verification: {source.name}")
    os.chmod(destination, 0o400)


def copy_tuple(source: Path, temporary: Path, source_id: str, destination_id: str) -> tuple[str, int, int]:
    source_manifest = source / "manifest.json"
    source_info = source_manifest.lstat()
    if not stat.S_ISREG(source_info.st_mode) or stat.S_ISLNK(source_info.st_mode) or source_info.st_mode & 0o077:
        raise ValueError("source manifest must be a private regular file")
    manifest = json.loads(source_manifest.read_text(encoding="utf-8"))
    if manifest.get("image_id") != source_id or not isinstance(manifest.get("restore_config"), dict):
        raise ValueError("source manifest identity or restore configuration is invalid")
    config_relative = manifest["restore_config"].get("path")
    if not isinstance(config_relative, str):
        raise ValueError("source manifest has no restore configuration path")
    source_config = safe_manifest_path(source, config_relative)
    config_info = source_config.lstat()
    if not stat.S_ISREG(config_info.st_mode) or stat.S_ISLNK(config_info.st_mode) or config_info.st_mode & 0o077:
        raise ValueError("source restore configuration must be a private regular file")
    source_config_bytes = source_config.read_bytes()
    if hashlib.sha256(source_config_bytes).hexdigest() != manifest["restore_config"].get("sha256"):
        raise ValueError("source restore configuration digest does not match its manifest")
    updated_config, boot_args = single_user_config(source_config_bytes)

    hardlinked = 0
    copied_readonly = 0
    for base, directories, files in os.walk(source, followlinks=False):
        relative_dir = Path(base).relative_to(source)
        target_dir = temporary / relative_dir
        target_dir.mkdir(mode=0o700, exist_ok=True)
        for name in directories:
            source_dir = Path(base) / name
            info = source_dir.lstat()
            if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise ValueError("source image tuple contains a symlink or non-directory entry")
            (target_dir / name).mkdir(mode=0o700, exist_ok=True)
        for name in files:
            source_file = Path(base) / name
            relative_file = source_file.relative_to(source)
            if relative_file.as_posix() in ("manifest.json", config_relative):
                continue
            info = source_file.lstat()
            if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o077:
                raise ValueError("source image tuple contains a non-private regular file")
            target_file = temporary / relative_file
            target_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if info.st_mode & 0o222:
                copy_private_readonly(source_file, target_file)
                copied_readonly += 1
            else:
                os.link(source_file, target_file, follow_symlinks=False)
                hardlinked += 1

    target_config = safe_manifest_path(temporary, config_relative)
    target_config.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with target_config.open("xb") as output:
        output.write(updated_config)
        output.flush()
        os.fsync(output.fileno())
    os.chmod(target_config, 0o400)
    manifest["image_id"] = destination_id
    manifest["restore_config"]["sha256"] = hashlib.sha256(updated_config).hexdigest()
    encoded_manifest = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    manifest_path = temporary / "manifest.json"
    with manifest_path.open("xb") as output:
        output.write(encoded_manifest)
        output.flush()
        os.fsync(output.fileno())
    os.chmod(manifest_path, 0o600)
    return boot_args, hardlinked, copied_readonly


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-store", type=Path, required=True)
    parser.add_argument("--source-image-id", required=True)
    parser.add_argument("--destination-image-id", required=True)
    args = parser.parse_args()
    for label, image_id in (("source", args.source_image_id), ("destination", args.destination_image_id)):
        if not RUN_ID_RE.fullmatch(image_id):
            parser.error(f"{label} image ID is not path-safe")
    image_store = args.image_store
    if not image_store.is_absolute() or image_store != image_store.resolve(strict=True):
        parser.error("image store must be an absolute, canonical existing path")
    try:
        require_private_directory(image_store, "image store")
        source = image_store / args.source_image_id
        require_private_directory(source, "source image tuple")
        destination = image_store / args.destination_image_id
        if destination.exists() or destination.is_symlink():
            raise FileExistsError("destination image tuple already exists")
        temporary = Path(tempfile.mkdtemp(prefix=f".{args.destination_image_id}.building-", dir=image_store))
        os.chmod(temporary, 0o700)
        try:
            boot_args, hardlinked, copied_readonly = copy_tuple(source, temporary, args.source_image_id, args.destination_image_id)
            os.rename(temporary, destination)
            directory_fd = os.open(image_store, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except BaseException:
            shutil.rmtree(temporary, ignore_errors=True)
            raise
        print(json.dumps({"image_id": args.destination_image_id, "boot_args": boot_args, "hardlinked_files": hardlinked, "copied_readonly_files": copied_readonly}, separators=(",", ":")))
        return 0
    except (OSError, ValueError, plistlib.InvalidFileException, json.JSONDecodeError) as exc:
        print(f"prepare single-user image: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
