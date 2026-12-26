#!/usr/bin/env python3
"""Create a private image-tuple variant for macOS single-user or normal boot."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath


RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
CPIO_HEADER_BYTES = 110
MAX_CPIO_BYTES = 4 << 20
MAX_CPIO_MEMBER_BYTES = 2 << 20
MAX_RANGE_MAP_BYTES = 64 << 20
MAX_DEFLATE_INDEX_BYTES = 256 << 20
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


def strict_json_loads(data: bytes) -> object:
    def reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
        values: dict[str, object] = {}
        for key, value in pairs:
            if key in values:
                raise ValueError("JSON object contains a duplicate key")
            values[key] = value
        return values

    return json.loads(data, object_pairs_hook=reject_duplicate_keys)


def verified_private_file(source: Path, relative: str, expected_sha256: str, *, max_bytes: int | None = None) -> tuple[bytes | None, os.stat_result]:
    if not SHA256_RE.fullmatch(expected_sha256):
        raise ValueError("immutable image artifact has an invalid SHA-256 digest")
    path = safe_manifest_path(source, relative)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode) or before.st_mode & 0o077:
        raise ValueError(f"immutable image artifact is not a private regular file: {relative}")
    if max_bytes is not None and before.st_size > max_bytes:
        raise ValueError(f"immutable image artifact exceeds its size limit: {relative}")

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    digest = hashlib.sha256()
    content: bytes | None = None
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise ValueError(f"immutable image artifact changed while opening: {relative}")
        chunks: list[bytes] | None = [] if max_bytes is not None else None
        total = 0
        while chunk := stream.read(1 << 20):
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise ValueError(f"immutable image artifact exceeds its size limit: {relative}")
            digest.update(chunk)
            if chunks is not None:
                chunks.append(chunk)
    after = path.lstat()
    if (after.st_dev, after.st_ino, after.st_size) != (before.st_dev, before.st_ino, before.st_size):
        raise ValueError(f"immutable image artifact changed while reading: {relative}")
    if digest.hexdigest() != expected_sha256:
        raise ValueError(f"immutable image artifact failed SHA-256 verification: {relative}")
    if chunks is not None:
        content = b"".join(chunks)
    return content, before


def verified_private_index(source: Path, relative: str, expected_sha256: str) -> os.stat_result:
    """Verify the decoded binary digest for raw or Zstandard Deflate indexes."""
    if not SHA256_RE.fullmatch(expected_sha256):
        raise ValueError("immutable Deflate index has an invalid SHA-256 digest")
    path = safe_manifest_path(source, relative)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode) or before.st_mode & 0o077:
        raise ValueError(f"immutable Deflate index is not a private regular file: {relative}")
    if before.st_size > MAX_DEFLATE_INDEX_BYTES:
        raise ValueError(f"immutable Deflate index exceeds its size limit: {relative}")

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    digest = hashlib.sha256()
    total = 0
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise ValueError(f"immutable Deflate index changed while opening: {relative}")
        if relative.endswith(".zst"):
            zstd = shutil.which("zstd")
            if zstd is None:
                raise ValueError("the zstd executable is required to verify compressed Deflate indexes")
            process = subprocess.Popen(
                [zstd, "--quiet", "--decompress", "--stdout"],
                stdin=stream,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            try:
                if process.stdout is None:
                    raise ValueError("could not read decompressed Deflate index")
                while chunk := process.stdout.read(1 << 20):
                    total += len(chunk)
                    if total > MAX_DEFLATE_INDEX_BYTES:
                        process.kill()
                        process.wait()
                        raise ValueError(f"decompressed Deflate index exceeds its size limit: {relative}")
                    digest.update(chunk)
                if process.wait() != 0:
                    raise ValueError(f"compressed Deflate index could not be decoded: {relative}")
            except BaseException:
                if process.poll() is None:
                    process.kill()
                process.wait()
                raise
            finally:
                process.stdout.close()
        else:
            while chunk := stream.read(1 << 20):
                total += len(chunk)
                if total > MAX_DEFLATE_INDEX_BYTES:
                    raise ValueError(f"Deflate index exceeds its size limit: {relative}")
                digest.update(chunk)
    after = path.lstat()
    if (after.st_dev, after.st_ino, after.st_size) != (before.st_dev, before.st_ino, before.st_size):
        raise ValueError(f"immutable Deflate index changed while reading: {relative}")
    if digest.hexdigest() != expected_sha256:
        raise ValueError(f"immutable Deflate index failed SHA-256 verification: {relative}")
    return before


def verified_hashed_metadata(source: Path, manifest: dict[str, object]) -> dict[str, tuple[str, os.stat_result, Path]]:
    """Find manifest-pinned source maps and their digest-pinned Deflate indexes."""
    root = manifest.get("root")
    if root is None:
        return {}
    if not isinstance(root, dict):
        raise ValueError("image manifest root metadata is invalid")
    map_path = root.get("range_backed_manifest_path")
    map_digest = root.get("range_backed_manifest_sha256")
    if map_path is None and map_digest is None:
        return {}
    if not isinstance(map_path, str) or not isinstance(map_digest, str):
        raise ValueError("image manifest has incomplete range-backed source map metadata")

    encoded_map, map_info = verified_private_file(source, map_path, map_digest, max_bytes=MAX_RANGE_MAP_BYTES)
    if encoded_map is None:
        raise ValueError("verified source map contents were not retained")
    range_map = strict_json_loads(encoded_map)
    if not isinstance(range_map, dict):
        raise ValueError("range-backed source map is not a JSON object")
    local_roots = range_map.get("local_roots", [])
    sources = range_map.get("sources", [])
    if not isinstance(local_roots, list) or not isinstance(sources, list):
        raise ValueError("range-backed source map metadata is invalid")

    root_paths: dict[str, Path] = {}
    image_store = source.parent.resolve(strict=True)
    for local_root in local_roots:
        if not isinstance(local_root, dict):
            raise ValueError("range-backed source map contains an invalid local root")
        root_id, root_path = local_root.get("id"), local_root.get("path")
        if not isinstance(root_id, str) or not root_id or not isinstance(root_path, str) or root_id in root_paths:
            raise ValueError("range-backed source map contains a duplicate or invalid local root")
        if root_path in ("", "."):
            local_path = source
        else:
            path = PurePosixPath(root_path)
            if "\\" in root_path or (not path.is_absolute() and any(part in ("", ".", "..") for part in path.parts)):
                raise ValueError("range-backed source map local root path is unsafe")
            local_path = Path(root_path) if path.is_absolute() else source / path.as_posix()
        local_info = local_path.lstat()
        if not stat.S_ISDIR(local_info.st_mode) or stat.S_ISLNK(local_info.st_mode) or local_info.st_mode & 0o077:
            raise ValueError("range-backed source map local root is not a private directory")
        canonical_local = local_path.resolve(strict=True)
        if not canonical_local.is_relative_to(image_store):
            raise ValueError("range-backed source map local root is outside the private image store")
        root_paths[root_id] = canonical_local

    map_link_source = safe_manifest_path(source, map_path)
    for local_root in root_paths.values():
        candidate = safe_manifest_path(local_root, map_path)
        if candidate == map_link_source:
            continue
        try:
            _, candidate_info = verified_private_file(local_root, map_path, map_digest, max_bytes=MAX_RANGE_MAP_BYTES)
        except (FileNotFoundError, OSError, ValueError):
            continue
        map_link_source = candidate
        map_info = candidate_info
        break

    artifacts: dict[str, tuple[str, os.stat_result, Path]] = {map_path: (map_digest, map_info, map_link_source)}
    for item in sources:
        if not isinstance(item, dict):
            raise ValueError("range-backed source map contains an invalid source")
        deflate = item.get("deflate")
        if deflate is None:
            continue
        if not isinstance(deflate, dict):
            raise ValueError("range-backed source map contains invalid Deflate metadata")
        index_path = deflate.get("index_path")
        index_digest = deflate.get("index_sha256")
        root_id = deflate.get("index_root_id", "")
        if not isinstance(index_path, str) or not isinstance(index_digest, str) or not isinstance(root_id, str):
            raise ValueError("range-backed source map contains incomplete Deflate index metadata")
        if root_id and root_id not in root_paths:
            raise ValueError("Deflate index refers to an unknown local root")
        index_name = PurePosixPath(index_path)
        if index_name.is_absolute() or any(part in ("", ".", "..") for part in index_name.parts) or "\\" in index_path:
            raise ValueError("Deflate index path is unsafe")
        index_relative = index_name.as_posix()
        index_root = root_paths.get(root_id, source)
        index_file = safe_manifest_path(index_root, index_relative)
        index_info = verified_private_index(index_root, index_relative, index_digest)
        previous = artifacts.get(index_relative)
        if previous is not None and previous[0] != index_digest:
            raise ValueError("range-backed source map assigns conflicting digests to one index")
        artifacts[index_relative] = (index_digest, index_info, index_file)
    return artifacts


def require_private_parent_directories(root: Path, relative: str) -> Path:
    path = PurePosixPath(relative)
    current = root
    for part in path.parts[:-1]:
        current = current / part
        info = current.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o077:
            raise ValueError(f"immutable image artifact has an unsafe parent directory: {relative}")
    return safe_manifest_path(root, relative)


def deduplicate_tuple_metadata(image_dir: Path, image_id: str) -> tuple[int, int]:
    manifest_path = image_dir / "manifest.json"
    manifest_info = manifest_path.lstat()
    if not stat.S_ISREG(manifest_info.st_mode) or stat.S_ISLNK(manifest_info.st_mode) or manifest_info.st_mode & 0o077:
        raise ValueError("image manifest must be a private regular file")
    manifest = strict_json_loads(manifest_path.read_bytes())
    if not isinstance(manifest, dict) or manifest.get("image_id") != image_id:
        raise ValueError("image manifest identity is invalid")
    artifacts = verified_hashed_metadata(image_dir, manifest)
    manifest_root = manifest.get("root")
    required_map_path = manifest_root.get("range_backed_manifest_path") if isinstance(manifest_root, dict) else None
    hardlinked = 0
    reclaimed = 0
    for relative, (expected_digest, verified_info, link_source) in artifacts.items():
        destination = require_private_parent_directories(image_dir, relative)
        try:
            destination_info = destination.lstat()
        except FileNotFoundError:
            if relative == required_map_path:
                raise ValueError("manifest-pinned range map is missing from the image tuple")
            continue
        if not stat.S_ISREG(destination_info.st_mode) or stat.S_ISLNK(destination_info.st_mode) or destination_info.st_mode & 0o077:
            raise ValueError(f"immutable image metadata is not a private regular file: {relative}")
        _, destination_info = verified_private_file(image_dir, relative, expected_digest)
        if (destination_info.st_dev, destination_info.st_ino) == (verified_info.st_dev, verified_info.st_ino):
            if destination_info.st_mode & 0o222:
                os.chmod(destination, stat.S_IMODE(destination_info.st_mode) & ~0o222)
            continue

        link_info = link_source.lstat()
        if not stat.S_ISREG(link_info.st_mode) or stat.S_ISLNK(link_info.st_mode) or link_info.st_mode & 0o077:
            raise ValueError(f"canonical immutable metadata source is unsafe: {relative}")
        if link_info.st_mode & 0o222:
            os.chmod(link_source, stat.S_IMODE(link_info.st_mode) & ~0o222)
        _, immutable_info = verified_private_file(link_source.parent, link_source.name, expected_digest, max_bytes=verified_info.st_size)
        if (immutable_info.st_dev, immutable_info.st_ino) != (verified_info.st_dev, verified_info.st_ino) or immutable_info.st_mode & 0o222:
            raise ValueError(f"canonical immutable metadata changed during deduplication: {relative}")

        temporary_fd, temporary_name = tempfile.mkstemp(prefix=f".{destination.name}.dedup-", dir=destination.parent)
        os.close(temporary_fd)
        temporary = Path(temporary_name)
        try:
            temporary.unlink()
            os.link(link_source, temporary, follow_symlinks=False)
            os.replace(temporary, destination)
        finally:
            if temporary.exists() or temporary.is_symlink():
                temporary.unlink()
        linked_info = destination.lstat()
        if (linked_info.st_dev, linked_info.st_ino) != (immutable_info.st_dev, immutable_info.st_ino) or linked_info.st_mode & 0o222:
            raise OSError(f"immutable metadata hardlink did not preserve identity: {relative}")
        if destination_info.st_nlink == 1:
            reclaimed += destination_info.st_blocks * 512
        directory_fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        hardlinked += 1
    return hardlinked, reclaimed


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


def single_user_config(config_cpio: bytes, *, single_user: bool = True) -> tuple[bytes, str]:
    entries = parse_newc(config_cpio)
    for entry in entries:
        if entry["name"] != "config.plist":
            continue
        original = bytes(entry["payload"])
        config = plistlib.loads(original)
        if not isinstance(config, dict):
            raise ValueError("restore configuration plist is not a dictionary")
        if "BootArgs" in config and not isinstance(config["BootArgs"], str):
            raise ValueError("restore configuration plist BootArgs is not a string")
        boot_args = config.get("BootArgs", "serial=3 -v").split()
        if single_user and "-s" not in boot_args:
            boot_args.append("-s")
        elif not single_user:
            boot_args = [arg for arg in boot_args if arg != "-s"]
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


def copy_tuple(
    source: Path, temporary: Path, source_id: str, destination_id: str, *, single_user: bool = True
) -> tuple[str, int, int]:
    source_manifest = source / "manifest.json"
    source_info = source_manifest.lstat()
    if not stat.S_ISREG(source_info.st_mode) or stat.S_ISLNK(source_info.st_mode) or source_info.st_mode & 0o077:
        raise ValueError("source manifest must be a private regular file")
    manifest = strict_json_loads(source_manifest.read_bytes())
    if not isinstance(manifest, dict):
        raise ValueError("source image manifest is not a JSON object")
    if manifest.get("image_id") != source_id or not isinstance(manifest.get("restore_config"), dict):
        raise ValueError("source manifest identity or restore configuration is invalid")
    immutable_metadata = verified_hashed_metadata(source, manifest)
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
    updated_config, boot_args = single_user_config(source_config_bytes, single_user=single_user)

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
            artifact = immutable_metadata.get(relative_file.as_posix())
            if artifact is not None:
                expected_digest, verified_info, link_source = artifact
                if link_source.exists() and not link_source.is_symlink():
                    link_info = link_source.lstat()
                    if link_info.st_mode & 0o222:
                        os.chmod(link_source, stat.S_IMODE(link_info.st_mode) & ~0o222)
                    if link_source.name.endswith(".zst"):
                        immutable_info = verified_private_index(link_source.parent, link_source.name, expected_digest)
                    else:
                        _, immutable_info = verified_private_file(
                            link_source.parent, link_source.name, expected_digest, max_bytes=verified_info.st_size
                        )
                else:
                    raise ValueError(f"verified immutable metadata source is unavailable: {relative_file.as_posix()}")
                if (immutable_info.st_dev, immutable_info.st_ino, immutable_info.st_size) != (verified_info.st_dev, verified_info.st_ino, verified_info.st_size) or immutable_info.st_mode & 0o222:
                    raise ValueError(f"verified immutable metadata changed before linking: {relative_file.as_posix()}")
                os.link(link_source, target_file, follow_symlinks=False)
                linked_info = target_file.lstat()
                if (linked_info.st_dev, linked_info.st_ino) != (immutable_info.st_dev, immutable_info.st_ino):
                    raise OSError(f"immutable image metadata hardlink did not preserve identity: {relative_file.as_posix()}")
                hardlinked += 1
                continue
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
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--source-image-id")
    operation.add_argument("--deduplicate-image-id")
    parser.add_argument("--destination-image-id")
    parser.add_argument(
        "--normal-boot",
        action="store_true",
        help="create a normal multi-user boot variant instead of entering single-user mode",
    )
    args = parser.parse_args()
    if args.source_image_id and not args.destination_image_id:
        parser.error("--destination-image-id is required when preparing a single-user image")
    if args.deduplicate_image_id and args.destination_image_id:
        parser.error("--destination-image-id cannot be combined with --deduplicate-image-id")
    if args.deduplicate_image_id and args.normal_boot:
        parser.error("--normal-boot requires --source-image-id")
    image_ids = [("source", args.source_image_id), ("destination", args.destination_image_id), ("image", args.deduplicate_image_id)]
    for label, image_id in image_ids:
        if image_id is None:
            continue
        if not RUN_ID_RE.fullmatch(image_id):
            parser.error(f"{label} image ID is not path-safe")
    image_store = args.image_store
    if not image_store.is_absolute() or image_store != image_store.resolve(strict=True):
        parser.error("image store must be an absolute, canonical existing path")
    try:
        require_private_directory(image_store, "image store")
        if args.deduplicate_image_id:
            image_dir = image_store / args.deduplicate_image_id
            require_private_directory(image_dir, "image tuple")
            hardlinked, reclaimed = deduplicate_tuple_metadata(image_dir, args.deduplicate_image_id)
            print(json.dumps({"image_id": args.deduplicate_image_id, "hardlinked_files": hardlinked, "reclaimed_allocated_bytes": reclaimed}, separators=(",", ":")))
            return 0

        source = image_store / args.source_image_id
        require_private_directory(source, "source image tuple")
        destination = image_store / args.destination_image_id
        if destination.exists() or destination.is_symlink():
            raise FileExistsError("destination image tuple already exists")
        temporary = Path(tempfile.mkdtemp(prefix=f".{args.destination_image_id}.building-", dir=image_store))
        os.chmod(temporary, 0o700)
        try:
            boot_args, hardlinked, copied_readonly = copy_tuple(
                source,
                temporary,
                args.source_image_id,
                args.destination_image_id,
                single_user=not args.normal_boot,
            )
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
