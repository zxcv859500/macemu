#!/usr/bin/env python3
"""Replace zero-heavy QEMU firmware files with content-identical sparse files."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path

BLOCK_BYTES = 4096
COPY_BUFFER_BYTES = 1 << 20
MIN_SAVINGS_BYTES = 1 << 20


def digest_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(COPY_BUFFER_BYTES):
            hasher.update(chunk)
    return hasher.hexdigest()


def allocated_bytes(info: os.stat_result) -> int:
    blocks = getattr(info, "st_blocks", None)
    return int(blocks) * 512 if blocks is not None else int(info.st_size)


def same_source(info: os.stat_result, path: Path) -> bool:
    current = path.lstat()
    return (
        stat.S_ISREG(current.st_mode)
        and current.st_dev == info.st_dev
        and current.st_ino == info.st_ino
        and current.st_size == info.st_size
        and current.st_mtime_ns == info.st_mtime_ns
        and current.st_ctime_ns == info.st_ctime_ns
    )


def sparsify_file(path: Path, minimum_savings: int = MIN_SAVINGS_BYTES) -> dict[str, object]:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode):
        raise ValueError(f"firmware entry is not a regular file: {path}")
    if before.st_nlink != 1:
        raise ValueError(f"refusing to replace a hard-linked firmware file: {path}")

    source_digest = digest_file(path)
    temp_fd, temp_name = tempfile.mkstemp(prefix=".macemu-sparse-", dir=path.parent)
    temporary = Path(temp_name)
    try:
        copy_digest = hashlib.sha256()
        with path.open("rb") as source, os.fdopen(temp_fd, "wb") as destination:
            opened = os.fstat(source.fileno())
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise RuntimeError(f"firmware changed while opening: {path}")

            offset = 0
            while data := source.read(BLOCK_BYTES):
                copy_digest.update(data)
                if any(data):
                    destination.seek(offset)
                    destination.write(data)
                offset += len(data)

            if offset != before.st_size or copy_digest.hexdigest() != source_digest:
                raise RuntimeError(f"firmware changed while sparsifying: {path}")
            destination.truncate(before.st_size)
            os.fchmod(destination.fileno(), stat.S_IMODE(before.st_mode))
            destination.flush()
            os.fsync(destination.fileno())

        os.utime(temporary, ns=(before.st_atime_ns, before.st_mtime_ns), follow_symlinks=False)
        after_temp = temporary.stat()
        output_digest = digest_file(temporary)
        if after_temp.st_size != before.st_size or output_digest != source_digest:
            raise RuntimeError(f"sparse firmware verification failed: {path}")
        if not same_source(before, path):
            raise RuntimeError(f"firmware changed before sparse replacement: {path}")

        before_allocated = allocated_bytes(before)
        after_allocated = allocated_bytes(after_temp)
        saved = max(0, before_allocated - after_allocated)
        if saved < minimum_savings:
            return {
                "path": str(path), "status": "unchanged", "size_bytes": before.st_size,
                "allocated_before_bytes": before_allocated,
                "allocated_after_bytes": before_allocated,
                "saved_bytes": 0, "sha256": source_digest,
            }

        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        final = path.stat()
        final_digest = digest_file(path)
        if final.st_size != before.st_size or final_digest != source_digest:
            raise RuntimeError(f"replaced firmware failed final verification: {path}")
        return {
            "path": str(path), "status": "sparsified", "size_bytes": final.st_size,
            "allocated_before_bytes": before_allocated,
            "allocated_after_bytes": allocated_bytes(final),
            "saved_bytes": max(0, before_allocated - allocated_bytes(final)),
            "sha256": final_digest,
        }
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def sparsify_tree(root: Path, minimum_savings: int = MIN_SAVINGS_BYTES) -> list[dict[str, object]]:
    root_info = root.lstat()
    if not stat.S_ISDIR(root_info.st_mode) or stat.S_ISLNK(root_info.st_mode):
        raise ValueError("QEMU data root must be a real directory")
    if root_info.st_mode & 0o077:
        raise ValueError("QEMU data root must be private (mode 0700)")

    results: list[dict[str, object]] = []
    for parent, directories, filenames in os.walk(root, followlinks=False):
        parent_path = Path(parent)
        for name in directories:
            entry = parent_path / name
            if stat.S_ISLNK(entry.lstat().st_mode):
                raise ValueError(f"QEMU data tree contains a symlink: {entry}")
        for name in filenames:
            entry = parent_path / name
            info = entry.lstat()
            if not name.endswith(".fd"):
                continue
            if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise ValueError(f"firmware entry is not a regular file: {entry}")
            results.append(sparsify_file(entry, minimum_savings))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qemu_data_dir", type=Path)
    parser.add_argument("--min-savings-bytes", type=int, default=MIN_SAVINGS_BYTES)
    args = parser.parse_args()
    if args.min_savings_bytes < 0:
        parser.error("--min-savings-bytes cannot be negative")
    results = sparsify_tree(args.qemu_data_dir, args.min_savings_bytes)
    print(json.dumps({
        "schema_version": 1,
        "files": results,
        "saved_bytes": sum(int(item["saved_bytes"]) for item in results),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
