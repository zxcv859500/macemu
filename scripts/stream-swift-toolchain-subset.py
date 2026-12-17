#!/usr/bin/env python3
"""Stream a pinned Swift macOS toolchain subset as an arm64-only tar stream.

The installer package is never written to disk. The whole pinned XAR is read
through an HTTP range request and hashed while its gzip/ODC CPIO payload is
inspected. Only the Swift compiler runtime, macOS target modules, and toolchain
identity plist are emitted. Universal Mach-O files are reduced to their arm64
slice; embedded per-architecture code signatures are retained and can be
verified by codesign in the guest.

Output is a gzip-compressed tar stream on stdout. A final validation marker is
included only after the package digest, CPIO trailer, gzip checksum, and bundle
identity all match their pins. The receiving side should require that marker
before accepting the extracted directory.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import plistlib
import re
import struct
import sys
import tarfile
import time
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


URL = "https://download.swift.org/swift-6.2.4-release/xcode/swift-6.2.4-RELEASE/swift-6.2.4-RELEASE-osx.pkg"
HOST = "download.swift.org"
ETAG = '"762BFDD2230F6A9376DB8641CC7C84FE"'
OBJECT_SIZE = 1_727_023_063
OBJECT_SHA256 = "9c94637fda8312901a08e572a651c3a18a672689ad867f96c9257b43775159e9"
PAYLOAD_START = 337_946
PAYLOAD_SIZE = 1_726_683_218
BUNDLE_ID = "org.swift.624202602241a"
BUNDLE_VERSION = "6.2.4.20260224101"
TARGET_CPU_ARM64 = 0x0100000C
CHUNK_BYTES = 1 << 20
MAX_FAT_ARCHES = 16
MARKER_NAME = ".macemu-swift-package-validated.json"
CLANG_MARKER_NAME = ".macemu-swift-clang-validated.json"

EXACT_PATHS = {
    "./Info.plist",
    "./usr/bin/swift",
    "./usr/bin/swiftc",
    "./usr/bin/swift-driver",
    "./usr/bin/swift-frontend",
}
TARGET_ROOTS = ("./usr/lib/swift/host/", "./usr/lib/swift/macosx/")
TARGET_ARCH_RE = re.compile(r"(^|/)(arm64-apple-macos[^/]*|[^/]*arm64-apple-macos[^/]*)$")


class SameHostHTTPSRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlsplit(newurl)
        if parsed.scheme != "https" or parsed.hostname != HOST or parsed.username or parsed.password:
            raise URLError("toolchain redirect left the pinned HTTPS host")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class HashingReader:
    def __init__(self, reader):
        self.reader = reader
        self.digest = hashlib.sha256()
        self.bytes_read = 0

    def read(self, size=-1):
        if size < 0:
            size = CHUNK_BYTES
        data = self.reader.read(size)
        self.digest.update(data)
        self.bytes_read += len(data)
        return data


class LimitedReader:
    def __init__(self, reader, limit):
        self.reader = reader
        self.remaining = limit

    def read(self, size=-1):
        if self.remaining == 0:
            return b""
        if size < 0:
            size = min(CHUNK_BYTES, self.remaining)
        size = min(size, self.remaining)
        data = self.reader.read(size)
        self.remaining -= len(data)
        return data


class EntryReader:
    def __init__(self, reader, size):
        self.reader = reader
        self.remaining = size

    def read(self, size=-1):
        if self.remaining == 0:
            return b""
        if size < 0:
            size = min(CHUNK_BYTES, self.remaining)
        size = min(size, self.remaining)
        data = self.reader.read(size)
        self.remaining -= len(data)
        if not data:
            raise ValueError("truncated CPIO entry")
        return data

    def skip(self, size):
        if size < 0 or size > self.remaining:
            raise ValueError("invalid CPIO skip length")
        while size:
            data = self.read(min(size, CHUNK_BYTES))
            size -= len(data)


class PrefixReader:
    def __init__(self, prefix, reader):
        self.prefix = memoryview(prefix)
        self.offset = 0
        self.reader = reader

    def read(self, size=-1):
        if size < 0:
            size = len(self.prefix) - self.offset
            if size == 0:
                return self.reader.read(-1)
        available = len(self.prefix) - self.offset
        if available:
            take = min(size, available)
            data = bytes(self.prefix[self.offset : self.offset + take])
            self.offset += take
            if take == size:
                return data
            return data + self.reader.read(size - take)
        return self.reader.read(size)

    def skip(self, size):
        available = len(self.prefix) - self.offset
        take = min(size, available)
        self.offset += take
        remaining = size - take
        if remaining:
            self.reader.skip(remaining)


def read_exact(stream, size, *, allow_eof=False):
    chunks = bytearray()
    while len(chunks) < size:
        chunk = stream.read(size - len(chunks))
        if not chunk:
            if allow_eof and not chunks:
                return b""
            raise ValueError("truncated CPIO record")
        chunks.extend(chunk)
    return bytes(chunks)


def skip_exact(stream, size):
    while size:
        chunk = stream.read(min(size, CHUNK_BYTES))
        if not chunk:
            raise ValueError("truncated CPIO file payload")
        size -= len(chunk)


def validate_path(path):
    if path in (".", "./"):
        return []
    if not path.startswith("./") or path.startswith("../") or "\x00" in path:
        raise ValueError(f"CPIO contains an unsafe path: {path!r}")
    normalized = path[2:].rstrip("/")
    if normalized in ("", "."):
        return []
    parts = normalized.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"CPIO contains an unsafe path component: {path!r}")
    return parts


def selected_path(path):
    # The optional indexing scanner is a 260 MiB arm64 slice. The compiler
    # falls back to its in-process dependency scanner when this library is
    # absent, so exclude it from the bounded Cloud bootstrap.
    if path in (
        "./usr/lib/swift/host/lib_InternalSwiftScan.dylib",
        "./usr/lib/swift/host/compiler/lib_InternalSwiftScan.dylib",
    ):
        return False
    if path in EXACT_PATHS:
        return True
    if not path.startswith(TARGET_ROOTS):
        return False
    basename = path.rsplit("/", 1)[-1]
    if basename.endswith(".dylib"):
        return True
    if ".swiftmodule/" in path:
        return bool(TARGET_ARCH_RE.search(path)) and not basename.endswith(".swiftdoc")
    if basename.endswith(".swiftinterface"):
        return bool(TARGET_ARCH_RE.search(path))
    return False


def selected_clang_path(path):
    return path.startswith("./usr/lib/clang/") or path in {
        "./usr/bin/clang",
        "./usr/bin/clang++",
        "./usr/bin/clang-17",
        "./usr/bin/clang-cpp",
        "./usr/bin/clang-cl",
    }


def fat_architecture_table(header):
    if len(header) < 8:
        return None
    magic = int.from_bytes(header[:4], "big")
    if magic in (0xCAFEBABE, 0xCAFEBABF):
        endian = ">"
        is_64 = magic == 0xCAFEBABF
    elif magic in (0xBEBAFECA, 0xBFBAFECA):
        endian = "<"
        is_64 = magic == 0xBFBAFECA
    else:
        return None
    count = int.from_bytes(header[4:8], "big" if endian == ">" else "little")
    if count < 1 or count > MAX_FAT_ARCHES:
        raise ValueError("universal Mach-O has an invalid architecture count")
    record_size = 32 if is_64 else 20
    if len(header) != 8 + count * record_size:
        raise ValueError("universal Mach-O architecture table is truncated")
    architectures = []
    for index in range(count):
        record = header[8 + index * record_size : 8 + (index + 1) * record_size]
        if is_64:
            cpu, subtype, offset, size, _align, _reserved = struct.unpack(endian + "iiQQII", record)
        else:
            cpu, subtype, offset, size, _align = struct.unpack(endian + "iiIII", record)
        architectures.append((cpu & 0xFFFFFFFF, subtype, offset, size))
    return architectures, 8 + count * record_size


def arm64_slice(reader, file_size):
    prefix = reader.read(min(8, file_size))
    if len(prefix) < 4:
        return None
    magic_big = int.from_bytes(prefix[:4], "big")
    magic_little = int.from_bytes(prefix[:4], "little")
    if magic_big in (0xCAFEBABE, 0xCAFEBABF) or magic_big in (0xBEBAFECA, 0xBFBAFECA):
        if len(prefix) < 8:
            raise ValueError("universal Mach-O header is truncated")
        endian = ">" if magic_big in (0xCAFEBABE, 0xCAFEBABF) else "<"
        count = int.from_bytes(prefix[4:8], "big" if endian == ">" else "little")
        if count < 1 or count > MAX_FAT_ARCHES:
            raise ValueError("universal Mach-O has an invalid architecture count")
        is_64 = magic_big in (0xCAFEBABF, 0xBFBAFECA)
        record_size = 32 if is_64 else 20
        table_bytes = read_exact(reader, count * record_size)
        arches, header_size = fat_architecture_table(prefix + table_bytes)
        matching = [entry for entry in arches if entry[0] == TARGET_CPU_ARM64]
        if len(matching) != 1:
            reader.skip(file_size - 8 - len(table_bytes))
            return None
        _cpu, _subtype, offset, size = matching[0]
        if offset < header_size or size < 4 or offset > file_size or size > file_size - offset:
            raise ValueError("arm64 Mach-O slice has invalid bounds")
        reader.skip(offset - header_size)
        return size, reader
    if magic_little in (0xFEEDFACF, 0xFEEDFACE):
        if len(prefix) < 8:
            raise ValueError("thin Mach-O header is truncated")
        cpu = int.from_bytes(prefix[4:8], "little") & 0xFFFFFFFF
        combined = PrefixReader(prefix, reader)
        if cpu != TARGET_CPU_ARM64:
            reader.skip(file_size - len(prefix))
            return None
        return file_size, combined
    if magic_big in (0xFEEDFACF, 0xFEEDFACE):
        if len(prefix) < 8:
            raise ValueError("thin Mach-O header is truncated")
        cpu = int.from_bytes(prefix[4:8], "big") & 0xFFFFFFFF
        combined = PrefixReader(prefix, reader)
        if cpu != TARGET_CPU_ARM64:
            reader.skip(file_size - len(prefix))
            return None
        return file_size, combined
    # Swift module/interface files are selected by their arm64 macOS filename.
    return file_size, PrefixReader(prefix, reader)


def add_tar_file(tar, path, mode, size, source):
    info = tarfile.TarInfo(path)
    info.mode = mode & 0o7777
    info.size = size
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "wheel"
    info.mtime = 0
    tar.addfile(info, source)


def stream_package(response, output, *, clang_supplement=False):
    hashed = HashingReader(response)
    skip_exact(hashed, PAYLOAD_START)
    payload = LimitedReader(hashed, PAYLOAD_SIZE)
    decompressed = gzip.GzipFile(fileobj=payload, mode="rb")
    package_identity = None
    entries = 0
    emitted = 0
    arm64_files = []
    trailing_padding = 0
    selected_file_bytes = 0
    saw_clang_binary = False
    saw_stdarg = False
    saw_stddef = False

    with tarfile.open(fileobj=output, mode="w|gz", compresslevel=1) as tar:
        while True:
            header = read_exact(decompressed, 76)
            if header[:6] != b"070707":
                raise ValueError(f"invalid ODC CPIO magic at entry {entries + 1}")
            try:
                mode = int(header[18:24], 8)
                name_size = int(header[59:65], 8)
                file_size = int(header[65:76], 8)
            except ValueError as exc:
                raise ValueError(f"invalid ODC CPIO header at entry {entries + 1}") from exc
            if name_size < 2 or file_size < 0:
                raise ValueError(f"invalid ODC CPIO entry size at entry {entries + 1}")
            raw_name = read_exact(decompressed, name_size)
            if raw_name[-1:] != b"\x00":
                raise ValueError(f"unterminated CPIO path at entry {entries + 1}")
            name = raw_name[:-1].decode("utf-8", "strict")
            if name in ("TRAILER!!!", "./TRAILER!!!"):
                if file_size != 0:
                    raise ValueError("non-empty CPIO trailer")
                break
            validate_path(name)
            entries += 1
            source = EntryReader(decompressed, file_size)

            if name == "./Info.plist":
                if file_size > 2_000_000:
                    raise ValueError("Swift toolchain Info.plist is unexpectedly large")
                contents = read_exact(source, file_size)
                try:
                    metadata = plistlib.loads(contents)
                except Exception as exc:
                    raise ValueError("Swift toolchain Info.plist is invalid") from exc
                package_identity = (metadata.get("CFBundleIdentifier"), metadata.get("Version"))
                if not clang_supplement:
                    add_tar_file(tar, "Info.plist", mode, file_size, io.BytesIO(contents))
                    emitted += 1
                continue

            selected = selected_clang_path(name) if clang_supplement else selected_path(name)
            if not selected:
                source.skip(file_size)
                continue

            parts = validate_path(name)
            tar_name = "/".join(parts)
            if mode & 0o170000 == 0o120000:
                if file_size > 4096:
                    raise ValueError("toolchain symlink target is unexpectedly long")
                target = read_exact(source, file_size).decode("utf-8", "strict")
                if not target or target.startswith("/") or any(part == ".." for part in target.split("/")):
                    raise ValueError("toolchain package contains an unsafe symlink")
                info = tarfile.TarInfo(tar_name)
                info.type = tarfile.SYMTYPE
                info.linkname = target
                info.mode = 0o777
                info.uid = 0
                info.gid = 0
                info.uname = "root"
                info.gname = "wheel"
                info.mtime = 0
                tar.addfile(info)
                emitted += 1
                continue

            if mode & 0o170000 != 0o100000:
                source.skip(file_size)
                continue
            first = source.read(min(8, file_size))
            source_with_prefix = PrefixReader(first, source)
            selected = arm64_slice(source_with_prefix, file_size)
            if selected is None:
                continue
            size, content = selected
            entry_hash = hashlib.sha256()

            class DigestReader:
                def read(self, amount=-1):
                    chunk = content.read(amount)
                    entry_hash.update(chunk)
                    return chunk

            add_tar_file(tar, tar_name, mode, size, DigestReader())
            # arm64_slice leaves the selected slice followed by the rest of the
            # original universal file; discard that unselected x86_64 payload.
            consumed_after_prefix = file_size - source.remaining
            if consumed_after_prefix < size:
                raise ValueError(f"truncated selected Mach-O slice for {name}")
            source.skip(source.remaining)
            emitted += 1
            selected_file_bytes += size
            arm64_files.append({"path": tar_name, "size_bytes": size, "sha256": entry_hash.hexdigest()})
            if name == "./usr/bin/clang-17":
                saw_clang_binary = True
            if name == "./usr/lib/clang/17/include/stdarg.h":
                saw_stdarg = True
            if name == "./usr/lib/clang/17/include/stddef.h":
                saw_stddef = True

        if package_identity != (BUNDLE_ID, BUNDLE_VERSION):
            raise ValueError(f"Swift toolchain identity mismatch: {package_identity!r}")
        while True:
            chunk = decompressed.read(CHUNK_BYTES)
            if not chunk:
                break
            if any(chunk):
                raise ValueError("non-zero decompressed bytes after the CPIO trailer")
            trailing_padding += len(chunk)
        if payload.remaining:
            skip_exact(payload, payload.remaining)
        tail_bytes = OBJECT_SIZE - PAYLOAD_START - PAYLOAD_SIZE
        if tail_bytes < 0:
            raise ValueError("pinned XAR payload exceeds the pinned object")
        skip_exact(hashed, tail_bytes)
        while hashed.read(CHUNK_BYTES):
            pass
        if hashed.bytes_read != OBJECT_SIZE:
            raise ValueError(f"read {hashed.bytes_read} package bytes; expected {OBJECT_SIZE}")
        actual_digest = hashed.digest.hexdigest()
        if actual_digest != OBJECT_SHA256:
            raise ValueError(f"pinned Swift package SHA-256 mismatch: {actual_digest}")
        if clang_supplement and not (saw_clang_binary and saw_stdarg and saw_stddef):
            raise ValueError("Swift package lacks the pinned clang-17 binary or builtin headers")
        if not clang_supplement and emitted < 4:
            raise ValueError("selected toolchain subset is unexpectedly incomplete")
        marker = {
            "schema_version": 1,
            "artifact_sha256": actual_digest,
            "artifact_size_bytes": hashed.bytes_read,
            "etag": ETAG,
            "payload_bytes": PAYLOAD_SIZE,
            "payload_entries": entries,
            "bundle_id": package_identity[0],
            "bundle_version": package_identity[1],
            "arm64_files": arm64_files,
            "selected_file_bytes": selected_file_bytes,
            "selection_scope": "clang-17 resource headers and arm64 clang executable" if clang_supplement else "Swift arm64 macOS compiler and modules",
        }
        marker_bytes = (json.dumps(marker, sort_keys=True, separators=(",", ":")) + "\n").encode()
        marker_name = CLANG_MARKER_NAME if clang_supplement else MARKER_NAME
        add_tar_file(tar, marker_name, 0o600, len(marker_bytes), io.BytesIO(marker_bytes))

    return {
        "artifact_sha256": actual_digest,
        "artifact_size_bytes": hashed.bytes_read,
        "payload_entries": entries,
        "emitted_entries": emitted + 1,
        "package_identity": package_identity,
        "arm64_files": arm64_files,
        "trailing_padding_bytes": trailing_padding,
    }


def fetch_and_stream(output, *, clang_supplement=False):
    request = Request(
        URL,
        headers={
            "Accept-Encoding": "identity",
            "Range": f"bytes=0-{OBJECT_SIZE - 1}",
            "If-Match": ETAG,
            "User-Agent": "macemu-selective-swift-toolchain/1",
        },
    )
    opener = build_opener(SameHostHTTPSRedirect())
    started = time.monotonic()
    with opener.open(request, timeout=60) as response:
        final = urlsplit(response.geturl())
        expected_range = f"bytes 0-{OBJECT_SIZE - 1}/{OBJECT_SIZE}"
        if response.status != 206 or final.scheme != "https" or final.hostname != HOST:
            raise ValueError("pinned package response status or HTTPS host is invalid")
        if response.headers.get("ETag") != ETAG or response.headers.get("Content-Range") != expected_range:
            raise ValueError("pinned package ETag or Content-Range did not match")
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise ValueError("pinned package response used unexpected content encoding")
        if int(response.headers.get("Content-Length", "-1")) != OBJECT_SIZE:
            raise ValueError("pinned package Content-Length did not match")
        print(f"HTTP {response.status}; ETag {ETAG}; range bytes 0-{OBJECT_SIZE - 1}", file=sys.stderr, flush=True)
        result = stream_package(response, output, clang_supplement=clang_supplement)
    result["elapsed_seconds"] = round(time.monotonic() - started, 1)
    return result


def self_test():
    arm = b"\xcf\xfa\xed\xfe" + struct.pack("<ii", TARGET_CPU_ARM64, 0) + bytes(24) + b"ARM64"
    x86 = b"\xcf\xfa\xed\xfe" + struct.pack("<ii", 0x01000007, 3) + bytes(24) + b"X86_64"
    offset_arm = 8 + 2 * 20
    offset_x86 = offset_arm + len(arm)
    table = (
        struct.pack(">II", 0xCAFEBABE, 2)
        + struct.pack(">iiIII", TARGET_CPU_ARM64, 0, offset_arm, len(arm), 0)
        + struct.pack(">iiIII", 0x01000007, 3, offset_x86, len(x86), 0)
    )
    parsed, header_size = fat_architecture_table(table)
    arm_record = [item for item in parsed if item[0] == TARGET_CPU_ARM64]
    assert len(arm_record) == 1 and header_size == offset_arm
    assert arm_record[0][2:] == (offset_arm, len(arm))
    assert selected_path("./usr/bin/swift-frontend")
    assert selected_clang_path("./usr/lib/clang/17/include/stdarg.h")
    assert not selected_path("./usr/lib/swift/host/compiler/lib_InternalSwiftScan.dylib")
    assert selected_path("./usr/lib/swift/macosx/Swift.swiftmodule/arm64-apple-macos.swiftmodule")
    assert not selected_path("./usr/lib/swift/iphoneos/Swift.swiftmodule/arm64-apple-ios.swiftmodule")
    for unsafe in ("../escape", "./usr/lib/../etc/passwd", "/absolute/path"):
        try:
            validate_path(unsafe)
        except ValueError:
            pass
        else:
            raise AssertionError(f"unsafe path was accepted: {unsafe}")
    print("Swift package subset self-test passed", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--clang-supplement", action="store_true", help="stream only clang-17 resource files into the already-staged toolchain")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    try:
        result = fetch_and_stream(sys.stdout.buffer, clang_supplement=args.clang_supplement)
    except (OSError, URLError, ValueError, EOFError, gzip.BadGzipFile, tarfile.TarError) as exc:
        print(f"Swift package subset stream failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True), file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
