#!/usr/bin/env python3
"""Stream a profile-pinned macOS SDK build subset directly into a guest.

The Apple installer is read once over its pinned HTTPS range, SHA-256 checked,
and never saved. Its XAR/PBZX/XZ/ODC CPIO layers are decoded as streams. Only
SDK settings, macOS headers, public framework module metadata/stubs, and the
arm64 and arm64e macOS Swift modules are emitted as a gzip tar on stdout. The validation
marker is emitted last and only after the complete package digest matches.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import io
import json
import lzma
import plistlib
import posixpath
import struct
import sys
import tarfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path
from urllib.parse import urlsplit


PROFILE_PATH = Path(__file__).resolve().parents[1] / "profiles/toolchains/apple-macos15.5-sdk.json"
PROFILE = json.loads(PROFILE_PATH.read_text())
PACKAGE = PROFILE["package"]
SDK = PROFILE["sdk"]
URL = PACKAGE["url"]
HOST = urlsplit(URL).hostname
ETAG = PACKAGE["etag"]
OBJECT_SIZE = PACKAGE["size_bytes"]
OBJECT_SHA256 = PACKAGE["sha256"]
SIGNER_CERT_SHA256 = PROFILE["xar_signature"]["leaf_sha256"]
SDK_VERSION = SDK["version"]
SDK_CPIO_ROOT = "./" + SDK["path"]
SDK_TAR_ROOT = Path(SDK["path"]).name
EXPECTED_PAYLOAD_START = PACKAGE["payload_start"]
EXPECTED_PAYLOAD_SIZE = PACKAGE["payload_size"]
FRAME_MAX = 16 * 1024 * 1024
READ_BYTES = 1 << 20
MAX_RANGE_REOPEN_RETRIES = 5
RANGE_RETRY_BACKOFF_SECONDS = 0.2
MARKER = SDK.get("marker_name", ".macemu-sdk-package-validated.json")
TARGET_MODULE_NAMES = ("arm64-apple-macos", "arm64e-apple-macos")
HEADER_FRAMEWORKS = {
    "CFNetwork.framework",
    "CoreFoundation.framework",
    "CoreGraphics.framework",
    "CoreServices.framework",
    "DiskArbitration.framework",
    "Foundation.framework",
    "IOKit.framework",
    "ObjectiveC.framework",
    "OSLog.framework",
    "Security.framework",
    "SystemConfiguration.framework",
}


class SameHostHTTPSRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlsplit(newurl)
        if parsed.scheme != "https" or parsed.hostname != HOST or parsed.username or parsed.password:
            raise urllib.error.URLError("SDK package redirect left the pinned HTTPS host")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def configure_profile(profile_path):
    global PROFILE, PACKAGE, SDK, URL, HOST, ETAG, OBJECT_SIZE, OBJECT_SHA256
    global SIGNER_CERT_SHA256, SDK_VERSION, SDK_CPIO_ROOT, SDK_TAR_ROOT
    global EXPECTED_PAYLOAD_START, EXPECTED_PAYLOAD_SIZE, MARKER
    profile = json.loads(Path(profile_path).read_text(encoding="utf-8"))
    package = profile.get("package", {})
    sdk = profile.get("sdk", {})
    if profile.get("schema_version") != 1 or not profile.get("source_hosts"):
        raise ValueError("unsupported Apple SDK profile schema or source-host list")
    required_package = (
        "url", "etag", "size_bytes", "sha256", "catalog_xar_toc_sha1",
        "payload_start", "payload_size",
    )
    if any(field not in package for field in required_package) or not sdk.get("path") or not sdk.get("version"):
        raise ValueError("Apple SDK profile is missing package or SDK pins")
    PROFILE = profile
    PACKAGE = package
    SDK = sdk
    URL = package["url"]
    HOST = urlsplit(URL).hostname
    ETAG = package["etag"]
    OBJECT_SIZE = package["size_bytes"]
    OBJECT_SHA256 = package["sha256"]
    SIGNER_CERT_SHA256 = profile.get("xar_signature", {}).get("leaf_sha256")
    SDK_VERSION = sdk["version"]
    SDK_CPIO_ROOT = "./" + sdk["path"]
    SDK_TAR_ROOT = Path(sdk["path"]).name
    EXPECTED_PAYLOAD_START = package["payload_start"]
    EXPECTED_PAYLOAD_SIZE = package["payload_size"]
    MARKER = sdk.get("marker_name", ".macemu-sdk-package-validated.json")
    if not SIGNER_CERT_SHA256 or HOST not in profile["source_hosts"]:
        raise ValueError("Apple SDK profile has no signer pin or package host allowlist")


class HashingReader:
    def __init__(self, reader):
        self.reader = reader
        self.digest = hashlib.sha256()
        self.bytes_read = 0

    def read(self, size=-1):
        if size < 0:
            size = READ_BYTES
        data = self.reader.read(size)
        self.digest.update(data)
        self.bytes_read += len(data)
        return data

    def skip(self, size):
        while size:
            data = self.read(min(size, READ_BYTES))
            if not data:
                raise ValueError("truncated XAR package")
            size -= len(data)


class ResumableRangeReader:
    """Continue a pinned byte range after an HTTP body ends prematurely."""

    def __init__(self, response, open_range, start, end):
        self.response = response
        self.open_range = open_range
        self.offset = start
        self.end = end
        self.range_resumes = 0
        self.empty_retries = 0

    def read(self, size=-1):
        if self.offset > self.end:
            return b""
        if size < 0:
            size = READ_BYTES
        target = min(size, self.end - self.offset + 1)
        result = bytearray()
        while len(result) < target:
            requested = target - len(result)
            truncated = False
            try:
                data = self.response.read(requested)
            except http.client.IncompleteRead as exc:
                data = exc.partial
                truncated = True
            except (OSError, EOFError) as exc:
                self._resume(exc)
                continue
            if data:
                if len(data) > self.end - self.offset + 1:
                    raise ValueError("pinned Apple SDK range returned bytes beyond its requested end")
                result.extend(data)
                self.offset += len(data)
                self.empty_retries = 0
                if truncated and self.offset <= self.end:
                    self._resume("incomplete HTTP response")
                continue
            if self.offset <= self.end:
                self._resume("HTTP response ended before the pinned range")
        return bytes(result)

    def _resume(self, cause):
        try:
            self.response.close()
        except Exception:
            pass
        self.empty_retries += 1
        if self.empty_retries > MAX_RANGE_REOPEN_RETRIES:
            raise OSError(
                f"pinned Apple SDK range made no progress at byte {self.offset} after "
                f"{MAX_RANGE_REOPEN_RETRIES} resume attempts"
            ) from (cause if isinstance(cause, BaseException) else None)
        last_error = None
        for attempt in range(1, MAX_RANGE_REOPEN_RETRIES + 1):
            if attempt > 1:
                delay = min(RANGE_RETRY_BACKOFF_SECONDS * (2 ** (attempt - 2)), 1.0)
                time.sleep(delay)
            try:
                self.response = self.open_range(self.offset, self.end)
            except OSError as exc:
                last_error = exc
                continue
            self.range_resumes += 1
            print(
                f"Apple SDK short response; resumed pinned range at byte {self.offset}",
                file=sys.stderr,
                flush=True,
            )
            return
        raise OSError(f"could not resume pinned Apple SDK range at byte {self.offset}") from last_error

    def close(self):
        self.response.close()


class LimitedReader:
    def __init__(self, reader, length):
        self.reader = reader
        self.remaining = length
        self.bytes_read = 0

    def read(self, size=-1):
        if self.remaining == 0:
            return b""
        if size < 0:
            size = min(READ_BYTES, self.remaining)
        data = self.reader.read(min(size, self.remaining))
        self.remaining -= len(data)
        self.bytes_read += len(data)
        return data


class EntryReader:
    def __init__(self, reader, size):
        self.reader = reader
        self.remaining = size

    def read(self, size=-1):
        if self.remaining == 0:
            return b""
        if size < 0:
            size = min(READ_BYTES, self.remaining)
        data = self.reader.read(min(size, self.remaining))
        if not data:
            raise ValueError("truncated ODC CPIO entry")
        self.remaining -= len(data)
        return data

    def skip(self, size):
        while size:
            data = self.read(min(size, READ_BYTES))
            size -= len(data)


def read_exact(reader, size, *, allow_eof=False):
    result = bytearray()
    while len(result) < size:
        data = reader.read(size - len(result))
        if not data:
            if allow_eof and not result:
                return b""
            details = [f"{type(reader).__name__} requested {size} bytes and returned {len(result)}"]
            for name in ("bytes_read", "remaining", "frames", "expanded_bytes"):
                value = getattr(reader, name, None)
                if value is not None:
                    details.append(f"{name}={value}")
            raise ValueError("truncated package stream (" + ", ".join(details) + ")")
        result.extend(data)
    return bytes(result)


class PBZXReader:
    """Decode Apple's PBZX framing without retaining the expanded CPIO."""

    def __init__(self, reader):
        if read_exact(reader, 4) != b"pbzx":
            raise ValueError("Apple package payload is not PBZX")
        flags, uncompressed, compressed = struct.unpack(">QQQ", read_exact(reader, 24))
        if flags != FRAME_MAX or not 0 < uncompressed <= FRAME_MAX or not 0 < compressed <= 10 * 1024 * 1024:
            raise ValueError("invalid first PBZX frame header")
        self.reader = reader
        self.buffer = self._decode_frame(compressed, uncompressed)
        self.offset = 0
        self.frames = 1
        self.expanded_bytes = len(self.buffer)
        self.finished = False

    def _decode_frame(self, compressed_size, expected_size):
        compressed = read_exact(self.reader, compressed_size)
        if compressed.startswith(b"\xfd7zXZ\x00"):
            try:
                expanded = lzma.decompress(compressed, format=lzma.FORMAT_XZ)
            except lzma.LZMAError as exc:
                raise ValueError("invalid XZ frame in Apple PBZX payload") from exc
        else:
            expanded = compressed
        if len(expanded) != expected_size:
            raise ValueError("PBZX frame expanded length mismatch")
        return expanded

    def _next_frame(self):
        if self.finished:
            return False
        header = read_exact(self.reader, 16, allow_eof=True)
        if not header:
            self.finished = True
            return False
        if len(header) != 16:
            raise ValueError("truncated PBZX frame header")
        uncompressed, compressed = struct.unpack(">QQ", header)
        if not 0 < uncompressed <= FRAME_MAX or not 0 < compressed <= 10 * 1024 * 1024:
            raise ValueError("invalid PBZX frame lengths")
        self.buffer = self._decode_frame(compressed, uncompressed)
        self.offset = 0
        self.frames += 1
        self.expanded_bytes += len(self.buffer)
        return True

    def read(self, size=-1):
        if size < 0:
            size = READ_BYTES
        result = bytearray()
        while len(result) < size:
            if self.offset == len(self.buffer) and not self._next_frame():
                break
            count = min(size - len(result), len(self.buffer) - self.offset)
            result.extend(self.buffer[self.offset : self.offset + count])
            self.offset += count
        return bytes(result)


def safe_cpio_path(name):
    if name in (".", "./"):
        return []
    if not name.startswith("./") or "\x00" in name:
        raise ValueError(f"invalid CPIO path {name!r}")
    parts = name[2:].rstrip("/").split("/")
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"unsafe CPIO path {name!r}")
    return parts


def sdk_relative_path(name):
    parts = safe_cpio_path(name)
    if not parts:
        return None
    sdk_parts = tuple(SDK_CPIO_ROOT[2:].split("/"))
    if tuple(parts[: len(sdk_parts)]) != sdk_parts:
        return None
    return "/".join(parts[len(sdk_parts) :])


def allowed_tree(relative):
    return (
        relative == ""
        or relative == "usr"
        or relative == "usr/include"
        or relative.startswith("usr/include/")
        or relative == "usr/lib"
        or relative.startswith("usr/lib/")
        or relative == "System"
        or relative == "System/Library"
        or relative == "System/Library/Frameworks"
        or relative.startswith("System/Library/Frameworks/")
    )


def selected_regular(relative):
    if relative in ("SDKSettings.plist", "SDKSettings.json"):
        return True
    if relative.startswith("usr/include/"):
        return True
    if relative.startswith("usr/lib/"):
        lower = relative.lower()
        basename = relative.rsplit("/", 1)[-1]
        if basename.endswith((".tbd", ".h", ".modulemap", ".apinotes", ".plist")):
            return True
        if basename.endswith((".swiftinterface", ".swiftmodule")) and any(target in basename for target in TARGET_MODULE_NAMES):
            return True
        return False
    if relative.startswith("System/Library/Frameworks/"):
        basename = relative.rsplit("/", 1)[-1]
        framework = relative.split("/", 4)[3]
        if basename == "Info.plist" or basename.endswith((".tbd", ".modulemap", ".apinotes")):
            return True
        if basename.endswith(".h") and framework in HEADER_FRAMEWORKS:
            return True
        if basename.endswith((".swiftinterface", ".swiftmodule")) and any(target in basename for target in TARGET_MODULE_NAMES):
            return True
    return False


def tar_directory(tar, name, mode):
    info = tarfile.TarInfo(name.rstrip("/") + "/")
    info.type = tarfile.DIRTYPE
    info.mode = mode & 0o7777
    info.uid = info.gid = 0
    info.uname = "root"
    info.gname = "wheel"
    info.mtime = 0
    tar.addfile(info)


def add_regular(tar, name, mode, size, source):
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = mode & 0o7777
    info.uid = info.gid = 0
    info.uname = "root"
    info.gname = "wheel"
    info.mtime = 0
    digest = hashlib.sha256()

    class DigestReader:
        bytes_read = 0

        def read(self, amount=-1):
            data = source.read(amount)
            digest.update(data)
            self.bytes_read += len(data)
            return data

    digest_reader = DigestReader()
    tar.addfile(info, digest_reader)
    if digest_reader.bytes_read != size:
        raise ValueError(f"tar stream truncated selected SDK file {name}")
    return digest.hexdigest()


def add_symlink(tar, name, mode, source, relative):
    if source.remaining > 4096:
        raise ValueError("SDK symlink target is too long")
    target = read_exact(source, source.remaining).decode("utf-8", "strict")
    if not target or target.startswith("/"):
        raise ValueError("SDK contains an absolute or empty symlink target")
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(relative), target))
    if resolved in ("..", ".") or resolved.startswith("../"):
        raise ValueError("SDK symlink escapes the SDK root")
    info = tarfile.TarInfo(name)
    info.type = tarfile.SYMTYPE
    info.linkname = target
    info.mode = mode & 0o7777
    info.uid = info.gid = 0
    info.uname = "root"
    info.gname = "wheel"
    info.mtime = 0
    tar.addfile(info)
    return hashlib.sha256(target.encode()).hexdigest()


def scan_payload(payload, tar, *, minimum_entries=None, minimum_file_bytes=None):
    if minimum_entries is None:
        minimum_entries = PROFILE.get("selection", {}).get("minimum_entries", 100)
    if minimum_file_bytes is None:
        minimum_file_bytes = PROFILE.get("selection", {}).get("minimum_file_bytes", 10_000_000)
    decoded = PBZXReader(payload)
    entries = emitted = selected_bytes = 0
    selected_tree = hashlib.sha256()
    sdk_settings_version = None
    saw_foundation_stub = False
    saw_trailer = False

    while True:
        header = read_exact(decoded, 76, allow_eof=True)
        if not header:
            break
        if header[:6] != b"070707":
            raise ValueError(f"invalid ODC CPIO header at entry {entries + 1}")
        try:
            mode = int(header[18:24], 8)
            name_size = int(header[59:65], 8)
            file_size = int(header[65:76], 8)
        except ValueError as exc:
            raise ValueError("invalid ODC CPIO numeric field") from exc
        if name_size < 2:
            raise ValueError("invalid ODC CPIO name length")
        raw_name = read_exact(decoded, name_size)
        if raw_name[-1:] != b"\x00":
            raise ValueError("unterminated ODC CPIO path")
        name = raw_name[:-1].decode("utf-8", "strict")
        if name in ("TRAILER!!!", "./TRAILER!!!"):
            if file_size != 0:
                raise ValueError("non-empty ODC CPIO trailer")
            saw_trailer = True
            break
        relative = sdk_relative_path(name)
        entries += 1
        source = EntryReader(decoded, file_size)
        if relative is None:
            source.skip(file_size)
            continue

        file_type = mode & 0o170000
        selected = allowed_tree(relative) and file_type in (0o040000, 0o120000)
        selected = selected or (file_type == 0o100000 and selected_regular(relative))
        if not selected:
            source.skip(file_size)
            continue

        tar_name = SDK_TAR_ROOT if not relative else SDK_TAR_ROOT + "/" + relative
        if file_type == 0o040000:
            if file_size:
                source.skip(file_size)
                raise ValueError("SDK directory has unexpected payload bytes")
            tar_directory(tar, tar_name, mode)
            digest_hex = "directory"
            size = 0
        elif file_type == 0o120000:
            digest_hex = add_symlink(tar, tar_name, mode, source, relative)
            size = 0
        elif file_type == 0o100000:
            if relative == "SDKSettings.plist":
                if file_size > 2_000_000:
                    raise ValueError("SDKSettings.plist is unexpectedly large")
                settings_bytes = read_exact(source, file_size)
                try:
                    settings = plistlib.loads(settings_bytes)
                except Exception as exc:
                    raise ValueError("invalid SDKSettings.plist") from exc
                sdk_settings_version = str(settings.get("Version", ""))
                if sdk_settings_version != SDK_VERSION:
                    raise ValueError(f"SDK version {sdk_settings_version!r} does not match {SDK_VERSION}")
                digest_hex = add_regular(tar, tar_name, mode, file_size, io.BytesIO(settings_bytes))
            else:
                digest_hex = add_regular(tar, tar_name, mode, file_size, source)
            size = file_size
            selected_bytes += size
            if relative.endswith("/Foundation.tbd") or relative == "usr/lib/libFoundation.tbd":
                saw_foundation_stub = True
        else:
            source.skip(file_size)
            continue
        if source.remaining:
            source.skip(source.remaining)
        selected_tree.update(tar_name.encode("utf-8") + b"\x00")
        selected_tree.update(str(size).encode() + b"\x00" + digest_hex.encode() + b"\n")
        emitted += 1

    if not saw_trailer:
        raise ValueError("SDK ODC CPIO trailer is missing")
    while True:
        trailing = decoded.read(READ_BYTES)
        if not trailing:
            break
        if any(trailing):
            raise ValueError("non-zero data follows SDK CPIO trailer")
    if payload.remaining != 0:
        raise ValueError(f"PBZX consumed {payload.bytes_read} of {EXPECTED_PAYLOAD_SIZE} payload bytes")
    if not saw_foundation_stub:
        raise ValueError("selected SDK subset has no Foundation link stub")
    if sdk_settings_version != SDK_VERSION or emitted < minimum_entries or selected_bytes < minimum_file_bytes:
        raise ValueError("selected SDK subset is unexpectedly small")
    return {
        "cpio_entries": entries,
        "emitted_entries": emitted,
        "selected_file_bytes": selected_bytes,
        "selected_tree_sha256": selected_tree.hexdigest(),
        "pbzx_frames": decoded.frames,
        "pbzx_expanded_bytes": decoded.expanded_bytes,
        "sdk_settings_version": sdk_settings_version,
    }


def parse_xar(reader):
    header = read_exact(reader, 28)
    magic, header_size, version, compressed_len, uncompressed_len, checksum = struct.unpack(">IHHQQI", header)
    if magic != 0x78617221 or header_size != 28 or version != 1:
        raise ValueError("unsupported XAR package header")
    if not 0 < compressed_len <= 1_000_000 or not 0 < uncompressed_len <= 2_000_000:
        raise ValueError("XAR table of contents exceeds bounds")
    compressed_toc = read_exact(reader, compressed_len)
    if hashlib.sha1(compressed_toc).hexdigest() != PACKAGE["catalog_xar_toc_sha1"]:
        raise ValueError("Apple catalog XAR table-of-contents digest differs from its pin")
    try:
        toc = zlib.decompress(compressed_toc)
    except zlib.error as exc:
        raise ValueError("invalid XAR compressed table of contents") from exc
    if len(toc) != uncompressed_len:
        raise ValueError("XAR table of contents length mismatch")
    try:
        root = ET.fromstring(toc)
    except ET.ParseError as exc:
        raise ValueError("invalid XAR table of contents XML") from exc
    candidates = [node for node in root.iter("file") if node.findtext("name") == "Payload"]
    if len(candidates) != 1:
        raise ValueError("XAR must contain exactly one Payload")
    data = candidates[0].find("data")
    if data is None:
        raise ValueError("XAR Payload has no data record")
    offset = int(data.findtext("offset", "-1"))
    length = int(data.findtext("length", "-1"))
    if length != EXPECTED_PAYLOAD_SIZE:
        raise ValueError("XAR Payload length differs from its pin")
    payload_start = header_size + compressed_len + offset
    if payload_start != EXPECTED_PAYLOAD_START:
        raise ValueError("XAR Payload offset differs from its pin")
    return header_size + compressed_len, payload_start, length


def stream_package(response, output):
    package = HashingReader(response)
    heap_start, payload_start, payload_size = parse_xar(package)
    package.skip(payload_start - heap_start)
    payload = LimitedReader(package, payload_size)
    summary = {}
    with tarfile.open(fileobj=output, mode="w|gz", compresslevel=1) as tar:
        summary = scan_payload(payload, tar)
        if payload.bytes_read != payload_size:
            raise ValueError("Apple SDK payload was not completely consumed")
        tail = OBJECT_SIZE - payload_start - payload_size
        if tail < 0:
            raise ValueError("XAR Payload exceeds pinned package size")
        package.skip(tail)
        if package.bytes_read != OBJECT_SIZE:
            raise ValueError(f"read {package.bytes_read} package bytes; expected {OBJECT_SIZE}")
        actual_digest = package.digest.hexdigest()
        if actual_digest != OBJECT_SHA256:
            raise ValueError(f"pinned Apple SDK package SHA-256 mismatch: {actual_digest}")
        marker_data = {
            "schema_version": 1,
            "artifact_sha256": actual_digest,
            "artifact_size_bytes": package.bytes_read,
            "range_resumes": getattr(package.reader, "range_resumes", 0),
            "etag": ETAG,
            "signer_certificate_sha256": SIGNER_CERT_SHA256,
            "sdk_version": SDK_VERSION,
            "xar_payload_start": payload_start,
            "xar_payload_bytes": payload_size,
            "selection_policy": PROFILE.get("selection", {}).get("description", "Apple SDK headers and public module metadata"),
            **summary,
        }
        marker_bytes = (json.dumps(marker_data, sort_keys=True, separators=(",", ":")) + "\n").encode()
        add_regular(tar, SDK_TAR_ROOT + "/" + MARKER, 0o600, len(marker_bytes), io.BytesIO(marker_bytes))
    return marker_data


def fetch_and_stream(output):
    opener = urllib.request.build_opener(SameHostHTTPSRedirect())

    def open_range(start, end):
        request = urllib.request.Request(
            URL,
            headers={
                "Accept-Encoding": "identity",
                "Range": f"bytes={start}-{end}",
                "If-Match": ETAG,
                "User-Agent": "macemu-selective-apple-sdk/3",
            },
        )
        response = opener.open(request, timeout=60)
        final = urlsplit(response.geturl())
        expected_range = f"bytes {start}-{end}/{OBJECT_SIZE}"
        expected_length = end - start + 1
        try:
            if response.status != 206 or final.scheme != "https" or final.hostname != HOST:
                raise ValueError("pinned Apple SDK response status or HTTPS host is invalid")
            if response.headers.get("ETag") != ETAG or response.headers.get("Content-Range") != expected_range:
                raise ValueError("pinned Apple SDK ETag or Content-Range did not match")
            if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise ValueError("pinned Apple SDK response used unexpected content encoding")
            if int(response.headers.get("Content-Length", "-1")) != expected_length:
                raise ValueError("pinned Apple SDK Content-Length did not match")
            return response
        except Exception:
            response.close()
            raise

    started = time.monotonic()
    response = open_range(0, OBJECT_SIZE - 1)
    range_reader = ResumableRangeReader(response, open_range, 0, OBJECT_SIZE - 1)
    try:
        print(f"HTTP {response.status}; ETag {ETAG}; range bytes 0-{OBJECT_SIZE - 1}", file=sys.stderr, flush=True)
        result = stream_package(range_reader, output)
    finally:
        range_reader.close()
    result["elapsed_seconds"] = round(time.monotonic() - started, 1)
    return result


def make_odc_entry(name, mode=0o100644, contents=b""):
    raw_name = name.encode() + b"\x00"
    fields = ["000000", "000000", f"{mode:06o}", "000000", "000000", "000000", "000000", "00000000000", f"{len(raw_name):06o}", f"{len(contents):011o}"]
    return b"070707" + "".join(fields).encode() + raw_name + contents


def self_test():
    sample_range = b"pinned range stream resumes at the exact missing byte"
    first_part = len(sample_range) // 2
    reopened = []

    def open_remaining_range(start, end):
        reopened.append((start, end))
        return io.BytesIO(sample_range[start : end + 1])

    resumed = ResumableRangeReader(
        io.BytesIO(sample_range[:first_part]), open_remaining_range, 0, len(sample_range) - 1
    )
    try:
        assert read_exact(resumed, len(sample_range)) == sample_range
    finally:
        resumed.close()
    assert reopened == [(first_part, len(sample_range) - 1)]
    assert resumed.range_resumes == 1

    stalled = ResumableRangeReader(io.BytesIO(b""), lambda start, end: io.BytesIO(b""), 0, 0)
    try:
        stalled.read(1)
    except OSError as exc:
        assert "5 resume attempts" in str(exc)
    else:
        raise AssertionError("range reader retried a no-progress response without a bound")
    finally:
        stalled.close()
    assert stalled.range_resumes == MAX_RANGE_REOPEN_RETRIES

    sample = (
        make_odc_entry(SDK_CPIO_ROOT + "/SDKSettings.plist", contents=plistlib.dumps({"Version": SDK_VERSION}))
        + make_odc_entry(SDK_CPIO_ROOT + "/System", mode=0o040755)
        + make_odc_entry(SDK_CPIO_ROOT + "/System/Library/Frameworks/Foundation.framework/Foundation.tbd", contents=b"--- !tapi-tbd\n")
        + make_odc_entry(SDK_CPIO_ROOT + "/System/Library/Frameworks/Foundation.framework/Versions/C/Modules/Foundation.swiftmodule/arm64e-apple-macos.swiftinterface", contents=b"public struct Data {}\n")
        + make_odc_entry(SDK_CPIO_ROOT + "/System/Library/Frameworks/CoreGraphics.framework/Headers/CGBase.h", contents=b"typedef double CGFloat;\n")
        + make_odc_entry(SDK_CPIO_ROOT + "/System/Library/Frameworks/DiskArbitration.framework/Headers/DADisk.h", contents=b"typedef struct DADisk DADiskRef;\n")
        + make_odc_entry(SDK_CPIO_ROOT + "/usr/include/stdio.h", contents=b"int printf(const char *, ...);\n")
        + make_odc_entry(SDK_CPIO_ROOT + "/usr/share/man/man1/readme.1", contents=b"excluded")
        + make_odc_entry("TRAILER!!!")
    )
    split = len(sample) // 2
    frames = (sample[:split], sample[split:])
    encoded = bytearray(b"pbzx" + struct.pack(">Q", FRAME_MAX))
    for index, frame in enumerate(frames):
        # Apple PBZX payloads can contain both XZ-compressed frames and raw frames.
        compressed = lzma.compress(frame, format=lzma.FORMAT_XZ) if index == 0 else frame
        encoded.extend(struct.pack(">QQ", len(frame), len(compressed)))
        encoded.extend(compressed)
    decoded = PBZXReader(io.BytesIO(encoded))
    assert decoded.read(len(sample)) == sample
    assert decoded.read(1) == b""
    assert decoded.frames == 2
    limited = LimitedReader(io.BytesIO(encoded), len(encoded))
    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w:gz") as tar:
        result = scan_payload(limited, tar, minimum_entries=3, minimum_file_bytes=100)
    assert result["sdk_settings_version"] == SDK_VERSION
    assert result["pbzx_frames"] == 2
    assert result["emitted_entries"] >= 4
    tar_buffer.seek(0)
    with tarfile.open(fileobj=tar_buffer, mode="r:gz") as tar:
        names = set(tar.getnames())
    assert SDK_TAR_ROOT + "/SDKSettings.plist" in names
    assert SDK_TAR_ROOT + "/System/Library/Frameworks/Foundation.framework/Foundation.tbd" in names
    assert SDK_TAR_ROOT + "/System/Library/Frameworks/Foundation.framework/Versions/C/Modules/Foundation.swiftmodule/arm64e-apple-macos.swiftinterface" in names
    assert SDK_TAR_ROOT + "/System/Library/Frameworks/CoreGraphics.framework/Headers/CGBase.h" in names
    assert SDK_TAR_ROOT + "/System/Library/Frameworks/DiskArbitration.framework/Headers/DADisk.h" in names
    assert not any("usr/share" in name for name in names)
    assert selected_regular("usr/include/stdio.h")
    assert selected_regular("usr/lib/swift/shims/module.modulemap")
    assert selected_regular("usr/lib/swift/shims/SwiftStddef.h")
    assert selected_regular("System/Library/Frameworks/Foundation.framework/Foundation.tbd")
    assert selected_regular("System/Library/Frameworks/Foundation.framework/Versions/C/Modules/Foundation.swiftmodule/arm64e-apple-macos.swiftinterface")
    assert selected_regular("System/Library/Frameworks/CoreGraphics.framework/Headers/CGBase.h")
    assert selected_regular("System/Library/Frameworks/DiskArbitration.framework/Headers/DADisk.h")
    assert selected_regular("System/Library/Frameworks/Foundation.framework/Modules/Foundation.swiftmodule/arm64-apple-macos.swiftinterface")
    assert not selected_regular("usr/share/man/man1/readme.1")
    for bad in ("../etc/passwd", "./../../etc/passwd", "/System/SDKSettings.plist"):
        try:
            safe_cpio_path(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"unsafe CPIO path was accepted: {bad}")
    print("Apple SDK PBZX/subset self-test passed", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", default=str(PROFILE_PATH), help="pinned Apple SDK package profile")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    configure_profile(args.profile)
    if args.self_test:
        self_test()
        return 0
    try:
        result = fetch_and_stream(sys.stdout.buffer)
    except (OSError, urllib.error.URLError, ValueError, EOFError, lzma.LZMAError, tarfile.TarError, zlib.error) as exc:
        print(f"Apple SDK subset stream failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True), file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
