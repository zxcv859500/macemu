#!/usr/bin/env python3
"""Inspect the pinned Swift.org XAR payload for macOS SDK entries, without saving it."""

import argparse
import gzip
import plistlib
import sys
import time
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


URL = "https://download.swift.org/swift-6.2.4-release/xcode/swift-6.2.4-RELEASE/swift-6.2.4-RELEASE-osx.pkg"
HOST = "download.swift.org"
ETAG = '"762BFDD2230F6A9376DB8641CC7C84FE"'
OBJECT_SIZE = 1_727_023_063
PAYLOAD_START = 337_946
PAYLOAD_SIZE = 1_726_683_218
PAYLOAD_END = PAYLOAD_START + PAYLOAD_SIZE - 1
BUNDLE_ID = "org.swift.624202602241a"
BUNDLE_VERSION = "6.2.4.20260224101"
CHUNK_BYTES = 1 << 20


class SameHostHTTPSRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlsplit(newurl)
        if parsed.scheme != "https" or parsed.hostname != HOST or parsed.username or parsed.password:
            raise URLError("toolchain redirect left the pinned HTTPS host")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class CountingReader:
    def __init__(self, reader):
        self.reader = reader
        self.bytes_read = 0

    def read(self, size=-1):
        data = self.reader.read(size)
        self.bytes_read += len(data)
        return data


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


def is_sdk_path(path):
    lowered = path.rstrip("/").lower()
    return (
        lowered.endswith(".sdk")
        or ".sdk/" in lowered
        or "/sdks/" in lowered
        or lowered.endswith("/sdks")
    )


def scan_cpio(stream):
    entries = 0
    sdk_paths = []
    package_identity = None
    saw_trailer = False
    padding_bytes = 0
    while True:
        header = read_exact(stream, 76, allow_eof=True)
        if not header:
            break
        if header[:6] != b"070707":
            raise ValueError(f"invalid odc CPIO magic at entry {entries + 1}")
        try:
            name_size = int(header[59:65], 8)
            file_size = int(header[65:76], 8)
        except ValueError as exc:
            raise ValueError(f"invalid odc CPIO size at entry {entries + 1}") from exc
        if name_size < 2:
            raise ValueError(f"invalid odc CPIO name size at entry {entries + 1}")
        raw_name = read_exact(stream, name_size)
        if raw_name[-1:] != b"\0":
            raise ValueError(f"unterminated odc CPIO name at entry {entries + 1}")
        path = raw_name[:-1].decode("utf-8", "replace")
        entries += 1
        if is_sdk_path(path):
            sdk_paths.append(path)

        if path in ("TRAILER!!!", "./TRAILER!!!"):
            if file_size != 0:
                raise ValueError("non-empty CPIO trailer")
            saw_trailer = True
            break

        if path.endswith("Info.plist") and file_size <= 2_000_000:
            plist_bytes = read_exact(stream, file_size)
            try:
                metadata = plistlib.loads(plist_bytes)
            except Exception:
                metadata = None
            if isinstance(metadata, dict) and metadata.get("CFBundleIdentifier") == BUNDLE_ID:
                package_identity = {
                    "bundle_id": metadata.get("CFBundleIdentifier"),
                    "version": metadata.get("Version"),
                }
            continue
        skip_exact(stream, file_size)

    if not saw_trailer:
        raise ValueError("CPIO trailer was not present")
    while True:
        trailing = stream.read(CHUNK_BYTES)
        if not trailing:
            break
        if any(trailing):
            raise ValueError("non-zero decompressed bytes after CPIO trailer")
        padding_bytes += len(trailing)
    if entries < 1:
        raise ValueError("empty CPIO payload")
    return entries, sdk_paths, package_identity, padding_bytes


def inspect_remote():
    request = Request(
        URL,
        headers={
            "Accept-Encoding": "identity",
            "Range": f"bytes={PAYLOAD_START}-{PAYLOAD_END}",
            "If-Match": ETAG,
            "User-Agent": "macemu-swift-sdk-payload-audit/1",
        },
    )
    opener = build_opener(SameHostHTTPSRedirect())
    started = time.monotonic()
    with opener.open(request, timeout=60) as response:
        final = urlsplit(response.geturl())
        expected_range = f"bytes {PAYLOAD_START}-{PAYLOAD_END}/{OBJECT_SIZE}"
        if response.status != 206 or final.scheme != "https" or final.hostname != HOST:
            raise ValueError("payload response status or final HTTPS host is invalid")
        if response.headers.get("ETag") != ETAG:
            raise ValueError("payload ETag does not match the pinned XAR object")
        if response.headers.get("Content-Range") != expected_range:
            raise ValueError("payload Content-Range does not match the pinned XAR offsets")
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise ValueError("payload response used an unexpected content encoding")
        if int(response.headers.get("Content-Length", "-1")) != PAYLOAD_SIZE:
            raise ValueError("payload response length does not match the pinned range")
        print(f"HTTP {response.status}; ETag {ETAG}; range bytes {PAYLOAD_START}-{PAYLOAD_END}", flush=True)

        counted = CountingReader(response)
        with gzip.GzipFile(fileobj=counted, mode="rb") as decompressed:
            entries, sdk_paths, package_identity, padding_bytes = scan_cpio(decompressed)
        while counted.read(CHUNK_BYTES):
            pass
        if counted.bytes_read != PAYLOAD_SIZE:
            raise ValueError(f"read {counted.bytes_read} payload bytes; expected {PAYLOAD_SIZE}")

    if package_identity != {"bundle_id": BUNDLE_ID, "version": BUNDLE_VERSION}:
        raise ValueError(f"Swift toolchain bundle identity mismatch: {package_identity!r}")
    elapsed = time.monotonic() - started
    print(f"CPIO entries {entries}; streamed {counted.bytes_read} payload bytes in {elapsed:.1f}s")
    print(f"zero padding after trailer: {padding_bytes} bytes")
    print(f"Swift bundle {package_identity['bundle_id']} version {package_identity['version']}")
    print(f"SDK-related paths: {len(sdk_paths)}")
    for path in sdk_paths[:100]:
        print(f"SDK {path}")
    if len(sdk_paths) > 100:
        print(f"... and {len(sdk_paths) - 100} more SDK-related paths")
    if not sdk_paths:
        print("No macOS SDK bundle or SDKs directory is present in the pinned package payload.")
    return 0


def make_odc_entry(name, data=b""):
    raw_name = name.encode() + b"\0"
    fields = ["000000"] * 7 + ["00000000000", f"{len(raw_name):06o}", f"{len(data):011o}"]
    return b"070707" + "".join(fields).encode() + raw_name + data


def self_test():
    import io

    sample = gzip.compress(
        make_odc_entry("./Toolchains/swift/Info.plist", plistlib.dumps({"CFBundleIdentifier": BUNDLE_ID, "Version": BUNDLE_VERSION}))
        + make_odc_entry("./usr/share/doc/readme.txt", b"test")
        + make_odc_entry("TRAILER!!!")
    )
    with gzip.GzipFile(fileobj=io.BytesIO(sample), mode="rb") as decompressed:
        entries, sdk_paths, identity, padding_bytes = scan_cpio(decompressed)
    assert entries == 3 and not sdk_paths
    assert padding_bytes == 0
    assert identity == {"bundle_id": BUNDLE_ID, "version": BUNDLE_VERSION}

    sample_with_sdk = gzip.compress(
        make_odc_entry("./SDKs/MacOSX.sdk")
        + make_odc_entry("./Library/Developer/SDKs/")
        + make_odc_entry("TRAILER!!!")
    )
    with gzip.GzipFile(fileobj=io.BytesIO(sample_with_sdk), mode="rb") as decompressed:
        _, sdk_paths, _, _ = scan_cpio(decompressed)
    assert sdk_paths == ["./SDKs/MacOSX.sdk", "./Library/Developer/SDKs/"]
    print("self-test passed: identity parsing, SDK path detection, and trailer validation")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="test the CPIO scanner with synthetic data")
    args = parser.parse_args()
    try:
        return self_test() if args.self_test else inspect_remote()
    except (OSError, URLError, ValueError) as exc:
        print(f"payload audit failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
