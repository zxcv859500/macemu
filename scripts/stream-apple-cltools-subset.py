#!/usr/bin/env python3
"""Verify and selectively stream Apple's pinned CLTools_Executables package.

The full package and its 3.2 GB installed tree are never stored. This reads the
official package through a pinned HTTP range, validates the signed XAR table of
contents, Apple certificate chain, PackageInfo and full package SHA-256, then
emits only the selected Command Line Tools subset. Output is a gzip tar; the
receiver must require the final package-validation marker before use.
"""

from __future__ import annotations

import argparse
import base64
import bz2
import fnmatch
import hashlib
import http.client
import io
import json
import lzma
import os
import plistlib
import posixpath
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zlib
from email.message import Message
from pathlib import Path
from urllib.parse import urlsplit


PROFILE_PATH = Path(__file__).resolve().parents[1] / "profiles/toolchains/apple-cltools-executables-macos15.5.json"
PROFILE = json.loads(PROFILE_PATH.read_text())
PACKAGE = PROFILE["package"]
SIGNER = PROFILE["xar_signature"]
URL = PACKAGE["url"]
HOST = urlsplit(URL).hostname
OBJECT_SIZE = PACKAGE["size_bytes"]
OBJECT_SHA256 = PACKAGE["sha256"]
ETAG = PACKAGE["etag"]
PAYLOAD_START = PACKAGE["payload_start"]
PAYLOAD_SIZE = PACKAGE["payload_size"]
INSTALL_ROOT = PROFILE["selection"]["install_root"]
CPIO_ROOT = "./Library/Developer/CommandLineTools"
MARKER_NAME = ".macemu-cltools-package-validated.json"
FRAME_MAX = 16 * 1024 * 1024
READ_BYTES = 1 << 20
TARGET_CPU_ARM64 = 0x0100000C
MAX_FAT_ARCHES = 16
MAX_HTTP_RETRIES = 4
MAX_RETRY_DELAY_SECONDS = 30
MAX_RANGE_REOPEN_RETRIES = 5
RANGE_RETRY_BACKOFF_SECONDS = 0.2
DSIG = "http://www.w3.org/2000/09/xmldsig#"
SELECTED_BINARIES = {"ar", "as", "clang", "clang++", "clang-17", "clang-cl", "clang-cpp", "ld", "libtool", "make", "nm", "otool", "xcodebuild"}


def configure_profile(profile_path):
    """Load a pinned CLTools profile and rebind package-specific stream inputs."""
    global PROFILE, PACKAGE, SIGNER, URL, HOST, OBJECT_SIZE, OBJECT_SHA256, ETAG
    global PAYLOAD_START, PAYLOAD_SIZE, INSTALL_ROOT, MARKER_NAME
    with open(profile_path, "r", encoding="utf-8") as source:
        profile = json.load(source)
    if profile.get("schema_version") != 1:
        raise ValueError("unsupported Apple CLTools profile schema")
    package = profile.get("package", {})
    signer = profile.get("xar_signature", {})
    selection = profile.get("selection", {})
    required = ("url", "etag", "size_bytes", "sha256", "xar_toc_sha1", "payload_start", "payload_size", "package_id", "version", "install_kbytes", "number_of_files")
    if any(field not in package for field in required) or not signer.get("leaf_sha256") or not selection.get("install_root"):
        raise ValueError("Apple CLTools profile is missing package, signer, or selection pins")
    if selection.get("mode") == "swift-toolchain" and not selection.get("included"):
        raise ValueError("Apple CLTools Swift profile is missing its included path patterns")
    PROFILE = profile
    PACKAGE = package
    SIGNER = signer
    URL = package["url"]
    HOST = urlsplit(URL).hostname
    OBJECT_SIZE = package["size_bytes"]
    OBJECT_SHA256 = package["sha256"]
    ETAG = package["etag"]
    PAYLOAD_START = package["payload_start"]
    PAYLOAD_SIZE = package["payload_size"]
    INSTALL_ROOT = selection["install_root"]
    MARKER_NAME = selection.get("marker_name", ".macemu-cltools-package-validated.json")


class SameHostHTTPSRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlsplit(newurl)
        if parsed.scheme != "https" or parsed.hostname != HOST or parsed.username or parsed.password:
            raise urllib.error.URLError("Apple package redirect left the pinned HTTPS host")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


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


class ResumableRangeReader:
    """Resume an Apple-pinned byte range after a short or interrupted body."""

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
                    raise ValueError("pinned Apple CLTools range returned bytes beyond its requested end")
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
                f"pinned Apple CLTools range made no progress at byte {self.offset} after "
                f"{MAX_RANGE_REOPEN_RETRIES} resume attempts"
            ) from (cause if isinstance(cause, BaseException) else None)
        last_error = None
        for attempt in range(1, MAX_RANGE_REOPEN_RETRIES + 1):
            if attempt > 1:
                time.sleep(min(RANGE_RETRY_BACKOFF_SECONDS * (2 ** (attempt - 2)), 1.0))
            try:
                self.response = self.open_range(self.offset, self.end)
            except OSError as exc:
                last_error = exc
                continue
            self.range_resumes += 1
            print(
                f"Apple CLTools short response; resumed pinned range at byte {self.offset}",
                file=sys.stderr,
                flush=True,
            )
            return
        raise OSError(f"could not resume pinned Apple CLTools range at byte {self.offset}") from last_error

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
            raise ValueError("truncated Apple ODC CPIO entry")
        self.remaining -= len(data)
        return data

    def skip(self, size):
        while size:
            data = self.read(min(size, READ_BYTES))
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
            data = bytes(self.prefix[self.offset:self.offset + take])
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


def read_exact(reader, size, *, allow_eof=False):
    result = bytearray()
    while len(result) < size:
        data = reader.read(size - len(result))
        if not data:
            if allow_eof and not result:
                return b""
            raise ValueError("truncated Apple package stream")
        result.extend(data)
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


def selected_path(relative):
    if relative.startswith("usr/bin/"):
        basename = relative.rsplit("/", 1)[-1]
        return basename in SELECTED_BINARIES or basename.startswith("clang-")
    if relative in {
        "usr/lib/libtapi.dylib",
        "usr/lib/libcodedirectory.dylib",
        "usr/lib/libLTO.dylib",
        "usr/lib/libswiftDemangle.dylib",
    }:
        return True
    return relative.startswith("usr/lib/clang/17/include/")


def selected_swift_toolchain_path(relative):
    """Select only the host compiler and ARM64 macOS runtime from Apple CLT."""
    patterns = PROFILE.get("selection", {}).get("included", ())
    if not any(fnmatch.fnmatchcase(relative, pattern) for pattern in patterns):
        return False
    if relative in PROFILE.get("selection", {}).get("excluded", ()):
        return False
    if relative.startswith("usr/lib/swift/host/"):
        if relative.startswith("usr/lib/swift/host/compiler/XcodeDefault/"):
            return True
        return relative.endswith(".dylib") and not relative.endswith("lib_InternalSwiftScan.dylib")
    if relative.startswith("usr/lib/swift/macosx/"):
        basename = relative.rsplit("/", 1)[-1]
        if basename.endswith(".dylib"):
            return True
        if ".swiftmodule/" in relative:
            return "arm64-apple-macos" in basename and not basename.endswith(".swiftdoc")
        if basename.endswith(".swiftinterface"):
            return "arm64-apple-macos" in basename
        return False
    if relative.startswith("usr/lib/swift/apinotes/"):
        return relative.endswith(".apinotes")
    return True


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
        record = header[8 + index * record_size:8 + (index + 1) * record_size]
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
        return (file_size, combined) if cpu == TARGET_CPU_ARM64 else None
    if magic_big in (0xFEEDFACF, 0xFEEDFACE):
        if len(prefix) < 8:
            raise ValueError("thin Mach-O header is truncated")
        cpu = int.from_bytes(prefix[4:8], "big") & 0xFFFFFFFF
        combined = PrefixReader(prefix, reader)
        return (file_size, combined) if cpu == TARGET_CPU_ARM64 else None
    return file_size, PrefixReader(prefix, reader)


def linker_runtime_path(relative):
    return relative in {"usr/bin/clang", "usr/lib/libtapi.dylib"}


def linker_dependencies_path(relative):
    return relative in {
        "usr/lib/libcodedirectory.dylib",
        "usr/lib/libLTO.dylib",
        "usr/lib/libswiftDemangle.dylib",
    }


def safe_symlink_target(relative, target):
    if not target or target.startswith("/") or "\x00" in target:
        return False
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(relative), target))
    return resolved not in ("..", ".") and not resolved.startswith("../")


def tar_info(name, mode, size=0, filetype=None, linkname=None):
    info = tarfile.TarInfo(name)
    info.mode = mode & 0o7777
    info.size = size
    info.uid = info.gid = 0
    info.uname = "root"
    info.gname = "wheel"
    info.mtime = 0
    if filetype is not None:
        info.type = filetype
    if linkname is not None:
        info.linkname = linkname
    return info


def add_tar_file(tar, name, mode, size, source):
    digest = hashlib.sha256()

    class DigestSource:
        bytes_read = 0

        def read(self, amount=-1):
            data = source.read(amount)
            digest.update(data)
            self.bytes_read += len(data)
            return data

    wrapped = DigestSource()
    tar.addfile(tar_info(name, mode, size), wrapped)
    if wrapped.bytes_read != size:
        raise ValueError(f"tar output truncated selected file {name}")
    return digest.hexdigest()


class PBZXReader:
    def __init__(self, reader):
        if read_exact(reader, 4) != b"pbzx":
            raise ValueError("Apple CLTools Payload is not PBZX")
        self.reader = reader
        flags, uncompressed, compressed = struct.unpack(">QQQ", read_exact(reader, 24))
        if flags != FRAME_MAX:
            raise ValueError("Apple CLTools PBZX initial frame flags differ from the profile")
        self.buffer = self._decode(compressed, uncompressed)
        self.offset = 0
        self.frames = 1
        self.expanded_bytes = len(self.buffer)
        self.finished = False

    def _decode(self, compressed_size, expected_size):
        if not 0 < expected_size <= FRAME_MAX or not 0 < compressed_size <= 10 * 1024 * 1024:
            raise ValueError("invalid Apple CLTools PBZX frame length")
        compressed = read_exact(self.reader, compressed_size)
        try:
            expanded = lzma.decompress(compressed, format=lzma.FORMAT_XZ)
        except lzma.LZMAError as exc:
            raise ValueError("invalid XZ frame in Apple CLTools PBZX payload") from exc
        if len(expanded) != expected_size:
            raise ValueError("Apple CLTools PBZX frame size mismatch")
        return expanded

    def _next_frame(self):
        if self.finished:
            return False
        header = read_exact(self.reader, 16, allow_eof=True)
        if not header:
            self.finished = True
            return False
        if len(header) != 16:
            raise ValueError("truncated Apple CLTools PBZX frame header")
        uncompressed, compressed = struct.unpack(">QQ", header)
        self.buffer = self._decode(compressed, uncompressed)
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


def sha256_fingerprint(openssl, cert_path):
    output = subprocess.run(
        [openssl, "x509", "-inform", "DER", "-in", str(cert_path), "-noout", "-fingerprint", "-sha256"],
        check=True, capture_output=True, text=True,
    ).stdout.strip().rsplit("=", 1)[-1].replace(":", "").lower()
    if len(output) != 64:
        raise ValueError("OpenSSL returned an invalid certificate fingerprint")
    return output


def fetch_apple_root(opener):
    root_opener = urllib.request.build_opener()
    request = urllib.request.Request(SIGNER["apple_root_url"], headers={"Accept-Encoding": "identity"})
    with root_opener.open(request, timeout=30) as response:
        if response.status != 200 or urlsplit(response.geturl()).hostname != "www.apple.com":
            raise ValueError("could not retrieve the pinned Apple root certificate")
        data = response.read(1 << 20)
        if response.read(1):
            raise ValueError("Apple root certificate response is unexpectedly large")
    return data


def verify_xar_prefix(compressed_toc, toc_xml, heap_prefix, heap_start, opener, scratch, openssl):
    root = ET.fromstring(toc_xml)
    if root.tag != "xar":
        raise ValueError("XAR table of contents has an unexpected root")
    toc = root.find("toc")
    if toc is None:
        raise ValueError("XAR table of contents is missing its toc section")
    checksum = toc.find("checksum")
    signature = toc.find("signature")
    if checksum is None or checksum.get("style") != "sha1" or signature is None or signature.get("style") != "RSA":
        raise ValueError("XAR checksum/signature algorithm differs from the pinned package")
    checksum_offset = int(checksum.findtext("offset", "-1"))
    checksum_size = int(checksum.findtext("size", "-1"))
    if checksum_size != 20 or checksum_offset < 0 or checksum_offset + checksum_size > len(heap_prefix):
        raise ValueError("XAR compressed TOC checksum lies outside the streamed prefix")
    checksum_bytes = heap_prefix[checksum_offset : checksum_offset + checksum_size]
    if checksum_bytes != hashlib.sha1(compressed_toc).digest() or checksum_bytes.hex() != PACKAGE["xar_toc_sha1"]:
        raise ValueError("XAR compressed TOC digest differs from the Apple catalog pin")

    sig_offset = int(signature.findtext("offset", "-1"))
    sig_size = int(signature.findtext("size", "-1"))
    if sig_offset < 0 or sig_size <= 0 or sig_offset + sig_size > len(heap_prefix):
        raise ValueError("XAR RSA signature lies outside the streamed prefix")
    signature_bytes = heap_prefix[sig_offset : sig_offset + sig_size]
    key_info = signature.find(f"{{{DSIG}}}KeyInfo")
    cert_nodes = key_info.findall(f".//{{{DSIG}}}X509Certificate") if key_info is not None else []
    if len(cert_nodes) != 3:
        raise ValueError("XAR Apple certificate chain has an unexpected length")
    cert_paths = []
    for index, node in enumerate(cert_nodes):
        cert_data = base64.b64decode("".join((node.text or "").split()), validate=True)
        cert_path = scratch / f"clt-cert-{index}.der"
        cert_path.write_bytes(cert_data)
        cert_paths.append(cert_path)
    leaf, intermediate, embedded_root = cert_paths
    if sha256_fingerprint(openssl, leaf) != SIGNER["leaf_sha256"]:
        raise ValueError("Apple Software Update signer certificate differs from its pin")
    if sha256_fingerprint(openssl, intermediate) != SIGNER["intermediate_sha256"]:
        raise ValueError("Apple Software Update intermediate differs from its pin")
    if sha256_fingerprint(openssl, embedded_root) != SIGNER["apple_root_sha256"]:
        raise ValueError("embedded Apple root differs from its pin")

    official_root_bytes = fetch_apple_root(opener)
    official_root = scratch / "AppleIncRootCertificate.cer"
    official_root.write_bytes(official_root_bytes)
    if sha256_fingerprint(openssl, official_root) != SIGNER["apple_root_sha256"]:
        raise ValueError("official Apple root certificate differs from its pin")
    pem_paths = []
    for index, der_path in enumerate((leaf, intermediate, official_root)):
        pem_path = scratch / f"clt-cert-{index}.pem"
        subprocess.run([openssl, "x509", "-inform", "DER", "-in", str(der_path), "-out", str(pem_path)],
                       check=True, capture_output=True, text=True)
        pem_paths.append(pem_path)
    subprocess.run([openssl, "verify", "-CAfile", str(pem_paths[2]), "-untrusted", str(pem_paths[1]), str(pem_paths[0])],
                   check=True, capture_output=True, text=True)
    public_key = scratch / "clt-signer-public.pem"
    subprocess.run([openssl, "x509", "-inform", "DER", "-in", str(leaf), "-pubkey", "-noout", "-out", str(public_key)],
                   check=True, capture_output=True, text=True)
    sig_file = scratch / "clt-signature.bin"
    sig_file.write_bytes(signature_bytes)
    toc_file = scratch / "clt-compressed-toc.bin"
    toc_file.write_bytes(compressed_toc)
    verified = subprocess.run([openssl, "dgst", "-sha1", "-verify", str(public_key), "-signature", str(sig_file), str(toc_file)],
                              check=True, capture_output=True, text=True)
    if "Verified OK" not in verified.stdout:
        raise ValueError("OpenSSL did not verify the Apple XAR RSA signature")

    files = {node.findtext("name"): node.find("data") for node in toc.findall("./file")}
    payload_data = files.get("Payload")
    package_info_data = files.get("PackageInfo")
    if payload_data is None or package_info_data is None:
        raise ValueError("signed XAR is missing Payload or PackageInfo")
    payload_offset = heap_start + int(payload_data.findtext("offset", "-1"))
    payload_size = int(payload_data.findtext("length", "-1"))
    if payload_offset != PAYLOAD_START or payload_size != PAYLOAD_SIZE:
        raise ValueError("XAR Payload offset/size differs from the exact artifact pin")
    info_offset = int(package_info_data.findtext("offset", "-1"))
    info_size = int(package_info_data.findtext("length", "-1"))
    if info_offset < 0 or info_size <= 0 or info_offset + info_size > len(heap_prefix):
        raise ValueError("XAR PackageInfo lies outside the streamed prefix")
    compressed_info = heap_prefix[info_offset : info_offset + info_size]
    archive_digest = package_info_data.find("archived-checksum")
    extracted_digest = package_info_data.find("extracted-checksum")
    if archive_digest is None or extracted_digest is None:
        raise ValueError("XAR PackageInfo lacks signed checksums")
    if hashlib.sha1(compressed_info).hexdigest() != (archive_digest.text or "").lower():
        raise ValueError("XAR PackageInfo compressed digest mismatch")
    try:
        info_xml = bz2.decompress(compressed_info)
    except OSError as exc:
        raise ValueError("XAR PackageInfo is not valid bzip2 data") from exc
    if hashlib.sha1(info_xml).hexdigest() != (extracted_digest.text or "").lower():
        raise ValueError("XAR PackageInfo extracted digest mismatch")
    info = ET.fromstring(info_xml)
    payload = info.find("payload")
    if (info.get("identifier"), info.get("version")) != (PACKAGE["package_id"], PACKAGE["version"]):
        raise ValueError("signed PackageInfo package identity differs from the pin")
    if payload is None or int(payload.get("installKBytes", "-1")) != PACKAGE["install_kbytes"] or int(payload.get("numberOfFiles", "-1")) != PACKAGE["number_of_files"]:
        raise ValueError("signed PackageInfo footprint differs from the pin")
    return payload_size


def scan_payload(
    payload,
    archive,
    *,
    minimum_entries=6,
    minimum_file_bytes=1_000_000,
    path_selector=selected_path,
    required_paths=("usr/bin/ld", "usr/lib/clang/17/include/stdarg.h", "usr/lib/clang/17/include/stddef.h"),
):
    decoded = PBZXReader(payload)
    entries = emitted = selected_bytes = 0
    saw_trailer = False
    found_required_paths = set()
    selected_files = []
    selected_tree = hashlib.sha256()
    while True:
        header = read_exact(decoded, 76, allow_eof=True)
        if not header:
            break
        if header[:6] != b"070707":
            raise ValueError(f"invalid Apple CPIO magic at entry {entries + 1}")
        try:
            mode = int(header[18:24], 8)
            name_size = int(header[59:65], 8)
            file_size = int(header[65:76], 8)
        except ValueError as exc:
            raise ValueError("invalid Apple CPIO numeric field") from exc
        if name_size < 2 or name_size > 4096:
            raise ValueError("invalid Apple CPIO path length")
        raw_name = read_exact(decoded, name_size)
        if raw_name[-1:] != b"\x00":
            raise ValueError("unterminated Apple CPIO path")
        name = raw_name[:-1].decode("utf-8", "strict")
        if name in ("TRAILER!!!", "./TRAILER!!!"):
            if file_size != 0:
                raise ValueError("Apple CPIO trailer is not empty")
            saw_trailer = True
            break
        parts = safe_cpio_path(name)
        entries += 1
        prefix = CPIO_ROOT[2:].split("/")
        relative_parts = parts[len(prefix):] if parts[:len(prefix)] == prefix else None
        source = EntryReader(decoded, file_size)
        if relative_parts is None:
            source.skip(file_size)
            continue
        relative = "/".join(relative_parts)
        file_type = mode & 0o170000
        if not path_selector(relative) or file_type not in (0o100000, 0o120000):
            source.skip(file_size)
            continue
        if file_type == 0o120000:
            if file_size > 4096:
                raise ValueError("Apple CLT symlink target exceeds its bound")
            target = read_exact(source, file_size).decode("utf-8", "strict")
            if not safe_symlink_target(relative, target):
                raise ValueError("Apple CLT contains an unsafe selected symlink")
            archive.addfile(tar_info(relative, mode, filetype=tarfile.SYMTYPE, linkname=target))
            digest = hashlib.sha256(target.encode()).hexdigest()
            size = 0
        else:
            size = file_size
            selected_source = source
            if PROFILE.get("selection", {}).get("mode") == "swift-toolchain":
                prefix = source.read(min(8, file_size))
                selected = arm64_slice(PrefixReader(prefix, source), file_size)
                if selected is None:
                    if source.remaining:
                        source.skip(source.remaining)
                    continue
                size, selected_source = selected
            digest = add_tar_file(archive, relative, mode, size, selected_source)
            selected_bytes += size
        if source.remaining:
            source.skip(source.remaining)
        emitted += 1
        selected_files.append({"path": relative, "size_bytes": size, "sha256": digest})
        selected_tree.update(relative.encode() + b"\x00" + str(size).encode() + b"\x00" + digest.encode() + b"\n")
        if relative in required_paths:
            found_required_paths.add(relative)
    if not saw_trailer:
        raise ValueError("Apple CLTools CPIO trailer is missing")
    trailing = 0
    while True:
        chunk = decoded.read(READ_BYTES)
        if not chunk:
            break
        if any(chunk):
            raise ValueError("nonzero data follows Apple CLTools CPIO trailer")
        trailing += len(chunk)
    if payload.remaining != 0:
        raise ValueError("Apple CLTools PBZX stream did not consume the XAR Payload")
    missing = sorted(set(required_paths) - found_required_paths)
    if missing:
        raise ValueError(f"selected CLT subset is missing required package paths: {missing}")
    if emitted < minimum_entries or selected_bytes < minimum_file_bytes:
        raise ValueError("selected Apple CLT subset is unexpectedly small")
    return {
        "cpio_entries": entries,
        "emitted_entries": emitted,
        "selected_file_bytes": selected_bytes,
        "selected_tree_sha256": selected_tree.hexdigest(),
        "selected_files": selected_files,
        "pbzx_frames": decoded.frames,
        "pbzx_expanded_bytes": decoded.expanded_bytes,
        "trailing_zero_bytes": trailing,
    }


def stream_package(response, output, opener, openssl, *, linker_runtime_only=False, linker_dependencies_only=False):
    package = HashingReader(response)
    header = read_exact(package, 28)
    magic, header_size, version, compressed_size, uncompressed_size, checksum_algorithm = struct.unpack(">4sHHQQI", header)
    if magic != b"xar!" or header_size != 28 or version != 1 or checksum_algorithm != 1:
        raise ValueError("unsupported Apple XAR package header")
    if not 0 < compressed_size <= 1_000_000 or not 0 < uncompressed_size <= 2_000_000:
        raise ValueError("Apple XAR table of contents exceeds its bound")
    compressed_toc = read_exact(package, compressed_size)
    try:
        toc_xml = zlib.decompress(compressed_toc)
    except zlib.error as exc:
        raise ValueError("invalid Apple XAR TOC compression") from exc
    if len(toc_xml) != uncompressed_size:
        raise ValueError("Apple XAR TOC length mismatch")
    heap_start = header_size + compressed_size
    root = ET.fromstring(toc_xml)
    toc = root.find("toc")
    if toc is None:
        raise ValueError("Apple XAR TOC section is missing")
    payload_node = next((node for node in toc.findall("./file") if node.findtext("name") == "Payload"), None)
    if payload_node is None:
        raise ValueError("Apple XAR package has no Payload")
    payload_data = payload_node.find("data")
    if payload_data is None:
        raise ValueError("Apple XAR Payload metadata is missing")
    payload_absolute = heap_start + int(payload_data.findtext("offset", "-1"))
    if payload_absolute != PAYLOAD_START:
        raise ValueError("Apple XAR Payload start differs from the pinned offset")
    if payload_absolute < package.bytes_read:
        raise ValueError("Apple XAR Payload overlaps its table of contents")
    heap_prefix = read_exact(package, payload_absolute - package.bytes_read)
    scratch_root = os.environ.get("MACEMU_STREAM_TMPDIR") or str(Path(__file__).resolve().parents[1])
    with tempfile.TemporaryDirectory(prefix=".macemu-clt-verify-", dir=scratch_root) as tmp:
        payload_size = verify_xar_prefix(compressed_toc, toc_xml, heap_prefix, heap_start, opener, Path(tmp), openssl)
    payload = LimitedReader(package, payload_size)
    with tarfile.open(fileobj=output, mode="w|gz", compresslevel=1) as archive:
        if linker_dependencies_only:
            dependencies = (
                "usr/lib/libcodedirectory.dylib",
                "usr/lib/libLTO.dylib",
                "usr/lib/libswiftDemangle.dylib",
            )
            summary = scan_payload(
                payload,
                archive,
                minimum_entries=len(dependencies),
                minimum_file_bytes=1,
                path_selector=linker_dependencies_path,
                required_paths=dependencies,
            )
            selection_policy = "Apple ld runtime dependencies: libcodedirectory, libLTO, and libswiftDemangle"
        elif linker_runtime_only:
            summary = scan_payload(
                payload,
                archive,
                minimum_entries=2,
                path_selector=linker_runtime_path,
                required_paths=("usr/bin/clang", "usr/lib/libtapi.dylib"),
            )
            selection_policy = "Apple clang driver and libtapi runtime only"
        elif PROFILE.get("selection", {}).get("mode") == "swift-toolchain":
            selection = PROFILE["selection"]
            summary = scan_payload(
                payload,
                archive,
                minimum_entries=selection.get("minimum_entries", 8),
                minimum_file_bytes=selection.get("minimum_file_bytes", 1_000_000),
                path_selector=selected_swift_toolchain_path,
                required_paths=tuple(selection.get("required_paths", ())),
            )
            selection_policy = selection["description"]
        else:
            summary = scan_payload(payload, archive)
            selection_policy = "Apple clang, ld/ar/as/libtool/make/nm/otool, libtapi and ld runtime dylibs, and Clang 17 builtin headers; unrelated CLT tools excluded"
        if payload.bytes_read != PAYLOAD_SIZE:
            raise ValueError("Apple CLTools XAR Payload was not completely consumed")
        remainder = OBJECT_SIZE - PAYLOAD_START - PAYLOAD_SIZE
        if remainder < 0:
            raise ValueError("Apple CLTools Payload exceeds package size")
        if remainder:
            read_exact(package, remainder)
        while package.read(READ_BYTES):
            pass
        if package.bytes_read != OBJECT_SIZE:
            raise ValueError(f"read {package.bytes_read} package bytes; expected {OBJECT_SIZE}")
        digest = package.digest.hexdigest()
        if digest != OBJECT_SHA256:
            raise ValueError(f"Apple CLTools package SHA-256 mismatch: {digest}")
        marker = {
            "schema_version": 1,
            "profile_id": PROFILE["profile_id"],
            "artifact_sha256": digest,
            "artifact_size_bytes": package.bytes_read,
            "range_resumes": getattr(package.reader, "range_resumes", 0),
            "etag": ETAG,
            "xar_toc_sha1": PACKAGE["xar_toc_sha1"],
            "xar_signature_verified": True,
            "signer_certificate_sha256": SIGNER["leaf_sha256"],
            "package_id": PACKAGE["package_id"],
            "package_version": PACKAGE["version"],
            "install_footprint_kbytes": PACKAGE["install_kbytes"],
            "selection_policy": selection_policy,
            **summary,
        }
        marker_bytes = (json.dumps(marker, sort_keys=True, separators=(",", ":")) + "\n").encode()
        add_tar_file(archive, MARKER_NAME, 0o600, len(marker_bytes), io.BytesIO(marker_bytes))
    marker["validation_marker"] = MARKER_NAME
    return marker


def fetch_and_stream(output, *, linker_runtime_only=False, linker_dependencies_only=False):
    opener = urllib.request.build_opener(SameHostHTTPSRedirect())

    def open_range(start, end):
        headers = {
            "Accept-Encoding": "identity",
            "Range": f"bytes={start}-{end}",
            "If-Match": ETAG,
            "User-Agent": "macemu-selective-apple-cltools/1",
        }
        response = open_pinned_package_range(opener, headers)
        final = urlsplit(response.geturl())
        expected_range = f"bytes {start}-{end}/{OBJECT_SIZE}"
        expected_length = end - start + 1
        try:
            if response.status != 206 or final.scheme != "https" or final.hostname != HOST:
                raise ValueError("Apple CLTools response status or HTTPS host is invalid")
            if response.headers.get("ETag") != ETAG or response.headers.get("Content-Range") != expected_range:
                raise ValueError("Apple CLTools ETag or Content-Range differs from the pin")
            if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise ValueError("Apple CLTools response has unexpected content encoding")
            if int(response.headers.get("Content-Length", "-1")) != expected_length:
                raise ValueError("Apple CLTools Content-Length differs from the pin")
            return response
        except Exception:
            response.close()
            raise

    started = time.monotonic()
    response = open_range(0, OBJECT_SIZE - 1)
    range_reader = ResumableRangeReader(response, open_range, 0, OBJECT_SIZE - 1)
    try:
        print(f"HTTP 206; ETag {ETAG}; range bytes 0-{OBJECT_SIZE - 1}", file=sys.stderr, flush=True)
        result = stream_package(
            range_reader,
            output,
            opener,
            shutil.which("openssl") or "openssl",
            linker_runtime_only=linker_runtime_only,
            linker_dependencies_only=linker_dependencies_only,
        )
    finally:
        range_reader.close()
    result["elapsed_seconds"] = round(time.monotonic() - started, 1)
    return result


def open_pinned_package_range(opener, headers, *, timeout=60, retries=MAX_HTTP_RETRIES):
    """Retry transient CDN response failures before any package bytes are emitted."""
    for attempt in range(retries + 1):
        request = urllib.request.Request(URL, headers=headers)
        try:
            return opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as error:
            if error.code not in (408, 429, 500, 502, 503, 504) or attempt == retries:
                raise
            delay = stream_retry_delay(error.headers.get("Retry-After"), attempt)
            error.close()
            print(
                f"Apple CLTools CDN returned HTTP {error.code}; retry {attempt + 1}/{retries} in {delay}s",
                file=sys.stderr,
                flush=True,
            )
            time.sleep(delay)
    raise AssertionError("bounded Apple CLTools retry loop exited without a response")


def stream_retry_delay(retry_after, attempt):
    try:
        requested = int(retry_after)
    except (TypeError, ValueError):
        requested = 1 << min(attempt, 4)
    return max(0, min(requested, MAX_RETRY_DELAY_SECONDS))


def make_odc_entry(name, mode=0o100644, contents=b""):
    raw_name = name.encode() + b"\x00"
    fields = ["000000", "000000", f"{mode:06o}", "000000", "000000", "000000", "000000", "00000000000", f"{len(raw_name):06o}", f"{len(contents):011o}"]
    return b"070707" + "".join(fields).encode() + raw_name + contents


def self_test():
    assert stream_retry_delay("3", 0) == 3
    assert stream_retry_delay("120", 0) == MAX_RETRY_DELAY_SECONDS
    assert stream_retry_delay(None, 2) == 4

    class RetryProbe:
        def __init__(self, status):
            self.status = status
            self.attempts = 0
            self.response = object()

        def open(self, request, timeout):
            self.attempts += 1
            if self.attempts == 1:
                headers = Message()
                headers["Retry-After"] = "0"
                raise urllib.error.HTTPError(URL, self.status, "probe", headers, io.BytesIO())
            return self.response

    retried = RetryProbe(503)
    assert open_pinned_package_range(retried, {}, retries=1) is retried.response
    assert retried.attempts == 2
    permanent = RetryProbe(404)
    try:
        open_pinned_package_range(permanent, {}, retries=1)
    except urllib.error.HTTPError as error:
        assert error.code == 404 and permanent.attempts == 1
    else:
        raise AssertionError("permanent Apple CLTools HTTP failure was retried")

    sample_range = b"pinned Apple CLTools range resumes at the exact missing byte"
    first_part = len(sample_range) // 2
    reopened = []

    def open_remaining_range(start, end):
        reopened.append((start, end))
        return io.BytesIO(sample_range[start : end + 1])

    resumed = ResumableRangeReader(io.BytesIO(sample_range[:first_part]), open_remaining_range, 0, len(sample_range) - 1)
    assert read_exact(resumed, len(sample_range)) == sample_range
    assert reopened == [(first_part, len(sample_range) - 1)]
    assert resumed.range_resumes == 1
    resumed.close()

    stalled = ResumableRangeReader(io.BytesIO(b""), lambda _start, _end: io.BytesIO(b""), 0, 2)
    try:
        stalled.read(3)
    except OSError as error:
        assert "made no progress" in str(error)
    else:
        raise AssertionError("CLTools range reader retried a no-progress response without a bound")
    assert stalled.range_resumes == MAX_RANGE_REOPEN_RETRIES

    if PROFILE.get("selection", {}).get("mode") == "swift-toolchain":
        assert selected_swift_toolchain_path("usr/bin/swiftc")
        assert selected_swift_toolchain_path("usr/lib/swift/host/libSwiftParser.dylib")
        assert selected_swift_toolchain_path("usr/lib/swift/host/compiler/XcodeDefault/toolchain.h")
        assert selected_swift_toolchain_path("usr/lib/swift/pm/llbuild/llbuild.framework/Versions/A/llbuild")
        assert selected_swift_toolchain_path("usr/lib/swift/macosx/Swift.swiftmodule/arm64-apple-macos.swiftmodule")
        assert not selected_swift_toolchain_path("usr/lib/swift/host/lib_InternalSwiftScan.dylib")
        assert not selected_swift_toolchain_path("usr/lib/swift/iphoneos/Swift.swiftmodule/arm64-apple-ios.swiftmodule")
        clang_header_candidates = []
        for pattern in PROFILE["selection"].get("included", ()):
            if pattern.startswith("usr/lib/clang/"):
                version = pattern[len("usr/lib/clang/"):].split("/", 1)[0]
                if version not in ("*", "**"):
                    clang_header_candidates.append(f"usr/lib/clang/{version}/include/stdarg.h")
        assert clang_header_candidates
        assert any(selected_swift_toolchain_path(path) for path in clang_header_candidates)
        assert not selected_swift_toolchain_path("usr/bin/xcodebuild")
        x86_slice = b"x86!"
        arm_slice = b"arm!"
        fat_header = struct.pack(">II", 0xCAFEBABE, 2)
        first_offset = 8 + 2 * 20
        fat_records = struct.pack(">iiIII", 0x01000007, 3, first_offset, len(x86_slice), 0)
        fat_records += struct.pack(">iiIII", TARGET_CPU_ARM64, 0, first_offset + len(x86_slice), len(arm_slice), 0)
        fat_binary = fat_header + fat_records + x86_slice + arm_slice
        sliced_size, sliced_reader = arm64_slice(EntryReader(io.BytesIO(fat_binary), len(fat_binary)), len(fat_binary))
        assert sliced_size == len(arm_slice) and sliced_reader.read(sliced_size) == arm_slice
    sample = (
        make_odc_entry(CPIO_ROOT + "/usr/bin/ld", contents=b"ld-linker" * 20000)
        + make_odc_entry(CPIO_ROOT + "/usr/bin/clang", contents=b"Apple clang")
        + make_odc_entry(CPIO_ROOT + "/usr/bin/clang-1700.0.29.5", contents=b"Apple clang executable")
        + make_odc_entry(CPIO_ROOT + "/usr/bin/xcodebuild", contents=b"Apple Command Line Tools xcodebuild")
        + make_odc_entry(CPIO_ROOT + "/usr/lib/libtapi.dylib", contents=b"Apple linker dependency")
        + make_odc_entry(CPIO_ROOT + "/usr/lib/libcodedirectory.dylib", contents=b"Apple code directory dependency")
        + make_odc_entry(CPIO_ROOT + "/usr/lib/libLTO.dylib", contents=b"Apple LTO dependency")
        + make_odc_entry(CPIO_ROOT + "/usr/lib/libswiftDemangle.dylib", contents=b"Apple Swift demangler dependency")
        + make_odc_entry(CPIO_ROOT + "/usr/lib/clang/17/include/stdarg.h", contents=b"#define va_start(x,y)\n")
        + make_odc_entry(CPIO_ROOT + "/usr/lib/clang/17/include/stddef.h", contents=b"typedef __SIZE_TYPE__ size_t;\n")
        + make_odc_entry("TRAILER!!!")
    )
    frames = [sample[: len(sample) // 2], sample[len(sample) // 2 :]]
    pbzx = bytearray(b"pbzx" + struct.pack(">Q", FRAME_MAX))
    for frame in frames:
        compressed = lzma.compress(frame, format=lzma.FORMAT_XZ)
        pbzx.extend(struct.pack(">QQ", len(frame), len(compressed)))
        pbzx.extend(compressed)
    decoded = PBZXReader(io.BytesIO(pbzx))
    assert decoded.read(len(sample)) == sample and decoded.read(1) == b""
    assert decoded.frames == 2
    assert not selected_path("Library/Info.plist")
    assert selected_path("usr/bin/ld")
    assert not selected_path("usr/bin/xcrun")
    assert selected_path("usr/lib/clang/17/include/stdarg.h")
    assert selected_path("usr/bin/clang")
    assert selected_path("usr/bin/clang-1700.0.29.5")
    assert selected_path("usr/bin/xcodebuild")
    assert selected_path("usr/lib/libtapi.dylib")
    assert selected_path("usr/lib/libcodedirectory.dylib")
    assert selected_path("usr/lib/libLTO.dylib")
    assert selected_path("usr/lib/libswiftDemangle.dylib")
    assert not safe_symlink_target("usr/bin/ld", "../../../../escape")
    assert safe_symlink_target("usr/bin/ld", "ld-1000")
    output = io.BytesIO()
    limited = LimitedReader(io.BytesIO(pbzx), len(pbzx))
    with tarfile.open(fileobj=output, mode="w:gz", compresslevel=1) as tar:
        result = scan_payload(limited, tar, minimum_entries=5, minimum_file_bytes=100_000)
    assert result["pbzx_frames"] == 2 and result["emitted_entries"] == 10
    output.seek(0)
    with tarfile.open(fileobj=output, mode="r:gz") as tar:
        names = set(tar.getnames())
    assert "usr/bin/ld" in names and "usr/bin/clang" in names and "usr/lib/clang/17/include/stdarg.h" in names
    assert "usr/lib/libtapi.dylib" in names
    assert "usr/lib/libcodedirectory.dylib" in names
    assert "usr/lib/libLTO.dylib" in names
    assert "usr/lib/libswiftDemangle.dylib" in names
    assert "usr/bin/clang" in names and "usr/bin/clang-1700.0.29.5" in names
    assert "usr/bin/xcodebuild" in names
    runtime_output = io.BytesIO()
    runtime_payload = LimitedReader(io.BytesIO(pbzx), len(pbzx))
    with tarfile.open(fileobj=runtime_output, mode="w:gz", compresslevel=1) as tar:
        runtime_result = scan_payload(
            runtime_payload,
            tar,
            minimum_entries=2,
            minimum_file_bytes=1,
            path_selector=linker_runtime_path,
            required_paths=("usr/bin/clang", "usr/lib/libtapi.dylib"),
        )
    assert runtime_result["emitted_entries"] == 2
    runtime_output.seek(0)
    with tarfile.open(fileobj=runtime_output, mode="r:gz") as tar:
        assert set(tar.getnames()) == {"usr/bin/clang", "usr/lib/libtapi.dylib"}
    deps_output = io.BytesIO()
    with tarfile.open(fileobj=deps_output, mode="w:gz", compresslevel=1) as tar:
        deps_result = scan_payload(
            LimitedReader(io.BytesIO(pbzx), len(pbzx)),
            tar,
            minimum_entries=3,
            minimum_file_bytes=1,
            path_selector=linker_dependencies_path,
            required_paths=("usr/lib/libcodedirectory.dylib", "usr/lib/libLTO.dylib", "usr/lib/libswiftDemangle.dylib"),
        )
    assert deps_result["emitted_entries"] == 3
    deps_output.seek(0)
    with tarfile.open(fileobj=deps_output, mode="r:gz") as tar:
        assert set(tar.getnames()) == {"usr/lib/libcodedirectory.dylib", "usr/lib/libLTO.dylib", "usr/lib/libswiftDemangle.dylib"}
    for bad in ("../etc/passwd", "./Library/../etc/passwd", "/absolute"):
        try:
            safe_cpio_path(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"unsafe Apple CPIO path accepted: {bad}")
    print("Apple CLTools selective stream self-test passed", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--profile", default=str(PROFILE_PATH), help="pinned Apple CLTools package profile")
    subset = parser.add_mutually_exclusive_group()
    subset.add_argument("--linker-runtime-only", action="store_true", help="emit only Apple clang and libtapi for a bounded Cloud CLT install")
    subset.add_argument("--linker-dependencies-only", action="store_true", help="emit only the pinned Apple ld runtime dylibs missing from a bounded CLT install")
    args = parser.parse_args()
    configure_profile(args.profile)
    if args.self_test:
        self_test()
        return 0
    try:
        result = fetch_and_stream(
            sys.stdout.buffer,
            linker_runtime_only=args.linker_runtime_only,
            linker_dependencies_only=args.linker_dependencies_only,
        )
    except (OSError, urllib.error.URLError, ValueError, EOFError, lzma.LZMAError, tarfile.TarError, zlib.error, subprocess.CalledProcessError) as exc:
        print(f"Apple CLTools selective stream failed: {exc}", file=sys.stderr, flush=True)
        return 1
    report = {key: value for key, value in result.items() if key != "selected_files"}
    print(json.dumps(report, sort_keys=True), file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
