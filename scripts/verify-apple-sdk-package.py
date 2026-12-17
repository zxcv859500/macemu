#!/usr/bin/env python3
"""Verify a profile-pinned Apple macOS SDK package without installing it."""

import argparse
import base64
import bz2
import hashlib
import json
import lzma
import os
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path
from urllib.parse import urlsplit


PROFILE = Path(__file__).resolve().parents[1] / "profiles/toolchains/apple-macos15.5-sdk.json"
CHUNK_BYTES = 1 << 20
MAX_CATALOG_BYTES = 16 << 20
MAX_TOC_BYTES = 16 << 20
MAX_XAR_ENTRY_BYTES = 128 << 20
DSIG = "http://www.w3.org/2000/09/xmldsig#"


class SameHostHTTPSRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed_hosts):
        super().__init__()
        self.allowed_hosts = {host.lower() for host in allowed_hosts}

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlsplit(newurl)
        if (
            parsed.scheme != "https"
            or parsed.hostname is None
            or parsed.hostname.lower() not in self.allowed_hosts
            or parsed.username
            or parsed.password
            or parsed.port not in (None, 443)
        ):
            raise urllib.error.URLError("Apple SDK source redirect left the HTTPS allowlist")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def load_profile(path):
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate profile field: {key}")
            result[key] = value
        return result

    with open(path, "r", encoding="utf-8") as source:
        profile = json.load(source, object_pairs_hook=unique_pairs)
    if profile.get("schema_version") != 1 or not profile.get("profile_id", "").startswith("apple-clt-sdk-macos-"):
        raise ValueError("unsupported Apple SDK profile")
    return profile


def _opener(profile):
    return urllib.request.build_opener(SameHostHTTPSRedirect(profile["source_hosts"]))


def _validate_source_url(url, allowed_hosts):
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.hostname is None
        or parsed.hostname.lower() not in {host.lower() for host in allowed_hosts}
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 443)
    ):
        raise ValueError("Apple SDK source URL is outside the HTTPS host allowlist")


def fetch_bytes(opener, url, allowed_hosts, *, etag=None, expected_size=None, expected_sha256=None):
    _validate_source_url(url, allowed_hosts)
    headers = {"Accept-Encoding": "identity", "User-Agent": "macemu-apple-sdk-verifier/1"}
    if etag:
        headers["If-Match"] = etag
    request = urllib.request.Request(url, headers=headers)
    with opener.open(request, timeout=60) as response:
        final = urlsplit(response.geturl())
        if response.status != 200:
            raise ValueError("Apple SDK metadata response status or URL is invalid")
        _validate_source_url(response.geturl(), allowed_hosts)
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise ValueError("Apple SDK metadata used unexpected content encoding")
        if etag and response.headers.get("ETag") != etag:
            raise ValueError("Apple SDK metadata ETag does not match the profile")
        if expected_size is not None and int(response.headers.get("Content-Length", "-1")) != expected_size:
            raise ValueError("Apple SDK metadata length does not match the profile")
        body = response.read(MAX_CATALOG_BYTES + 1)
        if len(body) > MAX_CATALOG_BYTES:
            raise ValueError("Apple SDK metadata exceeded the bounded response size")
    if expected_size is not None and len(body) != expected_size:
        raise ValueError("Apple SDK metadata body length does not match the profile")
    if expected_sha256 and hashlib.sha256(body).hexdigest() != expected_sha256:
        raise ValueError("Apple SDK metadata SHA-256 does not match the profile")
    return body


def download_package(opener, package, path, allowed_hosts):
    _validate_source_url(package["url"], allowed_hosts)
    request = urllib.request.Request(
        package["url"],
        headers={
            "Accept-Encoding": "identity",
            "If-Match": package["etag"],
            "User-Agent": "macemu-apple-sdk-verifier/1",
        },
    )
    digest = hashlib.sha256()
    received = 0
    with opener.open(request, timeout=60) as response, open(path, "xb") as output:
        final = urlsplit(response.geturl())
        if response.status != 200:
            raise ValueError("Apple SDK package response status or final host is invalid")
        _validate_source_url(response.geturl(), allowed_hosts)
        if final.hostname.lower() != "swcdn.apple.com":
            raise ValueError("Apple SDK package response left the pinned CDN host")
        if response.headers.get("ETag") != package["etag"]:
            raise ValueError("Apple SDK package ETag does not match the profile")
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise ValueError("Apple SDK package used unexpected content encoding")
        if int(response.headers.get("Content-Length", "-1")) != package["size_bytes"]:
            raise ValueError("Apple SDK package response length does not match the profile")
        while True:
            block = response.read(CHUNK_BYTES)
            if not block:
                break
            received += len(block)
            if received > package["size_bytes"]:
                raise ValueError("Apple SDK package exceeded its pinned size")
            output.write(block)
            digest.update(block)
    if received != package["size_bytes"] or digest.hexdigest() != package["sha256"]:
        raise ValueError(f"Apple SDK package digest mismatch: bytes={received} sha256={digest.hexdigest()}")
    return received


def sha256_fingerprint(openssl, cert_path):
    result = subprocess.run(
        [openssl, "x509", "-inform", "DER", "-in", str(cert_path), "-noout", "-fingerprint", "-sha256"],
        check=True,
        capture_output=True,
        text=True,
    )
    value = result.stdout.strip().rsplit("=", 1)[-1].replace(":", "").lower()
    if len(value) != 64:
        raise ValueError("OpenSSL returned an invalid certificate fingerprint")
    return value


def sha1_fingerprint(openssl, cert_path):
    result = subprocess.run(
        [openssl, "x509", "-inform", "DER", "-in", str(cert_path), "-noout", "-fingerprint", "-sha1"],
        check=True,
        capture_output=True,
        text=True,
    )
    value = result.stdout.strip().rsplit("=", 1)[-1].replace(":", "").lower()
    if len(value) != 40:
        raise ValueError("OpenSSL returned an invalid SHA-1 certificate fingerprint")
    return value


def _read_at(source, offset, size):
    if offset < 0 or size < 0 or size > MAX_XAR_ENTRY_BYTES:
        raise ValueError("XAR range is outside the bounded parser limits")
    source.seek(offset)
    data = source.read(size)
    if len(data) != size:
        raise ValueError("XAR member is truncated")
    return data


def _xar_data_file(toc, name):
    for entry in toc.findall("./file"):
        if entry.findtext("name") == name:
            data = entry.find("data")
            if data is None:
                break
            return data
    raise ValueError(f"XAR package is missing {name}")


def verify_xar_signature(package_path, profile, opener, scratch, openssl):
    with open(package_path, "rb") as source:
        header = source.read(28)
        if len(header) != 28:
            raise ValueError("XAR header is truncated")
        magic, header_size, version, compressed_size, uncompressed_size, checksum_algorithm = struct.unpack(">4sHHQQI", header)
        if magic != b"xar!" or header_size != 28 or version != 1 or checksum_algorithm != 1:
            raise ValueError("unsupported XAR header")
        if compressed_size > MAX_TOC_BYTES or uncompressed_size > MAX_TOC_BYTES:
            raise ValueError("XAR table of contents exceeds its bound")
        source.seek(header_size)
        compressed_toc = source.read(compressed_size)
        if len(compressed_toc) != compressed_size:
            raise ValueError("XAR compressed table of contents is truncated")
        try:
            toc_bytes = zlib.decompress(compressed_toc)
        except zlib.error as exc:
            raise ValueError(f"XAR table of contents decompression failed: {exc}") from exc
        if len(toc_bytes) != uncompressed_size:
            raise ValueError("XAR table of contents size does not match its header")
        root = ET.fromstring(toc_bytes)
        if root.tag != "xar":
            raise ValueError("XAR table of contents has an unexpected root")
        toc = root.find("toc")
        if toc is None:
            raise ValueError("XAR table of contents section is missing")

        checksum = toc.find("checksum")
        signature = toc.find("signature")
        if checksum is None or checksum.get("style") != "sha1" or signature is None or signature.get("style") != "RSA":
            raise ValueError("XAR checksum or signature algorithm differs from the profile")
        heap_start = header_size + compressed_size
        checksum_bytes = _read_at(source, heap_start + int(checksum.findtext("offset")), int(checksum.findtext("size")))
        if checksum_bytes != hashlib.sha1(compressed_toc).digest():
            raise ValueError("XAR SHA-1 checksum does not cover the compressed table of contents")
        checksum_hex = checksum_bytes.hex()
        if checksum_hex != profile["package"]["catalog_xar_toc_sha1"]:
            raise ValueError("Apple catalog digest does not match the signed XAR TOC checksum")
        signature_bytes = _read_at(source, heap_start + int(signature.findtext("offset")), int(signature.findtext("size")))
        key_info = signature.find(f"{{{DSIG}}}KeyInfo")
        cert_nodes = key_info.findall(f".//{{{DSIG}}}X509Certificate") if key_info is not None else []
        if len(cert_nodes) != 3:
            raise ValueError("XAR signature certificate chain has an unexpected length")
        cert_paths = []
        for index, node in enumerate(cert_nodes):
            cert_text = "".join((node.text or "").split())
            cert = base64.b64decode(cert_text, validate=True)
            path = scratch / f"xar-cert-{index}.der"
            path.write_bytes(cert)
            cert_paths.append(path)
        leaf, intermediate, embedded_root = cert_paths
        signer = profile["xar_signature"]
        if sha1_fingerprint(openssl, leaf) != signer["leaf_sha1"]:
            raise ValueError("XAR signer SHA-1 fingerprint does not match the profile")
        if sha256_fingerprint(openssl, leaf) != signer["leaf_sha256"]:
            raise ValueError("XAR signer SHA-256 fingerprint does not match the profile")
        if sha256_fingerprint(openssl, intermediate) != signer["intermediate_sha256"]:
            raise ValueError("XAR intermediate certificate does not match the profile")
        if sha256_fingerprint(openssl, embedded_root) != signer["apple_root_sha256"]:
            raise ValueError("embedded Apple root certificate does not match the pinned root")

        official_root_bytes = fetch_bytes(
            opener,
            signer["apple_root_url"],
            profile["source_hosts"],
            expected_sha256=signer["apple_root_sha256"],
        )
        official_root = scratch / "AppleIncRootCertificate.cer"
        official_root.write_bytes(official_root_bytes)
        if sha256_fingerprint(openssl, official_root) != signer["apple_root_sha256"]:
            raise ValueError("official Apple root certificate fingerprint does not match")

        pem_paths = []
        for index, der_path in enumerate((leaf, intermediate, official_root)):
            pem_path = scratch / f"xar-cert-{index}.pem"
            subprocess.run(
                [openssl, "x509", "-inform", "DER", "-in", str(der_path), "-out", str(pem_path)],
                check=True,
                capture_output=True,
                text=True,
            )
            pem_paths.append(pem_path)
        chain = subprocess.run(
            [openssl, "verify", "-CAfile", str(pem_paths[2]), "-untrusted", str(pem_paths[1]), str(pem_paths[0])],
            check=True,
            capture_output=True,
            text=True,
        )
        if not chain.stdout.strip().endswith(": OK"):
            raise ValueError("OpenSSL did not accept the Apple Software Update certificate chain")
        public_key = scratch / "xar-signer-public.pem"
        subprocess.run(
            [openssl, "x509", "-inform", "DER", "-in", str(leaf), "-pubkey", "-noout", "-out", str(public_key)],
            check=True,
            capture_output=True,
            text=True,
        )
        signature_path = scratch / "xar-signature.bin"
        signature_path.write_bytes(signature_bytes)
        toc_path = scratch / "xar-compressed-toc.bin"
        toc_path.write_bytes(compressed_toc)
        subprocess.run(
            [openssl, "dgst", "-sha1", "-verify", str(public_key), "-signature", str(signature_path), str(toc_path)],
            check=True,
            capture_output=True,
            text=True,
        )

        payload_data = _xar_data_file(toc, "Payload")
        info_data = _xar_data_file(toc, "PackageInfo")
        payload_offset = heap_start + int(payload_data.findtext("offset"))
        payload_size = int(payload_data.findtext("length"))
        package_info_offset = heap_start + int(info_data.findtext("offset"))
        package_info_length = int(info_data.findtext("length"))
        payload_archived = payload_data.find("archived-checksum")
        info_archived = info_data.find("archived-checksum")
        if payload_archived is None or payload_archived.get("style") != "sha1" or info_archived is None or info_archived.get("style") != "sha1":
            raise ValueError("XAR package member checksums are missing or unsupported")
        payload_sha1 = hash_range(source, payload_offset, payload_size, "sha1")
        if payload_sha1 != payload_archived.text:
            raise ValueError("XAR Payload archived checksum does not match")
        compressed_info = _read_at(source, package_info_offset, package_info_length)
        if hashlib.sha1(compressed_info).hexdigest() != info_archived.text:
            raise ValueError("XAR PackageInfo archived checksum does not match")
        extracted_info = bz2.decompress(compressed_info)
        extracted_checksum = info_data.find("extracted-checksum")
        if extracted_checksum is None or hashlib.sha1(extracted_info).hexdigest() != extracted_checksum.text:
            raise ValueError("XAR PackageInfo extracted checksum does not match")
        package_info = ET.fromstring(extracted_info)
        payload_info = package_info.find("payload")
        expected_package = profile["package"]
        if (
            package_info.get("identifier") != expected_package["package_id"]
            or package_info.get("version") != expected_package["version"]
            or payload_info is None
            or int(payload_info.get("installKBytes", "-1")) != expected_package["install_kbytes"]
            or int(payload_info.get("numberOfFiles", "-1")) != expected_package["number_of_files"]
        ):
            raise ValueError("signed XAR PackageInfo identity does not match the profile")
    return payload_offset, payload_size


def hash_range(source, offset, size, algorithm):
    digest = hashlib.new(algorithm)
    source.seek(offset)
    remaining = size
    while remaining:
        block = source.read(min(remaining, CHUNK_BYTES))
        if not block:
            raise ValueError("XAR package member is truncated")
        digest.update(block)
        remaining -= len(block)
    return digest.hexdigest()


class CPIOStream:
    def __init__(self, chunks):
        self.chunks = iter(chunks)
        self.buffer = bytearray()

    def _fill(self, size):
        while len(self.buffer) < size:
            try:
                self.buffer.extend(next(self.chunks))
            except StopIteration:
                return

    def read(self, size):
        self._fill(size)
        if len(self.buffer) < size:
            raise ValueError("truncated CPIO stream")
        value = bytes(self.buffer[:size])
        del self.buffer[:size]
        return value

    def skip(self, size):
        while size:
            if not self.buffer:
                try:
                    self.buffer.extend(next(self.chunks))
                except StopIteration as exc:
                    raise ValueError("truncated CPIO member data") from exc
            take = min(size, len(self.buffer), CHUNK_BYTES)
            del self.buffer[:take]
            size -= take

    def drain_zero_padding(self):
        count = 0
        while True:
            if not self.buffer:
                try:
                    self.buffer.extend(next(self.chunks))
                except StopIteration:
                    break
            if any(self.buffer):
                raise ValueError("non-zero CPIO data follows the trailer")
            count += len(self.buffer)
            self.buffer.clear()
        return count


def make_odc_entry(name, payload=b"", mode=0o100644):
    raw_name = name.encode("utf-8") + b"\0"
    fields = ["000000", "000000", f"{mode:06o}", "000000", "000000", "000001", "000000", "00000000000", f"{len(raw_name):06o}", f"{len(payload):011o}"]
    return b"070707" + "".join(fields).encode("ascii") + raw_name + payload


def pbzx_chunks(source, offset, size):
    end = offset + size
    source.seek(offset)
    if source.read(4) != b"pbzx":
        raise ValueError("Apple SDK Payload is not PBZX")
    header = source.read(8)
    if len(header) != 8:
        raise ValueError("PBZX header is truncated")
    (flags,) = struct.unpack(">Q", header)
    while flags & (1 << 24):
        if source.tell() + 16 > end:
            raise ValueError("PBZX chunk header exceeds the Payload boundary")
        chunk_header = source.read(16)
        if len(chunk_header) != 16:
            raise ValueError("PBZX chunk header is truncated")
        flags, chunk_size = struct.unpack(">QQ", chunk_header)
        if chunk_size == 0 or chunk_size > end - source.tell():
            raise ValueError("PBZX chunk size exceeds the Payload boundary")
        compressed = source.read(chunk_size)
        if len(compressed) != chunk_size:
            raise ValueError("PBZX chunk is truncated")
        if compressed.startswith(b"\xfd7zXZ\x00"):
            yield lzma.decompress(compressed)
        else:
            yield compressed
    if source.tell() != end:
        raise ValueError("PBZX stream did not end at the XAR Payload boundary")


def scan_sdk_payload(source, payload_offset, payload_size, profile):
    return scan_cpio_stream(CPIOStream(pbzx_chunks(source, payload_offset, payload_size)), profile)


def scan_cpio_stream(stream, profile):
    sdk = profile["sdk"]
    expected_root = sdk["path"]
    entry_count = 0
    sdk_entries = 0
    sdk_file_bytes = 0
    settings_bytes = None
    saw_trailer = False
    while True:
        header = stream.read(76)
        if header[:6] != b"070707":
            raise ValueError("Apple SDK Payload uses an unsupported CPIO format")
        try:
            mode = int(header[18:24], 8)
            name_size = int(header[59:65], 8)
            file_size = int(header[65:76], 8)
        except ValueError as exc:
            raise ValueError("Apple SDK CPIO header contains invalid octal fields") from exc
        if name_size < 2 or name_size > 4096:
            raise ValueError("Apple SDK CPIO path exceeds its bound")
        raw_name = stream.read(name_size)
        if not raw_name.endswith(b"\0"):
            raise ValueError("Apple SDK CPIO path is not NUL terminated")
        path = raw_name[:-1].decode("utf-8", "strict")
        if path == "TRAILER!!!":
            if file_size != 0:
                raise ValueError("Apple SDK CPIO trailer is not empty")
            saw_trailer = True
            break
        entry_count += 1
        normalized = path[2:] if path.startswith("./") else path
        normalized = normalized.rstrip("/")
        if normalized == expected_root or normalized.startswith(expected_root + "/"):
            sdk_entries += 1
            sdk_file_bytes += file_size
            if normalized == expected_root + "/SDKSettings.plist":
                if settings_bytes is not None or file_size > 2_000_000:
                    raise ValueError("SDKSettings.plist is duplicated or oversized")
                settings_bytes = stream.read(file_size)
                continue
        stream.skip(file_size)
    if not saw_trailer:
        raise ValueError("Apple SDK CPIO trailer is missing")
    padding = stream.drain_zero_padding()
    for key, actual in (
        ("cpio_entry_count", entry_count),
        ("entry_count", sdk_entries),
        ("payload_entry_bytes", sdk_file_bytes),
    ):
        if key in sdk and actual != sdk[key]:
            raise ValueError(f"Apple SDK CPIO {key} does not match the profile")
    if settings_bytes is None:
        raise ValueError("Apple SDKSettings.plist is missing")
    settings = plistlib.loads(settings_bytes)
    supported = settings.get("SupportedTargets", {}).get("macosx", {})
    expected_valid_target = sdk.get("valid_macos_deployment_target_include", "14.6")
    if (
        settings.get("Version") != sdk["version"]
        or supported.get("MinimumDeploymentTarget") != sdk["minimum_deployment_target"]
        or expected_valid_target not in supported.get("ValidDeploymentTargets", [])
        or "arm64" not in supported.get("Archs", [])
    ):
        raise ValueError("Apple SDKSettings do not match the pinned version, deployment target, or arm64 support")
    return entry_count, sdk_entries, sdk_file_bytes, padding, settings


def _validate_catalog(profile, body):
    catalog = plistlib.loads(body)
    product_id = profile["catalog"]["product_id"]
    product = catalog.get("Products", {}).get(product_id)
    if product is None:
        raise ValueError(f"Apple catalog no longer lists product {product_id}")
    post_date = product.get("PostDate")
    if hasattr(post_date, "strftime"):
        post_date = post_date.strftime("%Y-%m-%d %H:%M:%S")
    if post_date != profile["catalog"]["post_date"]:
        raise ValueError("Apple catalog product date changed")
    package = profile["package"]
    selected = [item for item in product.get("Packages", []) if item.get("URL") == package["url"]]
    if len(selected) != 1:
        raise ValueError("Apple catalog does not contain exactly one pinned SDK package URL")
    selected = selected[0]
    if (
        selected.get("Size") != package["size_bytes"]
        or selected.get("Digest") != package["catalog_xar_toc_sha1"]
        or selected.get("MetadataURL") != package["metadata_url"]
        or product.get("Distributions", {}).get("English") != profile["distribution"]["url"]
    ):
        raise ValueError("Apple catalog package identity or metadata does not match the profile")
    return catalog


def _validate_distribution(profile, body):
    root = ET.fromstring(body)
    if root.tag != "installer-gui-script":
        raise ValueError("Apple CLT distribution root is unexpected")
    options = root.find("options")
    if options is None:
        raise ValueError("Apple CLT distribution omitted host architectures")
    architectures = sorted(filter(None, options.get("hostArchitectures", "").split(",")))
    expected = sorted(profile["distribution"]["host_architectures"])
    if architectures != expected:
        raise ValueError("Apple CLT distribution host architectures changed")
    pkg = profile["package"]
    matches = [node for node in root.iter("pkg-ref") if node.get("id") == pkg["package_id"] and node.get("version")]
    if len(matches) != 1 or matches[0].get("version") != pkg["version"] or int(matches[0].get("installKBytes", "-1")) != pkg["install_kbytes"]:
        raise ValueError("Apple CLT distribution package receipt metadata changed")


def _validate_metadata(profile, body):
    root = ET.fromstring(body)
    pkg = profile["package"]
    payload = root.find("payload")
    if (
        root.tag != "pkg-info"
        or root.get("identifier") != pkg["package_id"]
        or root.get("version") != pkg["version"]
        or payload is None
        or int(payload.get("installKBytes", "-1")) != pkg["install_kbytes"]
        or int(payload.get("numberOfFiles", "-1")) != pkg["number_of_files"]
    ):
        raise ValueError("Apple PackageInfo metadata does not match the profile")


def audit(profile_path=PROFILE, scratch_dir=None):
    profile = load_profile(profile_path)
    opener = _opener(profile)
    catalog = profile["catalog"]
    catalog_body = fetch_bytes(
        opener,
        catalog["url"],
        profile["source_hosts"],
        etag=catalog["etag"],
        expected_size=catalog["size_bytes"],
        expected_sha256=catalog["sha256"],
    )
    _validate_catalog(profile, catalog_body)
    dist = profile["distribution"]
    distribution_body = fetch_bytes(
        opener,
        dist["url"],
        profile["source_hosts"],
        etag=dist["etag"],
        expected_size=dist["size_bytes"],
        expected_sha256=dist["sha256"],
    )
    _validate_distribution(profile, distribution_body)
    package = profile["package"]
    metadata_body = fetch_bytes(
        opener,
        package["metadata_url"],
        profile["source_hosts"],
        etag=package["metadata_etag"],
        expected_size=package["metadata_size_bytes"],
        expected_sha256=package["metadata_sha256"],
    )
    _validate_metadata(profile, metadata_body)

    selected_scratch = scratch_dir or ("/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK) else tempfile.gettempdir())
    if not os.path.isabs(selected_scratch) or not os.path.isdir(selected_scratch) or not os.access(selected_scratch, os.W_OK):
        raise ValueError("scratch directory must be an existing writable absolute path")
    openssl = shutil.which("openssl")
    if not openssl:
        raise ValueError("openssl is required to verify the Apple package signature")
    with tempfile.TemporaryDirectory(prefix="macemu-sdk-audit-", dir=selected_scratch) as temp:
        scratch = Path(temp)
        package_path = scratch / "CLTools_macOSNMOS_SDK.pkg"
        received = download_package(opener, package, package_path, profile["source_hosts"])
        payload_offset, payload_size = verify_xar_signature(package_path, profile, opener, scratch, openssl)
        with open(package_path, "rb") as source:
            cpio_entries, sdk_entries, payload_bytes, padding, settings = scan_sdk_payload(source, payload_offset, payload_size, profile)

    valid_target = profile["sdk"].get("valid_macos_deployment_target_include", "14.6")
    print(f"Apple catalog product {catalog['product_id']} lists the pinned SDK package; catalog SHA-256 {catalog['sha256']}")
    print(f"Package: {received} bytes SHA-256 {package['sha256']}")
    print(f"XAR TOC SHA-1 {package['catalog_xar_toc_sha1']}; RSA signature and Apple certificate chain verified")
    print(f"Receipt {package['package_id']} version {package['version']}; host architectures arm64,x86_64")
    print(f"SDK MacOSX{profile['sdk']['version']}.sdk: {sdk_entries} entries, {payload_bytes} entry bytes; CPIO archive {cpio_entries} entries with {padding} zero padding bytes")
    print(f"SDK deployment range {settings['SupportedTargets']['macosx']['MinimumDeploymentTarget']} through {settings['SupportedTargets']['macosx']['MaximumDeploymentTarget']}; arm64 supported; target {valid_target} is valid")
    print("Package was verified in temporary scratch storage and not installed.")
    return 0


def self_test():
    settings = plistlib.dumps({
        "Version": "15.5",
        "SupportedTargets": {"macosx": {"MinimumDeploymentTarget": "10.13", "MaximumDeploymentTarget": "15.5.99", "ValidDeploymentTargets": ["14.6"], "Archs": ["arm64"]}},
    })
    root = "Library/Developer/CommandLineTools/SDKs/MacOSX15.5.sdk"
    stream = CPIOStream([
        make_odc_entry(root, mode=0o040755)
        + make_odc_entry(root + "/SDKSettings.plist", settings)
        + make_odc_entry("TRAILER!!!", mode=0)
    ])
    profile = {"sdk": {
        "path": root,
        "version": "15.5",
        "minimum_deployment_target": "10.13",
        "entry_count": 2,
        "cpio_entry_count": 2,
        "payload_entry_bytes": len(settings),
    }}
    entries, sdk_entries, size, padding, parsed = scan_cpio_stream(stream, profile)
    assert entries == 2 and sdk_entries == 2 and size == len(settings) and padding == 0
    assert parsed["Version"] == "15.5"
    print("self-test passed: odc CPIO framing, SDK path, settings, and deployment-target fixture")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", default=str(PROFILE), help="pinned SDK profile JSON")
    parser.add_argument("--scratch-dir", help="temporary package directory; defaults to /dev/shm when available")
    parser.add_argument("--self-test", action="store_true", help="run local parser fixtures only")
    args = parser.parse_args()
    try:
        return self_test() if args.self_test else audit(args.profile, args.scratch_dir)
    except (OSError, urllib.error.URLError, ValueError, ET.ParseError, plistlib.InvalidFileException, lzma.LZMAError, subprocess.CalledProcessError) as exc:
        print(f"Apple SDK verification failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
