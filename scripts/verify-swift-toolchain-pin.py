#!/usr/bin/env python3
"""Stream and verify the pinned Swift.org macOS toolchain without saving it."""

import hashlib
import sys
import time
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


URL = "https://download.swift.org/swift-6.2.4-release/xcode/swift-6.2.4-RELEASE/swift-6.2.4-RELEASE-osx.pkg"
HOST = "download.swift.org"
ETAG = '"762BFDD2230F6A9376DB8641CC7C84FE"'
SIZE_BYTES = 1_727_023_063
SHA256 = "9c94637fda8312901a08e572a651c3a18a672689ad867f96c9257b43775159e9"
CHUNK_BYTES = 1 << 20


class SameHostHTTPSRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlsplit(newurl)
        if parsed.scheme != "https" or parsed.hostname != HOST or parsed.username or parsed.password:
            raise URLError("toolchain redirect left the pinned HTTPS host")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def main() -> int:
    request = Request(
        URL,
        headers={
            "Accept-Encoding": "identity",
            "If-Match": ETAG,
            "User-Agent": "macemu-swift-toolchain-pin-verifier/1",
        },
    )
    opener = build_opener(SameHostHTTPSRedirect())
    digest = hashlib.sha256()
    received = 0
    next_report = 256 << 20
    started = time.monotonic()
    try:
        with opener.open(request, timeout=60) as response:
            parsed = urlsplit(response.geturl())
            if response.status != 200 or parsed.scheme != "https" or parsed.hostname != HOST:
                raise ValueError("toolchain response status or final HTTPS host is invalid")
            if response.headers.get("ETag") != ETAG:
                raise ValueError("toolchain response ETag does not match the pinned object")
            if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise ValueError("toolchain response used an unexpected content encoding")
            try:
                content_length = int(response.headers["Content-Length"])
            except (KeyError, ValueError) as exc:
                raise ValueError("toolchain response omitted a valid Content-Length") from exc
            if content_length != SIZE_BYTES:
                raise ValueError("toolchain response length does not match the pinned artifact")
            print(f"HTTP {response.status}; ETag {ETAG}; bytes {content_length}", flush=True)
            while True:
                chunk = response.read(CHUNK_BYTES)
                if not chunk:
                    break
                digest.update(chunk)
                received += len(chunk)
                if received >= next_report:
                    print(f"streamed {received} bytes", flush=True)
                    next_report += 256 << 20
    except (OSError, URLError, ValueError) as exc:
        print(f"verification failed: {exc}", file=sys.stderr)
        return 1

    actual = digest.hexdigest()
    elapsed = time.monotonic() - started
    if received != SIZE_BYTES or actual != SHA256:
        print(
            f"verification failed: received={received} sha256={actual}",
            file=sys.stderr,
        )
        return 1
    print(f"verified {received} bytes sha256={actual} in {elapsed:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
