#!/usr/bin/env python3
"""Verify guest-initiated ARM64 poweroff and clean QEMU process exit."""

import argparse
import gzip
import hashlib
import json
import os
import select
import socket
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path


ALPINE_BASE = "https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/aarch64/netboot"
PINNED_INPUTS = {
    "kernel": ("vmlinuz-lts", "1fd263aa52f56210dc314f4d128a31734faffd68bc9674b8b10f742488f42f83"),
    "initramfs": ("initramfs-lts", "3a15c5b9bdef86b3a4762d7988e61be9c78da4503a67f2c4ab56838742ee6470"),
}
POWEROFF_INIT = b"#!/bin/sh\necho MACEMU_GUEST_POWEROFF_TEST\nexec /bin/busybox poweroff -f\n"


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def obtain_input(name, path, directory):
    filename, expected = PINNED_INPUTS[name]
    if path is None:
        path = directory / filename
        request = urllib.request.Request(f"{ALPINE_BASE}/{filename}")
        with urllib.request.urlopen(request, timeout=60) as response, open(path, "wb") as output:
            if response.status != 200:
                raise RuntimeError(f"download {filename}: HTTP {response.status}")
            while True:
                block = response.read(1024 * 1024)
                if not block:
                    break
                output.write(block)
    path = Path(path).resolve(strict=True)
    actual = sha256_file(path)
    if actual != expected:
        raise RuntimeError(f"{name} SHA-256 mismatch: expected {expected}, got {actual}")
    return path, actual


def unpack_newc(data):
    entries = []
    offset = 0
    while offset < len(data):
        while offset < len(data) and data[offset] == 0:
            offset += 1
        if offset == len(data):
            break
        header = data[offset : offset + 110]
        if len(header) != 110 or header[:6] not in (b"070701", b"070702"):
            raise RuntimeError(f"unsupported initramfs cpio data at byte {offset}")
        fields = [int(header[pos : pos + 8], 16) for pos in range(6, 110, 8)]
        file_size, name_size = fields[6], fields[11]
        offset += 110
        if name_size < 1 or offset + name_size > len(data):
            raise RuntimeError("malformed initramfs cpio filename")
        name = data[offset : offset + name_size - 1]
        offset = (offset + name_size + 3) & ~3
        if name == b"TRAILER!!!":
            continue
        if offset + file_size > len(data):
            raise RuntimeError(f"truncated initramfs cpio entry {name!r}")
        payload = data[offset : offset + file_size]
        offset = (offset + file_size + 3) & ~3
        entries.append((name, fields, payload))
    return entries


def pack_newc(entries):
    output = bytearray()
    for name, fields, payload in entries:
        values = list(fields)
        values[6] = len(payload)
        values[11] = len(name) + 1
        output.extend(b"070701")
        output.extend("".join(f"{value:08x}" for value in values).encode())
        output.extend(name + b"\0")
        output.extend(b"\0" * ((-len(output)) & 3))
        output.extend(payload)
        output.extend(b"\0" * ((-len(output)) & 3))
    trailer_fields = [0] * 13
    trailer_fields[11] = len(b"TRAILER!!!") + 1
    output.extend(b"070701")
    output.extend("".join(f"{value:08x}" for value in trailer_fields).encode())
    output.extend(b"TRAILER!!!\0")
    output.extend(b"\0" * ((-len(output)) & 3))
    return bytes(output)


def make_poweroff_initramfs(source, destination):
    entries = unpack_newc(gzip.decompress(source.read_bytes()))
    init_indexes = [i for i, (name, _, _) in enumerate(entries) if name.lstrip(b"./") == b"init"]
    if not init_indexes:
        raise RuntimeError("pinned initramfs does not contain /init")
    index = init_indexes[-1]
    name, fields, _ = entries[index]
    fields = list(fields)
    fields[1] = 0o100755
    fields[2] = 0
    fields[3] = 0
    fields[4] = 1
    fields[5] = 0
    entries = [entry for i, entry in enumerate(entries) if i not in init_indexes]
    entries.append((name, fields, POWEROFF_INIT))
    with open(destination, "wb") as output:
        output.write(gzip.compress(pack_newc(entries), compresslevel=9, mtime=0))


def qmp_read_lines(connection, pending, timeout):
    ready, _, _ = select.select([connection], [], [], timeout)
    if ready:
        chunk = connection.recv(65536)
        if not chunk:
            raise ConnectionError("QEMU closed the QMP connection")
        pending.extend(chunk)
    lines = []
    while b"\n" in pending:
        line, _, rest = pending.partition(b"\n")
        pending[:] = rest
        lines.append(json.loads(line))
    return lines


def qmp_command(connection, pending, name, arguments=None):
    request = {"execute": name}
    if arguments is not None:
        request["arguments"] = arguments
    connection.sendall((json.dumps(request) + "\r\n").encode())
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        for message in qmp_read_lines(connection, pending, 0.1):
            if "event" in message:
                continue
            if "error" in message:
                raise RuntimeError(f"QMP {name} failed: {message['error']}")
            return message.get("return")
    raise TimeoutError(f"QMP {name} did not return before its deadline")


def connect_qmp(path, process, deadline):
    last_error = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"QEMU exited before QMP connected with status {process.returncode}")
        connection = socket.socket(socket.AF_UNIX)
        try:
            connection.connect(str(path))
            return connection
        except (ConnectionRefusedError, FileNotFoundError) as error:
            last_error = error
            connection.close()
            time.sleep(0.02)
    raise TimeoutError(f"QEMU did not open its QMP socket: {last_error}")


def run_poweroff_case(qemu, kernel, test_initramfs, timeout, inject_flush_error):
    with tempfile.TemporaryDirectory(prefix="macemu-guest-poweroff-") as temp:
        root = Path(temp)
        qmp_path = root / "qmp.sock"
        serial_path = root / "serial.log"
        stdout_path = root / "qemu.stdout"
        stderr_path = root / "qemu.stderr"
        disk_path = root / "disk.raw"
        blkdebug_path = root / "blkdebug.conf"
        disk_path.write_bytes(bytes(4096))
        if inject_flush_error:
            blkdebug_path.write_text('[inject-error]\nevent = "flush_to_disk"\nerrno = "5"\n')
        else:
            blkdebug_path.write_text("")
        args = [
            str(qemu), "-machine", "virt", "-nodefaults", "-nic", "none",
            "-cpu", "cortex-a57", "-accel", "tcg", "-m", "512M", "-smp", "1",
            "-kernel", str(kernel), "-initrd", str(test_initramfs),
            "-append", "console=ttyAMA0,115200 loglevel=0", "-display", "none",
            "-monitor", "none", "-serial", f"file:{serial_path}", "-no-reboot", "-S",
            "-qmp", f"unix:{qmp_path},server=on,wait=off",
            "-drive", f"if=none,format=raw,cache=writeback,file=blkdebug:{blkdebug_path}:{disk_path},id=drive0",
        ]
        allowed_env = ("PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "LANG", "LC_ALL", "TZ")
        child_env = {key: os.environ[key] for key in allowed_env if key in os.environ}
        child_env["HOME"] = str(root)
        child_env["TMPDIR"] = str(root)
        with open(stdout_path, "wb") as stdout, open(stderr_path, "wb") as stderr:
            process = subprocess.Popen(args, cwd=root, env=child_env, stdout=stdout, stderr=stderr)
            event = None
            try:
                connection = connect_qmp(qmp_path, process, time.monotonic() + 15)
                pending = bytearray()
                greeting = []
                while not greeting:
                    greeting = qmp_read_lines(connection, pending, 1)
                if not any("QMP" in message for message in greeting):
                    raise RuntimeError(f"unexpected QMP greeting: {greeting}")
                qmp_command(connection, pending, "qmp_capabilities")
                qmp_command(connection, pending, "human-monitor-command", {
                    "command-line": 'qemu-io drive0 "write -P 0x55 0 512"',
                })
                qmp_command(connection, pending, "cont")
                shutdown_deadline = time.monotonic() + timeout
                qmp_closed = False
                while time.monotonic() < shutdown_deadline and process.poll() is None:
                    if not qmp_closed:
                        try:
                            messages = qmp_read_lines(connection, pending, 0.1)
                        except ConnectionError:
                            qmp_closed = True
                            continue
                        for message in messages:
                            if message.get("event") == "SHUTDOWN":
                                event = message
                    else:
                        time.sleep(0.02)
                if process.poll() is None:
                    raise TimeoutError("QEMU did not exit after guest-initiated poweroff")
                drain_deadline = time.monotonic() + 0.25
                while not qmp_closed and time.monotonic() < drain_deadline:
                    try:
                        for message in qmp_read_lines(connection, pending, 0.05):
                            if message.get("event") == "SHUTDOWN":
                                event = message
                    except ConnectionError:
                        break
                connection.close()
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()

        serial = serial_path.read_bytes() if serial_path.exists() else b""
        stderr = stderr_path.read_bytes()[-65536:]
        if event is None or event.get("data", {}).get("guest") is not True:
            raise RuntimeError(f"missing SHUTDOWN guest=true event; serial={serial[-2048:]!r}; stderr={stderr!r}")
        expected_exit = 1 if inject_flush_error else 0
        if process.returncode != expected_exit:
            raise RuntimeError(f"flush_error={inject_flush_error}: expected QEMU exit {expected_exit}, got {process.returncode}; stderr={stderr!r}")
        if inject_flush_error and b"VM shutdown failed with error" not in stderr:
            raise RuntimeError(f"flush failure was not reported by QEMU cleanup: stderr={stderr!r}")
        if b"MACEMU_GUEST_POWEROFF_TEST" not in serial:
            raise RuntimeError(f"guest init marker missing from serial output: {serial[-2048:]!r}")
        disk_data = disk_path.read_bytes()
        if disk_data[:512] != bytes([0x55]) * 512:
            raise RuntimeError("QEMU did not persist the completed 512-byte test write")
        return {
            "flush_error_injected": inject_flush_error,
            "expected_exit_code": expected_exit,
            "qemu_exit_code": process.returncode,
            "qmp_shutdown_event": event,
            "guest_poweroff_marker_observed": True,
            "test_block_write_persisted": True,
            "serial_tail": serial[-4096:].decode(errors="replace"),
            "qemu_stderr_tail": stderr.decode(errors="replace"),
        }


def run_probe(qemu, kernel, initramfs, timeout):
    with tempfile.TemporaryDirectory(prefix="macemu-guest-poweroff-") as temp:
        test_initramfs = Path(temp) / "initramfs-poweroff"
        make_poweroff_initramfs(initramfs, test_initramfs)
        qemu_sha256 = sha256_file(qemu)
        cases = {
            "normal_flush": run_poweroff_case(qemu, kernel, test_initramfs, timeout, False),
            "injected_flush_error": run_poweroff_case(qemu, kernel, test_initramfs, timeout, True),
        }
        return {
            "schema_version": 1,
            "qemu_sha256": qemu_sha256,
            "guest_kernel_sha256": sha256_file(kernel),
            "guest_initramfs_sha256": sha256_file(initramfs),
            "test_initramfs_sha256": sha256_file(test_initramfs),
            "guest": "Alpine Linux ARM64 test initramfs",
            "cases": cases,
            "qualification_boundary": "Linux guest poweroff and QEMU flush-error status only; no macOS guest, root/aux tuple, or T24/M2 acceptance",
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qemu", help="absolute or relative path to qemu-system-aarch64")
    parser.add_argument("--kernel", help="use an existing kernel matching the pinned digest")
    parser.add_argument("--initramfs", help="use an existing initramfs matching the pinned digest")
    parser.add_argument("--timeout", type=int, default=60, help="guest shutdown deadline in seconds")
    args = parser.parse_args()
    qemu = Path(args.qemu).resolve(strict=True)
    if not os.access(qemu, os.X_OK) or args.timeout < 1 or args.timeout > 300:
        parser.error("QEMU must be executable and --timeout must be between 1 and 300")
    with tempfile.TemporaryDirectory(prefix="macemu-alpine-input-") as input_temp:
        input_dir = Path(input_temp)
        kernel, kernel_sha = obtain_input("kernel", args.kernel, input_dir)
        initramfs, initramfs_sha = obtain_input("initramfs", args.initramfs, input_dir)
        result = run_probe(qemu, kernel, initramfs, args.timeout)
        result["pinned_kernel_sha256"] = kernel_sha
        result["pinned_initramfs_sha256"] = initramfs_sha
        result["outcome"] = "passed"
        print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(json.dumps({"outcome": "failed", "error": str(error)}, indent=2), file=os.sys.stderr)
        raise SystemExit(1)
