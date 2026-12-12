#!/usr/bin/env python3
"""Check that QEMU reports clean-shutdown block flush errors in its exit code."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


FLUSH_ERROR = "VM shutdown failed with error"
WRITE_PATTERN = bytes([0x55]) * 512


def qmp_execute(stream, command, arguments=None):
    request = {"execute": command}
    if arguments is not None:
        request["arguments"] = arguments
    stream.write(json.dumps(request).encode() + b"\r\n")
    while True:
        response = json.loads(stream.readline())
        if "event" in response:
            continue
        if "error" in response:
            raise RuntimeError(f"QMP {command} failed: {response['error']}")
        return response.get("return")


def run_case(qemu, inject_flush_error):
    with tempfile.TemporaryDirectory(prefix="macemu-qemu-flush-") as temporary:
        root = Path(temporary)
        disk = root / "disk.raw"
        disk.write_bytes(bytes(4096))
        qmp = root / "qmp.sock"
        config = root / "blkdebug.conf"
        if inject_flush_error:
            config.write_text('[inject-error]\nevent = "flush_to_disk"\nerrno = "5"\n')
        else:
            config.write_text("")

        arguments = [
            qemu,
            "-machine", "none",
            "-nodefaults",
            "-display", "none",
            "-monitor", "none",
            "-serial", "none",
            "-qmp", f"unix:{qmp},server=on,wait=off",
            "-drive",
            f"if=none,format=raw,cache=writeback,file=blkdebug:{config}:{disk},id=drive0",
        ]
        process = subprocess.Popen(
            arguments,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 10
            client = socket.socket(socket.AF_UNIX)
            client.settimeout(5)
            try:
                while True:
                    if process.poll() is not None:
                        stdout, stderr = process.communicate()
                        raise RuntimeError(
                            f"QEMU exited before QMP connected ({process.returncode}); "
                            f"stdout={stdout!r}; stderr={stderr!r}"
                        )
                    try:
                        client.connect(str(qmp))
                        break
                    except (ConnectionRefusedError, FileNotFoundError):
                        if time.monotonic() >= deadline:
                            raise TimeoutError("QEMU did not open its QMP socket")
                        time.sleep(0.01)

                with client.makefile("rwb", buffering=0) as stream:
                    greeting = json.loads(stream.readline())
                    if "QMP" not in greeting:
                        raise RuntimeError(f"unexpected QMP greeting: {greeting}")
                    qmp_execute(stream, "qmp_capabilities")
                    qmp_execute(
                        stream,
                        "human-monitor-command",
                        {"command-line": 'qemu-io drive0 "write -P 0x55 0 512"'},
                    )
                    qmp_execute(stream, "quit")
            finally:
                client.close()

            process.wait(timeout=10)
            _, stderr = process.communicate()
            if disk.read_bytes()[:len(WRITE_PATTERN)] != WRITE_PATTERN:
                raise RuntimeError("QEMU did not persist the test block write")

            expected_exit = 1 if inject_flush_error else 0
            if process.returncode != expected_exit:
                raise RuntimeError(
                    f"flush_error={inject_flush_error}: expected exit {expected_exit}, "
                    f"got {process.returncode}; stderr={stderr!r}"
                )
            if inject_flush_error and FLUSH_ERROR not in stderr:
                raise RuntimeError(f"flush failure was not reported: {stderr!r}")
            print(
                f"flush_error={inject_flush_error} expected_exit={expected_exit} "
                f"actual_exit={process.returncode}"
            )
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()


def main():
    qemu = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("QEMU", "qemu-system-aarch64")
    run_case(qemu, inject_flush_error=False)
    run_case(qemu, inject_flush_error=True)


if __name__ == "__main__":
    main()
