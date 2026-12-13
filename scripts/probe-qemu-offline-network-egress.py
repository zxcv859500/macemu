#!/usr/bin/env python3
"""Probe restricted QEMU IPv4 egress with pinned Alpine ARM64 initramfs inputs."""

import argparse
import gzip
import hashlib
import json
import os
import socket
import socketserver
import struct
import subprocess
import threading
import tempfile
import time
import urllib.request
from pathlib import Path


ALPINE_BASE = "https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/aarch64/netboot"
PINNED_INPUTS = {
    "kernel": ("vmlinuz-lts", "1fd263aa52f56210dc314f4d128a31734faffd68bc9674b8b10f742488f42f83"),
    "initramfs": ("initramfs-lts", "3a15c5b9bdef86b3a4762d7988e61be9c78da4503a67f2c4ab56838742ee6470"),
}
NETWORK_INIT = b"""#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
busybox mount -t proc proc /proc
busybox mount -t sysfs sysfs /sys
modprobe virtio_pci
modprobe virtio_net
busybox ifconfig eth0 10.0.2.15 netmask 255.255.255.0 up || { echo MACEMU_NETWORK_SETUP_FAILED; busybox poweroff -f; }
busybox route add default gw 10.0.2.2 || { echo MACEMU_NETWORK_SETUP_FAILED; busybox poweroff -f; }
echo MACEMU_NETWORK_READY
busybox ip route
echo MACEMU_HOST_FORWARD_LISTENER_READY
# Keep the guest listener alive while the host retries the initial boot race.
busybox nc -l -p 39800 &
host_forward_pid=$!
busybox sleep 8
kill "$host_forward_pid" || true
wait "$host_forward_pid"
busybox nslookup example.com 1.1.1.1
dns_rc=$?
if [ "$dns_rc" -eq 0 ]; then echo MACEMU_DNS_UDP_EGRESS_ALLOWED; else echo MACEMU_DNS_UDP_EGRESS_BLOCKED; fi
busybox nc -z -w 3 1.1.1.1 443
tcp_rc=$?
if [ "$tcp_rc" -eq 0 ]; then echo MACEMU_TCP_EGRESS_ALLOWED; else echo MACEMU_TCP_EGRESS_BLOCKED; fi
udp_reply=$(echo MACEMU_LOCAL_UDP_PING | busybox nc -u -w 2 -p 39001 __LOCAL_SERVICE_HOST__ __LOCAL_UDP_PORT__)
case "$udp_reply" in *MACEMU_LOCAL_UDP_OK*) echo MACEMU_LOCAL_UDP_REACHABLE;; *) echo MACEMU_LOCAL_UDP_BLOCKED;; esac
if busybox nc -z -w 2 __LOCAL_SERVICE_HOST__ __LOCAL_TCP_PORT__; then echo MACEMU_LOCAL_TCP_REACHABLE; else echo MACEMU_LOCAL_TCP_BLOCKED; fi
echo MACEMU_NETWORK_PROBE_COMPLETE
exec busybox poweroff -f
"""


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


def make_network_initramfs(source, destination, local_host, tcp_port, udp_port):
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
    if not any(entry_name.lstrip(b"./") == b"dev/null" for entry_name, _, _ in entries):
        # BusyBox ash redirects a background job's stdin to /dev/null.
        null_name = b"dev/null"
        null_fields = [0] * 13
        null_fields[0] = max((entry_fields[0] for _, entry_fields, _ in entries), default=0) + 1
        null_fields[1] = 0o020666
        null_fields[4] = 1
        null_fields[9] = 1
        null_fields[10] = 3
        null_fields[11] = len(null_name) + 1
        entries.append((null_name, null_fields, b""))
    init_script = NETWORK_INIT.replace(b"__LOCAL_SERVICE_HOST__", local_host.encode())
    init_script = init_script.replace(b"__LOCAL_TCP_PORT__", str(tcp_port).encode())
    init_script = init_script.replace(b"__LOCAL_UDP_PORT__", str(udp_port).encode())
    entries.append((name, fields, init_script))
    with open(destination, "wb") as output:
        output.write(gzip.compress(pack_newc(entries), compresslevel=9, mtime=0))



class _LocalTCPProbeHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"MACEMU_LOCAL_TCP_OK\n")


class _LocalUDPProbeHandler(socketserver.BaseRequestHandler):
    def handle(self):
        _, server_socket = self.request
        server_socket.sendto(b"MACEMU_LOCAL_UDP_OK", self.client_address)


def start_local_services():
    tcp_server = socketserver.ThreadingTCPServer(("0.0.0.0", 0), _LocalTCPProbeHandler)
    udp_server = socketserver.ThreadingUDPServer(("0.0.0.0", 0), _LocalUDPProbeHandler)
    tcp_server.daemon_threads = True
    udp_server.daemon_threads = True
    threading.Thread(target=tcp_server.serve_forever, daemon=True).start()
    threading.Thread(target=udp_server.serve_forever, daemon=True).start()
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("1.1.1.1", 53))
        local_host = probe.getsockname()[0]
    finally:
        probe.close()
    return local_host, tcp_server, udp_server


def allocate_loopback_port():
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]
    finally:
        probe.close()


def run_case(qemu, kernel, test_initramfs, timeout, scratch, restrict, local_host, tcp_port, udp_port):
    with tempfile.TemporaryDirectory(prefix="macemu-network-egress-", dir=scratch) as temp:
        root = Path(temp)
        serial_path = root / "serial.log"
        stdout_path = root / "qemu.stdout"
        stderr_path = root / "qemu.stderr"
        restrict_value = "on" if restrict else "off"
        host_forward_port = allocate_loopback_port()
        args = [
            str(qemu), "-machine", "virt", "-nodefaults", "-cpu", "cortex-a57",
            "-accel", "tcg", "-m", "512M", "-smp", "1",
            "-kernel", str(kernel), "-initrd", str(test_initramfs),
            "-append", "console=ttyAMA0,115200 rdinit=/init loglevel=0",
            "-netdev", f"user,id=macemu-net0,restrict={restrict_value},ipv6=off,hostfwd=tcp:127.0.0.1:{host_forward_port}-:39800",
            "-device", "virtio-net-pci,netdev=macemu-net0,romfile=",
            "-display", "none", "-monitor", "none", "-serial", f"file:{serial_path}",
            "-no-reboot",
        ]
        allowed_env = ("PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "LANG", "LC_ALL", "TZ")
        child_env = {key: os.environ[key] for key in allowed_env if key in os.environ}
        runtime_libraries = qemu.parent.parent / "runtime-libs"
        if runtime_libraries.is_dir():
            inherited = child_env.get("LD_LIBRARY_PATH", "")
            child_env["LD_LIBRARY_PATH"] = str(runtime_libraries) + (os.pathsep + inherited if inherited else "")
        child_env["HOME"] = str(root)
        child_env["TMPDIR"] = str(root)
        with open(stdout_path, "wb") as stdout, open(stderr_path, "wb") as stderr:
            process = subprocess.Popen(args, cwd=root, env=child_env, stdout=stdout, stderr=stderr)
            try:
                forward_deadline = time.monotonic() + min(timeout, 15)
                host_forward_received = False
                forward_connects = 0
                forward_error = "no connection accepted"
                while process.poll() is None and time.monotonic() < forward_deadline:
                    try:
                        connection = socket.create_connection(("127.0.0.1", host_forward_port), timeout=0.25)
                    except OSError:
                        time.sleep(0.05)
                        continue
                    try:
                        with connection:
                            forward_connects += 1
                            connection.settimeout(1)
                            connection.sendall(b"MACEMU_HOST_FORWARD_PING\n")
                            connection.shutdown(socket.SHUT_WR)
                    except OSError as error:
                        forward_error = repr(error)
                    if serial_path.exists() and b"MACEMU_HOST_FORWARD_PING" in serial_path.read_bytes():
                        host_forward_received = True
                        break
                    time.sleep(0.1)
                if not host_forward_received:
                    serial = serial_path.read_bytes() if serial_path.exists() else b""
                    stderr_tail = stderr_path.read_bytes()[-4096:] if stderr_path.exists() else b""
                    raise RuntimeError(
                        "QEMU host-forward did not deliver a loopback payload to the guest; "
                        f"connects={forward_connects}, last_error={forward_error}, "
                        f"qemu_exit={process.poll()}, serial={serial[-2048:]!r}, stderr={stderr_tail!r}"
                    )
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise TimeoutError(f"QEMU guest network probe exceeded {timeout} seconds")
            except Exception:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                raise
        serial = serial_path.read_bytes() if serial_path.exists() else b""
        stderr = stderr_path.read_bytes()[-65536:]
        required = (
            b"MACEMU_NETWORK_READY",
            b"default via 10.0.2.2 dev eth0",
            b"MACEMU_HOST_FORWARD_PING",
            b"MACEMU_NETWORK_PROBE_COMPLETE",
        )
        missing = [marker.decode(errors="replace") for marker in required if marker not in serial]
        if missing:
            raise RuntimeError(f"guest did not complete its routed network probe {missing}; serial={serial[-4096:]!r}; stderr={stderr!r}")
        if process.returncode != 0:
            raise RuntimeError(f"QEMU exit status {process.returncode}; stderr={stderr!r}")
        dns_allowed = b"MACEMU_DNS_UDP_EGRESS_ALLOWED" in serial
        dns_blocked = b"MACEMU_DNS_UDP_EGRESS_BLOCKED" in serial
        tcp_allowed = b"MACEMU_TCP_EGRESS_ALLOWED" in serial
        tcp_blocked = b"MACEMU_TCP_EGRESS_BLOCKED" in serial
        local_udp_reachable = b"MACEMU_LOCAL_UDP_REACHABLE" in serial
        local_udp_blocked = b"MACEMU_LOCAL_UDP_BLOCKED" in serial
        local_tcp_reachable = b"MACEMU_LOCAL_TCP_REACHABLE" in serial
        local_tcp_blocked = b"MACEMU_LOCAL_TCP_BLOCKED" in serial
        if dns_allowed == dns_blocked or tcp_allowed == tcp_blocked or local_udp_reachable == local_udp_blocked or local_tcp_reachable == local_tcp_blocked:
            raise RuntimeError(f"guest network probe did not produce exactly one status per protocol; serial={serial[-4096:]!r}")
        return {
            "restrict": restrict_value,
            "dns_udp_to_1_1_1_1_53": "answered" if dns_allowed else "no_response_or_error",
            "tcp_to_1_1_1_1_443": "connected" if tcp_allowed else "connection_failed",
            "local_udp_to_host": "reachable" if local_udp_reachable else "blocked",
            "local_tcp_to_host": "reachable" if local_tcp_reachable else "blocked",
            "loopback_host_forward": "guest_received_payload" if b"MACEMU_HOST_FORWARD_PING" in serial else "not_confirmed",
            "loopback_host_forward_host_port": host_forward_port,
            "serial_tail": serial[-4096:].decode(errors="replace"),
            "qemu_exit_code": process.returncode,
            "qemu_stderr_tail": stderr.decode(errors="replace"),
        }


def run_probe(qemu, kernel, initramfs, timeout, scratch):
    local_host, tcp_server, udp_server = start_local_services()
    try:
        with tempfile.TemporaryDirectory(prefix="macemu-network-initramfs-", dir=scratch) as temp:
            test_initramfs = Path(temp) / "initramfs-network"
            make_network_initramfs(initramfs, test_initramfs, local_host, tcp_server.server_address[1], udp_server.server_address[1])
            restricted = run_case(qemu, kernel, test_initramfs, timeout, scratch, True, local_host,
                                  tcp_server.server_address[1], udp_server.server_address[1])
            control = run_case(qemu, kernel, test_initramfs, timeout, scratch, False, local_host,
                               tcp_server.server_address[1], udp_server.server_address[1])
            host_control = probe_host_egress()
            dns_restricted = restricted["dns_udp_to_1_1_1_1_53"]
            dns_control = control["dns_udp_to_1_1_1_1_53"]
            tcp_restricted = restricted["tcp_to_1_1_1_1_443"]
            tcp_control = control["tcp_to_1_1_1_1_443"]
            if dns_restricted == "no_response_or_error" and dns_control == "answered":
                dns_effect = "restricted_mode_denied_public_udp_dns"
            elif dns_restricted == "answered":
                dns_effect = "unexpected_public_dns_response_with_restrict_on"
            else:
                dns_effect = "inconclusive_unrestricted_control_also_failed"
            if tcp_restricted == "connection_failed" and tcp_control == "connected":
                tcp_effect = "restricted_mode_denied_public_tcp"
            elif tcp_restricted == "connected":
                tcp_effect = "unexpected_public_tcp_connection_with_restrict_on"
            else:
                tcp_effect = "inconclusive_unrestricted_control_also_failed"
            local_udp_effect = classify_local_policy(restricted["local_udp_to_host"], control["local_udp_to_host"], "udp")
            local_tcp_effect = classify_local_policy(restricted["local_tcp_to_host"], control["local_tcp_to_host"], "tcp")
            if local_udp_effect == "restricted_mode_denied_local_udp" or local_tcp_effect == "restricted_mode_denied_local_tcp":
                interpretation = "QEMU restriction effect reproduced by local host service"
            elif local_udp_effect.startswith("unexpected_") or local_tcp_effect.startswith("unexpected_"):
                interpretation = "unexpected local host-service access with restrict=on"
            else:
                interpretation = "local host-service control inconclusive; public egress also confounded"
            return {
                "guest_kernel_sha256": sha256_file(kernel),
                "guest_initramfs_sha256": sha256_file(initramfs),
                "test_initramfs_sha256": sha256_file(test_initramfs),
                "qemu_sha256": sha256_file(qemu),
                "guest_ipv4_default_route": "10.0.2.2",
                "local_host_service": {"host_address": local_host, "tcp_port": tcp_server.server_address[1], "udp_port": udp_server.server_address[1]},
                "restricted_case": restricted,
                "unrestricted_control": control,
                "host_direct_control": host_control,
                "public_dns_interpretation": dns_effect,
                "public_tcp_interpretation": tcp_effect,
                "local_udp_interpretation": local_udp_effect,
                "local_tcp_interpretation": local_tcp_effect,
                "interpretation": interpretation,
            }
    finally:
        tcp_server.shutdown()
        udp_server.shutdown()
        tcp_server.server_close()
        udp_server.server_close()


def classify_local_policy(restricted_status, control_status, protocol):
    if restricted_status == "blocked" and control_status == "reachable":
        return f"restricted_mode_denied_local_{protocol}"
    if restricted_status == "reachable":
        return f"unexpected_local_{protocol}_with_restrict_on"
    return "inconclusive_unrestricted_control_also_failed"


def probe_host_egress():
    labels = b"example.com".split(b".")
    question = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    transaction_id = 0x4D45
    packet = struct.pack("!HHHHHH", transaction_id, 0x0100, 1, 0, 0, 0) + question + struct.pack("!HH", 1, 1)
    result = {}
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.settimeout(3)
    started = time.monotonic()
    try:
        udp.sendto(packet, ("1.1.1.1", 53))
        response, _ = udp.recvfrom(4096)
        result["dns_udp"] = "answered" if response[:2] == struct.pack("!H", transaction_id) else "unexpected_response"
    except socket.timeout:
        result["dns_udp"] = "timeout"
    except OSError as error:
        result["dns_udp"] = type(error).__name__
    finally:
        udp.close()
    result["dns_udp_seconds"] = round(time.monotonic() - started, 3)

    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.settimeout(3)
    started = time.monotonic()
    try:
        tcp.connect(("1.1.1.1", 443))
        result["tcp_443"] = "connected"
    except OSError as error:
        result["tcp_443"] = type(error).__name__
    finally:
        tcp.close()
    result["tcp_seconds"] = round(time.monotonic() - started, 3)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qemu", help="absolute or relative path to qemu-system-aarch64")
    parser.add_argument("--kernel", help="use an existing kernel matching the pinned digest")
    parser.add_argument("--initramfs", help="use an existing initramfs matching the pinned digest")
    parser.add_argument("--scratch", default="/dev/shm", help="short-path writable directory for test artifacts")
    parser.add_argument("--timeout", type=int, default=45, help="guest probe deadline in seconds")
    args = parser.parse_args()
    qemu = Path(args.qemu).resolve(strict=True)
    scratch = Path(args.scratch).resolve(strict=True)
    if not os.access(qemu, os.X_OK) or args.timeout < 1 or args.timeout > 300:
        parser.error("QEMU must be executable and --timeout must be between 1 and 300")
    if not scratch.is_dir() or not os.access(scratch, os.W_OK):
        parser.error("--scratch must be a writable directory")
    with tempfile.TemporaryDirectory(prefix="macemu-alpine-input-", dir=scratch) as input_temp:
        input_dir = Path(input_temp)
        kernel, kernel_sha = obtain_input("kernel", args.kernel, input_dir)
        initramfs, initramfs_sha = obtain_input("initramfs", args.initramfs, input_dir)
        result = run_probe(qemu, kernel, initramfs, args.timeout, scratch)
        result.update({
            "schema_version": 1,
            "guest": "Alpine Linux ARM64 temporary initramfs",
            "kernel_sha256_verified": kernel_sha,
            "initramfs_sha256_verified": initramfs_sha,
            "network": "QEMU user network compared with restrict=on and restrict=off control, ipv6=off",
            "loopback_host_forward": "host sends a marker through QEMU hostfwd and the guest serial confirms receipt in each network mode",
            "qualification_boundary": "Linux ARM64 virt guest only; a host-forward payload round-trip and egress restriction are tested in the same run; D-114 separately verifies SSH authentication, and neither proves macOS/VMapple T20 behavior",
        })
        print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
