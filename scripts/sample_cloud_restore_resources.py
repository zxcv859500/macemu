#!/usr/bin/env python3
"""Sample allocated storage, cgroup memory, network RX, and selected process RSS."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import stat
import sys
import time
from datetime import datetime, timezone


STOP = False


def stop_sampling(_signum: int, _frame: object) -> None:
    global STOP
    STOP = True


def parse_path(value: str) -> tuple[str, Path]:
    label, separator, raw_path = value.partition("=")
    path = Path(raw_path)
    if not separator or not label or not path.is_absolute() or path != Path(os.path.normpath(path)):
        raise argparse.ArgumentTypeError("paths must use label=/absolute/clean/path")
    return label, path


def allocated(path: Path, selected_seen: set[tuple[int, int]]) -> tuple[int, int]:
    path_total = 0
    selected_total = 0
    path_seen: set[tuple[int, int]] = set()

    def account(item: Path) -> None:
        nonlocal path_total, selected_total
        try:
            info = item.lstat()
        except OSError:
            return
        if not stat.S_ISREG(info.st_mode):
            return
        identity = (info.st_dev, info.st_ino)
        blocks = info.st_blocks * 512
        if identity not in path_seen:
            path_seen.add(identity)
            path_total += blocks
        if identity not in selected_seen:
            selected_seen.add(identity)
            selected_total += blocks

    if not path.exists():
        return path_total, selected_total
    if path.is_file():
        account(path)
        return path_total, selected_total
    for current, directories, files in os.walk(path, followlinks=False):
        for name in files:
            account(Path(current, name))
    return path_total, selected_total


def read_int(path: str) -> int | None:
    try:
        return int(Path(path).read_text().strip())
    except (OSError, ValueError):
        return None


def memory_events() -> dict[str, int]:
    try:
        values = Path("/sys/fs/cgroup/memory.events").read_text().splitlines()
    except OSError:
        return {}
    result: dict[str, int] = {}
    for value in values:
        parts = value.split()
        if len(parts) == 2:
            try:
                result[parts[0]] = int(parts[1])
            except ValueError:
                pass
    return result


def network_rx_bytes() -> int | None:
    try:
        lines = Path("/proc/net/dev").read_text().splitlines()[2:]
    except OSError:
        return None
    total = 0
    found = False
    for line in lines:
        if ":" not in line:
            continue
        interface, counters = line.split(":", 1)
        if interface.strip() == "lo":
            continue
        values = counters.split()
        if values:
            try:
                total += int(values[0])
                found = True
            except ValueError:
                pass
    return total if found else None


def process_samples() -> list[dict[str, int | str]]:
    selected: list[dict[str, int | str]] = []
    try:
        entries = Path("/proc").iterdir()
    except OSError:
        return selected
    for entry in entries:
        if not entry.name.isdecimal():
            continue
        try:
            executable = Path(os.readlink(entry / "exe")).name
            if not (
                executable.startswith("reims-restore")
                or executable.startswith("macemu")
                or executable.startswith("qemu-system-")
                or executable == "qemu-nbd"
            ):
                continue
            status = (entry / "status").read_text().splitlines()
            rss = virtual = 0
            for line in status:
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1]) * 1024
                elif line.startswith("VmSize:"):
                    virtual = int(line.split()[1]) * 1024
            selected.append(
                {
                    "pid": int(entry.name),
                    "executable": executable,
                    "rss_bytes": rss,
                    "virtual_bytes": virtual,
                }
            )
        except (OSError, ValueError, PermissionError):
            continue
    return sorted(selected, key=lambda process: (str(process["executable"]), int(process["pid"])))


def sample(paths: list[tuple[str, Path]]) -> dict[str, object]:
    path_bytes: dict[str, int] = {}
    seen: set[tuple[int, int]] = set()
    selected_unique = 0
    filesystem_available: dict[str, int] = {}
    for label, path in paths:
        path_bytes[label], newly_selected = allocated(path, seen)
        selected_unique += newly_selected
        capacity_path = path
        while not capacity_path.exists():
            capacity_path = capacity_path.parent
        statvfs = os.statvfs(capacity_path)
        filesystem_available[label] = statvfs.f_bavail * statvfs.f_frsize
    statvfs = os.statvfs("/workspace")
    return {
        "observed_at_utc": datetime.now(timezone.utc).isoformat(),
        "path_allocated_bytes": path_bytes,
        "path_filesystem_available_bytes": filesystem_available,
        "selected_unique_allocated_bytes": selected_unique,
        "workspace_available_bytes": statvfs.f_bavail * statvfs.f_frsize,
        "cgroup_memory_current_bytes": read_int("/sys/fs/cgroup/memory.current"),
        "cgroup_memory_limit_bytes": read_int("/sys/fs/cgroup/memory.max"),
        "cgroup_memory_events": memory_events(),
        "network_rx_bytes": network_rx_bytes(),
        "processes": process_samples(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--path", action="append", type=parse_path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--interval-seconds", type=float, default=1.0)
    args = parser.parse_args()
    if args.interval_seconds < 0.1:
        parser.error("--interval-seconds must be at least 0.1")
    labels = [label for label, _ in args.path]
    if len(set(labels)) != len(labels):
        parser.error("path labels must be unique")
    if not args.output.is_absolute() or args.output != Path(os.path.normpath(args.output)):
        parser.error("--output must be an absolute clean path")
    try:
        parent_mode = args.output.parent.stat().st_mode
        if parent_mode & 0o077:
            parser.error("--output parent must be private (0700)")
        output = args.output.open("x", encoding="utf-8")
        os.chmod(args.output, 0o600)
    except OSError as exc:
        parser.error(f"cannot create private sample output: {exc}")
    signal.signal(signal.SIGINT, stop_sampling)
    signal.signal(signal.SIGTERM, stop_sampling)
    try:
        while not STOP:
            started = time.monotonic()
            output.write(json.dumps(sample(args.path), sort_keys=True) + "\n")
            output.flush()
            delay = args.interval_seconds - (time.monotonic() - started)
            if delay > 0 and not STOP:
                time.sleep(delay)
    finally:
        output.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
