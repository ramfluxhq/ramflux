#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Sylvode LLC
"""Ownership of the demo operation lock directory, so a killed operation can be rerun.

A lock is stale only when its recorded process is gone and no other process still names the data
directory in its arguments (a Compose child outlives a killed wrapper). A lock without a readable
owner is never removed here.
"""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys


NO_BOOT_ID = "no-boot-id"


def process_identity(pid):
    """A value that no later process with the same pid can share, or None when it is gone."""
    if Path("/proc/self/stat").exists():
        try:
            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
            start_time = fields[19]
        except (OSError, IndexError):
            return None
        try:
            boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        except OSError:
            boot_id = ""
        return f"{boot_id or NO_BOOT_ID}:{start_time}"
    try:
        result = subprocess.run(["ps", "-o", "lstart=", "-p", str(pid)], capture_output=True, text=True, check=False)
    except OSError:
        return None
    return result.stdout.strip() or None


def same_process_identity(recorded, current):
    """True when recorded and current can still refer to the same live process."""
    if not current:
        return False
    if current == recorded:
        return True
    if ":" not in recorded or ":" not in current:
        return False
    recorded_boot, recorded_start = recorded.split(":", 1)
    current_boot, current_start = current.split(":", 1)
    if (recorded_boot == NO_BOOT_ID or current_boot == NO_BOOT_ID) and recorded_start.isdigit():
        return recorded_start == current_start
    return False


def processes():
    """(pid, parent, arguments) of every visible process."""
    result = subprocess.run(["ps", "-axww", "-o", "pid=,ppid=,args="], capture_output=True, text=True, check=True)
    for line in result.stdout.splitlines():
        pid, parent, arguments = line.split(None, 2)
        yield int(pid), int(parent), arguments


def survivors(state):
    """Processes outside this call's own ancestry that still name the data directory."""
    listed = list(processes())
    parents = {pid: parent for pid, parent, _ in listed}
    own, current = set(), os.getpid()
    while current and current not in own:
        own.add(current)
        current = parents.get(current, 0)
    return [pid for pid, parent, arguments in listed
            if pid not in own and parent != os.getpid() and state in arguments]


def claim(lock, pid):
    content = json.dumps({"pid": pid, "identity": process_identity(pid)}) + "\n"
    descriptor = os.open(lock / "owner", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as output:
        output.write(content)
        output.flush()
        os.fsync(output.fileno())


def reclaim(lock, state):
    owner = lock / "owner"
    try:
        with owner.open() as source:
            # Two reruns may find the same stale lock; only the one holding its owner file removes it.
            fcntl.flock(source, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if not os.path.samestat(os.fstat(source.fileno()), os.stat(owner)):
                return False
            recorded = json.load(source)
            identity = recorded["identity"]
            if (
                not isinstance(identity, str)
                or not identity
                or same_process_identity(identity, process_identity(int(recorded["pid"])))
            ):
                return False
            remaining = survivors(str(state))
            if remaining:
                print("the demo operation lock is stale, but processes still use this data directory: "
                      + " ".join(map(str, remaining)), file=sys.stderr)
                return False
            owner.unlink()
            lock.rmdir()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return False
    print("reclaimed the demo operation lock of an interrupted run", file=sys.stderr)
    return True


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] not in ("claim", "reclaim"):
        sys.exit("usage: demo_node_lock.py {claim LOCK PID|reclaim LOCK STATE}")
    if sys.argv[1] == "claim":
        claim(Path(sys.argv[2]), int(sys.argv[3]))
    elif not reclaim(Path(sys.argv[2]), Path(sys.argv[3])):
        sys.exit(1)
