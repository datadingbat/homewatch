"""Heartbeat (every minute, from a timer): are the services and mounts on this
machine OK? Pushes DOWN with the list of problems, or UP. If it stops running,
Kuma marks the push monitor down on its own.

Configured in [hostcheck]: user_units, system_units, containers, nfs_mounts.
NFS mounts are checked with `stat -f` on the mountpoint only (never its contents),
with a timeout, so a hung NFS server shows up instead of hanging the check.
"""
from __future__ import annotations

import subprocess

from . import config
from .push import push


def problems(cfg: dict) -> list[str]:
    hc = cfg["hostcheck"]
    bad = []

    for u in hc["user_units"]:
        if not _is_active(["--user"], u):
            bad.append(u)
    for u in hc["system_units"]:
        if not _is_active([], u):
            bad.append(u)
    if hc["containers"]:
        r = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True, timeout=30)
        running = set(r.stdout.split())
        bad += [f"container:{c}" for c in hc["containers"] if c not in running]
    if hc["nfs_mounts"]:
        for line in open("/proc/mounts"):
            parts = line.split()
            if len(parts) > 2 and parts[2].startswith("nfs"):
                try:
                    ok = subprocess.run(["stat", "-f", parts[1]], capture_output=True, timeout=5).returncode == 0
                except subprocess.TimeoutExpired:
                    ok = False
                if not ok:
                    bad.append(f"mount:{parts[1]}")
    return bad


def _is_active(scope: list[str], unit: str) -> bool:
    return subprocess.run(["systemctl", *scope, "is-active", "-q", unit], timeout=15).returncode == 0


def main():
    bad = problems(config.load())
    push("hostcheck", not bad, ("down: " + " ".join(bad)) if bad else "OK")
    if bad:
        print("down:", *bad)


if __name__ == "__main__":
    main()
