"""TCP connect scan (no raw sockets, no root)."""
from __future__ import annotations

import asyncio


async def _probe(host, port, sem, timeout):
    async with sem:
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
            w.close()
            return port
        except Exception:
            return None


async def scan(host, ports=range(1, 65536), concurrency=400, timeout=1.0) -> list[int]:
    sem = asyncio.Semaphore(concurrency)
    res = await asyncio.gather(*(_probe(host, p, sem, timeout) for p in ports))
    return sorted(p for p in res if p)


async def thorough(host, expected, risky) -> list[int]:
    """Fast pass over every port, then a slow re-check of expected + risky ports
    (Windows and some NAS firewalls rate-limit fast scans and drop probes)."""
    a = await scan(host)
    again = sorted((set(expected) | set(risky)) - set(a))
    b = await scan(host, ports=again, concurrency=8, timeout=3.0)
    return sorted(set(a) | set(b))
