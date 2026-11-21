"""Report to an Uptime Kuma push monitor."""
from __future__ import annotations

import sys
import urllib.parse
import urllib.request

from . import config


def push(name: str, ok: bool, msg: str) -> bool:
    url = config.push_url(config.load(), name)
    if not url:
        print(f"no Kuma push URL for {name} (run homewatch-kuma)", file=sys.stderr)
        return False
    q = urllib.parse.urlencode({"status": "up" if ok else "down", "msg": msg[:250]})
    try:
        urllib.request.urlopen(f"{url}?{q}", timeout=10).read()
        return True
    except Exception as e:
        print(f"push to Kuma failed: {e}", file=sys.stderr)
        return False
