"""homewatch-alert — send an alert or check the relay.

  homewatch-alert send [-p quiet|normal|high|emergency] [-t TITLE] [-s SOURCE] [-u URL] MESSAGE...
  homewatch-alert status      health, queue, counts
  homewatch-alert recent [N]  what was sent / dropped / retried
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import urllib.error
import urllib.request

from .. import config

_a = config.load()["alerts"]
BASE = f"http://{_a['listen_host']}:{_a['listen_port']}"


def call(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)
    except urllib.error.URLError as e:
        sys.exit(f"relay not answering on {BASE} ({e.reason}) — systemctl --user status homewatch-alerts")


def ts(t):
    return dt.datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M") if t else "never"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="homewatch-alert")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("send")
    s.add_argument("-p", "--priority", choices=list(config.PRIORITIES), default="")
    s.add_argument("-t", "--title", default="")
    s.add_argument("-s", "--source", default="cli")
    s.add_argument("-u", "--url", default="")
    s.add_argument("message", nargs="+")
    sub.add_parser("status")
    r = sub.add_parser("recent")
    r.add_argument("n", nargs="?", type=int, default=15)
    a = ap.parse_args(argv)

    if a.cmd == "send":
        code, out = call("POST", "/alert", {"message": " ".join(a.message), "title": a.title,
                                            "priority": a.priority, "source": a.source, "url": a.url})
        print(out.get("result") or out.get("error"))
        sys.exit(0 if code < 300 else 1)
    if a.cmd == "status":
        code, h = call("GET", "/health")
        print(("OK" if h["ok"] else "PROBLEM: " + "; ".join(h["problems"])))
        c = h["counts"]
        print(f"queued {h['queued']}  last sent {ts(h['last_sent'])}  up {h['uptime_s'] // 60} min")
        print(f"since start: {c['accepted']} accepted, {c['sent']} sent, {c['duplicate']} duplicates dropped, "
              f"{c['failed']} failed attempts, {c['dropped']} given up")
        if h["last_error"]:
            print("last error: " + h["last_error"])
        sys.exit(0 if h["ok"] else 1)
    if a.cmd == "recent":
        _, rows = call("GET", "/recent")
        for e in rows[-a.n:]:
            print(f"{ts(e['t'])}  {e['event']:9} [{e['source']}] {e.get('title') or ''} "
                  f"{e['message'].splitlines()[0][:90]}" + (f"  — {e['detail']}" if e.get("detail") else ""))


if __name__ == "__main__":
    main()
