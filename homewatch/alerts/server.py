"""HTTP API (127.0.0.1:3002) + Kuma watchdog.

  POST /alert   {"message": ..., "title"?, "priority"?: quiet|normal|high|emergency,
                 "source"?, "url"?, "url_title"?}           -> 202 queued | 200 duplicate
  POST /kuma    Uptime Kuma webhook (JSON). Forwards DOWN beats and Kuma's Test
                button; drops UP/recovery (bad news only — look at Kuma for the good).
  GET  /health  200 if delivering fine, 503 + reasons if not (Kuma monitors this)
  GET  /recent  last 50 log entries (what was sent / dropped / retried)
"""
from __future__ import annotations

import json
import signal
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .. import config
from .core import Alert, Config, Relay

KUMA_DOWN = 0
MAX_BODY = 256 * 1024


def kuma_alert(body: dict, cfg) -> Alert | None:
    """Turn a Kuma webhook body into an Alert, or None if it's not bad news."""
    hb, mon, msg = body.get("heartbeat"), body.get("monitor") or {}, body.get("msg") or ""
    if hb is not None and hb.get("status") != KUMA_DOWN:
        return None
    text = msg or "(no message)"
    if hb and hb.get("localDateTime"):
        text += f"\n<b>Time ({hb.get('timezone', '')})</b>: {hb['localDateTime']}"
    url = f"{cfg.kuma_base}/dashboard/{mon['id']}" if mon.get("id") else cfg.kuma_base
    return Alert(source="kuma", message=text, priority=cfg.kuma_priority, url=url,
                 url_title="Open in status")


def make_handler(relay: Relay):
    class H(BaseHTTPRequestHandler):
        def _reply(self, code, obj):
            b = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def _body(self):
            n = int(self.headers.get("content-length") or 0)
            if n > MAX_BODY:
                raise ValueError("body too large")
            return json.loads(self.rfile.read(n) or b"{}")

        def do_POST(self):
            try:
                body = self._body()
                if self.path == "/kuma":
                    a = kuma_alert(body, relay.cfg)
                    if a is None:
                        return self._reply(200, {"result": "ignored (not down)"})
                elif self.path == "/alert":
                    a = Alert(source=str(body.get("source") or "api")[:40], message=str(body.get("message") or ""),
                              title=str(body.get("title") or ""), priority=str(body.get("priority") or ""),
                              url=str(body.get("url") or ""), url_title=str(body.get("url_title") or ""))
                else:
                    return self._reply(404, {"error": "POST /alert or /kuma"})
                r = relay.submit(a)
                self._reply(202 if r == "queued" else 200, {"result": r, "id": a.id})
            except (ValueError, TypeError, json.JSONDecodeError) as e:
                self._reply(400, {"error": str(e)})

        def do_GET(self):
            if self.path == "/health":
                ok, info = relay.health()
                return self._reply(200 if ok else 503, info)
            if self.path == "/recent":
                try:
                    lines = relay.logfile.read_text().splitlines()[-50:]
                except FileNotFoundError:
                    lines = []
                return self._reply(200, [json.loads(l) for l in lines])
            self._reply(404, {"error": "GET /health or /recent"})

        def log_message(self, *a):
            pass

    return H


def kuma_up(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status < 500
    except urllib.error.HTTPError as e:
        return e.code < 500
    except Exception:
        return False


def run_watchdog(relay: Relay, stop: threading.Event, check=kuma_up, interval=60):
    """Kuma alerts on everything else, so if Kuma itself stops, say so directly."""
    fails, alerted = 0, False
    while not stop.wait(interval):
        if check(relay.cfg.kuma_url):
            fails, alerted = 0, False
            continue
        fails += 1
        if fails >= relay.cfg.kuma_fail_checks and not alerted:
            alerted = True
            relay.submit(Alert(source="watchdog", title="Status monitor down", priority="high",
                               message=f"Uptime Kuma hasn't answered for {fails} min. "
                                       "Until it's back you won't get any other alerts. "
                                       "Fix: cd <homewatch>/kuma && docker compose up -d",
                               url=relay.cfg.kuma_base, url_title="Status"))


def main():
    cfg = Config.from_homewatch(config.load())
    relay = Relay(cfg)
    stop = threading.Event()
    threading.Thread(target=relay.run_sender, args=(stop,), daemon=True, name="sender").start()
    if cfg.watch_kuma:
        threading.Thread(target=run_watchdog, args=(relay, stop), daemon=True, name="watchdog").start()
    srv = ThreadingHTTPServer((cfg.listen_host, cfg.listen_port), make_handler(relay))

    def bye(*_):
        stop.set()
        threading.Thread(target=srv.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, bye)
    signal.signal(signal.SIGINT, bye)
    print(f"homewatch alerts relay on {cfg.listen_host}:{cfg.listen_port} "
          f"(keys {'loaded' if cfg.token and cfg.user else 'MISSING'}, {len(relay.pending())} queued)", flush=True)
    srv.serve_forever()
    sys.exit(0)


if __name__ == "__main__":
    main()
