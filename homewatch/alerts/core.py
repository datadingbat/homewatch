"""Alert pipeline: accept -> dedupe -> spool on disk -> deliver (with retries).

Every accepted alert is written to the spool first, so nothing is lost if
Pushover or the internet is down or the relay restarts; the sender keeps
retrying until it's delivered or older than give_up_hours.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import pathlib
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from ..config import PRIORITIES, STATE_DIR, load_env


@dataclasses.dataclass
class Config:
    """Relay settings: [alerts] in config.toml + keys from pushover.env."""
    listen_host: str = "127.0.0.1"
    listen_port: int = 3002
    title: str = "Homewatch"
    sound: str = "pushover"
    priority: str = "normal"
    kuma_priority: str = "normal"
    emergency_retry: int = 30
    emergency_expire: int = 3600
    dedupe_minutes: int = 5
    give_up_hours: int = 24
    retry_seconds: int = 30
    watch_kuma: bool = True
    kuma_fail_checks: int = 3
    kuma_url: str = "http://127.0.0.1:3001"
    kuma_base: str = "http://127.0.0.1:3001"
    token: str = dataclasses.field(default="", repr=False)
    user: str = dataclasses.field(default="", repr=False)

    @classmethod
    def from_homewatch(cls, cfg: dict) -> "Config":
        from ..config import kuma_public
        keys = load_env(cfg["_dir"] / "pushover.env")
        a = {k: v for k, v in cfg["alerts"].items() if k in cls.__dataclass_fields__}
        return cls(**a, kuma_url=cfg["site"]["kuma_url"], kuma_base=kuma_public(cfg),
                   token=keys.get("PUSHOVER_TOKEN", ""), user=keys.get("PUSHOVER_USER", ""))

PUSHOVER_URL = "https://api.pushover.net/1/messages.json"


@dataclasses.dataclass
class Alert:
    source: str                 # who raised it: "kuma", "sentry", "watchdog", "cli", ...
    message: str
    title: str = ""
    priority: str = ""          # quiet | normal | high | emergency ("" = config default)
    url: str = ""
    url_title: str = ""
    created: float = dataclasses.field(default_factory=time.time)
    id: str = dataclasses.field(default_factory=lambda: uuid.uuid4().hex[:12])
    attempts: int = 0
    last_error: str = ""

    def key(self) -> str:
        return hashlib.sha256(f"{self.source}\0{self.title}\0{self.message}".encode()).hexdigest()[:16]


class PushoverError(Exception):
    def __init__(self, msg, permanent=False):
        super().__init__(msg)
        self.permanent = permanent      # 4xx: bad keys/params — retrying won't help


def pushover_send(cfg: Config, a: Alert) -> None:
    if not (cfg.token and cfg.user):
        raise PushoverError("no Pushover keys in ~/.config/homewatch/pushover.env", permanent=True)
    prio = PRIORITIES[a.priority or cfg.priority]
    data = {"token": cfg.token, "user": cfg.user, "message": a.message[:1024], "html": 1,
            "title": (a.title or cfg.title)[:250], "priority": prio, "sound": cfg.sound,
            "timestamp": int(a.created)}
    if prio == 2:
        data.update(retry=cfg.emergency_retry, expire=cfg.emergency_expire)
    if a.url:
        data.update(url=a.url[:512], url_title=(a.url_title or "Open")[:100])
    req = urllib.request.Request(PUSHOVER_URL, data=urllib.parse.urlencode(data).encode(), method="POST",
                                 headers={"User-Agent": "homewatch-alerts/1"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            r.read()
    except urllib.error.HTTPError as e:
        try:
            errs = json.load(e).get("errors", [])
        except Exception:
            errs = []
        raise PushoverError(f"Pushover HTTP {e.code}: {'; '.join(errs) or e.reason}",
                            permanent=400 <= e.code < 500 and e.code != 429) from None
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise PushoverError(f"can't reach Pushover: {getattr(e, 'reason', e)}") from None


class Relay:
    def __init__(self, cfg: Config, state_dir: pathlib.Path = STATE_DIR / "alerts", sender=pushover_send):
        self.cfg, self.sender = cfg, sender
        self.spool = state_dir / "spool"
        self.spool.mkdir(parents=True, exist_ok=True)
        self.logfile = state_dir / "log.jsonl"
        self.lock = threading.Lock()
        self.recent: dict[str, float] = {}      # dedupe key -> time accepted
        self.wake = threading.Event()
        self.last_ok: float | None = None
        self.last_error: str = ""
        self.started = time.time()
        self.counts = {"accepted": 0, "duplicate": 0, "dropped": 0, "sent": 0, "failed": 0}

    # ---- accept
    def submit(self, a: Alert) -> str:
        """Returns 'queued' or 'duplicate'."""
        if a.priority and a.priority not in PRIORITIES:
            raise ValueError(f"priority must be one of {', '.join(PRIORITIES)}")
        if not a.message.strip():
            raise ValueError("message is empty")
        now = time.time()
        with self.lock:
            window = self.cfg.dedupe_minutes * 60
            self.recent = {k: t for k, t in self.recent.items() if now - t < window}
            k = a.key()
            if k in self.recent:
                self.counts["duplicate"] += 1
                self._log("duplicate", a)
                return "duplicate"
            self.recent[k] = now
            self._write(a)
            self.counts["accepted"] += 1
            self._log("accepted", a)
        self.wake.set()
        return "queued"

    # ---- spool
    def _path(self, a: Alert) -> pathlib.Path:
        return self.spool / f"{a.created:.6f}-{a.id}.json"

    def _write(self, a: Alert):
        p = self._path(a)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(dataclasses.asdict(a)))
        tmp.replace(p)

    def pending(self) -> list[Alert]:
        out = []
        for p in sorted(self.spool.glob("*.json")):
            try:
                out.append(Alert(**json.loads(p.read_text())))
            except Exception:
                p.rename(p.with_suffix(".bad"))
        return out

    # ---- deliver
    def deliver_once(self) -> None:
        for a in self.pending():
            if time.time() - a.created > self.cfg.give_up_hours * 3600:
                self._path(a).unlink(missing_ok=True)
                self.counts["dropped"] += 1
                self._log("gave up", a, f"undelivered after {self.cfg.give_up_hours} h: {a.last_error}")
                continue
            try:
                self.sender(self.cfg, a)
            except PushoverError as e:
                a.attempts += 1
                a.last_error = str(e)
                self.last_error = str(e)
                self.counts["failed"] += 1
                if e.permanent and a.attempts >= 3:
                    self._path(a).unlink(missing_ok=True)
                    self.counts["dropped"] += 1
                    self._log("rejected", a, str(e))
                else:
                    self._write(a)
                    self._log("retry", a, str(e))
                # Pushover unreachable: don't hammer it with the rest of the queue now.
                break
            else:
                self._path(a).unlink(missing_ok=True)
                self.last_ok, self.last_error = time.time(), ""
                self.counts["sent"] += 1
                self._log("sent", a)

    def run_sender(self, stop: threading.Event):
        while not stop.is_set():
            self.deliver_once()
            self.wake.wait(self.cfg.retry_seconds)
            self.wake.clear()

    # ---- health
    def health(self) -> tuple[bool, dict]:
        pend = self.pending()
        oldest = (time.time() - pend[0].created) if pend else 0
        problems = []
        if not (self.cfg.token and self.cfg.user):
            problems.append("no Pushover keys configured")
        if oldest > 300:
            problems.append(f"{len(pend)} alert(s) undelivered, oldest {oldest / 60:.0f} min: {pend[0].last_error or self.last_error}")
        info = {"ok": not problems, "problems": problems, "queued": len(pend),
                "oldest_queued_s": round(oldest), "last_sent": self.last_ok,
                "last_error": self.last_error, "uptime_s": round(time.time() - self.started),
                "counts": self.counts}
        return not problems, info

    # ---- log (no secrets: alerts never contain the keys)
    def _log(self, event, a: Alert, detail=""):
        rec = {"t": round(time.time()), "event": event, "id": a.id, "source": a.source,
               "priority": a.priority or self.cfg.priority, "title": a.title, "message": a.message[:300]}
        if detail:
            rec["detail"] = detail
        with open(self.logfile, "a") as f:
            f.write(json.dumps(rec) + "\n")
        print(f"{event}: [{a.source}] {a.title or ''} {a.message[:120]!r}" + (f" — {detail}" if detail else ""), flush=True)
        try:
            if self.logfile.stat().st_size > 2_000_000:
                lines = self.logfile.read_text().splitlines()[-5000:]
                self.logfile.write_text("\n".join(lines) + "\n")
        except OSError:
            pass
