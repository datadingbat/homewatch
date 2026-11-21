"""homewatch autoupdate — hourly, no AI. Keeps chosen internet-facing pieces
current without asking. Every step verifies and rolls back on failure.

[autoupdate.tailscale]  enabled = true
    apt package from pkgs.tailscale.com (only that repo is refreshed).
[autoupdate.caddy]      enabled = true, plugins = [...], check_sites = [...]
    Downloads the new release from caddyserver.com's build service WITH your
    plugins (e.g. a DNS provider), checks version + modules + that your
    Caddyfile still adapts, swaps the binary, restarts, checks your sites, and
    restores the old binary if anything fails. If you use plugins, hold the apt
    package (sudo apt-mark hold caddy): the stock build can't run your config.
[[autoupdate.compose]]  a docker compose service pinned to x.y.z in an env file
    Newest release in the same major version only (a major upgrade is your
    call). Optional pg_dump first. If the health URL doesn't answer within
    health_timeout, the old tag goes back (the dump is kept in case the new
    version migrated the database).

Results: ~/.local/state/homewatch/autoupdate.json and the "Auto-updates" Kuma
push monitor (DOWN = something failed; the message says what).
"""
from __future__ import annotations

import datetime as dt
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

from . import config
from .push import push
from .sentry.scan import _registry_tags

LOG = config.STATE_DIR / "autoupdate.json"
BACKUPS = pathlib.Path.home() / ".local/share/homewatch/backups"
events: list[dict] = []
CFG: dict = {}


def log(target, status, msg):
    events.append({"time": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                   "target": target, "status": status, "msg": msg})
    print(f"[{target}] {status}: {msg}", flush=True)


def sh(cmd, timeout=600, **kw):
    return subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout, **kw)


def vkey(v):
    return [int(x) if x.isdigit() else x for x in re.split(r"[.\-+]", v.lstrip("v"))]


def http_json(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": "homewatch-autoupdate/1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def site_ok(host):
    host, _, port = host.partition(":")
    port = port or "443"
    r = sh(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "10",
            "--resolve", f"{host}:{port}:{CFG['site']['lan_ip']}", f"https://{host}:{port}/"], timeout=20)
    return r.stdout.strip() not in ("", "000")


# ---------------------------------------------------------------- tailscale ----
def tailscale():
    upd = sh("sudo -n apt-get update -qq -o Dir::Etc::sourcelist=sources.list.d/tailscale.list "
             "-o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0", timeout=300)
    if upd.returncode != 0:
        log("tailscale", "skipped", "apt-get update failed (is the repo at /etc/apt/sources.list.d/tailscale.list?)"); return
    pol = sh("apt-cache policy tailscale").stdout
    inst, cand = re.search(r"Installed: (\S+)", pol), re.search(r"Candidate: (\S+)", pol)
    if not inst or not cand or inst.group(1) == cand.group(1):
        return
    old, new = inst.group(1), cand.group(1)
    r = sh("sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --only-upgrade tailscale", timeout=900)
    time.sleep(5)
    st = sh("tailscale status --json", timeout=30)
    state = json.loads(st.stdout or "{}").get("BackendState") if st.returncode == 0 else "not answering"
    if r.returncode == 0 and state == "Running":
        log("tailscale", "updated", f"{old} → {new}")
    else:
        log("tailscale", "FAILED", f"{old} → {new}: install exit {r.returncode}; tailscale {state}. "
            "Fix: sudo systemctl restart tailscaled; tailscale status")


# -------------------------------------------------------------------- caddy ----
def caddy():
    c = CFG["autoupdate"]["caddy"]
    caddyfile = CFG["sentry"]["caddy"]["caddyfile"]
    bin_path = shutil.which("caddy") or "/usr/bin/caddy"
    cur = re.match(r"v(\S+)", sh([bin_path, "version"]).stdout.strip())
    if not cur:
        log("caddy", "FAILED", "couldn't read the running Caddy version"); return
    cur = cur.group(1)
    try:
        latest = http_json("https://api.github.com/repos/caddyserver/caddy/releases/latest")["tag_name"].lstrip("v")
    except Exception as e:
        log("caddy", "skipped", f"couldn't look up the latest release: {type(e).__name__}"); return
    if vkey(latest) <= vkey(cur) or re.search(r"[a-z]", latest):     # skip betas/RCs
        return
    q = urllib.parse.urlencode([("os", "linux"), ("arch", c.get("arch", "amd64")), ("version", "v" + latest)]
                               + [("p", p) for p in c.get("plugins", [])])
    tmpdir = pathlib.Path(tempfile.mkdtemp(prefix="caddy-up-"))
    new = tmpdir / "caddy"
    try:
        r = sh(["curl", "-sSfL", "--max-time", "300", "-o", str(new), f"https://caddyserver.com/api/download?{q}"], timeout=320)
        if r.returncode != 0:
            log("caddy", "skipped", f"download of {latest} failed (will retry next hour)"); return
        new.chmod(0o755)
        v, mods = sh([str(new), "version"]).stdout, sh([str(new), "list-modules"]).stdout
        missing = [m for m in c.get("required_modules", []) if m not in mods]
        if f"v{latest}" not in v or missing:
            log("caddy", "FAILED", f"downloaded build of {latest} is wrong (version, or missing {missing}) — not installed"); return
        env = " ".join(f"{k}={shlex_q(v)}" for k, v in c.get("adapt_env", {}).items())
        src = f"set -a; . {shlex_q(c['env_file'])}; set +a; " if c.get("env_file") else ""
        adapt = sh(["sudo", "-n", "sh", "-c", f"{src}{env} {new} adapt --config {shlex_q(caddyfile)} >/dev/null"])
        if adapt.returncode != 0:
            log("caddy", "FAILED", f"{latest} can't read the Caddyfile — not installed: {adapt.stderr.strip()[:200]}"); return
        backup = f"{bin_path}.prev-{cur}"
        for s in (["sudo", "-n", "cp", "-p", bin_path, backup],
                  ["sudo", "-n", "install", "-m", "0755", "-o", "root", "-g", "root", str(new), bin_path],
                  ["sudo", "-n", "systemctl", "restart", "caddy"]):
            if sh(s, timeout=120).returncode != 0:
                break
        time.sleep(6)
        if sh("systemctl is-active caddy").stdout.strip() == "active" and all(site_ok(h) for h in c.get("check_sites", [])):
            log("caddy", "updated", f"{cur} → {latest} (previous binary kept at {backup})")
            return
        sh(["sudo", "-n", "cp", "-p", backup, bin_path])
        sh(["sudo", "-n", "systemctl", "restart", "caddy"])
        time.sleep(6)
        back = sh("systemctl is-active caddy").stdout.strip() == "active"
        log("caddy", "FAILED", f"{latest} didn't come up healthy; rolled back to {cur} — Caddy is "
            f"{'running again' if back else 'STILL DOWN: sudo journalctl -u caddy -n 50'}")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def shlex_q(s):
    import shlex
    return shlex.quote(str(s))


# ------------------------------------------------------------------ compose ----
def healthy(t) -> bool:
    r = sh(["curl", "-s", "--max-time", "5", t["health_url"]], timeout=10)
    want = t.get("health_contains", "")
    return r.returncode == 0 and (want.replace(" ", "") in r.stdout.replace(" ", "") if want else bool(r.stdout))


def compose(t):
    name = t["name"]
    d = config.expand(t["dir"])
    envf = d / t.get("env_file", ".env")
    text = envf.read_text()
    var = t["env_var"]
    m = re.search(rf"^{re.escape(var)}=(\S+):(v?\d+\.\d+\.\d+)$", text, re.M)
    if not m:
        log(name, "skipped", f"{var} in {envf} isn't an image pinned to an x.y.z tag"); return
    repo, cur = m.groups()
    tags = _registry_tags(f"{repo}:{cur}")
    if tags is None:
        log(name, "skipped", f"couldn't list releases of {repo}"); return
    major = vkey(cur)[0]
    pat = r"v\d+\.\d+\.\d+" if cur.startswith("v") else r"\d+\.\d+\.\d+"
    newer = sorted((x for x in tags if re.fullmatch(pat, x) and vkey(x) > vkey(cur)
                    and (vkey(x)[0] == major or not t.get("same_major_only", True))), key=vkey)
    if not newer:
        return
    target = newer[-1]
    if not healthy(t):
        log(name, "skipped", f"{target} available but {name} isn't healthy right now — not touching it"); return
    if sh(["docker", "pull", "-q", f"{repo}:{target}"], timeout=900).returncode != 0:
        log(name, "skipped", f"pull of {target} failed (retry next hour)"); return
    dump = None
    if t.get("postgres_container"):
        BACKUPS.mkdir(parents=True, exist_ok=True)
        os.chmod(BACKUPS, 0o700)
        dump = BACKUPS / f"{name}-{cur}-{dt.datetime.now():%Y%m%d-%H%M}.sql.gz"
        r = sh(f"docker exec {shlex_q(t['postgres_container'])} sh -c 'pg_dump -U \"$POSTGRES_USER\" \"$POSTGRES_DB\"' | gzip > {shlex_q(dump)}", timeout=1800)
        if r.returncode != 0 or dump.stat().st_size < 1000:
            dump.unlink(missing_ok=True)
            log(name, "FAILED", f"database backup failed — {target} NOT installed"); return
        os.chmod(dump, 0o600)
        for old in sorted(BACKUPS.glob(f"{name}-*.sql.gz"))[:-t.get("keep_backups", 3)]:
            old.unlink()
    svc = t.get("service", name)
    envf.write_text(text.replace(f"{var}={repo}:{cur}", f"{var}={repo}:{target}"))
    up = sh(["docker", "compose", "up", "-d", svc], cwd=d, timeout=600)
    deadline = time.time() + t.get("health_timeout", 300)
    while time.time() < deadline and not healthy(t):
        time.sleep(10)
    if up.returncode == 0 and healthy(t):
        log(name, "updated", f"{cur} → {target}" + (f" (database backup: {dump.name})" if dump else ""))
        return
    envf.write_text(text)
    sh(["docker", "compose", "up", "-d", svc], cwd=d, timeout=600)
    time.sleep(60)
    log(name, "FAILED", f"{target} didn't become healthy; went back to {cur} — {name} is "
        f"{'healthy again' if healthy(t) else 'STILL DOWN'}."
        + (f" If {target} migrated the database, {cur} may refuse it: restore {dump}." if dump else "")
        + f" Logs: cd {d} && docker compose logs {svc} --tail 100")


# ------------------------------------------------------------------- main ----
def main():
    global CFG
    CFG = config.load()
    a = CFG["autoupdate"]
    jobs = []
    if a["tailscale"].get("enabled"):
        jobs.append(("tailscale", tailscale, ()))
    if a["caddy"].get("enabled"):
        jobs.append(("caddy", caddy, ()))
    for t in a["compose"]:
        if t.get("enabled", True):
            jobs.append((t["name"], compose, (t,)))
    for name, fn, args in jobs:
        try:
            fn(*args)
        except Exception as e:
            log(name, "FAILED", f"{type(e).__name__}: {e}")
    LOG.parent.mkdir(parents=True, exist_ok=True)
    try:
        hist = json.loads(LOG.read_text()).get("history", [])
    except Exception:
        hist = []
    LOG.write_text(json.dumps({"last_run": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                               "last_events": events, "history": (hist + events)[-200:]}, indent=1))
    fails = [e for e in events if e["status"] == "FAILED"]
    done = [f"{e['target']} {e['msg'].split(' (')[0]}" for e in events if e["status"] == "updated"]
    push("autoupdate", not fails, "; ".join(f"{e['target']} FAILED: {e['msg']}" for e in fails) if fails
         else ("updated: " + "; ".join(done)) if done else "all current")


if __name__ == "__main__":
    main()
