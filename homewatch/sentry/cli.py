"""homewatch-sec — read the security scan, and apply a fix only for a finding
the scanner marked fixable, only when called with `apply` (the sandboxed sentry
agent can't: its broker refuses the verbs that change something)."""
from __future__ import annotations

import datetime as dt
import json
import pathlib
import shlex
import subprocess
import sys

from .. import config

HOME = pathlib.Path.home()
STATE = config.STATE_DIR / "sentry"
LATEST = STATE / "latest.json"
ACCEPTED = config.CONFIG_DIR / "accepted.json"
APPLIED = STATE / "applied.json"
SEV = {"high": "HIGH", "medium": "MEDIUM", "low": "low", "info": "info"}


def load():
    try:
        return json.loads(LATEST.read_text())
    except FileNotFoundError:
        sys.exit("no scan yet — run: sec scan")


def jload(p, default):
    try:
        return json.loads(p.read_text())
    except Exception:
        return default


def age(iso):
    t = dt.datetime.fromisoformat(iso)
    h = (dt.datetime.now(dt.timezone.utc) - t).total_seconds() / 3600
    return f"{h:.0f} h ago" if h >= 1 else f"{h * 60:.0f} min ago"


def find(r, fid):
    """By number (#3 / 3, from the report), exact id, or a unique part of an id."""
    fs = r["findings"]
    key = fid.lstrip("#")
    if key.isdigit() and 1 <= int(key) <= len(fs):
        return fs[int(key) - 1]
    for f in fs:
        if f["id"] == fid:
            return f
    hits = [f for f in fs if fid in f["id"]]
    if len(hits) == 1:
        return hits[0]
    if hits:
        sys.exit(f"'{fid}' matches {len(hits)} findings — use the number: " +
                 ", ".join(f"#{fs.index(f) + 1} {f['id']}" for f in hits[:8]))
    sys.exit(f"no finding '{fid}' — use the number from: sec report")


def report(args):
    r = load()
    show_all = "--all" in args
    c = r["counts"]
    print(f"scan {r['scanned_at']} ({age(r['scanned_at'])}, took {r['took_s']} s): "
          f"{c['high']} HIGH, {c['medium']} MEDIUM, {c['low']} low open")
    applied = jload(APPLIED, {})
    for sev in ("high", "medium", "low"):
        items = [f for f in r["findings"] if f["severity"] == sev and not f["accepted"]]
        if not items:
            continue
        print(f"\n== {SEV[sev]} ({len(items)})")
        lim = len(items) if show_all or sev != "low" else 15
        for f in items[:lim]:
            n = r["findings"].index(f) + 1
            tags = (" [fixable: apply]" if f.get("fix") else "") + (f" [applied {applied[f['id']][:16]}, rescan to confirm]" if f["id"] in applied else "")
            print(f"  #{n:<3} {f['host']:9} {f['title']}{tags}")
        if len(items) > lim:
            print(f"  … {len(items) - lim} more low (sec report --all)")
    acc = [f for f in r["findings"] if f["accepted"]]
    if acc:
        print(f"\n{len(acc)} accepted (known and OK'd by you) — sec accepted")
    if r["notes"]:
        print("\nnotes (checks that couldn't run or FYI):")
        for n in r["notes"]:
            print("  - " + n)
    print("\nmanual checks only you can do: sec manual")


def wan(_):
    r = load()
    w = r.get("wan", {})
    print("Internet-facing services (higher sensitivity):")
    for k, v in w.get("services", {}).items():
        print(f"  {k}: {v}")
    print("Expected open to the internet (TCP): " + (", ".join(f"{p} ({d})" for p, d in w.get("expected_ports", {}).items()) or "none"))
    for n in r["notes"]:
        if n.startswith("internet view"):
            print("  " + n)
    items = [f for f in r["findings"] if not f["accepted"] and f["severity"] == "high" and
             (f["id"].startswith(("wan:", "apt:internet", "app:", "container:", "cert:")) or "internet-facing" in f["title"])]
    print("\nfindings:" if items else "\nno open findings for internet-facing services")
    for f in items:
        print(f"  #{r['findings'].index(f) + 1:<3} {SEV[f['severity']]:6} {f['title']}")
    print("\nmanual (on you):")
    for m in r["manual_checks"]:
        if "internet-facing" in m["what"]:
            print(f"  [{m['host']}] {m['what']}: {m['how']}")


def finding(args):
    if not args:
        sys.exit("finding <id>")
    r = load()
    f = find(r, args[0])
    print(f"#{r['findings'].index(f) + 1}  [{SEV[f['severity']]}]  host: {f['host']}  (id {f['id']})")
    print(f["title"])
    if f["detail"]:
        print("\nwhat it means:\n" + f["detail"])
    print("\nto do it yourself:\n" + f["manual"])
    if f.get("fix"):
        print(f"\nautomatic fix (the owner runs it): sec apply {r['findings'].index(f) + 1}")
        print("which runs: " + describe_fix(f["fix"]))
    else:
        print("\nNo automatic fix for this one; the steps above are the way.")
    if f["accepted"]:
        print(f"\naccepted {f['accepted'].get('date', '')}: {f['accepted'].get('reason', '')}")


def manual(_):
    r = load()
    for m in r["manual_checks"]:
        print(f"[{m['host']}] {m['what']}\n    {m['how']}")


def accepted(_):
    a = jload(ACCEPTED, {})
    if not a:
        print("nothing accepted")
    for k, v in sorted(a.items()):
        print(f"{k}  ({v.get('date', '')}): {v.get('reason', '')}")


def history(args):
    files = sorted((STATE / "reports").glob("*.json"))[-int(args[0] if args else 10):]
    for p in files:
        r = jload(p, {})
        c = r.get("counts", {})
        print(f"{r.get('scanned_at', p.stem)}  {c.get('high', '?')} high  {c.get('medium', '?')} medium  {c.get('low', '?')} low")


def autoupdates(args):
    a = jload(config.STATE_DIR / "autoupdate.json", None)
    if not a:
        print("the hourly auto-updater hasn't run yet"); return
    print(f"auto-updater (hourly) last ran {age(a['last_run'])}")
    print("this run: " + ("; ".join(f"{e['target']} {e['status']}: {e['msg']}" for e in a["last_events"]) or "everything already current"))
    hist = [e for e in a.get("history", []) if e["status"] != "skipped"][-int(args[0] if args else 10):]
    if hist:
        print("recent:")
        for e in hist:
            print(f"  {e['time'][:16]}  {e['target']:10} {e['status']}: {e['msg']}")


def scan(_):
    subprocess.run(["systemctl", "--user", "start", "--no-block", "homewatch-scan.service"], check=True)
    print("scan started in the background (takes about 5–10 minutes). "
          "Check with: sec report  (the scan time at the top changes when it's done)")


def describe_fix(fix):
    k = fix["kind"]
    if k == "apt":
        return "sudo apt-get install -y --only-upgrade " + " ".join(fix["packages"])
    if k == "brew":
        return f"brew upgrade {fix['formula']}"
    if k == "container":
        return f"docker compose pull + up -d {fix['service']} in {fix['dir']}"
    if k == "chmod":
        return f"chmod 600 {fix['path']}"
    return "?"


def apply(args):
    if not args:
        sys.exit("apply <id>")
    r = load()
    f = find(r, args[0])
    fix = f.get("fix")
    if not fix:
        sys.exit("this finding has no automatic fix — use the manual steps (sec finding " + f["id"] + ")")
    k = fix["kind"]
    if k == "apt":
        pk = [p for p in fix["packages"] if all(c.isalnum() or c in "+-.:" for c in p)]
        cmd = ["sudo", "-n", config.ROOT_HELPER, "apt-upgrade", *pk]
    elif k == "brew":
        cmd = [fix.get("brew", "brew"), "upgrade", fix["formula"]]
    elif k == "container":
        files = [a for f_ in fix["files"].split(",") if f_ for a in ("-f", f_)]
        base = ["docker", "compose", "--project-directory", fix["dir"], *files]
        cmd = ["sh", "-c", f"{shlex.join(base + ['pull', fix['service']])} && {shlex.join(base + ['up', '-d', fix['service']])}"]
    elif k == "chmod":
        p = pathlib.Path(fix["path"])
        if not str(p).startswith(str(HOME)):
            sys.exit("refusing: path outside home")
        cmd = ["chmod", "600", str(p)]
    else:
        sys.exit(f"unknown fix kind {k}")
    print("running: " + describe_fix(fix), flush=True)
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
    out = (res.stdout + res.stderr).strip().splitlines()
    print("\n".join(out[-25:]))
    if res.returncode == 0:
        a = jload(APPLIED, {})
        a[f["id"]] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="minutes")
        APPLIED.write_text(json.dumps(a, indent=1))
        print(f"\ndone. It drops off the report after the next scan (sec scan).")
        if k == "brew":
            print("Programs using it keep running the old version until they're restarted.")
    else:
        print(f"\nFAILED (exit {res.returncode}). Nothing else was changed. Use the manual steps instead.")
        sys.exit(1)


def accept(args):
    if len(args) < 2:
        sys.exit('accept <id> "why it is OK"')
    r = load()
    f = find(r, args[0])
    a = jload(ACCEPTED, {})
    a[f["id"]] = {"reason": " ".join(args[1:])[:300], "date": dt.date.today().isoformat(), "title": f["title"]}
    ACCEPTED.parent.mkdir(parents=True, exist_ok=True)
    ACCEPTED.write_text(json.dumps(a, indent=1))
    print(f"accepted {f['id']}. It stops counting from the next scan.")


def unaccept(args):
    a = jload(ACCEPTED, {})
    if not args or args[0] not in a:
        sys.exit("not accepted: " + (args[0] if args else "?"))
    del a[args[0]]
    ACCEPTED.write_text(json.dumps(a, indent=1))
    print(f"{args[0]} counts again from the next scan.")


VERBS = {"report": report, "wan": wan, "finding": finding, "manual": manual, "accepted": accepted,
         "history": history, "autoupdates": autoupdates, "scan": scan, "apply": apply, "accept": accept, "unaccept": unaccept}

HELP = """sec — the security scan (also the sentry agent's only tool)
Look (no prompt):
  report [--all]        latest scan: open findings by severity, notes
  wan                   the internet-facing services: what the internet sees, their findings
  finding <#>           one finding (the number from report): what it means, how to do it yourself, whether I can fix it
  manual                checks only you can do (NAS, Windows, router, ...)
  accepted              findings you've OK'd
  history [N]           counts from the last N scans
  autoupdates [N]       what the hourly auto-updater did
  scan                  start a new scan in the background (5–10 min)
Change (the owner runs these; refused from the agent's sandbox):
  apply <#>             run the automatic fix for one finding (updates, chmod)
  accept <#> "why"      mark a finding as known and OK
  unaccept <id>         undo an accept"""


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("help", "-h", "--help"):
        print(HELP); return
    v = VERBS.get(sys.argv[1])
    if not v:
        sys.exit(f"unknown verb '{sys.argv[1]}' — sec help")
    v(sys.argv[2:])


if __name__ == "__main__":
    main()
