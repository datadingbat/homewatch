"""homewatch-kuma — set up Uptime Kuma from config.toml. Safe to re-run.

- First run: creates the Kuma admin (random password -> ~/.config/homewatch/kuma.env).
- Notifications:
    "Homewatch down alerts"  webhook -> the alert relay; on every monitor (down only)
    "Homewatch direct"       Pushover straight from Kuma, ONLY on the "Alert relay"
                             monitor (if the relay is broken it can't report itself)
- Monitors: every [[monitor]] in config, plus the built-in ones:
    Host services (push, from homewatch-hostcheck every minute)
    Security scan (push, nightly; DOWN = unaccepted HIGH findings or no scan for 26 h)
    Auto-updates  (push, hourly; only if [autoupdate] has anything enabled)
    Alert relay   (http /health)
  Existing monitors (matched by name) are left alone.
- Status page (slug from [status_page]) listing every group.
"""
from __future__ import annotations

import secrets
import sys

from . import config

try:
    import socketio
except ImportError:
    sys.exit("needs python-socketio: pip install 'python-socketio[client]' websocket-client")

WEBHOOK = "Homewatch down alerts"
DIRECT = "Homewatch direct"
HOMEWATCH_GROUP = "Homewatch"

DEFAULTS = {
    "maxretries": 2, "retryInterval": 30, "resendInterval": 0, "timeout": 10,
    "method": "GET", "maxredirects": 10, "ignoreTls": False, "upsideDown": False,
    "expiryNotification": False, "notificationIDList": {}, "accepted_statuscodes": ["200-299"],
    "kafkaProducerBrokers": [], "kafkaProducerSaslOptions": {}, "conditions": [],
    "description": "", "httpBodyEncoding": "json", "active": True,
}


def monitor_body(m: dict) -> dict:
    t = m.get("type", "http")
    b = {"name": m["name"], "type": t, "interval": int(m.get("interval", 60))}
    if t in ("http", "keyword"):
        b["url"] = m["url"]
        b["accepted_statuscodes"] = m.get("accept", ["200-299"])
        b["ignoreTls"] = bool(m.get("ignore_tls", False))
        if t == "keyword":
            b["keyword"] = m["keyword"]
    elif t == "port":
        b["hostname"], b["port"] = m["host"], int(m["port"])
    elif t == "ping":
        b["hostname"] = m["host"]
    elif t == "dns":
        b.update(hostname=m["host"], dns_resolve_server=m.get("server", "1.1.1.1"), dns_resolve_type="A", port=53)
    elif t == "push":
        pass
    else:
        raise ValueError(f"monitor {m['name']}: type must be http, keyword, port, ping, dns or push")
    if "retries" in m:
        b["maxretries"] = int(m["retries"])
    return b


def builtin_monitors(cfg: dict) -> list[dict]:
    a = cfg["alerts"]
    out = [
        {"name": "Host services", "type": "push", "interval": 180, "group": HOMEWATCH_GROUP, "push_key": "HOSTCHECK"},
        {"name": "Security scan", "type": "push", "interval": 26 * 3600, "retries": 0, "group": HOMEWATCH_GROUP, "push_key": "SCAN"},
        {"name": "Alert relay", "type": "http", "url": f"http://{a['listen_host']}:{a['listen_port']}/health",
         "group": HOMEWATCH_GROUP, "direct": True},
    ]
    au = cfg["autoupdate"]
    if au["tailscale"].get("enabled") or au["caddy"].get("enabled") or au["compose"]:
        out.append({"name": "Auto-updates", "type": "push", "interval": 3 * 3600, "retries": 0,
                    "group": HOMEWATCH_GROUP, "push_key": "AUTOUPDATE"})
    return out


def main():
    cfg = config.load()
    d = cfg["_dir"]
    kuma = cfg["site"]["kuma_url"]
    kenv = d / "kuma.env"
    creds = config.load_env(kenv)
    sio = socketio.Client()
    monitor_list, notif_list = {}, []
    sio.on("monitorList", lambda data: monitor_list.update(data))
    sio.on("notificationList", lambda data: (notif_list.clear(), notif_list.extend(data)))
    try:
        sio.connect(kuma, transports=["websocket"])
    except socketio.exceptions.ConnectionError:
        sys.exit(f"can't open Kuma's API at {kuma}. Still starting? If it shows a 'choose database' page, "
                 "create kuma/data/db-config.json with {\"type\": \"sqlite\"} and restart it (install.sh does this).")
    sio.sleep(2)      # Kuma ignores calls made right after connecting

    if sio.call("needSetup", timeout=10):
        creds = {"KUMA_USER": "admin", "KUMA_PASSWORD": secrets.token_urlsafe(18)}
        r = sio.call("setup", (creds["KUMA_USER"], creds["KUMA_PASSWORD"]), timeout=30)
        if not r.get("ok"):
            sys.exit(f"Kuma setup failed: {r.get('msg')}")
        config.write_secret(kenv, creds)
        print(f"created Kuma admin '{creds['KUMA_USER']}' (password in {kenv})")
    if not creds:
        sys.exit(f"Kuma is already set up but {kenv} is missing: put KUMA_USER=... and KUMA_PASSWORD=... there")
    r = sio.call("login", {"username": creds["KUMA_USER"], "password": creds["KUMA_PASSWORD"], "token": ""}, timeout=30)
    if not r.get("ok"):
        sys.exit(f"Kuma login failed: {r.get('msg')}")
    sio.sleep(2)

    # ---- notifications
    notifs = {n["name"]: n["id"] for n in notif_list}
    a = cfg["alerts"]
    if WEBHOOK not in notifs:
        r = sio.call("addNotification", ({"name": WEBHOOK, "type": "webhook", "isDefault": True, "applyExisting": False,
                                          "webhookURL": f"http://{a['listen_host']}:{a['listen_port']}/kuma",
                                          "webhookContentType": "json", "httpMethod": "post"}, None), timeout=30)
        print("added notification", WEBHOOK, r.get("ok"), r.get("msg", ""))
    keys = config.load_env(d / "pushover.env")
    if DIRECT not in notifs and keys.get("PUSHOVER_TOKEN") and keys.get("PUSHOVER_USER"):
        r = sio.call("addNotification", ({"name": DIRECT, "type": "pushover", "isDefault": False, "applyExisting": False,
                                          "pushoveruserkey": keys["PUSHOVER_USER"], "pushoverapptoken": keys["PUSHOVER_TOKEN"],
                                          "pushoverpriority": str(config.PRIORITIES["high"]), "pushoversounds": a["sound"],
                                          "pushovertitle": a["title"] + " (relay)"}, None), timeout=30)
        print("added notification", DIRECT, r.get("ok"), r.get("msg", ""))
    elif DIRECT not in notifs:
        print(f"note: no {d / 'pushover.env'} yet, so the Alert relay monitor has no direct alert. Re-run after adding it.")
    sio.sleep(2)
    notifs = {n["name"]: n["id"] for n in notif_list}
    webhook_ids = {str(notifs[WEBHOOK]): True} if WEBHOOK in notifs else {}
    direct_ids = {str(notifs[DIRECT]): True} if DIRECT in notifs else {}

    # ---- groups + monitors
    wanted = builtin_monitors(cfg) + list(cfg["monitor"])
    by_name = {m["name"]: m for m in monitor_list.values() if m["type"] != "group"}
    groups = {m["name"]: m["id"] for m in monitor_list.values() if m["type"] == "group"}
    for g in sorted({m.get("group") for m in wanted if m.get("group")}):
        if g not in groups:
            r = sio.call("add", {**DEFAULTS, "name": g, "type": "group", "interval": 60,
                                 "notificationIDList": webhook_ids}, timeout=30)
            if not r.get("ok"):
                sys.exit(f"group {g}: {r.get('msg')}")
            groups[g] = r["monitorID"]
            print("added group", g)
    # Monitors that must alert directly (the relay's own check): attach the direct
    # Pushover notification if it was added after the monitor was created.
    for m in wanted:
        old = by_name.get(m["name"])
        if m.get("direct") and old and direct_ids and not any(str(k) in direct_ids for k, v in (old.get("notificationIDList") or {}).items() if v):
            full = sio.call("getMonitor", old["id"], timeout=30).get("monitor")
            if full:
                full["notificationIDList"] = direct_ids
                r = sio.call("editMonitor", full, timeout=30)
                print(f"{m['name']}: now alerts directly via Pushover:", r.get("ok"), r.get("msg", ""))
    push = config.load_env(d / "push.env")
    for m in wanted:
        if m["name"] in by_name:
            continue
        body = {**DEFAULTS, **monitor_body(m), "notificationIDList": direct_ids if m.get("direct") else webhook_ids}
        if m.get("group"):
            body["parent"] = groups[m["group"]]
        if m.get("type") == "push":
            body["pushToken"] = secrets.token_urlsafe(24)
            if m.get("push_key"):
                push[m["push_key"] + "_URL"] = f"{kuma}/api/push/{body['pushToken']}"
        r = sio.call("add", body, timeout=30)
        print(("added " if r.get("ok") else "FAILED ") + m["name"], "" if r.get("ok") else r.get("msg"))
        if m.get("type") == "push" and not m.get("push_key") and r.get("ok"):
            print(f"  push URL for {m['name']}: {kuma}/api/push/{body['pushToken']}?status=up&msg=OK")
    if push:
        config.write_secret(d / "push.env", push)

    # ---- status page
    sio.sleep(2)
    sp = cfg["status_page"]
    mons = list(monitor_list.values())
    r = sio.call("addStatusPage", (sp["title"], sp["slug"]), timeout=30)
    if r.get("ok"):
        print("added status page", sp["slug"])
    names = [g["name"] for g in mons if g["type"] == "group"]
    order = [g for g in sp["group_order"] if g in names] + sorted(n for n in names if n not in sp["group_order"])
    public = []
    for g in order:
        gid = next(m["id"] for m in mons if m["type"] == "group" and m["name"] == g)
        kids = sorted((m for m in mons if m.get("parent") == gid and m["type"] != "group"), key=lambda m: m["name"].lower())
        public.append({"name": g, "monitorList": [{"id": m["id"]} for m in kids]})
    page = {"slug": sp["slug"], "title": sp["title"], "description": "", "icon": "/icon.svg", "theme": "auto",
            "published": True, "showTags": False, "domainNameList": [], "customCSS": "", "footerText": "",
            "showPoweredBy": False, "showCertificateExpiry": False, "autoRefreshInterval": 60,
            "googleAnalyticsId": "", "analyticsId": None, "analyticsScriptUrl": None, "analyticsType": None}
    r = sio.call("saveStatusPage", (sp["slug"], page, "/icon.svg", public), timeout=30)
    print("status page saved:", r.get("ok"), r.get("msg", ""))
    sio.disconnect()


if __name__ == "__main__":
    main()
