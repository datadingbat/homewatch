"""sentry scan — nightly security and update checks. No AI.

Writes ~/.local/state/homewatch/sentry/latest.json (+ dated copies) and pushes
a summary to the "Security scan" Kuma monitor: DOWN when there is any HIGH
finding you haven't accepted (or when no scan ran for a day).

Every finding: id, host, severity (high|medium|low|info), title, detail,
manual (how to do it yourself), and optionally fix (what `sec apply` runs).
Which checks run: [sentry] checks = [...] in config.toml.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import glob
import json
import os
import pathlib
import re
import shlex
import socket
import ssl
import stat
import subprocess
import sys
import urllib.error
import urllib.request

from .. import config
from ..push import push
from .portscan import thorough

STATE = config.STATE_DIR / "sentry"
SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

RISKY = {
    21: "FTP (unencrypted)", 23: "Telnet (unencrypted)", 139: "NetBIOS/SMB", 445: "SMB file sharing",
    2375: "Docker API without TLS (root on the box)", 3128: "HTTP proxy (anyone on the LAN can relay through it)",
    3306: "MySQL", 3389: "Remote Desktop", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM (remote PowerShell)",
    6379: "Redis", 9000: "often Portainer/admin UIs", 27017: "MongoDB",
}
HINTS = {
    22: "SSH", 80: "web (http)", 443: "web (https)", 111: "rpcbind (NFS)", 2049: "NFS", 548: "AFP (Mac file sharing)",
    873: "rsync", 1883: "MQTT", 1900: "UPnP/SSDP", 2222: "alternate SSH (often a container)", 5000: "Synology DSM / app UI",
    5001: "Synology DSM (https)", 5357: "Windows/WSD network discovery", 8080: "web UI / UniFi inform",
    8443: "web UI (https)", 8843: "UniFi guest portal", 8880: "UniFi guest portal", 8123: "Home Assistant",
    8384: "Syncthing UI", 22000: "Syncthing", 32400: "Plex", 8096: "Jellyfin/Emby", 8989: "Sonarr", 7878: "Radarr",
    8686: "Lidarr", 9696: "Prowlarr", 8112: "Deluge", 9091: "Transmission", 51413: "BitTorrent",
    1234: "LM Studio", 11434: "Ollama", 8188: "ComfyUI", 47984: "Sunshine/GameStream", 47990: "Sunshine web UI",
    9100: "printer (JetDirect) or Roon", 631: "printer (IPP)", 5353: "mDNS", 9993: "ZeroTier", 3390: "xrdp",
}
WHERE = {
    "linux": "it (Linux): `sudo ss -ltnp | grep :PORT` shows the program",
    "windows": "it (Windows): `netstat -abno` in an admin terminal shows the program; Settings → Apps to remove it",
    "synology": "the NAS: DSM → Container Manager / Package Center / Control Panel",
    "mac": "it (macOS): `sudo lsof -iTCP:PORT -sTCP:LISTEN` shows the program",
    "device": "the device's own settings or app",
}

findings: list[dict] = []
notes: list[str] = []
manual_checks: list[dict] = []
CFG: dict = {}


def F(id, host, severity, title, detail, manual, fix=None):
    findings.append({"id": id, "host": host, "severity": severity, "title": title,
                     "detail": detail, "manual": manual, "fix": fix})


def S(key, default=None):
    return CFG["sentry"].get(key, default)


def me():
    return CFG["site"]["this_host"]


def sh(cmd, timeout=120) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)


def http_json(url, headers=None, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": "homewatch-sentry/1", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def vkey(v: str):
    return [int(x) if x.isdigit() else x for x in re.split(r"[.\-+]", v.lstrip("v"))]


def int_keys(d: dict) -> dict[int, str]:
    return {int(k): v for k, v in (d or {}).items()}


def auto_updated_packages() -> set[str]:
    a = CFG["autoupdate"]
    return {n for n in ("tailscale", "caddy") if a.get(n, {}).get("enabled")}


def auto_updated_containers() -> set[str]:
    return {c.get("container", c["name"]) for c in CFG["autoupdate"].get("compose", []) if c.get("enabled", True)}


# ------------------------------------------------------------- this host ----
def check_apt():
    sh("sudo -n apt-get update -qq", timeout=300)
    out = sh("apt list --upgradable 2>/dev/null").stdout.splitlines()[1:]
    sec, other = [], []
    skip = auto_updated_packages()
    for line in out:
        m = re.match(r"^([^/]+)/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from: ([^\]]+)\]", line)
        if not m:
            continue
        pkg, suite, new, old = m.groups()
        if pkg in skip:
            continue
        (sec if "-security" in suite else other).append((pkg, old, new))
    auto = sh("systemctl is-enabled unattended-upgrades").stdout.strip() == "enabled"
    wanp = set(S("wan")["packages"])
    wan = [(p, o, n) for p, o, n in sec + other if p in wanp]
    if wan:
        F("apt:internet-facing", me(), "high", f"update for internet-facing software: {', '.join(p for p, _, _ in wan)}",
          "\n".join(f"  {p}: {o} → {n}" for p, o, n in wan) + "\nThese packages handle traffic from the internet.",
          f"On {me()}:\n  sudo apt-get update && sudo apt-get install --only-upgrade {' '.join(p for p, _, _ in wan)}",
          {"kind": "apt", "packages": [p for p, _, _ in wan]})
    for kind, items, sev in (("security", sec, "medium"), ("other", other, "low")):
        if not items:
            continue
        listing = "\n".join(f"  {p}: {o} → {n}" for p, o, n in items[:40])
        more = f"\n  … and {len(items) - 40} more" if len(items) > 40 else ""
        F(f"apt:{kind}", me(), sev, f"{len(items)} {kind} package update(s) waiting",
          listing + more + ("\n(unattended-upgrades is on, so security updates normally install by themselves within a day)" if kind == "security" and auto else ""),
          f"On {me()}:\n  sudo apt-get update\n  sudo apt-get install --only-upgrade {' '.join(p for p, _, _ in items)}\nor everything at once: sudo apt-get upgrade",
          {"kind": "apt", "packages": [p for p, _, _ in items]})
    if os.path.exists("/var/run/reboot-required"):
        pk = pathlib.Path("/var/run/reboot-required.pkgs")
        why = ", ".join(sorted(set(pk.read_text().split()))) if pk.exists() else "updated system packages"
        F("reboot", me(), "medium", f"{me()} needs a reboot to finish updates",
          f"Waiting on: {why}. Until then the old kernel/libraries keep running.",
          "Pick a quiet time (everything on this machine goes down for a couple of minutes):\n  sudo reboot")
    if auto:
        F("policy:auto-security-updates", me(), "info", "Security updates install automatically (unattended-upgrades)",
          "Ubuntu/Debian installs security updates daily without asking. Other updates wait for your approval.",
          "Recommended: leave it on. To turn off: sudo dpkg-reconfigure unattended-upgrades")


def check_brew():
    brew = next((b for b in ("/home/linuxbrew/.linuxbrew/bin/brew", "/opt/homebrew/bin/brew", "/usr/local/bin/brew") if os.path.exists(b)), None)
    if not brew:
        notes.append("brew check enabled but Homebrew isn't installed"); return
    sh(f"{brew} update --quiet", timeout=300)
    try:
        data = json.loads(sh(f"{brew} outdated --json=v2", timeout=120).stdout or "{}")
    except json.JSONDecodeError:
        notes.append("brew outdated failed"); return
    for f in data.get("formulae", []):
        name, new = f["name"], f["current_version"]
        F(f"brew:{name}", me(), "low", f"{name} {', '.join(f.get('installed_versions', []))} → {new}",
          "Homebrew package." + (" Programs using it keep the old version until restarted." if name == "opencode" else ""),
          f"On {me()}:\n  brew upgrade {name}", {"kind": "brew", "formula": name, "brew": brew})


def _registry_tags(image: str) -> list[str] | None:
    """Release-looking tags of an image on Docker Hub or GHCR."""
    ref = image.split("@")[0]
    repo = ref.rsplit(":", 1)[0] if ":" in ref.split("/")[-1] else ref
    try:
        if repo.startswith("ghcr.io/"):
            path = repo[len("ghcr.io/"):]
            tok = http_json(f"https://ghcr.io/token?scope=repository:{path}:pull")["token"]
            return http_json(f"https://ghcr.io/v2/{path}/tags/list?n=1000", {"Authorization": f"Bearer {tok}"}).get("tags", [])
        if "." in repo.split("/")[0]:
            return None           # other registries: not supported
        path = repo.removeprefix("docker.io/")
        if "/" not in path:
            path = "library/" + path
        d = http_json(f"https://hub.docker.com/v2/repositories/{path}/tags?page_size=100&ordering=last_updated")
        return [t["name"] for t in d.get("results", [])]
    except Exception:
        return None


def check_containers():
    fmt = ('{{.Name}}\t{{.Config.Image}}\t{{.Image}}\t{{index .Config.Labels "com.docker.compose.project.working_dir"}}'
           '\t{{index .Config.Labels "com.docker.compose.service"}}\t{{index .Config.Labels "com.docker.compose.project.config_files"}}')
    ids = sh("docker ps -q").stdout.split()
    if not ids:
        return
    wanc, auto, skip = set(S("wan")["containers"]), auto_updated_containers(), set(S("skip_containers"))
    for line in sh(["docker", "inspect", "--format", fmt, *ids]).stdout.splitlines():
        name, image, running_id, wd, svc, files = (line.split("\t") + [""] * 6)[:6]
        name = name.lstrip("/")
        if name in skip or image.endswith(":local") or image.startswith("sha256:"):
            continue
        ref = image.split("@")[0]
        tag = ref.rsplit(":", 1)[1] if ":" in ref.split("/")[-1] else "latest"
        compose = " ".join(f"-f {shlex.quote(f)}" for f in files.split(",") if f)
        up = (f"cd {wd} && docker compose {compose} pull {svc} && docker compose {compose} up -d {svc}"
              if wd else f"docker pull {ref}, then recreate {name}")
        wan = name in wanc
        if re.fullmatch(r"v?\d+\.\d+\.\d+", tag):
            tags = _registry_tags(image)
            if tags is None:
                notes.append(f"couldn't look up newer releases of {name} ({ref})"); continue
            same = [t for t in tags if re.fullmatch(r"v?\d+\.\d+\.\d+", t) and t.startswith("v") == tag.startswith("v")]
            newer = sorted((t for t in same if vkey(t) > vkey(tag)), key=vkey)
            if not newer:
                continue
            major = vkey(newer[-1])[0] != vkey(tag)[0]
            same_major = [] if name in auto else [t for t in newer if vkey(t)[0] == vkey(tag)[0]]
            if wan and same_major:
                F(f"container:{name}:patch", me(), "high",
                  f"{name} (internet-facing): {tag} → {same_major[-1]} (same major — usually security/bug fixes)",
                  f"{name} is reachable from the internet. Releases within {vkey(tag)[0]}.x are the ones to install promptly.",
                  f"Edit the image tag in {wd} from {tag} to {same_major[-1]}, then:\n  cd {wd} && docker compose up -d {svc}\n"
                  "Read the release notes (and back up first for databases).")
                if not major:
                    continue
            if name in auto and not major:
                continue
            F(f"container:{name}", me(), "medium" if wan else "low",
              f"{name}: {tag} → {newer[-1]} available" + (" (new MAJOR version)" if major else ""),
              f"Image {ref.rsplit(':', 1)[0]}, pinned to {tag} in {wd or '?'}." + (" A major upgrade can need migration steps." if major else ""),
              f"Edit the image tag in {wd or 'its compose file'} from {tag} to {newer[-1]}, then:\n  cd {wd} && docker compose up -d {svc}\n"
              "Release notes first, especially for a major version.")
        else:
            p = sh(["docker", "pull", "-q", ref], timeout=600)
            if p.returncode != 0:
                notes.append(f"couldn't pull {ref} for {name}"); continue
            new_id = sh(["docker", "image", "inspect", "-f", "{{.Id}}", ref]).stdout.strip()
            if new_id and new_id != running_id:
                F(f"container:{name}", me(), "medium" if wan else "low", f"{name}: newer {ref} image downloaded, not running yet",
                  f"The container still runs the old image. Recreating it restarts {name} for a few seconds.",
                  f"On {me()}:\n  {up}",
                  {"kind": "container", "name": name, "dir": wd, "service": svc, "files": files} if wd else None)


def check_listeners():
    ok = set(S("expected_listeners"))
    ts = sh("tailscale ip -4").stdout.strip() if any(x.startswith("TAILSCALE:") for x in ok) else ""
    for line in sh("ss -ltnpH").stdout.splitlines():
        cols = line.split()
        if len(cols) < 4:
            continue
        addr = cols[3]
        host, port = addr.rsplit(":", 1)
        if host.startswith("127.") or host == "[::1]" or "%lo" in host:
            continue
        if (ts and host.split("%")[0] == ts) or host.startswith("[fd7a:115c"):
            if f"TAILSCALE:{port}" in ok or "TAILSCALE:*" in ok:
                continue
        if addr in ok or f"*:{port}" in ok:
            continue
        proc = re.search(r'users:\(\("([^"]+)"', line)
        proc = proc.group(1) if proc else "?"
        F(f"listen:{me()}:{port}", me(), "medium" if host in ("0.0.0.0", "[::]", "*") else "low",
          f"{proc} listens on {addr} (reachable from the LAN)",
          f"Port {port} is open to the whole home network, so it bypasses your reverse proxy and its logins.",
          f"If only local programs or the proxy need it, bind it to 127.0.0.1 in its config and restart it.\n"
          f"If the LAN really needs it: sec accept <#> \"why\" (or add \"{addr}\" to sentry.expected_listeners).")


def check_secret_files():
    seen = set()
    for pat in S("secret_globs"):
        for f in glob.glob(os.path.expanduser(pat), recursive=True):
            if f in seen or f.endswith(".pub") or not os.path.isfile(f):
                continue
            seen.add(f)
            mode = stat.S_IMODE(os.stat(f).st_mode)
            if mode & 0o077:
                short = f.replace(str(pathlib.Path.home()), "~")
                F(f"perms:{short.replace('/', '|')}", me(), "high" if mode & 0o004 else "medium",
                  f"secret file readable by others: {short} ({oct(mode)})",
                  "Files with passwords, tokens or keys should be readable only by their owner.",
                  f"  chmod 600 {shlex.quote(f)}", {"kind": "chmod", "path": f})


def check_ssh_sudo():
    t = sh("sudo -n sshd -T").stdout
    if not t:
        notes.append("couldn't read the SSH server config (needs: sudo -n sshd -T)")
    cfg = dict(l.split(" ", 1) for l in t.splitlines() if " " in l)
    if cfg.get("passwordauthentication") == "yes":
        F("ssh:password", me(), "medium", "SSH accepts passwords", "Keys only is safer against guessing.",
          "Set PasswordAuthentication no in /etc/ssh/sshd_config.d/ and: sudo systemctl reload ssh")
    if cfg.get("permitrootlogin") == "yes":
        F("ssh:root", me(), "high", "SSH allows root login with a password", "",
          "Set PermitRootLogin no (or prohibit-password) and: sudo systemctl reload ssh")
    if "NOPASSWD: ALL" in sh("sudo -n -l").stdout:
        F("sudo:nopasswd-all", me(), "medium", "this user can run anything as root without a password",
          "Every script and agent running as this user is one step from root.",
          "Replace the rule with the specific commands homewatch needs: see deploy/sudoers.example (edit with sudo visudo -f /etc/sudoers.d/homewatch).")


def check_failed_units():
    for scope, cmd in (("system", "systemctl --failed --plain --no-legend"), ("user", "systemctl --user --failed --plain --no-legend")):
        for line in sh(cmd).stdout.splitlines():
            if not line.strip():
                continue
            unit = line.split()[0]
            u = "--user " if scope == "user" else ""
            F(f"failed:{unit}", me(), "low", f"{scope} unit {unit} has failed", "",
              f"Look: {'sudo ' if not u else ''}journalctl {u}-u {unit} -n 50\nClear once fixed: systemctl {u}reset-failed {unit}")


def check_caddy():
    c = S("caddy")
    txt = sh(["sudo", "-n", "cat", c["caddyfile"]]).stdout
    if not txt:
        notes.append(f"couldn't read {c['caddyfile']} (needs: sudo -n cat)"); return
    blocks, depth, cur, addrs = [], 0, [], None
    for line in txt.splitlines():
        s = line.strip()
        if depth == 0 and s.endswith("{") and not s.startswith("(") and s != "{":
            addrs, cur = s[:-1].strip(), []
        if addrs is not None:
            cur.append(line)
        depth += line.count("{") - line.count("}")
        if depth == 0 and addrs is not None:
            blocks.append((addrs, "\n".join(cur)))
            addrs = None
    own = set(c["own_login_sites"])
    wan_sites = set(S("wan")["sites"])
    for addrs, body in blocks:
        names = [a.strip().removeprefix("https://").split(":")[0] for a in addrs.split(",")]
        if not any("." in n for n in names) or "abort" in body:
            continue
        if c["login_marker"] in body or any(n in own for n in names):
            continue
        F(f"site:{names[0]}", me(), "medium", f"https://{names[0]} has no login in front of it",
          f"Caddy serves it without `{c['login_marker']}` and it isn't in sentry.caddy.own_login_sites. "
          "Anyone who can reach it can use it unless the app itself asks for a login.",
          f"Open {names[0]} in a private browser window.\n  If it asks for a login: sec accept <#> \"own login\" (or add it to own_login_sites)\n"
          "  If not: put your proxy's login in front of it.")
    for addrs, _ in blocks:
        for a in addrs.split(","):
            host, _, port = a.strip().removeprefix("https://").partition(":")
            if "." not in host or host.startswith("*") or not port.isdigit() and port:
                continue
            try:
                ctx = ssl.create_default_context()
                with socket.create_connection((CFG["site"]["lan_ip"], int(port or 443)), timeout=5) as s:
                    with ctx.wrap_socket(s, server_hostname=host) as t:
                        exp = dt.datetime.strptime(t.getpeercert()["notAfter"], "%b %d %H:%M:%S %Y %Z")
                days = (exp - dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)).days
                if days < 21:
                    F(f"cert:{host}", me(), "high" if days < 7 or host in wan_sites else "medium",
                      f"certificate for {host} expires in {days} days",
                      "Caddy normally renews 30 days ahead; this means renewal is failing.",
                      "Look: sudo journalctl -u caddy | grep -i -E 'renew|error' | tail\nOften an expired DNS-provider API token.")
            except Exception as e:
                notes.append(f"couldn't check certificate for {host}: {type(e).__name__}")


# Programs that can run other programs or write files through their own
# arguments, and the arguments that do it. An allow rule like "find *" lets
# those through, because opencode matches the command text, not what it does.
# None = no safe subset: any wildcard allow is a way out.
RUNS_OTHERS = {
    "find": ["-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fls"],
    "rg": ["--pre", "--search-zip", "-z"],
    "sort": ["--compress-program", "-o", "--output"],
    "awk": None, "gawk": None, "sed": None, "xargs": None, "env": None, "perl": None,
    "python": None, "python3": None, "node": None, "tar": None,
    "git": ["-c", "--output", "--upload-pack", "--receive-pack", "--exec", "--ext-diff", "--textconv"], "nice": None,
    "timeout": None, "watch": None, "nohup": None, "make": None, "npx": None, "bash": None, "sh": None,
}
FIRST_ARG_ONLY = {"bash", "sh", "nice", "timeout", "watch", "nohup", "make", "npx"}


def sandboxed(project: pathlib.Path) -> bool:
    """True for homewatch's own agent when agent/sandbox is installed."""
    here = pathlib.Path(__file__).resolve().parents[2] / "agent"
    if project.resolve() == here and pathlib.Path("/etc/systemd/system/homewatch-agent.service").exists():
        return True
    return any(config.expand(p).resolve() == project.resolve() for p in S("sandboxed_opencode_projects"))


def bash_rules(inst, an, f, bash, project):
    if not isinstance(bash, dict):
        return
    allows = [p for p, v in bash.items() if v in ("allow", "ask") and p != "*"]
    denies = [p for p, v in bash.items() if v == "deny"]
    for pat in allows:
        words = pat.split()
        if not words or "*" not in pat:
            continue
        prog = words[0].rsplit("/", 1)[-1]
        if prog not in RUNS_OTHERS:
            continue
        flags = RUNS_OTHERS[prog]
        # "bash scripts/x.sh *" runs one script; only "bash *" is open-ended
        if prog in FIRST_ARG_ONLY and len(words) > 1 and "*" not in words[1]:
            continue
        missing = flags if flags is None else [fl for fl in flags if not any(fl in d and d.split()[0].endswith(prog) for d in denies)]
        if missing == []:
            continue
        how = ("deny rules for " + ", ".join(f'"{prog} *{fl}*"' for fl in missing)) if flags else \
              f'a narrower rule (no wildcard) or "ask"'
        F(f"permx:{inst}:{an}:{prog}", me(), "high" if bash[pat] == "allow" else "medium",
          f"{inst} agent '{an}': \"{pat}\" can run other commands",
          f"In {f}: {prog} can run other programs or write files through its own arguments"
          + (f" ({', '.join(missing)})" if flags else "") + ", and opencode's rule only looks at the command text. "
          "A manipulated model could use it to run anything as you.",
          f"Add {how} to the bash permissions. Better still, run the agent sandboxed so a slip can't reach the rest of the machine.\n"
          "If intended: sec accept <#> \"why\"")
    if any("*" in p for p in allows) and not sandboxed(project):
        F(f"permredir:{inst}:{an}", me(), "medium",
          f"{inst} agent '{an}' can write files with output redirects",
          f"In {f}: opencode checks a bash command's text against its rules but doesn't stop a redirect, so "
          "an allowed \"tool *\" rule also allows \"tool ... > ~/.bashrc\". A manipulated model could overwrite any file you can write.",
          "Run the agent in an OS sandbox so it can only write its own folders. For homewatch's agent: "
          "sudo agent/sandbox/install.sh (see agent/sandbox/README.md).\nIf intended: sec accept <#> \"why\"")


def check_opencode_permissions():
    try:
        import yaml
    except ImportError:
        notes.append("opencode_permissions needs PyYAML (pip install pyyaml)"); return
    for proj in S("opencode_projects"):
        path = config.expand(proj)
        inst = path.name
        for f in [path / "opencode.json"] + sorted((path / ".opencode/agent").glob("*.md")):
            if not f.exists():
                continue
            try:
                if f.suffix == ".json":
                    j = json.loads(f.read_text())
                    agents = {"(all agents)": j.get("permission", {}) or {}}
                    for an, a in (j.get("agent", {}) or {}).items():
                        if isinstance(a, dict) and a.get("permission"):
                            agents[an] = a["permission"]
                else:
                    agents = {f.stem: (yaml.safe_load(f.read_text().split("---")[1]) or {}).get("permission", {}) or {}}
            except Exception:
                notes.append(f"couldn't parse {f}"); continue
            for an, perm in agents.items():
                bash_rules(inst, an, f, perm.get("bash"), path)
                for tool, sev in (("bash", "high"), ("edit", "medium"), ("webfetch", "low"), ("external_directory", "medium")):
                    v = perm.get(tool)
                    if v == "allow" or (isinstance(v, dict) and v.get("*") == "allow"):
                        F(f"perm:{inst}:{an}:{tool}", me(), sev, f"{inst} agent '{an}' may use {tool} on anything without asking",
                          f"In {f}: {tool} is allowed for everything. A confused or manipulated model could do anything that tool can.",
                          f"Change it to \"*\": ask (or deny) and allow only the specific commands/paths it needs.\nIf intended: sec accept <#> \"why\"")


def check_tailscale():
    try:
        st = json.loads(sh("tailscale status --json").stdout)
    except Exception:
        notes.append("couldn't read tailscale status"); return
    now = dt.datetime.now(dt.timezone.utc)
    for p in st.get("Peer", {}).values():
        exp = p.get("KeyExpiry")
        if not exp:
            continue
        e = dt.datetime.fromisoformat(exp.replace("Z", "+00:00"))
        name, days = p.get("HostName", "?"), (e - now).days
        if e < now:
            F(f"tailscale:expired:{name}", "network", "medium", f"Tailscale: {name}'s key expired {-days} days ago (it's off the tailnet)",
              "An expired device can't connect until it's re-authenticated. If it's gone for good, remove it.",
              f"On {name}: tailscale up (or sign in again in the Tailscale app).\n"
              f"Or in the admin console → Machines → {name} → ⋯: 'Disable key expiry' for servers, or Remove if unused.")
        elif days < 14:
            F(f"tailscale:expiring:{name}", "network", "low", f"Tailscale: {name}'s key expires in {days} days", "",
              f"Re-authenticate {name} (tailscale up) or disable key expiry for it in the admin console.")
    fun = sh("tailscale funnel status 2>&1").stdout
    if "Funnel on" in fun:
        F("wan:tailscale-funnel", me(), "high", "Tailscale Funnel is on: something on this machine is public on the internet",
          fun.strip()[:400], "If not intended:  tailscale funnel reset")


def check_autoupdate():
    a_cfg = CFG["autoupdate"]
    if not (a_cfg["tailscale"].get("enabled") or a_cfg["caddy"].get("enabled") or a_cfg["compose"]):
        return
    try:
        a = json.loads((config.STATE_DIR / "autoupdate.json").read_text())
    except Exception:
        F("autoupdate:missing", me(), "high", "auto-updates are configured but have never run",
          "homewatch-autoupdate.timer should run hourly.",
          "systemctl --user enable --now homewatch-autoupdate.timer\njournalctl --user -u homewatch-autoupdate -n 50")
        return
    hours = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(a["last_run"])).total_seconds() / 3600
    if hours > 3:
        F("autoupdate:stale", me(), "high", f"auto-updates last ran {hours:.0f} h ago (should be hourly)", "",
          "systemctl --user status homewatch-autoupdate.timer\njournalctl --user -u homewatch-autoupdate -n 50")
    for e in a.get("last_events", []):
        if e["status"] == "FAILED":
            F(f"autoupdate:{e['target']}", me(), "high", f"auto-update of {e['target']} failed", e["msg"],
              "The message says what was rolled back. Look: journalctl --user -u homewatch-autoupdate -n 80")
    for e in [e for e in a.get("history", []) if e["status"] == "updated"][-5:]:
        notes.append(f"auto-updated {e['target']}: {e['msg']} ({e['time'][:16]})")


# ---------------------------------------------------------- other hosts ----
def check_remote_ports():
    hosts = S("host")
    if not hosts:
        return
    risky = {**RISKY, **int_keys(S("risky_ports"))}
    hints = {**HINTS, **int_keys(S("port_hints"))}

    async def all_hosts():
        return await asyncio.gather(*(thorough(h["ip"], int_keys(h.get("expected_ports")), risky) for h in hosts))
    for h, open_ports in zip(hosts, asyncio.run(all_hosts())):
        name, known = h["name"], int_keys(h.get("expected_ports"))
        where = WHERE.get(h.get("kind", "linux").lower(), WHERE["linux"])
        for p in open_ports:
            if p in known:
                continue
            r = risky.get(p)
            F(f"port:{name}:{p}", name, "medium" if r else "low", f"{name}: port {p} is open ({r or hints.get(p, 'unknown')})",
              "Every device on the LAN can reach it, and it's not on this host's expected_ports." + (f" {r} is risky to leave open." if r else ""),
              f"Find what owns it on {where.replace('PORT', str(p))}. If you don't need it, stop that app or block the port in its firewall.\n"
              f"If it's intended: sec accept <#> \"what it is\" (or add it to the host's expected_ports).")
        missing = [f"{p} ({n})" for p, n in known.items() if p not in open_ports]
        if missing:
            notes.append(f"{name}: expected but closed right now: {', '.join(missing)}")


REPORT_CMD = ("echo ===UPGRADABLE; apt list --upgradable 2>/dev/null; echo ===REBOOT; "
              "test -f /var/run/reboot-required && echo REBOOT; echo ===FAILED; systemctl --failed --no-legend --plain; echo ===END")


def check_remote_reports():
    """Other Linux machines' own view, via a read-only forced-command SSH key (see README)."""
    for r_ in S("remote_report"):
        name = r_["host"]
        r = sh(["ssh", "-i", str(config.expand(r_["key"])), "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=accept-new", r_["ssh"], "report"], timeout=60)
        if r.returncode != 0 or "===UPGRADABLE" not in r.stdout:
            notes.append(f"{name}: report key not installed (or host unreachable) — only the port scan ran"); continue
        sec = dict(re.findall(r"===(\w+)\n(.*?)(?====\w+\n|\Z)", r.stdout, re.S))
        ups = [l for l in sec.get("UPGRADABLE", "").splitlines() if "[upgradable from" in l]
        secu = [l for l in ups if "-security" in l]
        if ups:
            F(f"{name}:apt", name, "medium" if secu else "low",
              f"{name}: {len(ups)} package update(s) waiting" + (f", {len(secu)} security" if secu else ""),
              "\n".join("  " + l.split(" [")[0] for l in ups[:30]) + ("\n  …" if len(ups) > 30 else ""),
              f"On {name}:\n  sudo apt-get update && sudo apt-get upgrade")
        if "REBOOT" in sec.get("REBOOT", ""):
            F(f"{name}:reboot", name, "medium", f"{name} needs a reboot to finish updates", "", f"On {name}, at a quiet time: sudo reboot")
        for line in sec.get("FAILED", "").splitlines():
            if line.strip():
                u = line.split()[0]
                F(f"{name}:failed:{u}", name, "low", f"{name}: unit {u} has failed", "",
                  f"On {name}: journalctl -u {u} -n 50, then sudo systemctl reset-failed {u}")


def check_apps():
    """*arr-style apps (Sonarr, Radarr, Lidarr, Prowlarr, Readarr…): GET /api/<v>/update."""
    secrets = config.load_env(CFG["_dir"] / "secrets.env")
    wanc = set(S("wan")["containers"])
    for app in S("app"):
        name, key = app["name"], secrets.get(app.get("api_key_env", ""), "")
        try:
            d = http_json(f"{app['url'].rstrip('/')}/api/{app.get('api', 'v3')}/update", {"X-Api-Key": key}, timeout=60)
            inst = next((u["version"] for u in d if u.get("installed")), None)
            latest = d[0]["version"] if d else None
        except Exception as e:
            notes.append(f"couldn't check {name} for updates: {type(e).__name__}"); continue
        if inst and latest and vkey(latest) > vkey(inst):
            F(f"app:{name.lower()}", app.get("host", "?"), "high" if name in wanc or app.get("wan") else "low",
              f"{name} {inst} → {latest}", f"{name} has an update.",
              app.get("how") or f"Update {name} the way you installed it (its own updater, a new container image, or your NAS's package center).")
    plex = S("plex")
    if plex.get("url"):
        try:
            ident = urllib.request.urlopen(f"{plex['url'].rstrip('/')}/identity", timeout=5).read().decode()
            cur = re.findall(r'version="([^"]+)"', ident)[-1]
            d = http_json("https://plex.tv/api/downloads/5.json")
            plats = {**d.get("computer", {}), **d.get("nas", {})}
            want = plex.get("platform", "Linux")
            latest = max((v.get("version", "") for k, v in plats.items() if k.startswith(want)), key=vkey, default="")
            if not latest:
                notes.append(f"Plex: no download platform starting with {want!r} (see plex.tv/api/downloads/5.json)")
            elif vkey(latest) > vkey(cur):
                F("app:plex", plex.get("host", "?"), "high" if plex.get("wan") else "low",
                  f"Plex{' (internet-facing)' if plex.get('wan') else ''} {cur.split('-')[0]} → {latest.split('-')[0]}",
                  "Plex Media Server has an update." + (" It's reachable from the internet, so updates matter." if plex.get("wan") else ""),
                  plex.get("how") or "Update Plex Media Server through your platform's package manager or plex.tv/media-server-downloads.")
        except Exception as e:
            notes.append(f"couldn't check Plex version: {type(e).__name__}")


def check_wan():
    """What the internet sees: Shodan's free InternetDB for our public IP (passive:
    Shodan already scans the internet; we only send it our IP)."""
    w = S("wan")
    expected = int_keys(w["expected_ports"])
    try:
        trace = urllib.request.urlopen("https://1.1.1.1/cdn-cgi/trace", timeout=10).read().decode()
        ip = re.search(r"^ip=(\S+)$", trace, re.M).group(1)
        try:
            d = http_json(f"https://internetdb.shodan.io/{ip}")
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
            d = {"ports": [], "vulns": []}
        for p in d.get("ports", []):
            if p not in expected:
                F(f"wan:port:{p}", "network", "high", f"the internet can reach port {p} on our public IP",
                  "Shodan saw TCP " + str(p) + " open on our home IP. Expected only: "
                  + (", ".join(f"{k} ({v})" for k, v in expected.items()) or "none") + ".",
                  f"In {w['router']}: remove the port forward for {p} (and check UPnP) unless you know it.\n"
                  "Shodan's view can be days old — recheck at https://internetdb.shodan.io/ (it shows your IP's entry).\n"
                  "If intended: add it to sentry.wan.expected_ports.")
        for v in d.get("vulns", []):
            F(f"wan:vuln:{v}", "network", "high", f"Shodan lists {v} for our public IP",
              "Shodan matched a known vulnerability to a service version it saw from the internet. Often a guess from a version banner, but treat it as real until checked.",
              f"Look up {v} (https://nvd.nist.gov/vuln/detail/{v}) and update whichever internet-facing service it names.")
        notes.append(f"internet view (Shodan): open TCP {sorted(d.get('ports', []))}")
    except Exception as e:
        notes.append(f"couldn't get the internet's view of our IP: {type(e).__name__}")


def release_watch():
    for r in S("release_watch"):
        try:
            rel = http_json(f"https://api.github.com/repos/{r['repo']}/releases/latest")
            what = f"{r['what']}{' (internet-facing)' if r.get('wan') else ''}: latest is {rel['tag_name']} ({rel.get('published_at', '')[:10]})"
            manual_checks.insert(0, {"host": r.get("host", "?"), "what": what, "how": r.get("how", "Compare with the version you run and update if older.")})
        except Exception:
            notes.append(f"couldn't look up the latest {r['what']} release")


CHECKS = {
    "apt": check_apt, "brew": check_brew, "containers": check_containers, "listeners": check_listeners,
    "secret_files": check_secret_files, "ssh_sudo": check_ssh_sudo, "failed_units": check_failed_units,
    "caddy": check_caddy, "opencode_permissions": check_opencode_permissions, "tailscale": check_tailscale,
    "autoupdate": check_autoupdate, "remote_ports": check_remote_ports, "remote_reports": check_remote_reports,
    "apps": check_apps, "wan": check_wan,
}


def load_accepted() -> dict:
    try:
        return json.loads((CFG["_dir"] / "accepted.json").read_text())
    except Exception:
        return {}


def main():
    global CFG
    CFG = config.load()
    started = dt.datetime.now(dt.timezone.utc)
    manual_checks.extend({"host": m.get("host", "?"), "what": m["what"], "how": m["how"]} for m in S("manual"))
    for name in S("checks"):
        fn = CHECKS.get(name)
        if not fn:
            notes.append(f"unknown check {name!r} in sentry.checks (known: {', '.join(CHECKS)})"); continue
        try:
            fn()
        except Exception as e:
            notes.append(f"{name} check failed: {type(e).__name__}: {e}")
    release_watch()
    accepted = load_accepted()
    for f in findings:
        f["accepted"] = accepted.get(f["id"]) or None
    findings.sort(key=lambda f: (f["accepted"] is not None, SEV_ORDER[f["severity"]], f["host"], f["id"]))
    open_ = [f for f in findings if not f["accepted"] and f["severity"] != "info"]
    counts = {s: sum(1 for f in open_ if f["severity"] == s) for s in ("high", "medium", "low")}
    result = {"scanned_at": started.isoformat(timespec="seconds"),
              "took_s": round((dt.datetime.now(dt.timezone.utc) - started).total_seconds()),
              "counts": counts, "findings": findings, "notes": notes, "manual_checks": manual_checks,
              "wan": {"services": S("wan")["services"], "expected_ports": S("wan")["expected_ports"]}}
    (STATE / "reports").mkdir(parents=True, exist_ok=True)
    tmp = STATE / "latest.json.tmp"
    tmp.write_text(json.dumps(result, indent=1))
    tmp.replace(STATE / "latest.json")
    (STATE / "reports" / f"{started:%Y-%m-%dT%H%M}.json").write_text(json.dumps(result))
    for old in sorted((STATE / "reports").glob("*.json"))[:-120]:
        old.unlink()
    summary = f"{counts['high']} high, {counts['medium']} medium, {counts['low']} low"
    push("scan", counts["high"] == 0, summary)
    print(f"scan done in {result['took_s']}s: {summary}; {len(notes)} note(s)")


if __name__ == "__main__":
    sys.exit(main())
