"""One config file for everything: ~/.config/homewatch/config.toml
(or $HOMEWATCH_CONFIG). Secrets live next to it in *.env files (mode 600):

  pushover.env   PUSHOVER_TOKEN=..., PUSHOVER_USER=...
  secrets.env    API keys for app update checks (names you choose in config)
  kuma.env       Uptime Kuma admin login (written by `homewatch-kuma`)
  push.env       Kuma push URLs (written by `homewatch-kuma`)
"""
from __future__ import annotations

import copy
import functools
import os
import pathlib
import tomllib

CONFIG_DIR = pathlib.Path(os.environ.get("HOMEWATCH_CONFIG_DIR", pathlib.Path.home() / ".config/homewatch"))
STATE_DIR = pathlib.Path(os.environ.get("HOMEWATCH_STATE_DIR", pathlib.Path.home() / ".local/state/homewatch"))

ROOT_HELPER = "/usr/local/sbin/homewatch-root"     # deploy/homewatch-root, installed root-owned

PRIORITIES = {"quiet": -1, "normal": 0, "high": 1, "emergency": 2}

DEFAULTS: dict = {
    "site": {
        "name": "home",
        "this_host": "server",            # what findings call the machine homewatch runs on
        "lan_ip": "127.0.0.1",            # this machine's LAN IP (TLS checks connect here)
        "kuma_url": "http://127.0.0.1:3001",
        "kuma_public_url": "",            # browser URL for links in alerts (default: kuma_url)
    },
    "alerts": {
        "listen_host": "127.0.0.1", "listen_port": 3002,
        "title": "Homewatch", "sound": "pushover",
        "priority": "normal", "kuma_priority": "normal",
        "emergency_retry": 30, "emergency_expire": 3600,
        "dedupe_minutes": 5, "give_up_hours": 24, "retry_seconds": 30,
        "watch_kuma": True, "kuma_fail_checks": 3,
    },
    "hostcheck": {"user_units": [], "system_units": [], "containers": [], "nfs_mounts": True},
    "monitor": [],
    "status_page": {"slug": "home", "title": "Home", "group_order": []},
    "sentry": {
        "checks": ["apt", "containers", "listeners", "secret_files", "ssh_sudo", "failed_units",
                   "remote_ports", "wan", "tailscale", "autoupdate"],
        "expected_listeners": ["0.0.0.0:22", "[::]:22", "0.0.0.0:111", "[::]:111"],
        "secret_globs": ["~/.config/**/*.env", "~/.config/**/*token*", "~/.ssh/id_*"],
        "skip_containers": [],
        "risky_ports": {},                # extra/override; built-in list in sentry/scan.py
        "port_hints": {},
        "host": [],                       # [[sentry.host]] name, ip, kind, expected_ports
        "remote_report": [],              # [[sentry.remote_report]] host, ssh, key
        "wan": {"expected_ports": {}, "services": {}, "packages": ["openssh-server", "openssl", "libssl3", "libssl3t64"],
                "containers": [], "sites": [], "router": "your router"},
        "caddy": {"caddyfile": "/etc/caddy/Caddyfile", "login_marker": "forward_auth", "own_login_sites": []},
        "app": [],                        # [[sentry.app]] *arr-style update checks
        "plex": {},                       # url, platform, host, wan
        "opencode_projects": [],
        "sandboxed_opencode_projects": [],   # ones you run in an OS sandbox: no redirect warning
        "release_watch": [],              # [[sentry.release_watch]] host, what, repo, how, wan
        "manual": [],                     # [[sentry.manual]] host, what, how
        "scan_hour": "04:30",
    },
    "agent": {                            # optional sandboxed sentry chat agent (agent/sandbox)
        "port": 4096, "listen": "127.0.0.1",
        "opencode": "opencode",           # command or full path
        "model": "local",                 # local | lan | cloud: where the model is
        "model_host": "", "model_port": 1234,
        "user": "", "data_dir": "",       # default: you, ~/.local/share/homewatch-agent
        "broker_verbs": ["report", "wan", "finding", "manual", "accepted", "history", "autoupdates",
                         "scan", "help"],    # apply/accept/unaccept: you run those (agent_broker.py says why)
    },
    "autoupdate": {
        "tailscale": {"enabled": False},
        "caddy": {"enabled": False, "check_sites": []},
        "compose": [],                    # [[autoupdate.compose]]
    },
}


STRICT = ("", "site.", "alerts.", "hostcheck.", "status_page.", "agent.")   # typos here are errors


def _merge(base: dict, over: dict, path="") -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if k not in base and path in STRICT:
            raise ValueError(f"config: unknown setting {path}{k}")
        if isinstance(v, dict) and isinstance(out.get(k), dict) and out.get(k):
            out[k] = _merge(out[k], v, f"{path}{k}.")
        else:
            out[k] = v
    return out


def load_env(path: pathlib.Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.exists():
        return out
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def write_secret(path: pathlib.Path, values: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("".join(f"{k}={v}\n" for k, v in values.items()))


def expand(p: str) -> pathlib.Path:
    return pathlib.Path(os.path.expanduser(p))


@functools.lru_cache
def load(config_dir: pathlib.Path | None = None) -> dict:
    d = config_dir or CONFIG_DIR
    f = pathlib.Path(os.environ.get("HOMEWATCH_CONFIG", d / "config.toml"))
    user = tomllib.loads(f.read_text()) if f.exists() else {}
    cfg = _merge(DEFAULTS, user)
    for k in ("priority", "kuma_priority"):
        if cfg["alerts"][k] not in PRIORITIES:
            raise ValueError(f"alerts.{k} must be one of {', '.join(PRIORITIES)}")
    cfg["_dir"] = d
    cfg["_file"] = f
    return cfg


def kuma_public(cfg: dict) -> str:
    return (cfg["site"]["kuma_public_url"] or cfg["site"]["kuma_url"]).rstrip("/")


def push_url(cfg: dict, name: str) -> str | None:
    """Kuma push URL for 'hostcheck' | 'scan' | 'autoupdate' (written by homewatch-kuma)."""
    return load_env(cfg["_dir"] / "push.env").get(name.upper() + "_URL")
