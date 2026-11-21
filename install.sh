#!/usr/bin/env bash
# homewatch installer: venv, config skeleton, Uptime Kuma, systemd user units.
# Re-runnable. Runs as your normal user (not root).
set -euo pipefail
cd "$(dirname "$0")"
REPO=$PWD
CONF=${HOMEWATCH_CONFIG_DIR:-$HOME/.config/homewatch}
UNITS=$HOME/.config/systemd/user

echo "== python venv"
[ -d .venv ] || python3 -m venv .venv
.venv/bin/pip install -q -e '.[opencode]'

echo "== config ($CONF)"
mkdir -p "$CONF" && chmod 700 "$CONF"
if [ ! -f "$CONF/config.toml" ]; then
  cp config.example.toml "$CONF/config.toml"
  echo "   wrote $CONF/config.toml from the example — edit it, then re-run ./install.sh"
fi
if [ ! -f "$CONF/pushover.env" ]; then
  read -rp "   Pushover application token (blank to skip for now): " tok
  if [ -n "$tok" ]; then
    read -rp "   Pushover user key: " usr
    umask 077; printf 'PUSHOVER_TOKEN=%s\nPUSHOVER_USER=%s\n' "$tok" "$usr" > "$CONF/pushover.env"
  fi
fi

echo "== Uptime Kuma (docker)"
# Kuma 2 otherwise opens a "choose a database" page first; SQLite is right for a home lab.
mkdir -p kuma/data
[ -f kuma/data/db-config.json ] || printf '{\n    "type": "sqlite"\n}\n' > kuma/data/db-config.json
(cd kuma && docker compose up -d)
for i in $(seq 30); do curl -fs -o /dev/null http://127.0.0.1:3001/ && break; sleep 2; done

echo "== systemd user units"
mkdir -p "$UNITS"
SCAN_HOUR=$(.venv/bin/python -c 'from homewatch import config; print(config.load()["sentry"]["scan_hour"])')
for f in systemd/*; do
  sed -e "s#@VENV@#$REPO/.venv#g" -e "s#@SCAN_HOUR@#$SCAN_HOUR#g" "$f" > "$UNITS/$(basename "$f")"
done
systemctl --user daemon-reload
systemctl --user enable --now homewatch-alerts.service homewatch-hostcheck.timer homewatch-scan.timer
if .venv/bin/python -c 'from homewatch import config as c; a=c.load()["autoupdate"]; exit(0 if a["tailscale"].get("enabled") or a["caddy"].get("enabled") or a["compose"] else 1)'; then
  systemctl --user enable --now homewatch-autoupdate.timer
fi
# user timers keep running when you're logged out
loginctl show-user "$USER" -p Linger | grep -q yes || echo "   tip: sudo loginctl enable-linger $USER  (so timers run while you're logged out)"

echo "== Kuma monitors"
.venv/bin/homewatch-kuma

echo "== sentry agent (optional): sudo agent/sandbox/install.sh runs it sandboxed; see agent/README.md"
echo "done. Open http://127.0.0.1:3001 (or your proxy URL). First scan: .venv/bin/sec scan"
