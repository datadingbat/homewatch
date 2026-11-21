#!/usr/bin/env bash
# sudo agent/sandbox/install.sh — run the sentry agent sandboxed (see README.md here).
# Re-runnable: regenerates from config.toml [agent] and restarts.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }
U=${SUDO_USER:?run with sudo from your normal account}
cd "$(dirname "$0")/../.."
REPO=$PWD
for c in nft unshare setpriv; do command -v $c >/dev/null || { echo "needs $c (apt install nftables util-linux)"; exit 1; }; done
[ -x .venv/bin/python ] || { echo "run ./install.sh first"; exit 1; }
# HOMEWATCH_CONFIG_DIR passes through (sudo HOMEWATCH_CONFIG_DIR=... install.sh) for a non-default config
CONF=$(sudo -u "$U" -H ${HOMEWATCH_CONFIG_DIR:+env HOMEWATCH_CONFIG_DIR="$HOMEWATCH_CONFIG_DIR"} \
  .venv/bin/python -c 'from homewatch import config; print(config.load()["_dir"])')

sudo -u "$U" -H env HOMEWATCH_CONFIG_DIR="$CONF" .venv/bin/homewatch-agent-sandbox
read -r user root model < <(sudo -u "$U" -H env HOMEWATCH_CONFIG_DIR="$CONF" .venv/bin/homewatch-agent-sandbox paths)

for d in data state cache tmp; do sudo -u "$user" mkdir -p "$root/$d"; done
chmod 700 "$root"
# A cloud model needs its API key inside the sandbox. opencode keeps keys in
# ~/.local/share/opencode/auth.json, which the sandbox hides; copy it in once.
src=$(getent passwd "$user" | cut -d: -f6)/.local/share/opencode/auth.json
if [[ $model == cloud && -f $src && ! -f $root/data/opencode/auth.json ]]; then
  sudo -u "$user" mkdir -p "$root/data/opencode"
  sudo -u "$user" install -m 600 "$src" "$root/data/opencode/auth.json"
  echo "   copied opencode's auth.json into the agent's private folder"
fi

# a plain (unsandboxed) user unit for the agent would run alongside: stop it
sudo -u "$user" XDG_RUNTIME_DIR=/run/user/$(id -u "$user") systemctl --user disable --now homewatch-agent.service 2>/dev/null || true

B=agent/sandbox/build
install -m 0644 $B/hwagent.slice $B/homewatch-agent-broker.service $B/homewatch-agent-firewall.service $B/homewatch-agent.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable homewatch-agent-broker.service homewatch-agent-firewall.service homewatch-agent.service
systemctl restart homewatch-agent-broker.service homewatch-agent-firewall.service
systemctl restart homewatch-agent.service
sleep 3
systemctl is-active homewatch-agent-broker homewatch-agent-firewall homewatch-agent
echo "agent: http://127.0.0.1:$(sudo -u "$U" -H env HOMEWATCH_CONFIG_DIR="$CONF" .venv/bin/python -c 'from homewatch import config; print(config.load()["agent"]["port"])')"
echo "after editing config.toml [agent] or ~/.config/opencode: re-run this"
