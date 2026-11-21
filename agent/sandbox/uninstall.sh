#!/usr/bin/env bash
# sudo agent/sandbox/uninstall.sh — stop and remove the sandboxed agent's units.
# Leaves the agent's private folder (~/.local/share/homewatch-agent) in place.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }
for u in homewatch-agent homewatch-agent-firewall homewatch-agent-broker; do
  systemctl disable --now $u.service 2>/dev/null || true
  rm -f /etc/systemd/system/$u.service
done
systemctl stop hwagent.slice 2>/dev/null || true
rm -f /etc/systemd/system/hwagent.slice
systemctl daemon-reload
echo "removed"
