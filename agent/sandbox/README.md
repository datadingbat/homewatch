# Sandboxing the sentry agent

opencode enforces its permission list itself, by matching each bash command's
text against your rules. That works most of the time, but testing a real agent
turned up two ways through:

- **Output redirects aren't checked.** A rule allowing `scripts/sec.sh report*`
  also allows `scripts/sec.sh report > ~/.bashrc`, so a manipulated model can
  overwrite any file you can write.
- **Some allowed programs can run other programs.** `find *` allows
  `find . -exec anything \;`. The same goes for `rg --pre`,
  `sort --compress-program`, `sort -o`, `sed`, `awk`, `xargs`, `git --output`…

Either one is enough to run anything as you, and from there anything your
user can do: sudo, docker (= root), your SSH keys. The usual way in is
prompt injection, meaning text the model reads that tells it what to do.
For sentry that would have to come through scan output, so it's unlikely, but
"unlikely" isn't a boundary. The sandbox is.

## What it does

`sudo agent/sandbox/install.sh` runs the agent as a system service that drops
to your user, with:

| | |
|---|---|
| files | the homewatch repo read-only (minus `kuma/data`), its own private opencode folders, your `~/.config/opencode` read-only. The rest of your home folder, `/mnt`, `/media` and the logs are hidden. |
| processes | its own PID namespace, so it can't read your other processes through `/proc` (that alone would expose the whole filesystem) |
| privileges | no groups (docker/lxd), no capabilities, no-new-privs: no sudo, no setuid |
| network | only the model and DNS. That includes **localhost**, where Kuma, the alert relay, Caddy's admin API and others listen without a login. `model = "cloud"` allows the internet but never your LAN. |
| its tool | `scripts/sec.sh` inside is a stub. `homewatch-agent-broker`, outside, runs the real `sec` only for the verbs in `agent.broker_verbs`, with no shell, and logs every call (`journalctl -u homewatch-agent-broker`). |

Why a system service: on Ubuntu 24.04 and other distros that restrict
unprivileged user namespaces, a *user* service can't set up any of this, and
systemd silently ignores the settings.

## Install

Needs `nftables` and `util-linux` (`unshare`, `setpriv`), and systemd with cgroup v2 (any current distro).

```bash
$EDITOR ~/.config/homewatch/config.toml      # [agent]: port, where the model is
sudo agent/sandbox/install.sh
```

Re-run it after changing `[agent]` or `~/.config/opencode` (the sandbox keeps
whatever it saw when it started). To set a password on opencode's web UI, put
`OPENCODE_SERVER_PASSWORD=...` in `~/.config/homewatch/agent.env` (mode 600).

Remove with `sudo agent/sandbox/uninstall.sh`.

## What it doesn't do

- **The broker can't ask you anything.** opencode asks before `apply`, `accept`
  and `unaccept`, but an agent that got past opencode's check could call them
  through the broker without asking. That's still limited to the fixes the
  scanner generated: package upgrades, `docker compose pull/up` of a named
  service, `chmod 600`. To rule it out, drop those three from
  `agent.broker_verbs`. The agent then explains, and you run `sec apply N`.
- **Redirects still work inside**, but they only reach the agent's own folders.
- **A cloud model's API key is inside.** `install.sh` copies opencode's
  `auth.json` into the agent's private folder, because the agent needs it.
  Use a key with a spending limit.
- The agent can read its own opencode password from its environment. The
  firewall stops it reaching its own API.

The nightly scan's `opencode_permissions` check looks for both bypasses in
any opencode project you list, and stops warning about redirects once this
sandbox is installed.
