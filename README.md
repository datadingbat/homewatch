# homewatch

Uptime monitoring, a nightly security scan, and **down-only** phone alerts for
a home lab — built around [Uptime Kuma](https://github.com/louislam/uptime-kuma)
and [Pushover](https://pushover.net). One config file, no cloud service besides
Pushover, no AI needed (an optional chat agent can explain the scan for you).

```
            ┌──────────── your machines & apps ────────────┐
            │  http / ping / port / dns checks              │
            ▼                                               │
   ┌─────────────────┐  DOWN only   ┌───────────────┐  ┌────┴─────┐
   │  Uptime Kuma    │─────────────▶│ alert relay   │─▶│ Pushover │──▶ 📱
   │  status page    │   webhook    │ retry, dedupe │  └──────────┘
   └──▲───▲──────▲───┘              └──▲────────▲───┘
      │   │      │ push heartbeats     │        │ watchdog: alerts directly
      │   │      │                     │        │ if Kuma itself stops
 hostcheck  scan  autoupdate     your scripts (homewatch-alert send …)
 (1 min)  (nightly) (hourly)
```

## What you get

- **Uptime Kuma, set up from config.** `homewatch-kuma` creates the admin
  account, every monitor in `config.toml`, groups and a status page. Re-run it
  any time; it only adds what's missing.
- **Alerts only when something breaks.** Kuma normally pings you when things
  go down *and* when they come back. The relay forwards only the bad news, so
  your phone stays quiet when all is well. It also:
  - stores alerts on disk and retries if Pushover or the internet is down
  - drops identical repeats
  - has its own `/health` check, monitored by Kuma over a **direct** Pushover
    path (so a broken relay still gets reported)
  - alerts you directly if **Kuma itself** stops answering
- **Host heartbeat** every minute: chosen systemd units, docker containers and
  NFS mounts (a hung NFS share shows up instead of freezing the check).
- **Security scan (sentry)**, nightly, read-only. Every finding says what it
  means and how to fix it **yourself**. Some can be applied for you after you
  approve (`sec apply 3`).
  - pending apt/Homebrew updates and reboots
  - newer docker images (exact-version tags are compared against Docker Hub/GHCR)
  - services on this machine that are open to the LAN
  - secret files readable by others; SSH password/root login; `NOPASSWD: ALL`
  - failed systemd units
  - full TCP port scan of your other machines, compared with what you expect
  - **what the internet sees** on your public IP (Shodan InternetDB: passive,
    nobody scans you), compared with the ports you meant to forward
  - Tailscale keys expired or about to expire, Funnel turned on
  - optional:
    - Caddy sites without a login
    - certificate expiry
    - *arr app and Plex updates
    - other Linux boxes via a read-only SSH key
    - opencode agent permissions, including rules that let a command run
      other programs (`find -exec`, `sed`, `git --output`…) and the output-redirect gap
  - **internet-facing** services you name get one severity level more; their
    updates are HIGH and turn the Security monitor red
- **Auto-updates (optional, hourly)** for the things you want patched without
  asking. Each one verifies and rolls back on failure:
  - Tailscale (apt)
  - Caddy, including custom builds with plugins (downloads the matching build,
    checks your Caddyfile still loads, swaps the binary, checks your sites,
    restores the old binary if anything fails)
  - any docker compose service pinned to `x.y.z`, within the same major version,
    with an optional `pg_dump` first

## Requirements

- Linux with systemd (tested on Ubuntu 24.04), Python 3.11+, Docker with compose
- A [Pushover](https://pushover.net) account (one-time purchase per platform
  after the trial) and an application token: pushover.net → *Create an
  Application/API Token*
- Optional: Tailscale, Caddy, Homebrew, [opencode](https://opencode.ai) for the chat agent

## Install

```bash
git clone <this repo> ~/homewatch && cd ~/homewatch
./install.sh            # makes ~/.config/homewatch/config.toml from the example, asks for Pushover keys
$EDITOR ~/.config/homewatch/config.toml
./install.sh            # again: starts Kuma, installs the timers, creates the monitors
sudo loginctl enable-linger $USER     # keep user timers running when you're logged out
```

Then:

```bash
.venv/bin/homewatch-alert send -p high "hello from homewatch"   # test your phone
.venv/bin/sec scan              # first security scan (5–10 min), then:
.venv/bin/sec report
```

Kuma listens on `127.0.0.1:3001` only. To open it from other devices, put it
behind your reverse proxy **with a login**, and set `site.kuma_public_url` so
alert links point there.

### sudo

Some checks and fixes need root for a few specific commands. Don't give
homewatch `NOPASSWD: ALL` (the scan will flag it). Install the narrow list in
[`deploy/sudoers.example`](deploy/sudoers.example) and delete the lines you
don't use. Checks that can't get sudo say so in the report notes and carry on.

## Daily use

| | |
|---|---|
| `sec report` | open findings by severity, numbered |
| `sec finding 3` | what #3 means, how to do it yourself, whether `apply` can |
| `sec apply 3` | run the automatic fix (updates, chmod) |
| `sec accept 3 "it's my game server"` | known and fine: stops counting |
| `sec wan` | internet-facing services and what the internet sees |
| `sec manual` | checks only you can do (router, Windows, NAS UI…) |
| `sec autoupdates` | what the auto-updater did |
| `homewatch-alert send [-p high] [-t title] msg` | alert from any script |
| `homewatch-alert status` / `recent` | relay health, what was sent or dropped |

Alert priorities: `quiet`, `normal`, `high`, `emergency`. Emergency repeats
until you acknowledge it and can break through Do Not Disturb (see Pushover's
app settings). Set `alerts.kuma_priority = "emergency"` if a down service
should wake you up.

Sending from other things, such as cron jobs, backups or a water-leak sensor
bridge:

```bash
curl -s -XPOST 127.0.0.1:3002/alert -H 'content-type: application/json' \
  -d '{"source":"backup","priority":"high","title":"Backup failed","message":"nightly rsync exit 23"}'
```

## The optional chat agent

`agent/` is an [opencode](https://opencode.ai) project for **sentry**, an agent
that answers "anything wrong?" from the latest scan and gives you the steps to
fix each thing, or the `sec apply` command that does it for you.
- It can run nothing but `scripts/sec.sh`.
- In the OS sandbox (recommended), it can only read findings and start a scan.
  The verbs that change something (`apply`, `accept`, `unaccept`) are refused
  outside its control; you run those yourself.
- Without the sandbox, opencode asks you before those three verbs. That prompt
  is a convenience, not a boundary: it can be bypassed.
- It can't read files, browse or run other commands.

See [`agent/README.md`](agent/README.md).

opencode's permissions are checked by opencode itself, not by the operating
system, and that check has gaps: output redirects (`sec.sh report > ~/.bashrc`)
get through. If you use the agent, run it in the OS sandbox:
`sudo agent/sandbox/install.sh`. See
[`agent/sandbox/README.md`](agent/sandbox/README.md).

## Files

| | |
|---|---|
| `~/.config/homewatch/config.toml` | your settings (start from `config.example.toml`) |
| `~/.config/homewatch/*.env` | secrets, mode 600: `pushover.env`, `secrets.env` (app API keys), `kuma.env`, `push.env` (written for you) |
| `~/.config/homewatch/accepted.json` | findings you accepted |
| `~/.config/homewatch/agent.env` | optional: `OPENCODE_SERVER_PASSWORD` for the sandboxed agent |
| `~/.local/share/homewatch-agent/` | the sandboxed agent's private opencode folders |
| `~/.local/state/homewatch/` | scan results, relay spool + log, auto-update log |
| `kuma/data/` | Uptime Kuma's database |

## Security notes

- Nothing listens beyond `127.0.0.1` except what you put in front of it.
- The scan is read-only. Remote checks are a TCP connect scan of your own LAN,
  plus one lookup of your public IP at Shodan's InternetDB.
- Secrets are only read from the `*.env` files, never logged or printed.
- `sec apply` only runs fixes the scanner generated: apt/brew upgrades of named
  packages, `docker compose pull/up` of a named service, `chmod 600` inside your
  home folder.
- If you use the chat agent: a model can be tricked by text it reads
  (prompt injection), and opencode's own permission check can be bypassed. Run
  it with `agent/sandbox`, which lets the operating system enforce the limits:
  no files outside the repo, no sudo or docker, no network except the model,
  and its one tool limited to `sec` verbs that change nothing.
- `apply` and `accept` need you: the sandboxed agent can't run them unless you
  add them to `agent.broker_verbs`. The agent can still be wrong or misled about
  what a finding means, so check `sec report` yourself for anything that matters.

## License

MIT
