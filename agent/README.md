# sentry agent (optional)

An [opencode](https://opencode.ai) agent that answers "anything wrong?" from
the latest scan. It can only run `scripts/sec.sh` (read verbs freely; `apply`,
`accept` and `unaccept` ask you first) and can't read files, browse the web or
run anything else.

    sudo agent/sandbox/install.sh   # recommended: sandboxed web UI/API on 127.0.0.1:[agent].port
    cd agent && opencode            # or a terminal session, unsandboxed

opencode enforces this permission list itself, and that check can be
bypassed (output redirects get through). The sandbox makes the operating
system enforce it; see [`sandbox/README.md`](sandbox/README.md). Put the web UI
behind a login if you open it to the LAN.

Set the model in `opencode.json` (any provider opencode supports; a local
model via LM Studio/Ollama works fine for this, since it only summarises
`sec.sh` output). opencode's web UI wants the directory to be a git repo with
at least one commit.
