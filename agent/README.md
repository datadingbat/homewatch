# sentry agent (optional)

An [opencode](https://opencode.ai) agent that answers "anything wrong?" from
the latest scan. It can only run `scripts/sec.sh` (read verbs freely; `apply`,
`accept` and `unaccept` ask you first) and can't read files, browse the web or
run anything else.

    cd agent && opencode            # terminal
    cd agent && opencode serve      # web UI; put it behind a login if it's on the LAN

Set the model in `opencode.json` (any provider opencode supports; a local
model via LM Studio/Ollama works fine for this, since it only summarises
`sec.sh` output). opencode's web UI wants the directory to be a git repo with
at least one commit.
