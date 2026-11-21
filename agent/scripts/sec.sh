#!/bin/sh
# The sentry agent's only tool. Runs homewatch's `sec` from the repo's venv.
exec "$(dirname "$0")/../../.venv/bin/sec" "$@"
