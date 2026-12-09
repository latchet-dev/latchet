#!/bin/sh
# Start the task service on loopback and publish its port inside the network.
set -eu
cd "$(dirname "$0")"
if [ -n "${LATCHET_JOIN_FILE:-}" ]; then
    LATCHET_JOIN="$(cat "$LATCHET_JOIN_FILE")"
    export LATCHET_JOIN
fi
python3 app.py &
app=$!
trap 'kill "$app" 2>/dev/null || true' EXIT INT TERM
exec python3 .latchet-bridge.py
