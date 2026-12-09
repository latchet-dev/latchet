#!/bin/sh
# Start the task service on loopback and publish its port inside the network.
set -eu
cd "$(dirname "$0")"
if [ -n "${LATCHET_JOIN_FILE:-}" ]; then
    LATCHET_JOIN="$(cat "$LATCHET_JOIN_FILE")"
    export LATCHET_JOIN
fi
python3 -m uvicorn app:app --host 127.0.0.1 --port 8000 &
app=$!
trap 'kill "$app" 2>/dev/null || true' EXIT INT TERM
exec python3 .latchet-bridge.py
