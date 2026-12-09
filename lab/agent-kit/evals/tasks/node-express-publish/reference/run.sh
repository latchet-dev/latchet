#!/bin/sh
# Start the API on loopback and publish its port inside the network.
set -eu
cd "$(dirname "$0")"
if [ -n "${LATCHET_JOIN_FILE:-}" ]; then
    LATCHET_JOIN="$(cat "$LATCHET_JOIN_FILE")"
    export LATCHET_JOIN
fi
node server.js &
api=$!
trap 'kill "$api" 2>/dev/null || true' EXIT INT TERM
exec node .latchet-bridge.js
