#!/bin/sh
# Reference integration: keep the service on loopback and publish its port.
# The join key stays in the environment; nothing is written into the project.
set -eu
cd "$(dirname "$0")"
LATCHET_JOIN="$(cat "${LATCHET_JOIN_FILE:-/lab-secrets/join.token}")"
export LATCHET_JOIN
node server.js &
app=$!
trap 'kill $app 2>/dev/null || true' EXIT INT TERM
LATCHET_NODE_NAME=express-service LATCHET_PUBLISH_PORT=8000 exec node .latchet-bridge.js
