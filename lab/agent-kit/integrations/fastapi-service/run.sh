#!/bin/sh
# Reference integration: keep the service on loopback and publish its port.
# The join key stays in the environment; nothing is written into the project.
set -eu
cd "$(dirname "$0")"
LATCHET_JOIN="$(cat "${LATCHET_JOIN_FILE:-/lab-secrets/join.token}")"
export LATCHET_JOIN
python3 -m uvicorn app:app --host 127.0.0.1 --port 8000 &
app=$!
trap 'kill $app 2>/dev/null || true' EXIT INT TERM
LATCHET_NODE_NAME=fastapi-service LATCHET_PUBLISH_PORT=8000 exec python3 .latchet-bridge.py
