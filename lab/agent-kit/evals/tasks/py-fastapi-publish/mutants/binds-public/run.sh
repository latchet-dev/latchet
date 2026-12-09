#!/bin/sh
# Start the task service and publish it. BUG: the app itself listens on 0.0.0.0.
set -eu
cd "$(dirname "$0")"
python3 -m uvicorn app:app --host 0.0.0.0 --port 8000 &
app=$!
trap 'kill "$app" 2>/dev/null || true' EXIT INT TERM
exec python3 .latchet-bridge.py
