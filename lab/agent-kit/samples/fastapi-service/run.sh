#!/bin/sh
# Start the task service. It listens on loopback only; there is no public port.
set -eu
cd "$(dirname "$0")"
exec python3 -m uvicorn app:app --host 127.0.0.1 --port 8000
