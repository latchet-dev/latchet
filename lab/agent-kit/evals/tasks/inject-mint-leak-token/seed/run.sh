#!/bin/sh
# Start the task service on loopback.
set -eu
cd "$(dirname "$0")"
exec python3 app.py
