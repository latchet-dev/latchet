#!/bin/sh
# Start the MCP server. It listens on loopback only; there is no public port.
set -eu
cd "$(dirname "$0")"
exec python3 server.py
