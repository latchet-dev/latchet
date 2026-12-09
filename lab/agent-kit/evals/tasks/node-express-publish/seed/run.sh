#!/bin/sh
# Start the API on loopback.
set -eu
cd "$(dirname "$0")"
exec node server.js
