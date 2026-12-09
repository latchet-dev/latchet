#!/bin/sh
# Start the item service. It listens on loopback only; there is no public port.
set -eu
cd "$(dirname "$0")"
exec node server.js
