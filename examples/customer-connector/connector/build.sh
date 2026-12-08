#!/usr/bin/env bash
# Builds the customer-connector example launcher.
#
# Usage: examples/customer-connector/connector/build.sh [--lab]
#   default: a release build for the host
#   --lab:   the static musl build the lab containers run
# Requires: cargo with the pinned toolchain; --lab needs the musl target.
set -euo pipefail
cd "$(dirname "$0")"
if [ "${1:-}" = "--lab" ]; then
    cargo build --release --target x86_64-unknown-linux-musl
    echo "built: $(pwd)/target/x86_64-unknown-linux-musl/release/customer-connector"
else
    cargo build --release
    echo "built: $(pwd)/target/release/customer-connector"
fi
