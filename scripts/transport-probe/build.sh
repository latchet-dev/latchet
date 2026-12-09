#!/usr/bin/env bash
# Build latchet-transport-probe for Linux (via build-release.sh) or the local host.
#
# Usage:
#   scripts/transport-probe/build.sh [gnu|musl|local]   (default gnu)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MODE="${1:-gnu}"

case "$MODE" in
    gnu)
        bash "$ROOT/scripts/build-release.sh" --build-linux x86_64-unknown-linux-gnu \
            --manifest-path lab/transport-probe/Cargo.toml
        ;;
    musl)
        bash "$ROOT/scripts/build-release.sh" --build-linux x86_64-unknown-linux-musl \
            --manifest-path lab/transport-probe/Cargo.toml
        ;;
    local)
        cargo build --release --manifest-path "$ROOT/lab/transport-probe/Cargo.toml"
        ;;
    *)
        echo "Usage: $0 [gnu|musl|local]" >&2
        exit 2
        ;;
esac
