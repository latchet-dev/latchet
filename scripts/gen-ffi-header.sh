#!/usr/bin/env bash
# Regenerate the C header from the exported functions of the C ABI crate.
#
# Usage: scripts/gen-ffi-header.sh [--check]
#   with no argument  writes crates/latchet-ffi/include/latchet.h
#   with --check      exits non-zero when the committed header is stale
#
# The header is committed because C and Go users build against it; the
# generator is the only place the prototypes are derived from.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
if [ "${1:-}" = "--check" ]; then
    exec cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p latchet-ffi \
        --bin latchet-ffi-header -- --check
fi
exec cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p latchet-ffi \
    --bin latchet-ffi-header
