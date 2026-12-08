#!/usr/bin/env bash
# Publish the nine crates to crates.io in dependency order, one at a time.
#
# Usage: scripts/publish-crates.sh [--plan]
#
# crates.io lets a new crate name in at a burst of five, then one every ten
# minutes. The first release publishes nine new names, so the script waits
# the burst out: 20 seconds between the first five, ten minutes before each
# later one. A crate whose version is already on crates.io is skipped, so a
# run that stopped can be started again. With --plan it prints the order and
# the waits and publishes nothing. Needs CARGO_REGISTRY_TOKEN.
set -euo pipefail

CRATES="latchet-proto latchet-sys latchet-audit latchet-policy latchet-tun latchet-core latchet latchet-control latchet-ffi"
BURST=5
SHORT_WAIT="${PUBLISH_SHORT_WAIT:-20}"
LONG_WAIT="${PUBLISH_LONG_WAIT:-600}"

plan=false
[ "${1:-}" = "--plan" ] && plan=true

published=0
wait_after() {
    if [ "$published" -ge "$BURST" ]; then echo "$LONG_WAIT"; else echo "$SHORT_WAIT"; fi
}
for crate in $CRATES; do
    if [ "$plan" = true ]; then
        published=$((published + 1))
        echo "$crate (then wait $(wait_after)s)"
        continue
    fi
    if out="$(cargo publish -p "$crate" 2>&1)"; then
        echo "$out"
        published=$((published + 1))
    elif printf '%s' "$out" | grep -q "already exists"; then
        echo "$crate: this version is already on crates.io, skipped"
        continue
    else
        echo "$out" >&2
        exit 1
    fi
    [ "$crate" = "latchet-ffi" ] || sleep "$(wait_after)"
done
