#!/usr/bin/env bash
# Checks that the base C library carries no IP stack.
#
# Usage: scripts/check-ffi-base.sh
#
# Packet mode is the only part of the C ABI that needs the device independent
# IP stack, and it is behind the `packet` feature. This fails when a default
# build of latchet-ffi would link that stack again, and when the packet build
# stops linking it (which would mean the check looks for the wrong crates).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

base=$(cargo tree -p latchet-ffi -e normal --prefix none | sed 's/ .*//' | sort -u)
packet=$(cargo tree -p latchet-ffi -e normal --features packet --prefix none | sed 's/ .*//' | sort -u)

status=0
for crate in smoltcp latchet-tun; do
    if printf '%s\n' "$base" | grep -qx "$crate"; then
        echo "check-ffi-base: the base build of latchet-ffi depends on $crate" >&2
        status=1
    fi
    if ! printf '%s\n' "$packet" | grep -qx "$crate"; then
        echo "check-ffi-base: the packet build of latchet-ffi no longer depends on $crate; update this check" >&2
        status=1
    fi
done
if [ "$status" -eq 0 ]; then
    echo "check-ffi-base: the base build has no IP stack ($(printf '%s\n' "$base" | wc -l | tr -d ' ') crates; the packet build has $(printf '%s\n' "$packet" | wc -l | tr -d ' '))"
fi
exit "$status"
