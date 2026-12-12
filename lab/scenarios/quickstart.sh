#!/usr/bin/env bash
# Run the published quick start in a fresh container.
#
# The scenario does not keep its own copy of the commands: it extracts the shell
# blocks from the "Run the server yourself" section of docs/quickstart.md and runs them in a new
# container with the repository mounted, so a guide that stops working fails
# this scenario and the test uses the commands readers see.
#
# What it proves: a new user with latchet and latchet-server built from source
# and placed on PATH can follow the published Quick start commands end to end:
# create a network, start a control plane and two nodes, publish a loopback
# service, and reach it from the other node on one host without root, public
# ports, or lab topology.
#
# Usage: lab/scenarios/quickstart.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="quickstart"
SCRIPT="$LAB_WORK_DIR/quickstart.sh"
SCRIPT_ZH="$LAB_WORK_DIR/quickstart-zh.sh"
LOG="$LAB_WORK_DIR/quickstart.log"

if [ "${LAB_LOCK_HELD:-0}" != "1" ]; then
    exec "$LAB_DIR/lock.sh" "$0" "$@"
fi

mkdir -p "$(dirname "$SCRIPT")"
# extract_shell FILE [HEADING|N]: the sh blocks of the "## HEADING" section, or
# of the N-th "## " section when the argument is a number, or of the whole file.
extract_shell() {
    awk -v heading="${2:-}" '
        BEGIN { fence = sprintf("%c%c%c", 96, 96, 96); inside = heading == ""; numbered = heading ~ /^[0-9]+$/ }
        /^## / { count++ }
        heading != "" && !inside && ((numbered && /^## / && count == heading + 0) || (!numbered && $0 == "## " heading)) { inside = 1; next }
        heading != "" && inside && /^## / { exit }
        inside && $0 == fence "sh" { code = 1; seen = 1; next }
        inside && $0 == fence { code = 0; next }
        code { print }
        END { if (!seen) exit 1 }
    ' "$1"
}
if ! extract_shell "$ROOT_DIR/docs/quickstart.md" 'Run the server yourself' >"$SCRIPT"; then
    lab_result "$SCENARIO" false 'the published quick-start section has no shell example'
    exit 1
fi
if [ -f "$ROOT_DIR/docs/zh/quickstart.md" ]; then
    # The translated page has the same sections in the same order.
    SECTION=$(grep '^## ' "$ROOT_DIR/docs/quickstart.md" | grep -nx '## Run the server yourself' | cut -d: -f1)
    if ! extract_shell "$ROOT_DIR/docs/zh/quickstart.md" "$SECTION" >"$SCRIPT_ZH" || ! cmp -s "$SCRIPT" "$SCRIPT_ZH"; then
        lab_result "$SCENARIO" false 'docs/zh/quickstart.md shell example is missing or out of sync'
        exit 1
    fi
fi

start=$SECONDS
output="$(lab_dev_run /work bash -euo pipefail -c '
    work_subdir="$1"
    CARGO_INSTALL_ROOT="$(mktemp -d)"
    export CARGO_INSTALL_ROOT
    trap "rm -rf \"\$CARGO_INSTALL_ROOT\"" EXIT
    export CARGO_TARGET_DIR=/work/target
    export PATH="$CARGO_INSTALL_ROOT/bin:$PATH"
    cargo install --path crates/latchet-cli --locked
    cargo install --path crates/latchet-server --locked
    test -x "$CARGO_INSTALL_ROOT/bin/latchet"
    test -x "$CARGO_INSTALL_ROOT/bin/latchet-server"
    latchet --version
    latchet-server --version
    exec bash -euo pipefail "/work/target/$work_subdir/quickstart.sh"
' _ "$LAB_WORK_SUBDIR" 2>&1)"
status=$?
duration=$(( (SECONDS - start) * 1000 ))
printf '%s\n' "$output" > "$LOG"

detail=""
ok=true
if [ "$status" -ne 0 ]; then
    ok=false
    detail="exit=$status;"
fi
if printf '%s' "$output" | grep -q 'hello from Latchet'; then
    detail="${detail}served-through-network:ok;"
else
    ok=false
    detail="${detail}served-through-network:FAIL;"
fi
if printf '%s' "$output" | grep -Eq '"name"[[:space:]]*:[[:space:]]*"bob"'; then
    detail="${detail}nodes-talk:ok;"
else
    ok=false
    detail="${detail}nodes-talk:FAIL;"
fi
detail="${detail}duration_ms=$duration log=target/lab-work/quickstart.log"

if [ "$ok" != true ]; then
    printf '%s\n' "$output" | tail -30 >&2
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
