#!/usr/bin/env bash
# Run the whole hardening measurement block in one lab window: performance
# numbers, the packet flood, the 50 node convergence run and the 30 minute soak,
# all on one topology so the shared lab is held only once.
#
# Usage: lab/hardening.sh
#
# Writes target/lab-work/perf.json (by lab/bench.sh), target/lab-work/flood.json,
# target/lab-work/convergence.json and target/lab-work/soak.json, and keeps the full output of
# every step in target/lab-work/hardening/. The lab lock is taken here; the individual
# scripts skip their own topology reset through LAB_SKIP_RESET.
set -uo pipefail

if [ "${LAB_LOCK_HELD:-}" != "1" ]; then
    export LAB_LOCK_HELD=1
    exec bash "$(dirname "$0")/lock.sh" bash "$0" "$@"
fi

source "$(dirname "$0")/lib.sh"

OUT="$LAB_WORK_DIR/hardening"
mkdir -p "$OUT"
failures=0

echo "hardening: bringing the lab topology up once for the whole block"
lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1 || { echo "hardening: the topology did not come up" >&2; exit 1; }
export LAB_SKIP_RESET=1

run_step() {
    local name="$1" script="$2" json="$3" start status duration
    echo "hardening: $name"
    start=$SECONDS
    bash "$LAB_DIR/$script" 2>&1 | tee "$OUT/$name.log" >/dev/null
    status=${PIPESTATUS[0]}
    duration=$((SECONDS - start))
    if [ -n "$json" ]; then
        grep -E '"event":' "$OUT/$name.log" | tail -1 >"$LAB_WORK_DIR/$json" || true
        if [ ! -s "$LAB_WORK_DIR/$json" ]; then
            echo "hardening: $name produced no result" >&2
            status=1
        fi
    fi
    echo "hardening: $name status=$status duration=${duration}s"
    [ "$status" -eq 0 ] || failures=$((failures + 1))
}

run_step bench bench.sh ""
run_step flood flood.sh flood.json
run_step convergence convergence.sh convergence.json
run_step soak soak.sh soak.json

echo "hardening: finished with $failures failed step(s)"
[ "$failures" -eq 0 ]
