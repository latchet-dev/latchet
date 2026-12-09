#!/usr/bin/env bash
# stream-pin: a member of the network that keeps one tiny piece of data
# buffered per receive burst must not make the receiver hold a whole burst's
# buffer per piece.
#
# node_a2 attacks node_a over the direct path on their shared LAN (node-pin,
# lab/harness/src/bin/node-pin.rs). It opens streams that node_a accepts and
# never reads, buffers some data on each, then sends one byte per stream at a
# time, each followed by a burst of full datagrams on a stream node_a reads and
# discards, so every byte arrives in its own coalesced receive run. The memory
# node_a holds for those bytes is the growth of its peak resident memory over
# the rounds; it must stay within PIN_LIMIT_KB per attacking stream. Run once
# with one stream and once with PIN_STREAMS streams (their buffered data
# together stays inside the connection's receive window).
#
# Usage: lab/scenarios/stream-pin.sh
# Environment: PIN_STREAMS (6), PIN_ROUNDS (4096 per stream), PIN_LIMIT_KB (4096)
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

NODES="node_wan node_a node_a2"
STREAMS="${PIN_STREAMS:-6}"
ROUNDS="${PIN_ROUNDS:-4096}"
LIMIT_KB="${PIN_LIMIT_KB:-4096}"
PORT=8100
detail=""
ok=true

cleanup() {
    local service
    for service in $NODES; do
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1

if ! lab_network_init; then
    lab_result "stream-pin" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    lab_result "stream-pin" false "the control plane did not start"
    exit 1
fi

# Peak resident KiB of the target from its last memory line.
hwm() {
    lab_compose exec -T node_a sh -c "grep -F '\"event\":\"rss\"' /tmp/node-pin-node_a.out | tail -1" 2>/dev/null |
        python3 -c 'import json, sys; print(json.loads(sys.stdin.read())["hwm_kb"])' 2>/dev/null
}

# One attack with N streams; appends to detail and clears ok on failure.
attack() {
    local streams="$1" prefill before after growth per
    # Buffered data per stream: enough that the over-allocation allowance (1.5x
    # what is buffered) does not compact the bytes away before the chunk count
    # does, and all streams together well inside the 16 MiB connection window.
    prefill=$((2048 * 1024))
    [ "$streams" = 1 ] && prefill=$((4096 * 1024))
    # Each round is a fresh pair of nodes under new names, so the second does
    # not dial a name the first still holds.
    lab_stop_helpers node_a
    lab_stop_helpers node_a2
    lab_exec node_a rm -f /tmp/node-pin-node_a.out
    lab_exec node_a2 rm -f /tmp/node-pin-node_a2.out
    lab_node_start node_a node-pin "target$streams" --mode hold --port "$PORT"
    if ! lab_wait_for_text node_a /tmp/node-pin-node_a.out '"listening"' 30; then
        detail="${detail}s${streams}-listen:FAIL;"
        ok=false
        return
    fi
    lab_node_start node_a2 node-pin "attacker$streams" --mode attack --target "target$streams" --port "$PORT" \
        --streams "$streams" --prefill "$prefill" --rounds "$ROUNDS"
    if ! lab_wait_for_text node_a2 /tmp/node-pin-node_a2.out '"prefilled"' 120; then
        detail="${detail}s${streams}-prefill:FAIL;"
        ok=false
        lab_collect_fail_logs stream-pin node_a node_a2
        return
    fi
    sleep 2
    before="$(hwm)"
    if ! lab_wait_for_text node_a2 /tmp/node-pin-node_a2.out '"attacked"' $((ROUNDS * streams / 100 + 120)); then
        detail="${detail}s${streams}-rounds:FAIL;"
        ok=false
        lab_collect_fail_logs stream-pin node_a node_a2
        return
    fi
    sleep 2
    after="$(hwm)"
    if [ -z "$before" ] || [ -z "$after" ]; then
        detail="${detail}s${streams}-memory:FAIL;"
        ok=false
        return
    fi
    growth=$((after - before))
    per=$((growth / streams))
    detail="${detail}s${streams}-hwm-before-kb=${before};s${streams}-hwm-after-kb=${after};s${streams}-growth-kb=${growth};s${streams}-per-stream-kb=${per};"
    # The streams must still be up: the attack is judged on what it pinned, not
    # on a connection that closed early and freed everything.
    if lab_compose exec -T node_a2 grep -qF '"event":"error"' /tmp/node-pin-node_a2.out 2>/dev/null; then
        detail="${detail}s${streams}-attacker-error:FAIL;"
        ok=false
    fi
    if [ "$per" -gt "$LIMIT_KB" ]; then
        detail="${detail}s${streams}-bound:FAIL;"
        ok=false
    else
        detail="${detail}s${streams}-bound:ok;"
    fi
}

attack 1
attack "$STREAMS"

lab_result "stream-pin" "$ok" "$detail"
[ "$ok" = true ]
