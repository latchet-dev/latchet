#!/usr/bin/env bash
# lab: exclusive
# direct-upload-loss: a direct path that carries a one-way bulk upload over a
# lossy, long link must stay direct for the whole transfer, even while the
# receiver doubts its own path and sends its small packets through the relay
# as well.
#
# node_d uploads to node_a, which only reads, so node_d receives nothing but
# QUIC acknowledgements on the direct path. router_d delays every UDP packet by
# 50 ms and drops 15% in each direction (about 100 ms round trip, like a long
# congested route). During the upload node_a's addresses keep changing (a new
# address every 1.5 s, the way IPv6 privacy addresses or a flapping interface
# do), and after every change it sends its small packets both directly and
# through the relay for a while. Its acknowledgements are all small, so every
# one of them also arrives relayed. The direct path is alive the whole time:
# node_d must never fall back to the relay and the write must not fail.
#
# Usage: lab/scenarios/direct-upload-loss.sh [seconds]   (default 30)
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

export LAB_NODE_LOG="${LAB_NODE_LOG:-latchet_core::path=debug,latchet=info}"

NODES="node_wan node_a node_d"
UPLOAD_SECONDS="${1:-30}"
# UDP only, on both of router_d's interfaces; see lab/transport-tc.sh.
PROFILE="fixed-loss:15%:50ms"
CHANGES=12
CHANGE_GAP=1.5
detail=""
ok=true

mark() {
    local name="$1" passed="$2"
    if [ "$passed" = true ]; then
        detail="${detail}${name}:ok;"
    else
        detail="${detail}${name}:FAIL;"
        ok=false
    fi
}

cleanup() {
    local service n
    bash "$LAB_DIR/transport-tc.sh" clear router_d both >/dev/null 2>&1 || true
    for n in $(seq 1 "$CHANGES"); do
        lab_compose exec -T node_a ip addr del "${LAB_NET_LAN_A}.$((200 + n))/24" dev eth0 >/dev/null 2>&1 || true
    done
    for service in $NODES; do
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1

if ! lab_network_init; then
    lab_result "direct-upload-loss" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    lab_result "direct-upload-loss" false "the control plane did not start"
    exit 1
fi

# The link is lossy from the start.
if ! bash "$LAB_DIR/transport-tc.sh" apply router_d "$PROFILE" both >/dev/null; then
    lab_result "direct-upload-loss" false "tc:FAIL"
    exit 1
fi
lab_node_start node_a node-listen sink --port 8000 --sink
if ! lab_wait_for_text node_a /tmp/node-listen-node_a.out '"listening"' 30; then
    lab_result "direct-upload-loss" false "the listener did not start"
    exit 1
fi
lab_exec node_d rm -f /tmp/upload.ready /tmp/upload.go
lab_node_start node_d node-bench uploader --mode upload --target sink --port 8000 \
    --seconds "$UPLOAD_SECONDS" --ready-file /tmp/upload.ready --go-file /tmp/upload.go

ready=false
for _ in $(seq 1 120); do
    if lab_check node_d test -f /tmp/upload.ready; then
        ready=true
        break
    fi
    sleep 0.5
done
mark direct-before "$ready"
if [ "$ready" != true ]; then
    lab_collect_fail_logs direct-upload-loss $NODES
    lab_result "direct-upload-loss" false "$detail"
    exit 1
fi

# Over this loss the receiver can take a few seconds to verify the uploader's
# address, and until it does it answers through the relay. That is how a path
# comes up, not what this scenario is about: the upload starts once both sides
# use the direct path, and only what happens after that is judged.
both=false
for _ in $(seq 1 60); do
    if lab_compose exec -T node_a grep -q 'using a direct path' /tmp/node-listen-node_a.log 2>/dev/null; then
        both=true
        break
    fi
    sleep 0.5
done
mark receiver-direct "$both"
sleep 2
log_mark="$(lab_compose exec -T node_d sh -c 'wc -l < /tmp/node-bench-node_d.log' 2>/dev/null | tr -d '[:space:]')"
receiver_mark="$(lab_compose exec -T node_a sh -c 'wc -l < /tmp/node-listen-node_a.log' 2>/dev/null | tr -d '[:space:]')"
lab_exec node_d touch /tmp/upload.go

sleep 3
for n in $(seq 1 "$CHANGES"); do
    lab_exec node_a ip addr add "${LAB_NET_LAN_A}.$((200 + n))/24" dev eth0
    sleep "$CHANGE_GAP"
done
changes="$(lab_compose exec -T node_a sh -c "grep -c 'the network changed' /tmp/node-listen-node_a.log" 2>/dev/null)"
detail="${detail}receiver-network-changes=${changes:-0};"

result=""
for _ in $(seq 1 $((UPLOAD_SECONDS * 2 + 120))); do
    result="$(lab_compose exec -T node_d sh -c "grep -F '\"event\":\"upload\"' /tmp/node-bench-node_d.out 2>/dev/null | tail -1")"
    if [ -n "$result" ]; then
        # The uploader shuts down next; what the receiver does after that is
        # not part of the transfer.
        receiver_end="$(lab_compose exec -T node_a sh -c 'wc -l < /tmp/node-listen-node_a.log' 2>/dev/null | tr -d '[:space:]')"
        break
    fi
    if lab_compose exec -T node_d sh -c "grep -qF '\"event\":\"error\"' /tmp/node-bench-node_d.out 2>/dev/null"; then
        break
    fi
    sleep 0.5
done
if [ -z "$result" ]; then
    mark upload-finished false
    lab_collect_fail_logs direct-upload-loss $NODES
    lab_result "direct-upload-loss" false "$detail"
    exit 1
fi

summary="$(printf '%s' "$result" | python3 -c '
import json, sys
row = json.loads(sys.stdin.read())
first = row["not_direct"][0] if row["not_direct"] else None
print(row["not_direct_samples"], row["samples"], str(row["write_error"] is None).lower(),
      "%.1f" % row["mbit_per_sec"], row["path_end"],
      "%s@%sms" % (first["path"], first["ms"]) if first else "-")
')"
read -r not_direct samples write_ok mbit path_end first_drop <<<"$summary"
detail="${detail}tc=${PROFILE};samples=${samples};not-direct=${not_direct};first-drop=${first_drop};mbit=${mbit};path-end=${path_end};"
[ "$not_direct" = 0 ] && stayed=true || stayed=false
mark stayed-direct "$stayed"
mark write-ok "$write_ok"
fallbacks="$(lab_compose exec -T node_d sh -c "tail -n +$((${log_mark:-0} + 1)) /tmp/node-bench-node_d.log | grep -cE 'falling back|went silent'" 2>/dev/null)"
detail="${detail}uploader-fallbacks=${fallbacks:-0};"
[ "${fallbacks:-0}" = 0 ] || mark no-fallback false
receiver_fallbacks="$(lab_compose exec -T node_a sh -c "sed -n '$((${receiver_mark:-0} + 1)),${receiver_end:-\$}p' /tmp/node-listen-node_a.log | grep -cE 'falling back|went silent'" 2>/dev/null)"
detail="${detail}receiver-fallbacks=${receiver_fallbacks:-0};"
[ "${receiver_fallbacks:-0}" = 0 ] || mark receiver-no-fallback false
netem_drops="$(lab_compose exec -T router_d sh -c 'tc -s qdisc show' 2>/dev/null | awk '/qdisc netem/ { n = 1 } n && /dropped/ { for (i = 1; i <= NF; i++) if ($i == "(dropped") { gsub(",", "", $(i+1)); s += $(i+1) } n = 0 } END { print s + 0 }')"
detail="${detail}netem-dropped=${netem_drops:-0};"

if [ "$ok" != true ]; then
    lab_collect_fail_logs direct-upload-loss $NODES
fi
lab_result "direct-upload-loss" "$ok" "$detail"
[ "$ok" = true ]
