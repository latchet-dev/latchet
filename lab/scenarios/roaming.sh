#!/usr/bin/env bash
# roaming: a node moves from one LAN to another while a transfer is
# running: the QUIC connection survives and the stream keeps flowing.
# Usage: lab/scenarios/roaming.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

NODES="node_wan node_a node_a2 node_b node_b2 node_c node_c2 node_d node_e node_f"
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
    lab_result "roaming" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    lab_result "roaming" false "the control plane did not start"
    exit 1
fi
detail="${detail}server-run:ok;"

# Both nodes start behind symmetric NATs so the initial path is the relay.
lab_node_start node_b node-listen api --port 8000
if ! lab_wait_for_text node_b /tmp/node-listen-node_b.out '"listening"' 20; then
    lab_result "roaming" false "the listener did not start"
    exit 1
fi
lab_node_start node_e node-wait probe --ping api

relay_ready=false
start=$SECONDS
while [ $((SECONDS - start)) -lt 60 ]; do
    path="$(lab_last_path node_e /tmp/node-wait-node_e.out api)"
    case "$path" in *relay*) relay_ready=true; break ;; esac
    sleep 1
done
if [ "$relay_ready" != true ]; then
    lab_result "roaming" false "the nodes never used a relay path"
    exit 1
fi

# Byte counter from the dialer's progress lines.
last_received() {
    lab_compose exec -T node_e python3 -c "
import json
last = 0
for line in open('/tmp/node-dial-node_e.out'):
    line = line.strip()
    if not line.startswith('{'):
        continue
    try:
        row = json.loads(line)
    except ValueError:
        continue
    if row.get('event') == 'progress':
        last = row.get('received_bytes', 0)
print(last)
" 2>/dev/null | tail -1
}

# 300 MiB ensures the transfer stays in flight (~10-15 s) past the 1 s progress
# tick and the container network move at the shipped 25 MiB/s relay rate.
lab_exec_detached node_e sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) RUST_LOG=${LAB_NODE_LOG:-} $(lab_binary node-dial) --target api --port 8000 --bytes 314572800 --timeout 300 >/tmp/node-dial-node_e.out 2>/tmp/node-dial-node_e.log"

# Wait for the first progress line before moving: the dial itself takes a
# moment and a baseline of zero would hide a resume that happened later.
baseline=0
start=$SECONDS
while [ $((SECONDS - start)) -lt 30 ]; do
    baseline="$(last_received)"
    if [ "${baseline:-0}" -gt 0 ]; then break; fi
    sleep 0.5
done
if [ "${baseline:-0}" -le 0 ]; then
    detail="${detail}transfer-started:FAIL;"
    ok=false
fi

# Move the listener from lan_b to lan_e: new address, new NAT, same process.
# Both are symmetric NATs; the relay path recovers because the refreshed
# outbound mapping from the new address is what the relay replies to.
docker network disconnect "$(lab_network lan_b)" "$(lab_container node_b)" >/dev/null 2>&1 || true
docker network connect --ip "${LAB_NET_LAN_E}.22" "$(lab_network lan_e)" "$(lab_container node_b)" >/dev/null 2>&1 || true
docker exec "$(lab_container node_b)" sh -c "ip route replace default via ${LAB_NET_LAN_E}.10" >/dev/null 2>&1 || true
if lab_compose exec -T node_b sh -c "true" >/dev/null 2>&1; then detail="${detail}moved:ok;"; else detail="${detail}moved:FAIL;"; ok=false; fi

# The stream has to keep flowing: more bytes than the baseline, or a finished
# transfer, within 15 seconds of the move. The waiter runs inside the container
# so exec latency is paid once instead of on every poll.
resumed="$(lab_compose exec -T node_e python3 /lab/wait_progress.py /tmp/node-dial-node_e.out "${baseline:-0}" 15 2>/dev/null | tail -1)"
if [ -n "$resumed" ]; then
    detail="${detail}resumed:ok(${resumed}s);"
else
    detail="${detail}resumed:FAIL;"
    ok=false
fi

# And the rest of the transfer must still be intact. A transfer that already
# finished before this window counts: the resumed check above also accepts a
# "done" line, so requiring a positive elapsed time here would fail a transfer
# that completed during that check even though its hash matched.
done_at=-1
start=$SECONDS
while [ $((SECONDS - start)) -lt 300 ]; do
    if lab_compose exec -T node_e grep -qF '"event":"done"' /tmp/node-dial-node_e.out; then done_at=$((SECONDS - start)); break; fi
    sleep 1
done
if [ "$done_at" -ge 0 ] && lab_compose exec -T node_e grep -qF '"match":true' /tmp/node-dial-node_e.out; then
    detail="${detail}transfer-intact:ok;"
else
    detail="${detail}transfer-intact:FAIL;"
    ok=false
    lab_compose exec -T node_e tail -2 /tmp/node-dial-node_e.out >&2 || true
fi

lab_result "roaming" "$ok" "$detail"
[ "$ok" = true ]
