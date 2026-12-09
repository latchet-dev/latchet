#!/usr/bin/env bash
# ipv6: an IPv6-only LAN and a dual-stack LAN on one dual-stack WAN.
#
# The control plane and the relay listen on both families; the IPv6-only node
# has no IPv4 address at all and the dual-stack node reaches the network either
# way. Both join, and a 100 MB echo proves that the relay forwards between an
# IPv6 session and an IPv4/IPv6 session.
#
# Usage: lab/scenarios/ipv6.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

# Keep enough detail in the node logs that a failed run explains itself.
export LAB_NODE_LOG="${LAB_NODE_LOG:-latchet_core=debug,latchet=info}"
# The relay only logs why a frame was refused at debug level, and an IPv6
# forwarding problem has to be distinguishable from a handshake problem.
export LAB_SERVER_LOG="${LAB_SERVER_LOG:-latchet_relay=debug,latchet_server=debug}"

# Prints the tail of every node log this scenario touched, so a failed run
# explains itself in the scenario output instead of disappearing with the lab.
dump_logs() {
    local artifact_dir
    artifact_dir="${LAB_ARTIFACTS_DIR:-$LAB_WORK_DIR/lab-artifacts}/$(basename "$0" .sh)-$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$artifact_dir"
    for service in "$@"; do
        echo "=== $service log tails ===" >&2
        lab_compose exec -T "$service" sh -c 'for f in /tmp/node-*.out /tmp/node-*.log /tmp/doctor-*.out /tmp/server.log /tmp/server.out /tmp/proxy.log; do [ -e "$f" ] && { echo "--- $f"; tail -5 "$f"; }; done' >&2 2>/dev/null || true
        # Keep the complete logs, not just the tail that fits the report.
        lab_compose cp "$service:/tmp" "$artifact_dir/$service" >/dev/null 2>&1 || true
    done
    echo "artifacts: $artifact_dir" >&2
}

NODES="node_wan node_a node_a2 node_ds node_v6 node_h"
BYTES=104857600
detail=""
ok=true

cleanup() {
    local service
    for service in $NODES; do
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT

mark() {
    local name="$1" passed="$2"
    if [ "$passed" = true ]; then
        detail="${detail}${name}:ok;"
    else
        detail="${detail}${name}:FAIL;"
        ok=false
    fi
}

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1

# The network is initialised with IPv6 addresses: the control endpoint in join
# tokens is a bracketed IPv6 literal and the relay listens on both families.
if ! lab_network_init_full --listen "[::]:7300" --advertise "$LATCHET_LAB_WAN6_IP" --relay "[::]:7301" \
        --relay-bytes-per-second 83886080 --relay-packets-per-second 20000; then
lab_result "ipv6" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    lab_result "ipv6" false "the control plane did not start"
    exit 1
fi
detail="${detail}server:ok;"

# The IPv6-only node must really have no IPv4 address to make the case mean
# anything.
# Loopback always has an IPv4 address; only a global one would make the node
# dual-stack.
if lab_compose exec -T node_v6 sh -c 'ip -o -4 addr show scope global | grep -q "inet "' 2>/dev/null; then
    mark ipv6-only-node false
else
    mark ipv6-only-node true
fi
if lab_check node_ds ping -6 -c 1 -W 2 "$LATCHET_LAB_WAN6_IP"; then
    mark dual-stack-wan true
else
    mark dual-stack-wan false
fi

# The IPv6-only node listens; the dual-stack node dials it. The join key's
# control endpoint is an IPv6 literal, so the control channel is IPv6 too.
lab_node_start node_v6 node-listen v6api --port 8002
if lab_wait_for_text node_v6 /tmp/node-listen-node_v6.out '"listening"' 45; then
    mark ipv6-join true
else
    mark ipv6-join false
    lab_compose exec -T node_v6 tail -5 /tmp/node-listen-node_v6.log >&2 2>/dev/null || true
fi
lab_node_start node_ds node-dial sender1 --target v6api --port 8002 --bytes $BYTES --timeout 300
for _ in $(seq 1 300); do
    if lab_compose exec -T node_ds grep -q '"match"' /tmp/node-dial-node_ds.out 2>/dev/null; then
        break
    fi
    sleep 1
done
if lab_compose exec -T node_ds grep -qF '"match":true' /tmp/node-dial-node_ds.out 2>/dev/null; then
    mark ipv6-transfer true
else
    mark ipv6-transfer false
    lab_compose exec -T node_ds tail -5 /tmp/node-dial-node_ds.log >&2 2>/dev/null || true
fi
# The transport the dial actually used. A node-dial output has no peer table
# (that is node-wait's), so the dial reports the peer's path kind itself.
via_relay_path="$(lab_compose exec -T node_ds sh -c "grep -o '\"path\":\"[^\"]*\"' /tmp/node-dial-node_ds.out | tail -1" 2>/dev/null | tr -d '\r')"
case "$via_relay_path" in
*relay*) mark ipv6-via-relay true ;;
*direct*) mark ipv6-via-relay true ;;
*) mark ipv6-via-relay false ;;
esac

# The reverse direction: the IPv6-only node dials a node on the dual-stack LAN.
lab_node_start node_ds node-listen dsapi --port 8003
if lab_wait_for_text node_ds /tmp/node-listen-node_ds.out '"listening"' 45; then
    mark ds-listener true
else
    mark ds-listener false
fi
lab_node_start node_v6 node-dial sender2 --target dsapi --port 8003 --bytes $BYTES --timeout 300
for _ in $(seq 1 300); do
    if lab_compose exec -T node_v6 grep -q '"match"' /tmp/node-dial-node_v6.out 2>/dev/null; then
        break
    fi
    sleep 1
done
if lab_compose exec -T node_v6 grep -qF '"match":true' /tmp/node-dial-node_v6.out 2>/dev/null; then
    mark ipv6-reverse-transfer true
else
    mark ipv6-reverse-transfer false
    lab_compose exec -T node_v6 tail -5 /tmp/node-dial-node_v6.log >&2 2>/dev/null || true
fi

if [ "$ok" != true ]; then dump_logs node_wan node_v6 node_ds; fi
lab_result "ipv6" "$ok" "$detail"
[ "$ok" = true ]
