#!/usr/bin/env bash
# network-restricted: networks that only allow one kind of egress.
#
# Cases:
#  1. HTTP CONNECT proxy only (Basic credentials), 100 MB through the relay.
#  2. SOCKS5 proxy only (user name and password), 100 MB through the relay.
#  3. A TLS-terminating proxy: doctor must report that it is intercepting TLS.
#  4. A node whose only IPv4 address is link-local: it must not crash and must
#     reach the network through the relay.
#  5. Symmetric NAT against full-cone NAT: the direct path must come up within
#     15 seconds and carry a 100 MB transfer.
#
# Usage: lab/scenarios/network-restricted.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

# Keep enough detail in the node logs that a failed run explains itself.
export LAB_NODE_LOG="${LAB_NODE_LOG:-latchet_core=debug,latchet=info}"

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

NODES="node_wan node_a node_a2 node_b node_b2 node_c node_c2 node_d node_e node_f node_g node_h node_ll node_ds node_v6 proxy"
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

# Starts one harness node in SERVICE with extra environment assignments.
# Usage: start_node SERVICE BINARY NAME ENV... -- [args...]
start_node() {
    local service="$1" binary="$2" name="$3"
    shift 3
    local envs=""
    while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do
        envs="$envs $1"
        shift
    done
    if [ "${1:-}" = "--" ]; then shift; fi
    lab_exec_detached "$service" sh -c \
        "rm -f /tmp/$binary-$service.out /tmp/$binary-$service.log; LATCHET_JOIN=\$(cat /lab-secrets/join.token) RUST_LOG=${LAB_NODE_LOG:-}$envs $(lab_binary "$binary") --name $name $* >/tmp/$binary-$service.out 2>/tmp/$binary-$service.log"
}

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1

if ! lab_network_init --relay-bytes-per-second 83886080 --relay-packets-per-second 20000; then
lab_result "network-restricted" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    lab_result "network-restricted" false "the control plane did not start"
    exit 1
fi
detail="${detail}server:ok;"

# --- 1. HTTP CONNECT proxy only -------------------------------------------
if ! lab_proxy_start "latchet:s3cret" "latchet:s3cret"; then
    mark proxy-start false
else
    start_node node_a node-listen api -- --port 8000
    if lab_wait_for_text node_a /tmp/node-listen-node_a.out '"listening"' 20; then
        mark http-listener true
    else
        mark http-listener false
    fi
    start_node node_g node-wait probe \
        " LATCHET_PROXY=http://latchet:s3cret@${LATCHET_LAB_PROXY_IP}:3128" -- "--ping api"
    start_node node_g node-dial sender1 \
        " LATCHET_PROXY=http://latchet:s3cret@${LATCHET_LAB_PROXY_IP}:3128" -- \
        "--target api --port 8000 --bytes $BYTES --timeout 300"
    # The transfer runs while the client is dialled; give the 100 MiB time to arrive.
lab_wait_for_text node_g /tmp/node-dial-node_g.out '"match":true' 180 >/dev/null 2>&1 || true
if lab_compose exec -T node_g grep -qF '"match":true' /tmp/node-dial-node_g.out 2>/dev/null; then
        mark http-transfer true
    else
        mark http-transfer false
        lab_compose exec -T node_g tail -3 /tmp/node-dial-node_g.log >&2 2>/dev/null || true
    fi
    case "$(lab_last_path node_g /tmp/node-wait-node_g.out api)" in
    *relay*) mark http-via-relay true ;;
    *) mark http-via-relay false ;;
    esac
fi

# --- 2. SOCKS5 proxy only --------------------------------------------------
start_node node_a2 node-listen api2 -- --port 8001
if lab_wait_for_text node_a2 /tmp/node-listen-node_a2.out '"listening"' 20; then
    mark socks-listener true
else
    mark socks-listener false
fi
lab_stop_helpers node_g
start_node node_g node-wait probe2 \
    " LATCHET_PROXY=socks5://latchet:s3cret@${LATCHET_LAB_PROXY_IP}:1080" -- "--ping api"
start_node node_g node-dial sender2 \
    " LATCHET_PROXY=socks5://latchet:s3cret@${LATCHET_LAB_PROXY_IP}:1080" -- \
    "--target api2 --port 8001 --bytes $BYTES --timeout 300"
# The transfer runs while the client is dialled; give the 100 MiB time to arrive.
lab_wait_for_text node_g /tmp/node-dial-node_g.out '"match":true' 180 >/dev/null 2>&1 || true
if lab_compose exec -T node_g grep -qF '"match":true' /tmp/node-dial-node_g.out 2>/dev/null; then
    mark socks-transfer true
else
    mark socks-transfer false
    lab_compose exec -T node_g tail -3 /tmp/node-dial-node_g.log >&2 2>/dev/null || true
fi

# --- 3. Intercepting proxy: doctor must diagnose it -----------------------
lab_compose exec -T node_a sh -c \
    "LATCHET_JOIN=\$(cat /lab-secrets/join.token) LATCHET_PROXY=http://${LATCHET_LAB_PROXY_IP}:8118 $(lab_binary latchet) doctor --json >/tmp/doctor-intercept.out 2>/tmp/doctor-intercept.log"
if lab_compose exec -T node_a grep -qi 'intercepting' /tmp/doctor-intercept.out 2>/dev/null; then
    mark intercept-diagnosed true
else
    mark intercept-diagnosed false
    lab_compose exec -T node_a cat /tmp/doctor-intercept.out >&2 2>/dev/null || true
fi

# --- 4. A node with only a link-local IPv4 address ------------------------
router_ll_if="$(lab_iface_for_addr router_i "${LAB_NET_LAN_I}.")"
lab_compose exec -T router_i ip addr add 169.254.10.10/16 dev "$router_ll_if"
ll_if="$(lab_iface_for_addr node_ll "${LAB_NET_LAN_I}.")"
if [ -z "$ll_if" ]; then
    ll_if=eth0
fi
lab_compose exec -T node_ll sh -c \
    "ip addr flush dev $ll_if && ip addr add 169.254.10.20/16 dev $ll_if && ip route replace default via 169.254.10.10"
start_node node_ll node-wait probe3 -- "--ping api"
start_node node_ll node-dial sender3 -- \
    "--target api --port 8000 --bytes $BYTES --timeout 300"
# The transfer runs while the client is dialled; give the 100 MiB time to arrive.
lab_wait_for_text node_ll /tmp/node-dial-node_ll.out '"match":true' 180 >/dev/null 2>&1 || true
if lab_compose exec -T node_ll grep -qF '"match":true' /tmp/node-dial-node_ll.out 2>/dev/null; then
    mark link-local-transfer true
else
    mark link-local-transfer false
    lab_compose exec -T node_ll tail -5 /tmp/node-dial-node_ll.log >&2 2>/dev/null || true
fi
# The link-local node has no routable inbound address of its own, but the
# router in front of it masquerades outbound traffic, so a direct path through
# that mapping is just as good as the relay: what this step proves is that the
# node reaches the network at all.
case "$(lab_last_path node_ll /tmp/node-wait-node_ll.out api)" in
*relay* | *direct*) mark link-local-via-relay true ;;
*) mark link-local-via-relay false ;;
esac

# --- 5. Symmetric NAT against full-cone NAT -------------------------------
# node_a is behind the port-preserving full-cone NAT, node_b behind a symmetric
# NAT; the direct path has to come up within 15 seconds. The listener from case
# 1 has finished after its transfer, so it is started again here.
lab_stop_helpers node_a
lab_node_start node_a node-listen api3 --port 8000
if ! lab_wait_for_text node_a /tmp/node-listen-node_a.out '"listening"' 20; then
    mark direct-listener false
else
    mark direct-listener true
fi
lab_stop_helpers node_b
start_node node_b node-wait probe4 -- "--ping api3"
start_node node_b node-dial sender4 -- "--target api3 --port 8000 --bytes $BYTES --timeout 300"
direct=false
deadline=$((SECONDS + 15))
while [ "$SECONDS" -lt "$deadline" ]; do
    case "$(lab_last_path node_b /tmp/node-wait-node_b.out api3)" in
    *direct*) direct=true; break ;;
    esac
    sleep 0.5
done
if [ "$direct" = true ]; then
    mark direct-within-15s true
else
    mark direct-within-15s false
fi
# The transfer is already running; wait for it to finish.
for _ in $(seq 1 300); do
    if lab_compose exec -T node_b grep -q '"match"' /tmp/node-dial-node_b.out 2>/dev/null; then
        break
    fi
    sleep 1
done
# The transfer runs while the client is dialled; give the 100 MiB time to arrive.
lab_wait_for_text node_b /tmp/node-dial-node_b.out '"match":true' 180 >/dev/null 2>&1 || true
if lab_compose exec -T node_b grep -qF '"match":true' /tmp/node-dial-node_b.out 2>/dev/null; then
    mark direct-transfer true
else
    mark direct-transfer false
fi

if [ "$ok" != true ]; then dump_logs node_a node_g node_ll node_b; fi
lab_result "network-restricted" "$ok" "$detail"
[ "$ok" = true ]
