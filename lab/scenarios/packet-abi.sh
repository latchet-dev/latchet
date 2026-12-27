#!/usr/bin/env bash
# packet-abi: the packet-mode C ABI, with no TUN device anywhere.
#
# A C program links the static library, joins the network through the C ABI and
# plays the local operating system: it builds IPv4/TCP and IPv4/UDP packets by
# hand, feeds them with latchet_packet_input() and reads the node's replies from
# the write callback. The kernel and /dev/net/tun are not involved on that side.
#
# Topology, reusing the customer-connector example as in the router scenario:
#   node_b    an echo service node (TCP 8000, UDP 9000) reached by name
#   node_c    the connector (router tag, --router) attached to the customer
#             network where http.corp.internal lives
#   node_a    the C program: no daemon, no TUN device, only the packet ABI
#
# Steps:
#   build                 the static library and the C program are current
#   attach                the interface attaches and reports its configuration
#   dns-peer              the reserved answerer resolves the echo node's name
#   tcp-handshake         a hand-built SYN/ACK sequence reaches a real session
#   tcp-roundtrip         bytes come back through the packet interface
#   udp-roundtrip         a datagram round trip
#   dns-routed            a route host name gets a reserved mapping address
#   route-handshake       a connection to that address is routed with the name
#   route-http            the routed service answers through the packet path
#   route-ip-http         an address inside a routed CIDR reaches the same service
#   malformed/oversized   bad packets are dropped or refused, the interface lives
#   config-stable-while-attached
#                         after an address in 100.64.0.0/10 appears on node_a,
#                         the configuration still describes the attached block
#                         and node-config.json is not rewritten
#   seed-not-node-key     the address seed is random, not the node key's bytes
#   config-rechosen-after-detach
#                         detached, the next configuration moves off the
#                         carrier range
#   local-names-saved     the peer's local address is kept in the state
#                         directory
#
# Usage: lab/scenarios/packet-abi.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="packet-abi"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DEV_IMAGE="${LATCHET_DEV_IMAGE:-latchet-lab-dev:local}"
SUFFIX="$(sed -n "s/^pub const DOMAIN_SUFFIX: &str = \"\(.*\)\";/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"
DATA="$LATCHET_LAB_DATA"
SECRETS="$LAB_SECRETS_DIR"
EXAMPLE="$ROOT_DIR/examples/customer-connector"
COMPOSE=(docker compose -p latchet-lab-customer-connector -f "$EXAMPLE/compose.yml")
CUSTOMER_NET="latchet-lab-customer-connector_customer"
STATE_B=/tmp/pkt-b
STATE_A=/tmp/pkt-a
CONNECTOR=/tmp/pkt-connector
BINARY="$ROOT_DIR/target/packet-abi"

detail=""
ok=true
pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }

cleanup() {
    lab_compose exec -T node_b sh -c "pkill -9 -f '[p]acket-abi' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_compose exec -T node_a sh -c "ip link del pktmove0 >/dev/null 2>&1; rm -rf $STATE_A; true" >/dev/null 2>&1 || true
    lab_compose exec -T node_b "$LATCHET" down --state-dir "$STATE_B" >/dev/null 2>&1 || true
    lab_compose exec -T node_c "$LATCHET" down --state-dir "$CONNECTOR" >/dev/null 2>&1 || true
    lab_compose exec -T node_b sh -c "pkill -9 -f '[t]cp_echo.py' >/dev/null 2>&1; pkill -9 -f '[u]dp_echo.py' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    docker network disconnect -f "$CUSTOMER_NET" ${LATCHET_LAB_PROJECT}-node-c >/dev/null 2>&1 || true
    "${COMPOSE[@]}" down >/dev/null 2>&1 || true
    for service in node_a node_b node_c; do lab_stop_helpers "$service"; done
}
trap cleanup EXIT

if [ -z "$SUFFIX" ]; then
    lab_result "$SCENARIO" false "naming.rs has no network suffix"
    exit 1
fi

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

# Builds the static library and the C program in the project build container when
# sources changed. The binary lands in target/, which the lab containers already
# mount at /latchet-target.
build_packet_program() {
    local stale=""
    if [ ! -x "$BINARY" ]; then
        stale=missing
    else
        local newer
        newer="$(find "$ROOT_DIR/crates/latchet-ffi/src" "$ROOT_DIR/crates/latchet-ffi/include" \
            "$ROOT_DIR/crates/latchet-tun/src" "$ROOT_DIR/lab/ffi" -newer "$BINARY" -print -quit 2>/dev/null)"
        [ -n "$newer" ] && stale="$newer"
    fi
    if [ -z "$stale" ]; then
        return 0
    fi
    echo "packet-abi: rebuilding the packet ABI test ($stale)" >&2
    docker run --rm -v "$ROOT_DIR":/work -w /work "$DEV_IMAGE" bash -c \
        'cargo build --release -p latchet-ffi --features packet >/tmp/ffi-build.log 2>&1 &&
         gcc -O2 -Wall -Wextra -Wno-unused-parameter -I crates/latchet-ffi/include \
             -o target/packet-abi lab/ffi/packet_abi.c target/release/liblatchet_ffi.a \
             -lpthread -ldl -lm' >/tmp/s27-build.log 2>&1 || {
        echo "packet-abi: the packet ABI test did not build:" >&2
        tail -20 /tmp/s27-build.log >&2 || true
        return 1
    }
}

wait_registered() {
    local service="$1" name="$2" deadline=$((SECONDS + 90))
    local out
    while [ "$SECONDS" -lt "$deadline" ]; do
        out="$(lab_compose exec -T "$service" "$LATCHET" --json --state-dir "/tmp/$name" status 2>/dev/null || true)"
        if printf '%s' "$out" | python3 -c 'import json, sys
try:
    document = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
sys.exit(0 if document.get("control", {}).get("state") == "registered" else 1)' 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    echo "packet-abi: $name on $service did not register; status was: $out" >&2
    lab_compose exec -T "$service" tail -20 "/tmp/$name.log" >&2 2>/dev/null || true
    return 1
}

# --- 0. Build ---------------------------------------------------------------
mkdir -p "$SECRETS"
if build_packet_program; then pass_step "build"; else
    lab_result "$SCENARIO" false "the packet ABI test did not build"
    exit 1
fi
lab_reset || exit 1
if ! lab_compose exec -T node_a test -x /latchet-target/packet-abi; then
    lab_result "$SCENARIO" false "the packet ABI test is not visible in the lab containers"
    exit 1
fi

# --- 1. Topology and control plane -----------------------------------------
"${COMPOSE[@]}" up -d >/dev/null 2>&1 || { lab_result "$SCENARIO" false "the customer network did not start"; exit 1; }
# A previous run of the router example may have left node_c attached; the
# check below is what matters, not whether this call changed anything.
docker network connect "$CUSTOMER_NET" ${LATCHET_LAB_PROJECT}-node-c >/dev/null 2>&1 || true
if ! lab_compose exec -T node_c sh -c 'ip -o -4 addr show | grep -q "10.20.0.[0-9]*/"'; then
    lab_result "$SCENARIO" false "node_c was not attached to the customer network"
    exit 1
fi
if ! lab_network_init; then
    lab_result "$SCENARIO" false "the control plane could not be initialised"
    exit 1
fi
if ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
pass_step "control-plane"

# The connector resolves customer names through the customer resolver.
lab_compose exec -T node_c sh -c 'printf "nameserver 10.20.0.3\n" > /etc/resolv.conf' >/dev/null 2>&1

# Each line is one argument: --network-key and its path, or neither.
mapfile -t lock_args < <(lab_lock_args)
connector_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags router "${lock_args[@]}" | json_field token)"
echo_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags echo "${lock_args[@]}" | json_field token)"
saas_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags saas --reusable "${lock_args[@]}" | json_field token)"
if [ -z "$connector_token" ] || [ -z "$echo_token" ] || [ -z "$saas_token" ]; then
    lab_result "$SCENARIO" false "the join keys were not created"
    exit 1
fi
for pair in "connector:$connector_token" "echo:$echo_token" "saas:$saas_token"; do
    name="${pair%%:*}"
    token="${pair#*:}"
    printf '%s' "$token" | lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/pkt-$name.token"
done
pass_step "keys"

# --- 2. The echo service node ----------------------------------------------
lab_exec_detached node_b sh -c "python3 -u /lab/tcp_echo.py server 8000 >/tmp/pkt-tcp-echo.out 2>&1"
lab_exec_detached node_b sh -c "python3 -u /lab/udp_echo.py 9000 >/tmp/pkt-udp-echo.out 2>&1"
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/pkt-echo.token) $LATCHET up --name b --state-dir $STATE_B --json >/tmp/pkt-b-daemon.out 2>/tmp/pkt-b-daemon.log"
if ! lab_wait_for_text node_b /tmp/pkt-b-daemon.out '"event":"started"' 60; then
    lab_compose exec -T node_b tail -20 /tmp/pkt-b-daemon.log >&2 || true
    lab_result "$SCENARIO" false "the echo node daemon did not start"
    exit 1
fi
pass_step "echo-node"
if lab_compose exec -T node_b "$LATCHET" expose add 8000 --target 127.0.0.1:8000 --state-dir "$STATE_B" >/tmp/pkt-expose-tcp.out 2>&1; then
    pass_step "expose-tcp"
else
    echo "packet-abi: TCP expose failed: $(cat /tmp/pkt-expose-tcp.out 2>/dev/null)" >&2
    fail_step "expose-tcp" "see the scenario log"
fi
if lab_compose exec -T node_b "$LATCHET" expose add 9000 --udp --target 127.0.0.1:9000 --state-dir "$STATE_B" >/tmp/pkt-expose-udp.out 2>&1; then
    pass_step "expose-udp"
else
    echo "packet-abi: UDP expose failed: $(cat /tmp/pkt-expose-udp.out 2>/dev/null)" >&2
    fail_step "expose-udp" "see the scenario log"
fi

# --- 3. The connector and the policy ---------------------------------------
lab_exec_detached node_c sh -c "LATCHET_JOIN=\$(cat /lab-secrets/pkt-connector.token) $LATCHET up --name connector1 --state-dir $CONNECTOR --router --json >/tmp/pkt-connector.out 2>/tmp/pkt-connector.log"
if ! wait_registered node_c "pkt-connector"; then
    fail_step "connector" "the router did not register"
    lab_result "$SCENARIO" false "$detail"
    exit 1
fi
pass_step "connector"

cat > "$SECRETS/pkt-policy.json" <<'JSON'
{
  "rules": [
    {"src": ["tag:saas"], "dst": ["tag:echo"], "ports": ["tcp:8000", "udp:9000"]}
  ],
  "tests": [],
  "endpoints": [],
  "routes": [
    {"name": "crm-db", "via": "node:connector1",
     "targets": ["10.20.0.5", "10.20.0.0/24", "*.corp.internal"],
     "ports": ["tcp:5432", "tcp:8080", "udp:9300"],
     "src": ["tag:saas"]}
  ]
}
JSON
cp "$SECRETS/pkt-policy.json" "$SECRETS/pkt-policy-proposed.json"
proposal="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /lab-secrets/pkt-policy-proposed.json 2>&1)"
proposal_id="$(printf '%s' "$proposal" | json_field id)"
if [ -z "$proposal_id" ]; then
    fail_step "policy-proposal" "$proposal"
    lab_result "$SCENARIO" false "$detail"
    exit 1
fi
if lab_embedded_policy_apply "$SERVER" "$DATA" "$proposal_id" "${lock_args[@]}" >/dev/null 2>&1; then
    pass_step "policy-applied"
else
    fail_step "policy-apply" "the server refused the apply"
    lab_result "$SCENARIO" false "$detail"
    exit 1
fi

# --- 4. The packet-mode program -------------------------------------------
deadline=$((SECONDS + 90))
customer_ready=false
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_compose exec -T node_c sh -c "curl -sS -m 2 http://10.20.0.6:8080/ >/dev/null 2>&1"; then
        customer_ready=true
        break
    fi
    sleep 0.5
done
if [ "$customer_ready" = true ]; then pass_step "customer-service"; else
    fail_step "customer-service" "http.corp.internal never answered inside the customer network"
fi

lab_compose exec -T node_a sh -c \
    "rm -rf $STATE_A; LATCHET_PACKET_STATE_DIR=$STATE_A LATCHET_JOIN=\$(cat /lab-secrets/pkt-saas.token) /latchet-target/packet-abi $SUFFIX b http.corp.internal 8080 10.20.0.6" \
    >/tmp/pkt-abi.out 2>/tmp/pkt-abi.err
abi_status=$?
cat /tmp/pkt-abi.out >&2 || true
if [ -s /tmp/pkt-abi.err ]; then
    echo "packet-abi: packet ABI stderr:" >&2
    cat /tmp/pkt-abi.err >&2 || true
fi

line_state() {
    local name="$1"
    if grep -q "^${name} ok\$" /tmp/pkt-abi.out; then
        pass_step "$name"
    else
        fail_step "$name" "$(grep "^$name " /tmp/pkt-abi.out 2>/dev/null | tail -1)"
    fi
}
for step in config-no-overlay config-ipv6-in-network config-one-block-route attach dns-peer dns-peer-in-block tcp-handshake tcp-roundtrip malformed-accepted oversized-rejected \
    udp-roundtrip dns-routed dns-routed-reserved route-handshake route-http \
    route-ip-handshake route-ip-http move-to-carrier-network config-stable-while-attached \
    config-file-untouched seed-not-node-key config-rechosen-after-detach; do
    line_state "$step"
done
if lab_compose exec -T node_a grep -qE "^L [0-9]+ b\.$SUFFIX\$" "$STATE_A/local-names.txt" 2>/dev/null; then
    pass_step "local-names-saved"
else
    fail_step "local-names-saved" "$STATE_A/local-names.txt does not name b.$SUFFIX"
fi
if grep -q '^RESULT ok$' /tmp/pkt-abi.out && [ "$abi_status" -eq 0 ]; then
    pass_step "packet-abi-result"
else
    fail_step "packet-abi-result" "exit=$abi_status"
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
