#!/usr/bin/env bash
# router router nodes: a customer-network connector, the routes it serves and every
# refusal the gate lists.
#
# The customer network is the one from examples/customer-connector: an
# unmodified PostgreSQL and an internal HTTP service on an internal bridge
# network with no route out. The connector is a Latchet node with the router tag
# started with --router on a lab node container that is also attached to that
# customer network. Two vendor-side nodes carry the saas tag: one drives the CLI
# (routes, forward --via, the loopback proxy) and one runs TUN mode and reaches
# the internal service by its address.
#
# Steps:
#   customer-network, customer-services      the example's services answer
#   control-plane, keys, policy-widening     the route proposal is widening
#   route-unapproved                         a route nobody approved is unusable
#   connector-registered, vendor-registered  both roles are up
#   routes-visible                           the source sees the compiled route
#   postgres-forward                         the database protocol through --via
#   http-proxy                               HTTP through the loopback proxy
#   proxy-unmatched-refused                  no route -> no host traffic
#   no-router-status-2                       a connector without --router refuses
#   src-not-in-src, port-not-in-ports, target-not-in-targets
#   hostname-outside-targets                 a name resolving outside the targets
#   dns-rebinding                            the second resolution (loopback)
#   exit-route-special-*                     loopback, metadata, overlay refused
#   exit-route-private                       private address under an exit route
#   revocation-5s                            a narrowed route cuts live streams
#   tun-http-by-ip                           TUN reaches the internal service
#
# Usage: lab/scenarios/router.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SCENARIO="router"
EXAMPLE="$ROOT_DIR/examples/customer-connector"
COMPOSE=(docker compose -p latchet-lab-customer-connector -f "$EXAMPLE/compose.yml")
CUSTOMER_NET="latchet-lab-customer-connector_customer"
SECRETS="$LAB_SECRETS_DIR"
DB="10.20.0.5:5432"

detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

cleanup_example() {
    local service
    for service in node_c node_a2 node_b node_e; do
        lab_compose exec -T "$service" sh -c 'pkill -9 -f "[l]atchet up" >/dev/null 2>&1; pkill -9 -f "[l]atchet-forward" >/dev/null 2>&1; true' >/dev/null 2>&1 || true
    done
    docker network disconnect -f "$CUSTOMER_NET" ${LATCHET_LAB_PROJECT}-node-c >/dev/null 2>&1 || true
    "${COMPOSE[@]}" down >/dev/null 2>&1 || true
}

# The Node SDK vendor node runs in its own node container, outside the lab
# topology; the scenario removes it however it ends.
cleanup_node_via() {
    docker rm -f ${LATCHET_LAB_PROJECT}-s17-node >/dev/null 2>&1 || true
}
trap 'cleanup_example; cleanup_node_via' EXIT

lab_reset
# A previous run of this scenario may have left a CLI daemon behind; the lab
# reset only stops the lab's own helper processes.
for service in node_c node_a2 node_b node_e; do
    lab_compose exec -T "$service" sh -c 'pkill -9 -f "[l]atchet up" >/dev/null 2>&1; pkill -9 -f "[l]atchet-forward" >/dev/null 2>&1; rm -rf /tmp/connector1 /tmp/vendor1 /tmp/vendor2 /tmp/probe1; true' >/dev/null 2>&1 || true
done

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

# Starts the CLI daemon of one service. Usage: start_daemon SERVICE NAME TOKEN_FILE [args...]
start_daemon() {
    local service="$1" name="$2" token_file="$3"
    shift 3
    lab_exec_detached "$service" sh -c "LATCHET_JOIN=\$(cat $token_file) $LATCHET up --name $name --state-dir /tmp/$name $* >/tmp/$name.out 2>/tmp/$name.log"
}

stop_daemon() {
    local service="$1" name="$2" deadline=$((SECONDS + 10))
    lab_compose exec -T "$service" "$LATCHET" --state-dir "/tmp/$name" down >/dev/null 2>&1 || true
    # A daemon that is still shutting down keeps its socket, and a new daemon
    # would refuse to start while that socket is there.
    while [ "$SECONDS" -lt "$deadline" ]; do
        if ! lab_compose exec -T "$service" test -e "/tmp/$name/daemon.sock" >/dev/null 2>&1; then break; fi
        sleep 0.25
    done
    lab_compose exec -T "$service" sh -c "pkill -9 -f '[l]atchet up --name $name' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
}

wait_registered() {
    local service="$1" name="$2" deadline=$((SECONDS + 90))
    local out
    while [ "$SECONDS" -lt "$deadline" ]; do
        out="$(lab_compose exec -T "$service" "$LATCHET" --json --state-dir "/tmp/$name" status 2>/dev/null || true)"
        # The CLI prints indented JSON, so parse it instead of matching text.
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
    # Leave the evidence in the scenario log, not only in the detail line.
    echo "router: $name on $service did not register; status was: $out" >&2
    lab_compose exec -T "$service" tail -20 "/tmp/$name.log" >&2 2>/dev/null || true
    return 1
}

# Waits until the CLI vendor node's compiled routes mention a name or target.
wait_route() {
    local pattern="$1" deadline=$((SECONDS + 20))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T node_a2 "$LATCHET" --json --state-dir /tmp/vendor1 routes 2>/dev/null | grep -q "$pattern"; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# Waits until a container can open a TCP connection to the control endpoint.
# The lab NAT is configured just before the nodes start, so the first dial can
# fail while the routers are still coming up; a registration attempt that lands
# in that window costs a retry slot of the control plane's per-source limit.
wait_control_reachable() {
    local service="$1" deadline=$((SECONDS + 30))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T "$service" python3 -c 'import socket, sys; s = socket.create_connection((sys.argv[1], 7300), 2); s.close()' "$LATCHET_LAB_WAN_IP" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# Prints the state of one daemon and its log to the scenario's stderr, which a
# batch run should capture with 2>&1, so a failure is diagnosable afterwards.
dump_daemon() {
    local service="$1" name="$2"
    echo "router: state of $name on $service:" >&2
    lab_compose exec -T "$service" "$LATCHET" --json --state-dir "/tmp/$name" status 2>&1 | head -40 >&2 || true
    echo "router: log of $name on $service:" >&2
    lab_compose exec -T "$service" tail -30 "/tmp/$name.log" >&2 2>/dev/null || true
}

# A TCP connect that must be closed without delivering anything.
connection_refused() {
    local service="$1" host="$2" port="$3"
    lab_compose exec -T "$service" python3 - "$host" "$port" <<'PY' 2>/dev/null
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
sock = socket.socket()
sock.settimeout(6)
try:
    sock.connect((host, port))
    data = sock.recv(16)
    print("refused" if not data else "delivered")
except (ConnectionError, OSError):
    print("refused")
PY
}

# Opens a routed PostgreSQL connection through a local forward and reads the
# one-byte PostgreSQL reply. Usage: pg_probe SERVICE LOCAL_PORT
pg_probe() {
    local service="$1" port="$2"
    lab_compose exec -T "$service" python3 - "$port" <<'PY' 2>/dev/null | tr -d '\r' | tail -1
import socket, sys
sock = socket.socket()
sock.settimeout(10)
try:
    sock.connect(("127.0.0.1", int(sys.argv[1])))
    sock.sendall(bytes([0, 0, 0, 8, 4, 210, 22, 47]))
    print(sock.recv(1).decode("latin-1"))
except OSError:
    print("error")
PY
}

# Reads one HTTP URL through the node's loopback proxy. Usage: http_via_proxy SERVICE SOCKS_URL URL
http_via_proxy() {
    local service="$1" proxy="$2" url="$3"
    lab_compose exec -T "$service" curl -sS -m 10 -x "$proxy" "$url" 2>/dev/null | tail -1
}

mkdir -p "$SECRETS"

# --- 1. The customer network with its unmodified services --------------------
"${COMPOSE[@]}" up -d >/dev/null 2>&1 || { lab_result "$SCENARIO" false "the customer network did not start"; exit 1; }
docker network connect "$CUSTOMER_NET" ${LATCHET_LAB_PROJECT}-node-c || { lab_result "$SCENARIO" false "node_c was not attached to the customer network"; exit 1; }
pass_step "customer-network"
deadline=$((SECONDS + 90))
ready=false
while [ "$SECONDS" -lt "$deadline" ]; do
    if docker exec latchet-lab-customer-db pg_isready -U postgres >/dev/null 2>&1; then
        if lab_compose exec -T node_c sh -c "curl -sS -m 2 http://10.20.0.6:8080/ >/dev/null 2>&1"; then
            ready=true
            break
        fi
    fi
    sleep 0.5
done
if [ "$ready" = true ]; then pass_step "customer-services"; else
    fail_step "customer-services" "the example services did not answer on node_c"
fi

# --- 2. Control plane, keys and roles ---------------------------------------
if ! lab_network_init; then
    lab_result "$SCENARIO" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi

# Each line is one argument: --network-key and its path, or neither.
mapfile -t lock_args < <(lab_lock_args)
connector_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags router "${lock_args[@]}" | json_field token)"
vendor_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags saas --reusable "${lock_args[@]}" | json_field token)"
plain_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create "${lock_args[@]}" | json_field token)"
if [ -n "$connector_token" ] && [ -n "$vendor_token" ] && [ -n "$plain_token" ]; then
    pass_step "keys"
else
    lab_result "$SCENARIO" false "the join keys were not created"
    exit 1
fi
for pair in "router:$connector_token" "saas:$vendor_token" "plain:$plain_token"; do
    name="${pair%%:*}"
    token="${pair#*:}"
    printf '%s' "$token" | lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/$name.token"
done
cp "$EXAMPLE/connector/policy.json" "$SECRETS/policy-route.json"

# The connector resolves customer-internal names with the customer's resolver.
lab_compose exec -T node_c sh -c 'printf "nameserver 10.20.0.3\n" > /etc/resolv.conf'

# Every node registers from its own LAN, so the control plane sees a different
# source address per node: a connector on lan_c, the CLI vendor node on lan_a,
# the TUN vendor node on lan_b and the probe on lan_e. That keeps the control
# plane's per-source registration limit out of the picture.
binaries_ok=true
for service in node_c node_a2 node_b node_e; do
    # A rebuild that lands while a scenario runs can leave a half-written
    # static binary in the mounted target directory; check it runs before a
    # daemon start is blamed for it.
    if ! lab_compose exec -T "$service" "$LATCHET" --version >/dev/null 2>&1; then
        binaries_ok=false
        fail_step "binary-$service" "the latchet binary does not run in $service"
    fi
    wait_control_reachable "$service" || fail_step "control-reachable-$service" "the control endpoint is not reachable from $service"
done
if [ "$binaries_ok" = true ]; then pass_step "binaries"; fi
start_daemon node_c connector1 /lab-secrets/router.token --router
if wait_registered node_c connector1; then pass_step "connector-registered"; else
    fail_step "connector-registered" "the connector did not register"
fi
start_daemon node_a2 vendor1 /lab-secrets/saas.token
if wait_registered node_a2 vendor1; then pass_step "vendor-registered"; else
    fail_step "vendor-registered" "the CLI vendor node did not register"
fi
start_daemon node_b vendor2 /lab-secrets/saas.token --tun
if wait_registered node_b vendor2; then
    pass_step "tun-vendor-registered"
else
    fail_step "tun-vendor-registered" "the TUN vendor node did not register"
fi

# --- 3. An unapproved route is unusable -------------------------------------
routes_before="$(lab_compose exec -T node_a2 "$LATCHET" --json --state-dir /tmp/vendor1 routes 2>/dev/null || true)"
if printf '%s' "$routes_before" | grep -q 'crm-db'; then
    fail_step "route-unapproved" "the route was visible before it was approved"
else
    pass_step "route-unapproved"
fi

# --- 4. The proposal is widening and applying it makes the route usable -----
proposal="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /lab-secrets/policy-route.json 2>&1)"
proposal_id="$(printf '%s' "$proposal" | json_field id)"
widening="$(printf '%s' "$proposal" | json_field widening)"
if [ -n "$proposal_id" ] && { [ "$widening" = "True" ] || [ "$widening" = "true" ]; }; then
    pass_step "policy-widening"
else
    fail_step "policy-widening" "proposal=$proposal"
fi
if lab_embedded_policy_apply "$SERVER" "$DATA" "$proposal_id" "${lock_args[@]}" >/dev/null 2>&1; then
    pass_step "policy-applied"
else
    fail_step "policy-applied" "the approved route was not applied"
fi

# The map push is asynchronous; wait for the route to appear at the source.
deadline=$((SECONDS + 30))
routes_visible=false
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_compose exec -T node_a2 "$LATCHET" --json --state-dir /tmp/vendor1 routes 2>/dev/null | grep -q 'crm-db'; then
        routes_visible=true
        break
    fi
    sleep 0.5
done
if [ "$routes_visible" = true ]; then pass_step "routes-visible"; else
    fail_step "routes-visible" "the source node never saw the route"
fi

# --- 4b. A Node SDK vendor node through the route ---------------------------
# The Node SDK must see the same compiled route and reach both customer services
# through the connector: the PostgreSQL protocol over a routed TCP stream and a
# datagram round trip to the UDP echo service.
ROUTER_NODE_CONTAINER="${LATCHET_LAB_PROJECT}-s17-node"
ROUTER_NODE_IMAGE="${LATCHET_NODE_IMAGE:-node:26-slim}"
ROUTER_NODE_DIST="$ROOT_DIR/bindings/node/dist"
ROUTER_NODE_LAB="$ROOT_DIR/bindings/node/lab"
ROUTER_NODE_DEV_IMAGE="${LATCHET_DEV_IMAGE:-latchet-lab-dev:local}"
ROUTER_NODE_PACKAGE=""
ROUTER_NODE_SKIP_REASON=""

# Builds the npm tarball unless a current one is already present.
s17_node_package() {
    local package newest
    package="$(ls -t "$ROUTER_NODE_DIST"/*.tgz 2>/dev/null | head -1)"
    if [ -n "$package" ]; then
        # The addon links the Rust crates through path dependencies, so a
        # change in any of them must invalidate the cached tarball too; a stale
        # addon rejects join keys of a newer format.
        newest="$(find "$ROOT_DIR/bindings/node/src" "$ROOT_DIR/bindings/node/index.js" \
            "$ROOT_DIR/bindings/node/index.d.ts" "$ROOT_DIR/bindings/node/native.js" \
            "$ROOT_DIR/bindings/node/Cargo.toml" "$ROOT_DIR/bindings/node/Cargo.lock" \
            "$ROOT_DIR/bindings/node/build.rs" "$ROOT_DIR/Cargo.toml" "$ROOT_DIR/Cargo.lock" \
            "$ROOT_DIR/crates/latchet" "$ROOT_DIR/crates/latchet-proto" \
            "$ROOT_DIR/crates/latchet-core" -newer "$package" -print -quit 2>/dev/null)"
        if [ -z "$newest" ]; then
            ROUTER_NODE_PACKAGE="$(basename "$package")"
            return 0
        fi
    fi
    if command -v cargo >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then
        (cd "$ROOT_DIR/bindings/node" && bash build.sh --pack) >/tmp/s17-node-build.log 2>&1 || {
            ROUTER_NODE_SKIP_REASON="the Node addon did not build"
            return 1
        }
    else
        docker run --rm -v "$ROOT_DIR":/work -w /work "$ROUTER_NODE_DEV_IMAGE" \
            bash -c 'cd bindings/node && bash build.sh --pack' >/tmp/s17-node-build.log 2>&1 || {
            ROUTER_NODE_SKIP_REASON="the Node addon did not build"
            return 1
        }
    fi
    package="$(ls -t "$ROUTER_NODE_DIST"/*.tgz 2>/dev/null | head -1)"
    if [ -z "$package" ]; then
        ROUTER_NODE_SKIP_REASON="no Node package was produced"
        return 1
    fi
    ROUTER_NODE_PACKAGE="$(basename "$package")"
}

s17_node_start() {
    if ! command -v docker >/dev/null 2>&1; then
        ROUTER_NODE_SKIP_REASON="docker is not available"
        return 1
    fi
    if ! docker image inspect "$ROUTER_NODE_IMAGE" >/dev/null 2>&1; then
        ROUTER_NODE_SKIP_REASON="the Node container image is not available"
        return 1
    fi
    s17_node_package || return 1
    docker rm -f "$ROUTER_NODE_CONTAINER" >/dev/null 2>&1 || true
    docker run -e LATCHET_DATA_PLANE_THREAD -d --name "$ROUTER_NODE_CONTAINER" --network ${LATCHET_LAB_PROJECT}_wan \
        -v "$ROUTER_NODE_DIST:/dist:ro" -v "$ROUTER_NODE_LAB:/lab:ro" -v "$SECRETS:/lab-secrets:ro" \
        -e LATCHET_NODE_PACKAGE=latchet "$ROUTER_NODE_IMAGE" \
        sh -c "set -e; mkdir -p /app; cd /app; npm install --no-audit --no-fund --offline /dist/$ROUTER_NODE_PACKAGE >/dev/null; cp -r /lab /app/lab; touch /app/installed; exec sleep infinity" >/dev/null || return 1
    local deadline=$((SECONDS + 120))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if docker exec "$ROUTER_NODE_CONTAINER" test -f /app/installed >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.5
    done
    ROUTER_NODE_SKIP_REASON="the Node container did not install the package"
    echo "router: the Node container did not install the package" >&2
    docker logs "$ROUTER_NODE_CONTAINER" 2>&1 | tail -10 >&2 || true
    return 1
}

if s17_node_start; then
    out="$(docker exec "$ROUTER_NODE_CONTAINER" node /app/lab/node-lab.mjs via \
        --name nodevendor --join-file /lab-secrets/saas.token \
        --router connector1 --target 10.20.0.5 --port 5432 \
        --udp-target 10.20.0.7 --udp-port 9300 2>&1)"
    node_status=$?
    routes_ok="$(printf '%s' "$out" | python3 -c '
import json, sys
targets = ["10.20.0.5", "10.20.0.0/24", "*.corp.internal"]
ports = ["tcp:5432", "tcp:8080", "udp:9300"]
seen = None
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        row = json.loads(line)
    except ValueError:
        continue
    if row.get("event") == "routes":
        for route in row.get("routes", []):
            if route.get("name") == "crm-db":
                seen = route
ok = (
    seen is not None
    and seen.get("via") == "connector1"
    and sorted(seen.get("targets", [])) == sorted(targets)
    and sorted(seen.get("ports", [])) == sorted(ports)
)
print("ok" if ok else "no")
' 2>/dev/null | tail -1)"
    if [ "$routes_ok" = "ok" ]; then
        pass_step "node-routes"
    else
        fail_step "node-routes" "the Node SDK route list does not match the compiled route"
    fi
    if printf '%s' "$out" | grep -q '"event":"via-tcp"[^}]*"match":true'; then
        pass_step "node-routed-tcp"
    else
        fail_step "node-routed-tcp" "$(printf '%s' "$out" | tail -1)"
    fi
    if printf '%s' "$out" | grep -q '"event":"via-udp"[^}]*"match":true'; then
        pass_step "node-routed-udp"
    else
        fail_step "node-routed-udp" "$(printf '%s' "$out" | tail -1)"
    fi
    if [ "$node_status" -ne 0 ]; then
        echo "router: the Node via probe exited $node_status:" >&2
        printf '%s' "$out" | tail -20 >&2
    fi
else
    detail="${detail}node-via:skipped(${ROUTER_NODE_SKIP_REASON:-no Node package or container image});"
fi
docker rm -f "$ROUTER_NODE_CONTAINER" >/dev/null 2>&1 || true


# --- 5. The database protocol through forward --via -------------------------
if lab_compose exec -T node_a2 "$LATCHET" --state-dir /tmp/vendor1 forward add 15432 --via connector1 "$DB" >/dev/null 2>&1; then
    reply=""
    for _attempt in 1 2 3 4 5; do
        reply="$(pg_probe node_a2 15432)"
        case "$reply" in
            S|N) break ;;
            *) sleep 1 ;;
        esac
    done
    case "$reply" in
        S|N) pass_step "postgres-forward" ;;
        *) fail_step "postgres-forward" "reply=$reply" ;;
    esac
else
    fail_step "postgres-forward" "forward --via was refused at start"
fi

# --- 6. HTTP through the loopback proxy -------------------------------------
proxy_json="$(lab_compose exec -T node_a2 "$LATCHET" --json --state-dir /tmp/vendor1 proxy 2>/dev/null || true)"
socks_url="$(printf '%s' "$proxy_json" | json_field socks5_url)"
body="$(http_via_proxy node_a2 "$socks_url" "http://http.corp.internal:8080/internal")"
if printf '%s' "$body" | grep -q 'customer-http'; then pass_step "http-proxy"; else
    fail_step "http-proxy" "body=$body"
fi

# --- 7. A proxy target no route covers is refused and no host traffic leaves -
lab_exec_detached node_a2 sh -c "tcpdump -i eth0 -c 1 -w /tmp/no-direct.pcap 'dst ${LAB_NET_LAN_A}.50' >/dev/null 2>&1"
sleep 1
http_via_proxy node_a2 "$socks_url" "http://${LAB_NET_LAN_A}.50:8080/" >/dev/null 2>&1
sleep 1
lab_compose exec -T node_a2 sh -c 'pkill -9 tcpdump >/dev/null 2>&1; true' >/dev/null 2>&1 || true
captured="$(lab_compose exec -T node_a2 sh -c "tcpdump -r /tmp/no-direct.pcap 2>/dev/null | wc -l" | tr -d ' \r' | tail -1)"
if [ "$captured" = "0" ]; then pass_step "proxy-unmatched-refused"; else
    fail_step "proxy-unmatched-refused" "packets=$captured"
fi

# --- 8. A connector without --router answers status 2 ----------------------
stop_daemon node_c connector1
start_daemon node_c connector1 /lab-secrets/router.token
if wait_registered node_c connector1; then
    result="$(connection_refused node_a2 127.0.0.1 15432)"
    if [ "$result" = "refused" ]; then pass_step "no-router-status-2"; else
        fail_step "no-router-status-2" "a routed connection still delivered data"
    fi
else
    fail_step "no-router-status-2" "the connector did not register without --router"
fi
stop_daemon node_c connector1
start_daemon node_c connector1 /lab-secrets/router.token --router
if wait_registered node_c connector1; then pass_step "connector-restarted"; else
    fail_step "connector-restarted" "the connector did not come back"
    dump_daemon node_c connector1
fi
# A restarted router has to serve the data path again, not only register
# itself. Its new relay and endpoint state takes a few seconds to reach the
# sources' maps, so give the path a minute to recover before judging it.
restored_reply=""
for _attempt in $(seq 1 15); do
    restored_reply="$(pg_probe node_a2 15432)"
    case "$restored_reply" in
        S|N) break ;;
        *) sleep 4 ;;
    esac
done
case "$restored_reply" in
    S|N) pass_step "connector-data-path" ;;
    *)
        fail_step "connector-data-path" "reply=$restored_reply"
        dump_daemon node_c connector1
        dump_daemon node_a2 vendor1
        ;;
esac

# --- 9. The refusal matrix --------------------------------------------------
# src not in src: a node without the saas tag sees no route at all.
start_daemon node_e probe1 /lab-secrets/plain.token
if wait_registered node_e probe1; then
    probe_routes="$(lab_compose exec -T node_e "$LATCHET" --json --state-dir /tmp/probe1 routes 2>/dev/null || true)"
    if printf '%s' "$probe_routes" | grep -q 'crm-db'; then
        fail_step "src-not-in-src" "a node outside src could see the route"
    else
        pass_step "src-not-in-src"
    fi
    lab_compose exec -T node_e "$LATCHET" --state-dir /tmp/probe1 forward add 15433 --via connector1 "$DB" >/dev/null 2>&1
    if [ "$(connection_refused node_e 127.0.0.1 15433)" = "refused" ]; then
        pass_step "src-not-in-src-forward"
    else
        fail_step "src-not-in-src-forward" "a node outside src reached the database"
    fi
    stop_daemon node_e probe1
else
    fail_step "src-not-in-src" "the probe node did not register"
fi

# port not in ports and target not in targets: refused locally, before a stream
# is opened.
lab_compose exec -T node_a2 "$LATCHET" --state-dir /tmp/vendor1 forward add 15434 --via connector1 "10.20.0.6:22" >/dev/null 2>&1
if [ "$(connection_refused node_a2 127.0.0.1 15434)" = "refused" ]; then
    pass_step "port-not-in-ports"
else
    fail_step "port-not-in-ports" "a port outside the route was delivered"
fi
lab_compose exec -T node_a2 "$LATCHET" --state-dir /tmp/vendor1 forward add 15435 --via connector1 "10.21.0.5:8080" >/dev/null 2>&1
if [ "$(connection_refused node_a2 127.0.0.1 15435)" = "refused" ]; then
    pass_step "target-not-in-targets"
else
    fail_step "target-not-in-targets" "a target outside the route was delivered"
fi

# A host name that resolves outside the route's ranges. The route names a range
# so the source cannot decide locally: the router resolves the name, sees the
# address is not inside 10.20.0.7/32 and refuses it.
cat > "$SECRETS/policy-narrow.json" <<'JSON'
{"rules": [], "tests": [], "endpoints": [],
 "routes": [{"name": "crm-db", "via": "node:connector1",
             "targets": ["10.20.0.5", "10.20.0.7/32"], "ports": ["tcp:5432", "tcp:8080"],
             "src": ["tag:saas"]}]}
JSON
cp "$SECRETS/policy-narrow.json" "$SECRETS/policy-s17.json"
narrow_id="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /lab-secrets/policy-s17.json 2>&1 | json_field id)"
lab_embedded_policy_apply "$SERVER" "$DATA" "$narrow_id" "${lock_args[@]}" >/dev/null 2>&1
wait_route "10.20.0.7" || fail_step "route-narrowed" "the narrowed route did not arrive at the source"
lab_compose exec -T node_a2 "$LATCHET" --state-dir /tmp/vendor1 forward add 15436 --via connector1 "http.corp.internal:8080" >/dev/null 2>&1
if [ "$(connection_refused node_a2 127.0.0.1 15436)" = "refused" ]; then
    pass_step "hostname-outside-targets"
else
    fail_step "hostname-outside-targets" "a name resolving outside the targets was delivered"
fi

# restore the full route, then a name whose second resolution is loopback
cp "$SECRETS/policy-route.json" "$SECRETS/policy-s17.json"
full_id="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /lab-secrets/policy-s17.json 2>&1 | json_field id)"
lab_embedded_policy_apply "$SERVER" "$DATA" "$full_id" "${lock_args[@]}" >/dev/null 2>&1
wait_route "corp.internal" || fail_step "route-restored" "the route did not come back at the source"
# Warm the routed HTTP path up with a customer name that is not the rebinding
# one, so a cold start cannot be mistaken for the rebinding result.
lab_compose exec -T node_a2 "$LATCHET" --state-dir /tmp/vendor1 forward add 15439 --via connector1 "http.corp.internal:8080" >/dev/null 2>&1
warm=""; for _attempt in 1 2 3 4 5; do
    warm="$(lab_compose exec -T node_a2 curl -sS -m 10 http://127.0.0.1:15439/warm 2>/dev/null | tail -1)"
    case "$warm" in *customer-http*) break ;; *) sleep 2 ;; esac
done
if printf '%s' "$warm" | grep -q 'customer-http'; then pass_step "http-data-path"; else
    fail_step "http-data-path" "the routed HTTP path does not work"
    dump_daemon node_c connector1
    dump_daemon node_a2 vendor1
fi
# The example DNS server answers 10.20.0.6 for rebind.corp.internal exactly
# once and 127.0.0.1 afterwards; recreate it so this check always starts from
# the first answer, then wait until the connector can resolve customer names.
"${COMPOSE[@]}" up -d --force-recreate dns >/dev/null 2>&1
deadline=$((SECONDS + 30))
resolved=false
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_compose exec -T node_c python3 -c 'import socket; socket.getaddrinfo("http.corp.internal", 8080)' >/dev/null 2>&1; then
        resolved=true
        break
    fi
    sleep 0.5
done
if [ "$resolved" != true ]; then fail_step "dns-resolver" "the connector cannot resolve customer names"; fi
lab_compose exec -T node_a2 "$LATCHET" --state-dir /tmp/vendor1 forward add 15437 --via connector1 "rebind.corp.internal:8080" >/dev/null 2>&1
first="$(lab_compose exec -T node_a2 curl -sS -m 10 http://127.0.0.1:15437/rebind-1 2>/dev/null | tail -1)"
second="$(lab_compose exec -T node_a2 curl -sS -m 10 http://127.0.0.1:15437/rebind-2 2>/dev/null | tail -1)"
if printf '%s' "$first" | grep -q 'customer-http' && ! printf '%s' "$second" | grep -q 'customer-http'; then
    pass_step "dns-rebinding"
else
    fail_step "dns-rebinding" "first=$first second=$second"
fi

# The router records every refusal as a denied connection event.
connector_events="$(lab_compose exec -T node_c "$LATCHET" --json --state-dir /tmp/connector1 events --count 50 2>/dev/null || true)"
if printf '%s' "$connector_events" | grep -q '"result": "denied"'; then
    pass_step "router-refusal-event"
else
    fail_step "router-refusal-event" "no denied event on the connector"
fi

# --- 10. An exit route refuses the special and private ranges --------------
cat > "$SECRETS/policy-exit.json" <<'JSON'
{"rules": [], "tests": [], "endpoints": [],
 "routes": [{"name": "exit", "via": "node:connector1",
             "targets": ["0.0.0.0/0"], "ports": ["tcp:80", "tcp:5432", "tcp:8080"],
             "src": ["tag:saas"]}]}
JSON
cp "$SECRETS/policy-exit.json" "$SECRETS/policy-s17.json"
exit_id="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /lab-secrets/policy-s17.json 2>&1 | json_field id)"
lab_embedded_policy_apply "$SERVER" "$DATA" "$exit_id" "${lock_args[@]}" >/dev/null 2>&1
wait_route "0.0.0.0/0" || fail_step "exit-route-applied" "the exit route did not come back at the source"
overlay_ip="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin node list 2>/dev/null | python3 -c 'import json,sys; print(next((n["ip"] for n in json.load(sys.stdin)["nodes"] if n["name"] == "connector1"), ""))' 2>/dev/null | tail -1)"

refuse_forward() {
    local local_port="$1" target="$2" port="$3" label="$4"
    lab_compose exec -T node_a2 "$LATCHET" --state-dir /tmp/vendor1 forward add "$local_port" --via connector1 "$target:$port" >/dev/null 2>&1
    if [ "$(connection_refused node_a2 127.0.0.1 "$local_port")" = "refused" ]; then
        pass_step "$label"
    else
        fail_step "$label" "the request was delivered"
    fi
}

refuse_forward 15441 169.254.169.254 80 "exit-route-metadata"
refuse_forward 15442 127.0.0.1 80 "exit-route-loopback"
if [ -n "$overlay_ip" ]; then
    refuse_forward 15443 "$overlay_ip" 80 "exit-route-overlay"
else
    fail_step "exit-route-overlay" "the connector has no overlay address"
fi
refuse_forward 15444 10.20.0.5 5432 "exit-route-private"

# --- 11. Narrowing the policy cuts live routed streams within 5 s ----------
cp "$SECRETS/policy-route.json" "$SECRETS/policy-s17.json"
route_id="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /lab-secrets/policy-s17.json 2>&1 | json_field id)"
lab_embedded_policy_apply "$SERVER" "$DATA" "$route_id" "${lock_args[@]}" >/dev/null 2>&1
wait_route "10.20.0.5" || fail_step "route-restored-held" "the route did not come back at the source"
lab_compose exec -T node_a2 sh -c "cat > /tmp/hold.py" <<'PY'
import socket, sys, time
sock = socket.socket()
sock.settimeout(20)
sock.connect(("127.0.0.1", 15432))
sock.sendall(bytes([0, 0, 0, 8, 4, 210, 22, 47]))
reply = sock.recv(1)
print("ready", reply.decode("latin-1"), flush=True)
start = time.time()
sock.settimeout(10)
try:
    while time.time() - start < 10:
        data = sock.recv(16)
        if not data:
            print("closed", round(time.time() - start, 2), flush=True)
            sys.exit(0)
except OSError:
    print("closed", round(time.time() - start, 2), flush=True)
    sys.exit(0)
print("open", flush=True)
sys.exit(1)
PY
lab_exec_detached node_a2 sh -c "python3 /tmp/hold.py >/tmp/hold.out 2>/tmp/hold.log"
# The held connection needs the routed database path; check it first so a
# broken path is reported as such instead of as a revocation failure.
held_reply=""; for _attempt in $(seq 1 10); do
    held_reply="$(pg_probe node_a2 15432)"
    case "$held_reply" in S|N) break ;; *) sleep 3 ;; esac
done
case "$held_reply" in
    S|N) pass_step "postgres-data-path" ;;
    *)
        fail_step "postgres-data-path" "reply=$held_reply"
        dump_daemon node_c connector1
        dump_daemon node_a2 vendor1
        ;;
esac
lab_wait_for_text node_a2 /tmp/hold.out "ready" 20 >/dev/null 2>&1 || fail_step "revocation-5s" "the held connection was never established"
# Removing the route from the policy must cut the live connection, which is
# opened to the database through the route.
cat > "$SECRETS/policy-narrow.json" <<'JSON'
{"rules": [], "tests": [], "endpoints": [], "routes": []}
JSON
cp "$SECRETS/policy-narrow.json" "$SECRETS/policy-s17.json"
narrow_id="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /lab-secrets/policy-s17.json 2>&1 | json_field id)"
lab_embedded_policy_apply "$SERVER" "$DATA" "$narrow_id" "${lock_args[@]}" >/dev/null 2>&1
if lab_wait_for_text node_a2 /tmp/hold.out "closed" 6 >/dev/null 2>&1; then
    pass_step "revocation-5s"
else
    fail_step "revocation-5s" "$(lab_compose exec -T node_a2 cat /tmp/hold.out 2>/dev/null | tr -d '\r' | tail -1)"
fi

# --- 12. TUN mode reaches the internal service by address ------------------
# The route was removed for the revocation check; put it back first.
cp "$SECRETS/policy-route.json" "$SECRETS/policy-s17.json"
restore_id="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /lab-secrets/policy-s17.json 2>&1 | json_field id)"
lab_embedded_policy_apply "$SERVER" "$DATA" "$restore_id" "${lock_args[@]}" >/dev/null 2>&1
# Wait for the map push to reach the TUN node and for the kernel route to appear.
deadline=$((SECONDS + 30))
tun_ready=false
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_compose exec -T node_b sh -c "ip route | grep -q '10.20.0.0/24'"; then
        tun_ready=true
        break
    fi
    sleep 0.5
done
if [ "$tun_ready" = true ]; then pass_step "tun-route-installed"; else
    fail_step "tun-route-installed" "the routed target route is missing"
fi
if ! wait_registered node_b vendor2; then
    # A lab reset in the middle of this scenario may have killed the daemon.
    start_daemon node_b vendor2 /lab-secrets/saas.token --tun
    wait_registered node_b vendor2 || fail_step "tun-vendor-restarted" "the TUN vendor node is not running"
fi
tun_body="$(lab_compose exec -T node_b curl -sS -m 10 http://10.20.0.6:8080/tun 2>/dev/null | tail -1)"
if printf '%s' "$tun_body" | grep -q 'customer-http'; then
    pass_step "tun-http-by-ip"
else
    fail_step "tun-http-by-ip" "body=$tun_body"
    dump_daemon node_b vendor2
    lab_compose exec -T node_b sh -c 'ip route; ip addr show latchet0' >&2 2>/dev/null || true
fi
if [ "$ok" != true ]; then
    # Leave the daemon state in the log so a failure can be diagnosed from it.
    dump_daemon node_c connector1
    dump_daemon node_a2 vendor1
    dump_daemon node_b vendor2
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
