#!/usr/bin/env bash
# The customer connector example, end to end.
#
# A control plane on its own network, a connector node that joins both the
# control network and the customer network, and a vendor-side node that reaches
# the customer's unmodified PostgreSQL and internal HTTP service through the
# route. It checks four things: the compiled routes are visible to the vendor
# node, the PostgreSQL protocol answers through the route, the internal HTTP
# service answers by its customer-internal name, and a plain HTTP client reaches
# it through the loopback proxy.
#
# Requirements (all local; nothing is pulled except the two service images):
#   lab/build-image.sh
#   lab/build-binaries.sh
#   examples/customer-connector/vendor/build.sh
#   docker pull postgres:16-alpine && docker pull python:3.12-slim
#
# Usage: examples/customer-connector/verify.sh
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
EXAMPLE="$(cd "$(dirname "$0")" && pwd)"
IMAGE="${LATCHET_LAB_IMAGE:-latchet-lab:local}"
BIN_DIR="${LATCHET_BIN_DIR:-$ROOT/target/x86_64-unknown-linux-gnu/release}"
VENDOR="$ROOT/target/vendor/x86_64-unknown-linux-musl/release/customer-vendor"
COMPOSE="docker compose -p latchet-lab-customer-connector -f $EXAMPLE/compose.yml"
CUSTOMER_NET="latchet-lab-customer-connector_customer"
CTRL_NET="ecc-ctrl"
SERVER=ecc-server
CONNECTOR=ecc-connector
VENDOR_NODE=ecc-vendor
TARGET_IN_CONTAINER=/latchet-target/x86_64-unknown-linux-gnu/release
SERVER_BIN="$TARGET_IN_CONTAINER/latchet-server"
LATCHET_BIN="$TARGET_IN_CONTAINER/latchet"

ok=1
pass() { echo "  ok   $1"; }
fatal() { echo "FAIL: $1" >&2; exit 1; }

cleanup() {
    docker rm -f "$SERVER" "$CONNECTOR" "$VENDOR_NODE" >/dev/null 2>&1 || true
    $COMPOSE down >/dev/null 2>&1 || true
    docker network rm "$CTRL_NET" >/dev/null 2>&1 || true
}
# KEEP=1 keeps the containers for debugging after a failure.
trap 'if [ "${KEEP:-0}" != "1" ]; then cleanup; fi' EXIT

command -v docker >/dev/null || fatal "docker is not installed"
docker image inspect "$IMAGE" >/dev/null 2>&1 || fatal "the lab image $IMAGE is missing; run lab/build-image.sh"
[ -x "$BIN_DIR/latchet" ] && [ -x "$BIN_DIR/latchet-server" ] || fatal "the static binaries are missing in $BIN_DIR; run lab/build-binaries.sh"
[ -x "$VENDOR" ] || fatal "the vendor program is missing; run examples/customer-connector/vendor/build.sh"

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

# 1. The customer network with its unmodified services.
$COMPOSE up -d >/dev/null 2>&1 || fatal "the customer network did not start"
pass "customer-network"
deadline=$((SECONDS + 60))
ready=false
while [ "$SECONDS" -lt "$deadline" ]; do
    if docker exec latchet-lab-customer-db pg_isready -U postgres >/dev/null 2>&1 \
        && docker exec latchet-lab-customer-http python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/', timeout=1)" >/dev/null 2>&1; then
        ready=true
        break
    fi
    sleep 0.5
done
[ "$ready" = true ] || fatal "the customer services did not become ready"
pass "customer-services"

# 2. A control plane on its own network.
docker network create --subnet 10.99.0.0/24 "$CTRL_NET" >/dev/null || fatal "the control network was not created"
docker run -d --name "$SERVER" --network "$CTRL_NET" --ip 10.99.0.2 \
    -v "$BIN_DIR":/latchet-target/x86_64-unknown-linux-gnu/release:ro \
    "$IMAGE" sleep infinity >/dev/null || fatal "the server container did not start"
init="$(docker exec "$SERVER" "$SERVER_BIN" --json --data /tmp/srv init --listen 0.0.0.0:7300 --advertise 10.99.0.2)"
token="$(printf '%s' "$init" | json_field join_token)"
[ -n "$token" ] || fatal "the control plane did not initialise: $init"
docker exec -i "$SERVER" sh -c 'umask 077; mkdir -p /tmp/secrets; cat > /tmp/secrets/join.token' <<<"$token"
docker exec -d "$SERVER" sh -c "$SERVER_BIN --data /tmp/srv run >/tmp/server.out 2>/tmp/server.log"
deadline=$((SECONDS + 60))
while [ "$SECONDS" -lt "$deadline" ]; do
    if docker exec "$SERVER" test -S /tmp/srv/admin.sock 2>/dev/null; then break; fi
    sleep 0.5
done
docker exec "$SERVER" test -S /tmp/srv/admin.sock || fatal "the control plane did not start"
pass "control-plane"

# 3. One join key per role.
connector_token="$(docker exec "$SERVER" "$SERVER_BIN" --json --data /tmp/srv admin key create --tags router | json_field token)"
vendor_token="$(docker exec "$SERVER" "$SERVER_BIN" --json --data /tmp/srv admin key create --tags saas --reusable | json_field token)"
[ -n "$connector_token" ] && [ -n "$vendor_token" ] || fatal "the join keys were not created"
pass "join-keys"

# A node the control plane registered, by name.
node_listed() {
    docker exec "$SERVER" "$SERVER_BIN" --json --data /tmp/srv admin node list 2>/dev/null \
        | python3 -c "
import json, sys
try:
    nodes = json.load(sys.stdin).get('nodes', [])
except ValueError:
    print('no')
    raise SystemExit
print('yes' if any(node.get('name') == '$1' for node in nodes) else 'no')
" 2>/dev/null | tr -d '\r' | tail -1
}

wait_listed() {
    local name="$1" deadline=$((SECONDS + 60))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if [ "$(node_listed "$name")" = "yes" ]; then return 0; fi
        sleep 0.5
    done
    return 1
}

# 4. The connector node: the customer network plus the control network.
docker run -d --name "$CONNECTOR" --network "$CTRL_NET" \
    -v "$BIN_DIR":/latchet-target/x86_64-unknown-linux-gnu/release:ro \
    "$IMAGE" sleep infinity >/dev/null || fatal "the connector container did not start"
docker network connect "$CUSTOMER_NET" "$CONNECTOR" || fatal "the connector was not attached to the customer network"
# The connector resolves customer-internal names with the customer's resolver;
# the control plane is reached by address.
docker exec "$CONNECTOR" sh -c 'printf "nameserver 10.20.0.3\n" > /etc/resolv.conf'
docker exec -i "$CONNECTOR" sh -c 'umask 077; mkdir -p /tmp/secrets; cat > /tmp/secrets/join.token' <<<"$connector_token"
docker exec -d "$CONNECTOR" sh -c "LATCHET_JOIN=\$(cat /tmp/secrets/join.token) $LATCHET_BIN up --router --name connector1 --state-dir /tmp/connector >/tmp/connector.out 2>/tmp/connector.log"
wait_listed connector1 || fatal "the connector node did not register (see /tmp/connector.log in $CONNECTOR)"
pass "connector-registered"

# 5. The vendor-side node starts first and waits for its route: a route only
# compiles for a registered source, so the policy has to be proposed after it.
docker run -d --name "$VENDOR_NODE" --network "$CTRL_NET" \
    -v "$(dirname "$VENDOR")":/vendor:ro \
    "$IMAGE" sleep infinity >/dev/null || fatal "the vendor container did not start"
docker exec -i "$VENDOR_NODE" sh -c 'umask 077; mkdir -p /tmp/secrets; cat > /tmp/secrets/join.token' <<<"$vendor_token"
docker exec -d "$VENDOR_NODE" sh -c "LATCHET_JOIN=\$(cat /tmp/secrets/join.token) /vendor/customer-vendor --name vendor1 --router connector1 --db 10.20.0.5:5432 --http http.corp.internal --http-port 8080 --state /tmp/vendor >/tmp/vendor.out 2>/tmp/vendor.log"
wait_listed vendor1 || fatal "the vendor node did not register (see /tmp/vendor.log in $VENDOR_NODE)"
pass "vendor-registered"

# 6. The route proposal: a new route is a widening and needs an approval.
docker cp "$EXAMPLE/connector/policy.json" "$SERVER":/tmp/policy.json >/dev/null || fatal "the policy file was not copied"
proposal="$(docker exec "$SERVER" "$SERVER_BIN" --json --data /tmp/srv admin policy propose /tmp/policy.json)"
proposal_id="$(printf '%s' "$proposal" | json_field id)"
widening="$(printf '%s' "$proposal" | json_field widening)"
[ -n "$proposal_id" ] || fatal "the route proposal was refused: $proposal"
case "$widening" in
    True|true) pass "route-proposal-widening" ;;
    *) fatal "the route proposal was not marked as widening: $proposal" ;;
esac
docker exec "$SERVER" "$SERVER_BIN" --data /tmp/srv admin policy apply "$proposal_id" --yes-i-reviewed "$proposal_id" >/dev/null 2>&1 \
    || fatal "the route proposal was not applied"
pass "route-applied"

# 7. The vendor program now sees the route and runs the four checks.
deadline=$((SECONDS + 90))
while [ "$SECONDS" -lt "$deadline" ]; do
    if docker exec "$VENDOR_NODE" grep -q '"step":"http-proxy"' /tmp/vendor.out 2>/dev/null; then
        break
    fi
    sleep 0.5
done
output="$(docker exec "$VENDOR_NODE" cat /tmp/vendor.out 2>/dev/null)"
for step in routes postgres http-via http-proxy; do
    if printf '%s\n' "$output" | grep "\"step\":\"$step\"" | grep -q '"ok":true'; then
        pass "vendor-$step"
    else
        echo "$output" >&2
        docker exec "$VENDOR_NODE" tail -20 /tmp/vendor.log >&2 2>/dev/null || true
        fatal "the vendor check $step did not pass"
    fi
done

if [ "$ok" -eq 1 ]; then
    echo "all customer-connector checks passed"
    exit 0
fi
echo "the customer-connector example failed" >&2
exit 1
