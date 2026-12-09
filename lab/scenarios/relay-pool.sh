#!/usr/bin/env bash
# relay-pool: exercise relay audience checks with real nodes and standalone relays.
# Usage: bash lab/lock.sh bash lab/scenarios/relay-pool.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

if [ "${LAB_LOCK_HELD:-0}" != 1 ]; then
    exec bash "$LAB_DIR/lock.sh" bash "$0" "$@"
fi

RELAY="$(lab_binary latchet-relay)"
ISSUER="$(lab_binary latchet-evil-server)"
NODE="$(lab_binary node-wait)"
WAN="$LATCHET_LAB_WAN_IP"
fixture_dir=""

fail() {
    lab_result relay-pool false "$1"
    exit 1
}

cleanup() {
    lab_stop_helpers node_a
    lab_stop_helpers node_b
    lab_stop_helpers node_wan
    lab_exec node_wan pkill -f '[l]atchet-evil-server serve.*relay-pool-' >/dev/null 2>&1 || true
    if [ -n "$fixture_dir" ]; then
        lab_exec node_wan sh -c 'rm -f "$1"/seed "$1"/plain.token "$1"/scoped.token; rmdir "$1"' sh "$fixture_dir" >/dev/null 2>&1 || true
    fi
}

mkdir -p "$LAB_SECRETS_DIR" || fail "could not prepare lab work directory"
bash "$LAB_DIR/down.sh" >/dev/null 2>&1 || true
bash "$LAB_DIR/up.sh" --no-check >/dev/null || fail "topology did not start"
trap cleanup EXIT

for binary in "$RELAY" "$ISSUER" "$NODE"; do
    lab_check node_wan test -x "$binary" || fail "missing lab binaries. Run lab/build-binaries.sh."
done
fixture_dir="$(lab_exec node_wan mktemp -d /lab-secrets/relay-pool-XXXXXX)" || fail "could not create fixture directory"
lab_exec node_wan sh -c 'umask 077; head -c 32 /dev/urandom > "$1"' sh "$fixture_dir/seed" || fail "could not create fixture seed"
server_key="$(lab_exec node_wan "$ISSUER" public-key --seed "$fixture_dir/seed")" || fail "could not read fixture public key"

start_relay() {
    local id="$1" port="$2"
    shift 2
    lab_exec_detached node_wan sh -c 'log="$1"; shift; exec "$@" >"$log" 2>&1' sh \
        "/tmp/relay-pool-$id.log" "$RELAY" run --listen "0.0.0.0:$port" \
        --advertise "$WAN:$port" --server-key "$server_key" --key-file "/tmp/relay-pool-$id.key" "$@" &&
        lab_wait_for_text node_wan "/tmp/relay-pool-$id.log" 'relay-key:' 30
}

start_relay blue 7411 --pool blue || fail "blue relay did not start"
start_relay green 7412 --pool green || fail "green relay did not start"
start_relay unpooled 7413 || fail "unpooled relay did not start"

relay_key() {
    lab_exec node_wan awk '/^relay-key:/ { print $2; exit }' "/tmp/relay-pool-$1.log"
}
blue_key="$(relay_key blue)" &&
    green_key="$(relay_key green)" &&
    plain_key="$(relay_key unpooled)" || fail "could not read relay public keys"
for key in "$blue_key" "$green_key" "$plain_key"; do
    [[ $key =~ ^[0-9a-f]{64}$ ]] || fail "relay did not report a public key"
done
lab_exec node_wan sh -c 'cat > /tmp/relay-pool-map.json' <<EOF || fail "could not write fixture relay map"
[
  {"id":"blue","key":"$blue_key","udp":["$WAN:7411"],"tcp":[],"region":"lab"},
  {"id":"green","key":"$green_key","udp":["$WAN:7412"],"tcp":[],"region":"lab"},
  {"id":"unpooled","key":"$plain_key","udp":["$WAN:7413"],"tcp":[],"region":"lab"}
]
EOF

start_issuer() {
    local variant="$1" port="$2"
    shift 2
    lab_exec node_wan sh -c 'umask 077; token="$1"; shift; "$@" >"$token"' sh \
        "$fixture_dir/$variant.token" "$ISSUER" token --seed "$fixture_dir/seed" --endpoint "$WAN:$port" &&
        lab_exec_detached node_wan sh -c 'log="$1"; shift; exec "$@" >"$log" 2>&1' sh \
            "/tmp/relay-pool-$variant-issuer.log" "$ISSUER" serve --listen "0.0.0.0:$port" \
            --seed "$fixture_dir/seed" --relay-map /tmp/relay-pool-map.json "$@" &&
        lab_wait_for_text node_wan "/tmp/relay-pool-$variant-issuer.log" 'evil-server:' 30
}

# The matching pool is the second entry in the list.
start_issuer scoped 7401 --audience unused,blue || fail "scoped ticket issuer did not start"
start_issuer plain 7402 || fail "unscoped ticket issuer did not start"

check_matrix_row() {
    local service="$1" variant="$2" accepted="$3" relay
    shift 3
    local ready="relay session established relay=$accepted transport=Udp"
    local log=/tmp/relay-pool-node.log
    lab_exec_detached "$service" sh -c '
        token="$1"; log="$2"; shift 2
        LATCHET_JOIN=$(cat "$token") RUST_LOG=latchet_core::path::relay_client=debug exec "$@" >"$log" 2>&1
    ' sh "$fixture_dir/$variant.token" "$log" "$NODE" --name node --seconds 90 || fail "$variant node did not start"

    lab_wait_for_text "$service" "$log" "$ready" 20 || fail "$variant ticket did not open a UDP session on $accepted"
    for relay in "$@"; do
        lab_wait_for_text "$service" "$log" "the relay refused authentication relay=$relay code=ticket_invalid" 10 ||
            fail "$variant ticket did not return ticket_invalid on $relay"
        if lab_check "$service" grep -qF "relay session established relay=$relay " "$log"; then
            fail "$variant ticket also opened a session on $relay"
        fi
    done
}

check_matrix_row node_a scoped blue green unpooled
check_matrix_row node_b plain unpooled blue green
lab_result relay-pool true 'aud=[unused,blue] accepted by blue; no aud accepted by unpooled; all four mismatches returned ticket_invalid'
