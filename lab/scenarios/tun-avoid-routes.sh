#!/usr/bin/env bash
# tun-avoid-routes: a route of the network into the local address block moves
# a running TUN daemon to the next block, and the route then works.
#
# node_b is a router. Behind it, a dummy interface carries 100.127.77.1/24 and
# an identity page listens on port 8081 there: a real host inside the first
# candidate block. node_a runs TUN mode on 100.127.0.0/16. Then the admin adds a
# route through node_b to 100.127.77.0/24.
#
# Steps:
#   before          node_a runs on 100.127.0.0/16
#   moved           once the route reaches node_a's network map, the block is
#                   198.19.0.0/16 and status names the route as the reason
#   route-installed 100.127.77.0/24 goes into the TUN device
#   reaches-target  an HTTP request to 100.127.77.1:8081 from node_a is answered
#                   by the page behind the router
#   names-work      node_b's name resolves into the new block and its page
#                   answers by name
#
# Usage: lab/scenarios/tun-avoid-routes.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-avoid-routes"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tavr-a
STATE_B=/tmp/tavr-b
TARGET=100.127.77.0/24
TARGET_HOST=100.127.77.1
SECRETS="$LAB_SECRETS_DIR"
POLICY_ERROR=""

cleanup() {
    tl_down node_a "$STATE_A"
    lab_compose exec -T node_b "$LATCHET" down --state-dir "$STATE_B" >/dev/null 2>&1 || true
    lab_compose exec -T node_b sh -c "ip link del tavr0 2>/dev/null; true" >/dev/null 2>&1 || true
    tl_stop_services node_b
    lab_compose exec -T node_b sh -c "pkill -9 -f '[t]avr-inside' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_stop_helpers node_b
}
trap 'cleanup; tl_finish' EXIT

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

apply_policy() { # ROUTES_JSON
    cat > "$SECRETS/tavr-policy-proposed.json" <<JSON
{"rules": [{"src": ["tag:saas"], "dst": ["tag:router"], "ports": ["tcp:8000"]}],
 "tests": [], "endpoints": [], "routes": $1}
JSON
    local proposal id
    proposal="$(tl_admin policy propose /lab-secrets/tavr-policy-proposed.json "${lock_args[@]}" 2>&1)"
    id="$(printf '%s' "$proposal" | json_field id)"
    if [ -z "$id" ]; then
        POLICY_ERROR="$(printf '%s' "$proposal" | tr '\n' ' ' | head -c 300)"
        return 1
    fi
    POLICY_ERROR="$(lab_embedded_policy_apply "$TL_SERVER" "$LATCHET_LAB_DATA" "$id" "${lock_args[@]}" 2>&1)" && return 0
    POLICY_ERROR="$(printf '%s' "$POLICY_ERROR" | tr '\n' ' ' | head -c 300)"
    return 1
}

tl_setup
mapfile -t lock_args < <(lab_lock_args)
for tag in router saas; do
    token="$(tl_admin key create --tags "$tag" "${lock_args[@]}" | json_field token)"
    [ -n "$token" ] || { fail_step "keys" "no $tag key"; exit 1; }
    printf '%s' "$token" | lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/tavr-$tag.token"
done
apply_policy '[]' || { fail_step "policy" "$POLICY_ERROR"; exit 1; }

# The host behind the router, inside the first candidate block.
lab_compose exec -T node_b sh -c "ip link del tavr0 2>/dev/null; ip link add tavr0 type dummy && ip addr add $TARGET_HOST/24 dev tavr0 && ip link set tavr0 up" >/dev/null 2>&1 \
    || { fail_step "setup" "the target interface could not be built"; exit 1; }
tl_services node_b b
lab_exec_detached node_b python3 -c '
import http.server, sys
sys.argv[0] = "tavr-inside"
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"inside\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *_):
        pass
http.server.ThreadingHTTPServer((sys.argv[1], 8081), Handler).serve_forever()
' "$TARGET_HOST"
lab_compose exec -T node_b sh -c "rm -rf $STATE_B" >/dev/null 2>&1
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/tavr-router.token) $LATCHET up --name b --router --state-dir $STATE_B --json >/tmp/tavr-b.out 2>/tmp/tavr-b.log"
lab_wait_for_text node_b /tmp/tavr-b.out '"event":"started"' 60 || { fail_step "router" "node_b did not start"; exit 1; }
lab_compose exec -T node_b "$LATCHET" expose add 8000 --target 127.0.0.1:8080 --state-dir "$STATE_B" >/dev/null 2>&1

lab_compose exec -T node_a sh -c "rm -rf $STATE_A /tmp/daemon-a.out /tmp/daemon-a.log" >/dev/null 2>&1
lab_exec_detached node_a sh -c "RUST_LOG=info LATCHET_JOIN=\$(cat /lab-secrets/tavr-saas.token) $LATCHET up --name a --tun --state-dir $STATE_A --json >/tmp/daemon-a.out 2>/tmp/daemon-a.log"
lab_wait_for_text node_a /tmp/daemon-a.out '"event":"started"' 60 || { fail_step "start" "the TUN daemon did not start"; exit 1; }
block="$(tl_block node_a "$STATE_A")"
[ "$block" = 100.127.0.0/16 ] && pass_step "before" || fail_step "before" "block=$block"

apply_policy '[{"name": "inside", "via": "node:b", "targets": ["'"$TARGET"'"], "ports": ["tcp:8081"], "src": ["tag:saas"]}]' \
    || { fail_step "route-policy" "$POLICY_ERROR"; exit 1; }
started=$SECONDS
while [ $((SECONDS - started)) -lt 80 ]; do
    block="$(tl_block node_a "$STATE_A")"
    [ "$block" = 198.19.0.0/16 ] && break
    sleep 2
done
human="$(lab_compose exec -T node_a "$LATCHET" --state-dir "$STATE_A" status 2>/dev/null | tr -d '\r')"
if [ "$block" = 198.19.0.0/16 ] \
    && printf '%s' "$human" | grep -q "Local addresses moved from 100.127.0.0/16 to 198.19.0.0/16 because a route of this network leads to $TARGET"; then
    pass_step "moved"
else
    fail_step "moved" "after $((SECONDS - started))s block=$block status=$(printf '%s' "$human" | grep tun | tr '\n' ' ' | head -c 300)"
fi

route=""
for _ in $(seq 1 20); do
    route="$(lab_compose exec -T node_a ip -4 route get "$TARGET_HOST" 2>/dev/null | tr -d '\r' | head -1)"
    printf '%s' "$route" | grep -q 'dev latchet' && break
    sleep 0.5
done
printf '%s' "$route" | grep -q 'dev latchet' && pass_step "route-installed" || fail_step "route-installed" "$route"

body=""
for _ in $(seq 1 20); do
    body="$(lab_compose exec -T node_a curl -sS --max-time 5 "http://$TARGET_HOST:8081/" 2>/dev/null | tr -d '\r\n')"
    [ "$body" = inside ] && break
    sleep 1
done
if [ "$body" = inside ]; then
    pass_step "reaches-target"
else
    why="$(lab_compose exec -T node_a curl -sS --max-time 5 "http://$TARGET_HOST:8081/" 2>&1 | tr -d '\r' | head -c 200)"
    why="$why | $(lab_compose exec -T node_a tail -5 /tmp/daemon-a.log 2>/dev/null | tr -d '\r' | tr '\n' ' ' | head -c 600)"
    fail_step "reaches-target" "body=$body $why"
fi

address=""
for _ in $(seq 1 30); do
    address="$(tl_addr node_a "b.$SUFFIX")"
    case "$address" in 198.19.*) break ;; esac
    sleep 1
done
case "$address" in
    198.19.*) [ "$(tl_identity node_a "b.$SUFFIX")" = b ] && pass_step "names-work" || fail_step "names-work" "no answer from $address" ;;
    *) fail_step "names-work" "address=$address" ;;
esac
