#!/usr/bin/env bash
# tun-custom-names: exact custom names in TUN mode, with two targets and with
# this node as the target.
#
# node_b and node_c publish an identity page on TCP 8000 that answers with
# their name. The custom name api.example.com points at node_b and node_c;
# me.example.com points at node_a itself, which publishes TCP 8100 from a
# server that listens on 127.0.0.1 only, so a connection can reach it through
# the network and not by a local shortcut. node_a and node_d run TUN mode.
#
# Steps:
#   first-target        a connection to api.example.com lands on one target
#   second-target       after that target stops, the name moves to the other
#                       one and a new connection by the same name lands there
#   self-target         me.example.com resolves to node_a's adapter address
#   self-target-peer    node_d, by that name, reaches the port node_a publishes
#
# Usage: lab/scenarios/tun-custom-names.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-custom-names"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tcn-a
STATE_B=/tmp/tcn-b
STATE_C=/tmp/tcn-c
STATE_D=/tmp/tcn-d

cleanup() {
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    tl_down node_c "$STATE_C"
    tl_down node_d "$STATE_D"
    for service in node_a node_b node_c node_d; do lab_stop_helpers "$service"; done
}
trap 'cleanup; tl_finish' EXIT

tl_setup
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }
tl_peer node_c c "$STATE_C" || { fail_step "peer-c" "node_c did not start"; exit 1; }
lab_compose exec -T node_a sh -c "rm -rf $STATE_A" >/dev/null 2>&1
lab_exec_detached node_a sh -c "python3 -u -c '
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header(\"Content-Length\", \"2\"); self.end_headers(); self.wfile.write(b\"a\\n\")
    def log_message(self, *_):
        pass
http.server.ThreadingHTTPServer((\"127.0.0.1\", 8100), H).serve_forever()
' >/tmp/tcn-self.out 2>&1"
tl_up node_a a "$STATE_A" --tun || { fail_step "start" "the TUN daemon did not start"; exit 1; }
lab_compose exec -T node_a "$LATCHET" expose add 8100 --target 127.0.0.1:8100 --state-dir "$STATE_A" >/dev/null 2>&1 \
    || fail_step "expose-self" "node_a could not publish 8100"
tl_admin name add api.example.com --node b --node c >/dev/null 2>&1 || fail_step "name-add" "api.example.com was refused"
tl_admin name add me.example.com --node a >/dev/null 2>&1 || fail_step "name-add" "me.example.com was refused"
block="$(tl_block node_a "$STATE_A")"

# The server keeps a name's targets in its own order, so the first target is
# whichever answers first; stopping it must move new connections to the other.
first="$(tl_wait_addr node_a api.example.com)"
body="$(tl_identity node_a api.example.com)"
case "$body" in
    b) first_service=node_b first_state="$STATE_B" other=c ;;
    c) first_service=node_c first_state="$STATE_C" other=b ;;
    *) first_service="" other="" ;;
esac
[ -n "$first_service" ] && pass_step "first-target" || fail_step "first-target" "address=$first body=$body"

if [ -n "$first_service" ]; then
    tl_down "$first_service" "$first_state"
    second="$(tl_wait_changed node_a api.example.com "$first" 45)"
    body="$(tl_identity node_a api.example.com)"
    if [ "$body" = "$other" ] && [ -n "$second" ] && [ "$second" != "$first" ]; then pass_step "second-target"; else
        fail_step "second-target" "before=$first after=$second body=$body"
    fi
fi

self="$(tl_wait_addr node_a me.example.com)"
if [ -n "$block" ] && [ "$self" = "${block%%.0.0/16}.1.1" ]; then pass_step "self-target"; else
    fail_step "self-target" "block=$block address=$self"
fi

# The server listens on 127.0.0.1, so only a connection that crosses the
# network and leaves node_a's expose rule can reach it.
lab_compose exec -T node_d sh -c "rm -rf $STATE_D" >/dev/null 2>&1
if tl_up node_d d "$STATE_D" --tun; then
    peer_addr="$(tl_wait_addr node_d me.example.com)"
    body=""
    for _ in $(seq 1 20); do
        body="$(lab_compose exec -T node_d curl -sS --max-time 5 "http://me.example.com:8100/" 2>/dev/null | tr -d '\r\n')"
        [ "$body" = a ] && break
        sleep 1
    done
    if [ -n "$peer_addr" ] && [ "$body" = a ]; then pass_step "self-target-peer"; else
        fail_step "self-target-peer" "address=$peer_addr body=$body"
    fi
else
    fail_step "self-target-peer" "node_d did not start"
fi
