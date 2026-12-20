#!/usr/bin/env bash
# tun-tailscale: TUN mode starts next to Tailscale on Linux and stays out of
# its range.
#
# Tailscale's firewall drops every packet from 100.64.0.0/10 that does not come
# in through its own interface, which would kill the replies of a Latchet
# device inside that range. The lab has no tailscaled, so a dummy interface
# called tailscale0 stands in: the check goes by the interface name and its UP
# flag, as it does on a real host.
#
# Steps:
#   starts-with-tailscale0   `latchet up --tun` starts and creates latchet0
#   avoids-its-range         the local block is 198.19.0.0/16, outside
#                            100.64.0.0/10, and the log says why
#   tcp-by-name              an HTTP request to the peer by name is answered
#   doctor-reports-it        doctor on a running node without TUN says TUN mode
#                            would use 198.19.0.0/16 because of tailscale0
#
# Usage: lab/scenarios/tun-tailscale.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="tun-tailscale"
LATCHET="$(lab_binary latchet)"
STATE=/tmp/tt-state

detail=""
ok=true
pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }

a() { lab_compose exec -T node_a "$@"; }

cleanup() {
    a "$LATCHET" down --state-dir "$STATE" >/dev/null 2>&1 || true
    lab_compose exec -T node_b "$LATCHET" down --state-dir /tmp/tt-b >/dev/null 2>&1 || true
    lab_stop_helpers node_b
    a sh -c "pkill -9 -f '[l]atchet up --name tta' >/dev/null 2>&1; ip link del tailscale0 >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}
trap 'cleanup' EXIT

lab_reset
if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    trap - EXIT
    exit 1
fi

SUFFIX="$(sed -n "s/^pub const DOMAIN_SUFFIX: &str = \"\(.*\)\";/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"
STATE_B=/tmp/tt-b
lab_exec_detached node_b sh -c "python3 -u /lab/identity_http.py ttb 8080 >/tmp/tt-identity.out 2>&1"
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name ttb --state-dir $STATE_B --json >/tmp/tt-b.out 2>/tmp/tt-b.log"
if ! lab_wait_for_text node_b /tmp/tt-b.out '"event":"started"' 60; then
    fail_step "peer" "node_b did not start"
    exit 1
fi
lab_compose exec -T node_b "$LATCHET" expose add 8000 --target 127.0.0.1:8080 --state-dir "$STATE_B" >/dev/null 2>&1 \
    || fail_step "expose" "node_b could not publish 8000"

a sh -c "rm -rf $STATE; ip link del tailscale0 >/dev/null 2>&1; ip link add tailscale0 type dummy && ip addr add 100.99.0.9/32 dev tailscale0 && ip link set tailscale0 up" \
    || { fail_step "setup" "the stand-in interface could not be created"; exit 1; }

# The block choice is logged at info level, which the default filter hides.
lab_exec_detached node_a sh -c "RUST_LOG=info LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name tta --state-dir $STATE --tun --json >/tmp/tt.out 2>/tmp/tt.log"
if lab_wait_for_text node_a /tmp/tt.out '"event":"started"' 60 && a ip -o link show latchet0 >/dev/null 2>&1; then
    pass_step "starts-with-tailscale0"
else
    fail_step "starts-with-tailscale0" "$(a tail -3 /tmp/tt.log 2>/dev/null | tr '\n' ' ')"
fi
block="$(a "$LATCHET" --json --state-dir "$STATE" status 2>/dev/null | tr -d '\r' | python3 -c '
import json, sys
try:
    print((json.load(sys.stdin).get("tun") or {}).get("local_block", ""))
except ValueError:
    print("")' 2>/dev/null)"
if [ "$block" = "198.19.0.0/16" ] && a grep -q 'tailscale0' /tmp/tt.log; then pass_step "avoids-its-range"; else
    fail_step "avoids-its-range" "block=[$block]"
fi
body=""
for _ in $(seq 1 30); do
    body="$(a curl -sS --max-time 5 "http://ttb.$SUFFIX:8000/" 2>/dev/null | tr -d '\r\n')"
    [ "$body" = ttb ] && break
    sleep 1
done
if [ "$body" = ttb ]; then pass_step "tcp-by-name"; else fail_step "tcp-by-name" "body=[$body]"; fi
if ! a "$LATCHET" down --state-dir "$STATE" >/dev/null 2>&1 || ! lab_wait_tun_down node_a latchet0; then
    fail_step "tun-down" "the first daemon did not release its TUN device"
    exit 1
fi

# Without TUN the node runs, and doctor says which block TUN mode would use.
a sh -c "rm -rf $STATE"
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name tta --state-dir $STATE >/tmp/tt.out 2>/tmp/tt.log"
deadline=$((SECONDS + 60))
until a "$LATCHET" --json --state-dir "$STATE" status --ready >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$deadline" ] || break
    sleep 0.5
done
doctor="$(a "$LATCHET" --json --state-dir "$STATE" doctor 2>&1 | tr -d '\r')"
if printf '%s' "$doctor" | grep -q '198.19.0.0/16' && printf '%s' "$doctor" | grep -q 'tailscale0'; then pass_step "doctor-reports-it"; else
    fail_step "doctor-reports-it" "$(printf '%s' "$doctor" | grep -i 'tun' | head -3 | tr '\n' ' ')"
fi
a "$LATCHET" down --state-dir "$STATE" >/dev/null 2>&1 || true
