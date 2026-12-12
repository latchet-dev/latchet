#!/usr/bin/env bash
# tun-fallback-proxy: when TUN mode cannot run, `latchet up --tun` stays up and
# the local proxy carries the applications.
#
# node_b publishes an identity page (TCP 8000). node_a starts `latchet up --tun`
# in four situations where TUN mode cannot run:
#
#   blocked      every candidate block has a route through another interface
#   no-admin     the daemon runs without CAP_NET_ADMIN
#   no-device    /dev/net/tun is missing
#   port-taken   every block is taken and another program listens on the
#                default proxy port
#
# In each, the daemon starts and registers, status --json says access.mode
# local-proxy with the reason code (no_free_block, no_permission, device_failed,
# no_free_block), a request by name through the proxy reaches node_b, the
# human status and the doctor carry the line that says TUN is off, the `tun`
# setting stays on, and after `latchet down` the command exits with 0. In
# port-taken the proxy listens on another loopback port and status names it.
#
# Usage: lab/scenarios/tun-fallback-proxy.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-fallback-proxy"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tfp-a
STATE_B=/tmp/tfp-b

unblock() {
    lab_compose exec -T node_a sh -c "
        ip link del tfp0 2>/dev/null
        [ -e /dev/net/tun.tfp ] && mv /dev/net/tun.tfp /dev/net/tun
        pkill -9 -f '[t]fp-taken-port' >/dev/null 2>&1
        true" >/dev/null 2>&1 || true
}

stop_a() {
    lab_compose exec -T node_a "$LATCHET" down --state-dir "$STATE_A" >/dev/null 2>&1 || true
    lab_wait_for_text node_a /tmp/tfp-a.rc . 20 >/dev/null 2>&1 || true
}

cleanup() {
    stop_a
    tl_down node_b "$STATE_B"
    unblock
    lab_stop_helpers node_b
}
trap 'cleanup; tl_finish' EXIT

# A field of node_a's status document, by a Python expression over `d`.
status_expr() { # EXPR
    lab_compose exec -T node_a "$LATCHET" --json --state-dir "$STATE_A" status 2>/dev/null | tr -d '\r' \
        | python3 -c 'import json,sys
try:
    d = json.load(sys.stdin)
    print(eval(sys.argv[1]))
except Exception:
    print("")' "$1"
}

block_all() {
    lab_compose exec -T node_a sh -c "
        ip link add tfp0 type dummy && ip link set tfp0 up \
        && ip route add 100.127.0.0/16 dev tfp0 && ip route add 198.19.0.0/16 dev tfp0 \
        && ip route add 198.18.0.0/16 dev tfp0 && ip route add 10.213.0.0/16 dev tfp0" >/dev/null 2>&1
}

# Starts node_a with --tun, optionally through a wrapper, and records the exit
# status of `latchet up` in /tmp/tfp-a.rc.
start_a() { # [WRAPPER...]
    lab_compose exec -T node_a sh -c "rm -f /tmp/tfp-a.out /tmp/tfp-a.log /tmp/tfp-a.rc" >/dev/null 2>&1
    lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $* $LATCHET up --name a --tun --state-dir $STATE_A --json >/tmp/tfp-a.out 2>/tmp/tfp-a.log; echo \$? >/tmp/tfp-a.rc"
    lab_wait_for_text node_a /tmp/tfp-a.out '"event":"started"' 60
}

run_case() { # LABEL CODE [WRAPPER...]
    local label="$1" code="$2"
    shift 2
    if ! start_a "$@"; then
        fail_step "$label.starts" "$(lab_compose exec -T node_a tail -3 /tmp/tfp-a.log 2>/dev/null | tr '\n' ' ' | head -c 300)"
        stop_a
        return
    fi
    pass_step "$label.starts"
    local mode reason proxy registered tun_setting
    mode="$(status_expr 'd["access"]["mode"]')"
    reason="$(status_expr 'd["access"].get("reason_code", "")')"
    proxy="$(status_expr 'd["access"].get("local_proxy", "")')"
    registered="$(status_expr 'd["control"]["state"]')"
    tun_setting="$(status_expr 'd["settings"]["tun"]')"
    if [ "$mode" = local-proxy ] && [ "$reason" = "$code" ] && [ "$registered" = registered ] \
        && [ "$tun_setting" = True ] && [ "$(status_expr 'd.get("tun")')" = None ]; then
        pass_step "$label.access"
    else
        fail_step "$label.access" "mode=$mode reason=$reason control=$registered tun=$tun_setting"
    fi
    if [ "$label" = port-taken ]; then
        case "$proxy" in
            127.0.0.1:7378|"") fail_step "$label.other-port" "proxy=$proxy" ;;
            127.0.0.1:*) pass_step "$label.other-port" ;;
            *) fail_step "$label.other-port" "proxy=$proxy" ;;
        esac
    elif [ "$proxy" = 127.0.0.1:7378 ]; then
        pass_step "$label.default-port"
    else
        fail_step "$label.default-port" "proxy=$proxy"
    fi
    local body=""
    for _ in $(seq 1 20); do
        body="$(lab_compose exec -T node_a curl -sS --max-time 5 -x "http://$proxy" "http://b.$SUFFIX:8000/" 2>/dev/null | tr -d '\r\n')"
        [ "$body" = b ] && break
        sleep 1
    done
    [ "$body" = b ] && pass_step "$label.proxy-by-name" || fail_step "$label.proxy-by-name" "body=$body proxy=$proxy"
    local human doctor
    human="$(lab_compose exec -T node_a "$LATCHET" --state-dir "$STATE_A" status 2>/dev/null | tr -d '\r')"
    doctor="$(lab_compose exec -T node_a "$LATCHET" --state-dir "$STATE_A" doctor 2>/dev/null | tr -d '\r')"
    local line="TUN is off: .*Apps reach the network through the local proxy at $proxy"
    if printf '%s' "$human" | grep -q "$line" && printf '%s' "$doctor" | grep -q "$line"; then
        pass_step "$label.says-why"
    else
        fail_step "$label.says-why" "status=$(printf '%s' "$human" | grep -i tun | head -c 200) doctor=$(printf '%s' "$doctor" | grep -i 'tun' | head -c 300)"
    fi
    stop_a
    local rc
    rc="$(lab_compose exec -T node_a cat /tmp/tfp-a.rc 2>/dev/null | tr -d '\r\n')"
    [ "$rc" = 0 ] && pass_step "$label.exit-0" || fail_step "$label.exit-0" "rc=$rc"
}

tl_setup
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }
unblock
lab_compose exec -T node_a sh -c "rm -rf $STATE_A" >/dev/null 2>&1

if block_all; then
    run_case blocked no_free_block
else
    fail_step "blocked.setup" "the routes could not be added"
fi
unblock

run_case no-admin no_permission setpriv --bounding-set -net_admin --

if lab_compose exec -T node_a mv /dev/net/tun /dev/net/tun.tfp >/dev/null 2>&1; then
    run_case no-device device_failed
else
    fail_step "no-device.setup" "/dev/net/tun could not be moved away"
fi
unblock

lab_exec_detached node_a python3 -c '
import socket, sys, time
sys.argv[0] = "tfp-taken-port"
listeners = []
for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
    s = socket.socket(socket.AF_INET, kind)
    # Connections of the cases above may still wait in TIME_WAIT on the port.
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 7378))
    if kind == socket.SOCK_STREAM:
        s.listen()
    listeners.append(s)
time.sleep(600)
'
for _ in $(seq 1 20); do
    lab_check node_a sh -c "ss -ltn | grep -q '127.0.0.1:7378 '" && break
    sleep 0.25
done
if block_all; then
    run_case port-taken no_free_block
else
    fail_step "port-taken.setup" "the routes could not be added"
fi
unblock
