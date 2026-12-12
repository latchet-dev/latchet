#!/usr/bin/env bash
# tun-conflicts: TUN mode against three real address conflicts on the host.
#
# node_b is a router that publishes an HTTP service; node_a runs the TUN daemon.
# The scenario builds the conflicts the daemon must notice and checks both the
# behaviour and the report:
#
#   overlay-kept         a local interface sits in 100.64.0.0/10, over the
#                        addresses the server hands out and next to the first
#                        local block; TUN mode still starts on a block clear of
#                        it: node_b is reached by name through the device and
#                        that network keeps its interface
#   route-skipped        a route target equals node_a's own LAN, so only that
#                        route is skipped, status and doctor name it, and the
#                        overlay and the other route keep working
#   egress-error         a higher priority policy rule sends the traffic of
#                        every block out through another interface: the
#                        daemon gives each block up, the local proxy carries
#                        the applications, and status, doctor and the log say
#                        so; with the rule gone the next start runs TUN mode
#
# Usage: lab/scenarios/tun-conflicts.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="tun-conflicts"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SUFFIX="$(sed -n "s/^pub const DOMAIN_SUFFIX: &str = \"\(.*\)\";/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"
PEER="connector1.$SUFFIX"
SECRETS="$LAB_SECRETS_DIR"
STATE_A=/tmp/tc-a
STATE_B=/tmp/tc-b
LAN_TARGET=${LAB_NET_LAN_A}.0/24
OTHER_TARGET=10.20.0.0/24
detail=""
ok=true
pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

# One field of the named check in a doctor report, ignoring log lines before it.
report_field() {
    local report="$1" name="$2" field="$3"
    printf '%s' "$report" | python3 -c "
import json, sys
text = sys.stdin.read()
start = text.find('{')
if start < 0:
    raise SystemExit
try:
    report = json.JSONDecoder().raw_decode(text[start:])[0]
except ValueError:
    raise SystemExit
for check in report.get('checks', []):
    if check.get('name') == '$name':
        print(check.get('$field', ''))
        break
" 2>/dev/null
}

# A dotted path into the JSON status document of the TUN daemon.
status_field() {
    local path="$1"
    lab_compose exec -T node_a "$LATCHET" --json --state-dir "$STATE_A" status 2>/dev/null | python3 -c "
import json, sys
value = json.load(sys.stdin)
for part in '$path'.split('.'):
    value = value.get(part) if isinstance(value, dict) else None
print(json.dumps(value))
" 2>/dev/null
}

remove_conflicts() {
    lab_compose exec -T node_a sh -c "
        ip rule del priority 100 >/dev/null 2>&1
        ip route flush table 200 >/dev/null 2>&1
        ip link del cfl0 >/dev/null 2>&1
        true" >/dev/null 2>&1 || true
}

stop_a() {
    lab_compose exec -T node_a "$LATCHET" down --state-dir "$STATE_A" >/dev/null 2>&1 || true
    for _ in $(seq 1 20); do
        lab_check node_a ip -o link show latchet0 || return 0
        sleep 0.5
    done
}

cleanup() {
    stop_a
    remove_conflicts
    lab_compose exec -T node_b "$LATCHET" down --state-dir "$STATE_B" >/dev/null 2>&1 || true
    lab_compose exec -T node_b sh -c "pkill -9 -f '[h]ttp_probe.py' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_stop_helpers node_a
    lab_stop_helpers node_b
    lab_result "$SCENARIO" "$ok" "$detail"
}
trap cleanup EXIT

mkdir -p "$SECRETS"
lab_reset
if ! lab_network_init || ! lab_server_start; then
    detail="control-plane:FAIL;"
    ok=false
    exit 0
fi
mapfile -t lock_args < <(lab_lock_args)
router_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags router "${lock_args[@]}" | json_field token)"
saas_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags saas --reusable "${lock_args[@]}" | json_field token)"
if [ -z "$router_token" ] || [ -z "$saas_token" ]; then
    detail="keys:FAIL;"
    ok=false
    exit 0
fi
printf '%s' "$router_token" | lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/tc-router.token"
printf '%s' "$saas_token" | lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/tc-saas.token"

if ! lab_check node_a sh -c "ip -o -4 addr show | grep -q '${LAB_NET_LAN_A}.20/24'"; then
    detail="topology:FAIL(node_a is not on $LAN_TARGET);"
    ok=false
    exit 0
fi

lab_exec_detached node_b sh -c "python3 -u /lab/http_probe.py 8080 /tmp/tc-http.log >/tmp/tc-http.out 2>&1"
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/tc-router.token) $LATCHET up --name connector1 --router --state-dir $STATE_B --json >/tmp/tc-b.out 2>/tmp/tc-b.log"
if ! lab_wait_for_text node_b /tmp/tc-b.out '"event":"started"' 60; then
    detail="router-start:FAIL;"
    ok=false
    exit 0
fi
lab_compose exec -T node_b "$LATCHET" expose add 8000 --target 127.0.0.1:8080 --state-dir "$STATE_B" >/dev/null 2>&1 || true

write_policy() { # NAME extra port
    cat > "$SECRETS/$1.json" <<JSON
{
  "rules": [
    {"src": ["tag:saas"], "dst": ["tag:router"], "ports": ["tcp:8000"$2]}
  ],
  "tests": [],
  "endpoints": [],
  "routes": [
    {"name": "lan", "via": "node:connector1",
     "targets": ["$OTHER_TARGET", "$LAN_TARGET"],
     "ports": ["tcp:5432"],
     "src": ["tag:saas"]}
  ]
}
JSON
    cp "$SECRETS/$1.json" "$SECRETS/$1-proposed.json"
}
apply_policy() { # NAME
    local proposal id
    proposal="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose "/lab-secrets/$1-proposed.json" 2>&1)"
    id="$(printf '%s' "$proposal" | json_field id)"
    [ -n "$id" ] && lab_embedded_policy_apply "$SERVER" "$DATA" "$id" "${lock_args[@]}" >/dev/null 2>&1
}
write_policy tc-policy-1 ""
if ! apply_policy tc-policy-1; then
    detail="policy:FAIL;"
    ok=false
    exit 0
fi

start_a() { # extra flags
    lab_compose exec -T node_a sh -c "rm -f /tmp/tc-a.out /tmp/tc-a.log" >/dev/null 2>&1
    lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/tc-saas.token) $LATCHET up --name a --state-dir $STATE_A $* --json >/tmp/tc-a.out 2>/tmp/tc-a.log"
    lab_wait_for_text node_a /tmp/tc-a.out '"event":"started"' 60
}

# --- 1. A local interface in 100.64.0.0/10 ---------------------------------
lab_compose exec -T node_a sh -c "
    (ip link add cfl0 type dummy || ip link add cfl0 type veth peer name cfl1) >/dev/null 2>&1
    ip addr add 100.64.0.254/16 dev cfl0 && ip link set cfl0 up" >/dev/null 2>&1
if ! lab_check node_a sh -c "ip -o -4 addr show dev cfl0 | grep -q '100.64.0.254/16'"; then
    fail_step "overlay.setup" "the conflicting interface could not be created"
else
    # The device routes only its own block, chosen clear of the interface: TUN
    # mode starts, the peer goes through the device by name and the rest of
    # that network keeps its interface.
    if start_a --tun; then
        pass_step "overlay.starts"
        block="$(status_field tun.local_block | tr -d '"')"
        peer_route=""
        for _ in $(seq 1 30); do
            peer_ip="$(lab_compose exec -T node_a getent ahostsv4 "$PEER" 2>/dev/null | tr -d '\r' | awk 'NR==1 {print $1}')"
            [ -n "$peer_ip" ] && peer_route="$(lab_compose exec -T node_a ip -4 route get "$peer_ip" 2>/dev/null | head -1)"
            printf '%s' "$peer_route" | grep -q 'dev latchet0' && break
            sleep 0.5
        done
        other_route="$(lab_compose exec -T node_a ip -4 route get 100.64.0.200 2>/dev/null | head -1)"
        code="$(lab_compose exec -T node_a curl -sS --max-time 5 -o /dev/null -w '%{http_code}' "http://$PEER:8000/" 2>/dev/null | tr -d '\r')"
        if [ "$block" != "100.127.0.0/16" ] && printf '%s' "$peer_route" | grep -q 'dev latchet0' \
            && printf '%s' "$other_route" | grep -q 'dev cfl0' && [ "$code" = 200 ]; then
            pass_step "overlay.peer-routed-rest-kept"
        else
            fail_step "overlay.peer-routed-rest-kept" "block=[$block] peer=[$peer_route] other=[$other_route] http=$code"
        fi
        report="$(lab_compose exec -T node_a "$LATCHET" doctor --json --state-dir "$STATE_A" 2>&1)"
        if [ "$(report_field "$report" tun-egress verdict)" = ok ] \
            && ! printf '%s' "$report" | grep -q 'would fall back to the local proxy'; then
            pass_step "overlay.doctor"
        else
            fail_step "overlay.doctor" "$(printf '%s' "$report" | head -c 300 | tr '\n' ' ')"
        fi
    else
        fail_step "overlay.starts" "$(lab_compose exec -T node_a tail -5 /tmp/tc-a.log 2>/dev/null | tr '\n' ' ' | head -c 300)"
    fi
    stop_a
fi
remove_conflicts

# --- 2. A route target equals the local LAN --------------------------------
if ! start_a --tun; then
    fail_step "route.start" "the daemon did not start with --tun"
else
    pass_step "route.start"
    sleep 3
    skipped="$(status_field tun.checks.skipped_routes)"
    if printf '%s' "$skipped" | grep -q "$LAN_TARGET"; then
        pass_step "route.status"
    else
        fail_step "route.status" "$skipped"
    fi
    routes="$(lab_compose exec -T node_a ip route show 2>/dev/null)"
    if printf '%s' "$routes" | grep -q "^$OTHER_TARGET dev latchet0" \
        && ! printf '%s' "$routes" | grep -q "^$LAN_TARGET dev latchet0"; then
        pass_step "route.only-conflict-skipped"
    else
        fail_step "route.only-conflict-skipped" "$(printf '%s' "$routes" | tr '\n' ' ')"
    fi
    report="$(lab_compose exec -T node_a "$LATCHET" doctor --json --state-dir "$STATE_A" 2>&1)"
    if [ "$(report_field "$report" tun-routes verdict)" = warn ] \
        && report_field "$report" tun-routes message | grep -q "$LAN_TARGET"; then
        pass_step "route.doctor"
    else
        fail_step "route.doctor" "$(printf '%s' "$report" | head -c 300 | tr '\n' ' ')"
    fi
    if [ "$(report_field "$report" tun-egress verdict)" = ok ]; then
        pass_step "route.egress-ok"
    else
        fail_step "route.egress-ok" "$(report_field "$report" tun-egress message)"
    fi
    # The rest works: the block carries an HTTP request to the router by name.
    peer_ip="$PEER"
    code=""
    for _ in $(seq 1 30); do
        code="$(lab_compose exec -T node_a curl -sS --max-time 5 -o /dev/null -w '%{http_code}' "http://$peer_ip:8000/" 2>/dev/null | tr -d '\r')"
        [ "$code" = 200 ] && break
        sleep 1
    done
    if [ "$code" = 200 ]; then
        pass_step "route.overlay-works"
    else
        why="$(lab_compose exec -T node_a curl -sS --max-time 5 -o /dev/null "http://$peer_ip:8000/" 2>&1 | head -c 120)"
        why="$why | $(lab_compose exec -T node_a "$LATCHET" ping connector1 --state-dir "$STATE_A" 2>&1 | head -c 120)"
        why="$why | $(lab_compose exec -T node_a "$LATCHET" --json peers --state-dir "$STATE_A" 2>&1 | tr -d "\n " | head -c 600)"
        fail_step "route.overlay-works" "http=$code peer=$peer_ip $why"
    fi
fi
stop_a

# --- 3. A policy rule steals the block --------------------------------------
# The rule's table covers every candidate block, which the main table leaves
# free: whichever block is chosen (the state directory may keep one from the
# steps above), the rule takes its traffic.
lab_compose exec -T node_a sh -c "
    ip link add cfl0 type dummy >/dev/null 2>&1 || ip link add cfl0 type veth peer name cfl1 >/dev/null 2>&1
    ip link set cfl0 up
    ip route add 100.64.0.0/10 dev cfl0 table 200
    ip route add 198.18.0.0/15 dev cfl0 table 200
    ip route add 10.213.0.0/16 dev cfl0 table 200
    ip rule add priority 100 lookup 200" >/dev/null 2>&1
if ! lab_check node_a sh -c "ip rule show | grep -q 'lookup 200'"; then
    fail_step "egress.setup" "the policy rule could not be created"
elif ! start_a --tun; then
    fail_step "egress.start" "the daemon did not start with --tun"
else
    pass_step "egress.start"
    # Every block leaks, so the daemon gives each up in turn and then lets the
    # local proxy carry the applications; it stays registered.
    mode=""
    for _ in $(seq 1 60); do
        mode="$(status_field access.mode | tr -d '"')"
        [ "$mode" = local-proxy ] && break
        sleep 1
    done
    reason="$(status_field access.reason_code | tr -d '"')"
    blocked="$(status_field access.blocked)"
    if [ "$mode" = local-proxy ] && [ "$reason" = no_free_block ] \
        && printf '%s' "$blocked" | grep -q cfl0 && [ "$(status_field tun)" = null ]; then
        pass_step "egress.status"
    else
        fail_step "egress.status" "mode=$mode reason=$reason blocked=$blocked"
    fi
    report="$(lab_compose exec -T node_a "$LATCHET" doctor --json --state-dir "$STATE_A" 2>&1)"
    if [ "$(report_field "$report" tun-access verdict)" = warn ] \
        && report_field "$report" tun-access message | grep -q 'TUN is off' \
        && report_field "$report" tun-access hint | grep -q 'cfl0'; then
        pass_step "egress.doctor"
    else
        fail_step "egress.doctor" "$(printf '%s' "$report" | head -c 300 | tr '\n' ' ')"
    fi
    if lab_check node_a grep -q 'does not enter the TUN device' /tmp/tc-a.log; then
        pass_step "egress.log"
    else
        fail_step "egress.log" "$(lab_compose exec -T node_a tail -5 /tmp/tc-a.log 2>/dev/null | head -c 300 | tr '\n' ' ')"
    fi
    # The next start tries TUN mode again: with the rule gone it runs.
    lab_compose exec -T node_a sh -c "ip rule del priority 100; ip route flush table 200" >/dev/null 2>&1
    stop_a
    if start_a --tun; then
        state=""
        for _ in $(seq 1 30); do
            state="$(status_field tun.checks.egress.state)"
            [ "$state" = '"ok"' ] && break
            sleep 1
        done
        mode="$(status_field access.mode | tr -d '"')"
        if [ "$state" = '"ok"' ] && [ "$mode" = tun ]; then pass_step "egress.recheck"; else fail_step "egress.recheck" "state=$state mode=$mode"; fi
    else
        fail_step "egress.recheck" "the daemon did not start again"
    fi
fi
stop_a
