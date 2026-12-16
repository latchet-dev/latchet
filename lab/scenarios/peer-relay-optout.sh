#!/usr/bin/env bash
# peer-relay-optout: verifies local opt-out (`latchet set relay off`), strict
# narrowing (admin `on` cannot override local `off`), per-node admin exclusion
# (`admin node peer-relay R off`), and network-wide toggle (`admin relay peer-relay off`),
# with automatic failover to platform relay P while traffic keeps flowing.
#
# Usage: lab/scenarios/peer-relay-optout.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="peer-relay-optout"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
WAN="${LAB_NET_WAN}"

STATE_A="/tmp/propt-a"
STATE_B="/tmp/propt-b"
STATE_R="/tmp/propt-r"

ok=true
detail=""

mark() {
    local name="$1" passed="$2" info="${3:-}"
    if [ "$passed" = true ]; then
        detail="${detail}${name}:ok${info:+(${info})};"
    else
        detail="${detail}${name}:FAIL${info:+(${info})};"
        ok=false
    fi
}

clear_router_tc() {
    local router="$1" iface
    for iface in $(lab_compose exec -T "$router" sh -c "ip -o link show | awk -F: '{print \$2}' | sed 's/@.*//' | grep -v '^ lo$'" 2>/dev/null | tr -d '\r'); do
        lab_compose exec -T "$router" tc qdisc del dev "$iface" root >/dev/null 2>&1 || true
    done
}

shape_platform_udp() {
    local router="$1" prefix="$2" delay="$3"
    local wan_if lan_if
    wan_if="$(lab_iface_for_addr "$router" "${WAN}.")"
    lan_if="$(lab_iface_for_addr "$router" "$prefix")"
    [ -n "$wan_if" ] && [ -n "$lan_if" ] || return 1
    lab_exec "$router" sh -ec '
        wan_if="$1"; lan_if="$2"; wan_ip="$3"; delay="$4"
        for dev in "$wan_if" "$lan_if"; do
            tc qdisc del dev "$dev" root >/dev/null 2>&1 || true
            tc qdisc add dev "$dev" root handle 1: prio bands 2 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
            tc qdisc add dev "$dev" parent 1:1 handle 10: pfifo
            tc qdisc add dev "$dev" parent 1:2 handle 20: netem delay "$delay"
        done
        tc filter add dev "$wan_if" protocol ip parent 1:0 prio 1 u32 match ip protocol 17 0xff match ip dst "${wan_ip}/32" flowid 1:2
        tc filter add dev "$lan_if" protocol ip parent 1:0 prio 1 u32 match ip protocol 17 0xff match ip src "${wan_ip}/32" flowid 1:2
    ' sh "$wan_if" "$lan_if" "${WAN}.20" "$delay"
}

cli() {
    local service="$1" state="$2"
    shift 2
    lab_compose_timeout 45 exec -T "$service" "$LATCHET" --json --state-dir "$state" "$@"
}

wait_registered() {
    local deadline=$((SECONDS + 45))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if cli "$1" "$2" status 2>/dev/null | python3 -c 'import json,sys; sys.exit(json.load(sys.stdin)["control"]["state"] != "registered")' 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

start_daemon() {
    local service="$1" name="$2" state="$3" token="$4"
    shift 4
    lab_exec_detached "$service" sh -c '
        token="$1"; bin="$2"; name="$3"; state="$4"; shift 4
        export LATCHET_JOIN="$(cat "$token")"
        exec "$bin" up --name "$name" --state-dir "$state" "$@" >>"$state.log" 2>&1
    ' sh "$token" "$LATCHET" "$name" "$state" "$@"
    wait_registered "$service" "$state"
}

probe_once() {
    lab_compose exec -T node_b python3 -c '
import socket
s = socket.create_connection(("127.0.0.1", 19002), timeout=8)
s.settimeout(8)
s.sendall(b"optout-ping")
got = s.recv(64)
s.close()
raise SystemExit(0 if got == b"optout-ping" else 1)
' >/dev/null 2>&1
}

a_peer_path() {
    cli node_b "$STATE_A" peers 2>/dev/null | python3 -c '
import json, sys
for p in json.load(sys.stdin).get("peers", []):
    if p.get("name") == "app-b":
        print(p.get("path") or "")
        break
' 2>/dev/null | tr -d '\r'
}

r_pr_state() {
    cli node_j "$STATE_R" status 2>/dev/null | python3 -c "
import json, sys
pr = json.load(sys.stdin).get('peer_relay') or {}
print(f\"{pr.get('state','')}:{pr.get('active_sessions',-1)}:{pr.get('enabled_local')}:{pr.get('allowed_admin')}\")
" 2>/dev/null | tr -d '\r'
}

wait_path_prefix() { # PREFIX TIMEOUT_SECS
    local prefix="$1" timeout="$2"
    local start=$SECONDS p=""
    while [ $((SECONDS - start)) -lt "$timeout" ]; do
        probe_once || true
        p="$(a_peer_path)"
        case "$p" in
            "${prefix}"*) printf '%s %s' "$p" "$((SECONDS - start))"; return 0 ;;
        esac
        sleep 0.5
    done
    printf '%s %s' "${p:-none}" "$((SECONDS - start))"
    return 1
}

cleanup() {
    for r in router_b router_e; do
        clear_router_tc "$r"
    done
    for svc in node_b node_e node_j node_wan; do
        lab_stop_helpers "$svc"
        lab_compose exec -T "$svc" sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; pkill -9 -f '[p]ropt-echo' >/dev/null 2>&1; rm -rf /tmp/propt-* ; true" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

lab_reset
for svc in node_b node_e node_j; do
    lab_compose exec -T "$svc" sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; rm -rf /tmp/propt-* ; true" >/dev/null 2>&1 || true
done

if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "control plane did not start"
    exit 1
fi
if ! lab_cloud_mode && ! lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 30; then
    lab_result "$SCENARIO" false "embedded relay did not start"
    exit 1
fi

shape_platform_udp router_b "${LAB_NET_LAN_B}." 60ms || { lab_result "$SCENARIO" false "tc failed"; exit 1; }
shape_platform_udp router_e "${LAB_NET_LAN_E}." 60ms || { lab_result "$SCENARIO" false "tc failed"; exit 1; }

start_daemon node_j pr-host "$STATE_R" /lab-secrets/join.token || { lab_result "$SCENARIO" false "R did not start"; exit 1; }
start_daemon node_e app-b "$STATE_B" /lab-secrets/join.token || { lab_result "$SCENARIO" false "app-b did not start"; exit 1; }
start_daemon node_b app-a "$STATE_A" /lab-secrets/join.token || { lab_result "$SCENARIO" false "app-a did not start"; exit 1; }

lab_exec_detached node_e python3 -c '
import socket, threading, sys
sys.argv[0] = "propt-echo"
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 9002))
srv.listen(32)
def handle(c):
    try:
        while True:
            d = c.recv(65536)
            if not d:
                break
            c.sendall(d)
    finally:
        c.close()
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
'
sleep 0.5
cli node_e "$STATE_B" expose add 9002 --target 127.0.0.1:9002 >/dev/null
cli node_b "$STATE_A" forward add 19002 app-b:9002 >/dev/null

# 1. Establish active forwarding via peer relay R.
read -r init_path init_s < <(wait_path_prefix "peer-relay:pr-" 40 || true)
case "$init_path" in
    peer-relay:pr-*) mark initial-peer-relay true "$init_path" ;;
    *) mark initial-peer-relay false "got=$init_path" ;;
esac

# Verify `latchet set --relay=off` is rejected (only `latchet set relay off` allowed).
if lab_compose exec -T node_j "$LATCHET" --state-dir "$STATE_R" set --relay=off >/dev/null 2>&1; then
    mark cli-syntax-strict false "set --relay=off unexpectedly succeeded"
else
    mark cli-syntax-strict true
fi

# 2. Local opt-out: `latchet set relay off` tears down <= 1s, A<->B fails over to platform relay.
cli node_j "$STATE_R" set relay off >/dev/null
sleep 1
st_local="$(r_pr_state)"
case "$st_local" in
    disabled_local:0:False:*) mark local-optout-teardown true "$st_local" ;;
    *) mark local-optout-teardown false "$st_local" ;;
esac

read -r fo_path fo_s < <(wait_path_prefix "relay:" 15 || true)
case "$fo_path" in
    relay:*)
        if probe_once; then
            mark local-optout-failover true "${fo_path} in ${fo_s}s"
        else
            mark local-optout-failover false "probe failed on ${fo_path}"
        fi
        ;;
    *) mark local-optout-failover false "got=${fo_path} after ${fo_s}s" ;;
esac

# 3. Strictly narrowing: admin `node peer-relay pr-host on` MUST NOT override local off.
lab_exec node_wan "$SERVER" --data "$LATCHET_LAB_DATA" admin node peer-relay pr-host on >/dev/null
sleep 2
st_narrow="$(r_pr_state)"
case "$st_narrow" in
    disabled_local:0:False:*) mark strictly-narrowing true "$st_narrow" ;;
    *) mark strictly-narrowing false "$st_narrow" ;;
esac

# 4. Re-enable locally (`latchet set relay on`), wait for peer-relay forwarding to return,
#    then test per-node admin exclusion (`admin node peer-relay pr-host off`).
cli node_j "$STATE_R" set relay on >/dev/null
read -r back_path back_s < <(wait_path_prefix "peer-relay:pr-" 35 || true)
case "$back_path" in
    peer-relay:pr-*) mark local-reenable true "${back_path} in ${back_s}s" ;;
    *) mark local-reenable false "got=${back_path}" ;;
esac

lab_exec node_wan "$SERVER" --data "$LATCHET_LAB_DATA" admin node peer-relay pr-host off >/dev/null
excluded_ok=false
for _ in $(seq 1 10); do
    st_adm="$(r_pr_state)"
    case "$st_adm" in
        excluded_admin:0:True:False) excluded_ok=true; break ;;
    esac
    sleep 0.5
done
if [ "$excluded_ok" = true ]; then
    mark admin-node-exclude true "$st_adm"
else
    mark admin-node-exclude false "$st_adm"
fi

read -r adm_fo_path adm_fo_s < <(wait_path_prefix "relay:" 15 || true)
case "$adm_fo_path" in
    relay:*) mark admin-exclude-failover true "${adm_fo_path} in ${adm_fo_s}s" ;;
    *) mark admin-exclude-failover false "got=${adm_fo_path}" ;;
esac

# 5. Re-allow node, then disable network-wide (`admin relay peer-relay off`).
lab_exec node_wan "$SERVER" --data "$LATCHET_LAB_DATA" admin node peer-relay pr-host on >/dev/null
sleep 2
lab_exec node_wan "$SERVER" --data "$LATCHET_LAB_DATA" admin relay peer-relay off >/dev/null
net_off_ok=false
for _ in $(seq 1 10); do
    st_net="$(r_pr_state)"
    case "$st_net" in
        excluded_admin:0:True:False) net_off_ok=true; break ;;
    esac
    sleep 0.5
done
if [ "$net_off_ok" = true ] && probe_once; then
    mark network-wide-off true "$st_net"
else
    mark network-wide-off false "$st_net"
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
