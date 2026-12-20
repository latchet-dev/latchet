#!/usr/bin/env bash
# control-failover: failover to a Layer-4 nftables DNAT backup control entry
# when the primary control entry drops packets, end-to-end peer connectivity
# while on the backup, and automatic switchback once the primary recovers.
#
# Steps:
#   forwarder-up           nftables DNAT + masquerade table on router_d forwards
#                          TCP :7300 to node_wan:7300 without terminating TLS
#   token-carries-m        join key advertises primary u and backup m
#   failover-to-backup     iptables drops TCP :7300 to primary on node_a; client
#                          automatically connects via backup, logs one-line
#                          warning, updates state.json, and traverses nftables
#   peer-traffic-backup    node_a and node_b exchange TCP traffic over the mesh
#                          while node_a is connected through the backup entry
#   stay-on-backup         failed primary probe while primary is still dropped
#                          does not disrupt the active backup session
#   switchback-to-primary  removing the iptables drop rule lets the periodic
#                          probe reach primary and switch back automatically
#   peer-traffic-primary   node_a and node_b still exchange TCP traffic after
#                          switching back to the primary control entry
#
# Usage: lab/scenarios/control-failover.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SCENARIO="control-failover"
PRIMARY_ADDR="${LAB_NET_WAN}.20"
BACKUP_ADDR="${LAB_NET_WAN}.13"
CONTROL_PORT=7300
ECHO_PORT=18080
STATE_A="/tmp/cnentry-a"
STATE_B="/tmp/cnentry-b"

ok=true
detail=""
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

token_field() {
    printf '%s' "$1" | python3 -c "
import base64, json, sys
text = sys.stdin.read().strip()
payload = text.split('.', 1)[1]
payload += '=' * (-len(payload) % 4)
doc = json.loads(base64.urlsafe_b64decode(payload))
print($2)
" 2>/dev/null | tail -1
}

node_list_json() {
    lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin node list 2>/dev/null
}

node_online() {
    node_list_json | python3 -c "
import json, sys
try:
    nodes = json.load(sys.stdin).get('nodes', [])
except ValueError:
    print('no')
    raise SystemExit
row = next((node for node in nodes if node.get('name') == '$1'), None)
print('yes' if row and row.get('online') else 'no')
" 2>/dev/null | tr -d '\r' | tail -1
}

wait_online() {
    local name="$1"
    local timeout="${2:-60}"
    local deadline=$((SECONDS + timeout))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if [ "$(node_online "$name")" = "yes" ]; then return 0; fi
        sleep 0.2
    done
    return 1
}

state_json_fields() {
    lab_compose exec -T node_a python3 -c "
import json
state = json.load(open('$STATE_A/state.json'))
print(state.get('control', ''), ','.join(state.get('control_fallbacks', [])), state.get('control_primary') or '-')
" 2>/dev/null | tr -d '\r' | tail -1
}

dnat_packets() {
    lab_compose exec -T router_d nft list table ip latchet_ctl_fwd 2>/dev/null \
        | awk '/dnat to/ {for (i=1; i<=NF; i++) if ($i == "packets") {print $(i+1); exit}}' \
        | tr -d '\r'
}

wait_for_service() {
    local peer="$1"
    local port="$2"
    local deadline=$((SECONDS + 30))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T node_a "$LATCHET" --json --state-dir "$STATE_A" peers 2>/dev/null | python3 -c '
import json, sys
peer, port = sys.argv[1], int(sys.argv[2])
data = json.load(sys.stdin)
sys.exit(not any(
    entry.get("name") == peer
    and any(s.get("proto") == "tcp" and s.get("port") == port for s in entry.get("services", []))
    for entry in data.get("peers", [])
))
' "$peer" "$port" 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

tcp_roundtrip() {
    local msg="$1"
    lab_compose_timeout 15 exec -T node_a python3 -c '
import socket, sys
payload = sys.argv[2].encode()
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=8) as sock:
    sock.settimeout(8)
    sock.sendall(payload)
    got = b""
    while len(got) < len(payload):
        chunk = sock.recv(4096)
        if not chunk:
            break
        got += chunk
    sys.exit(0 if got == payload else 1)
' "$ECHO_PORT" "$msg"
}

drop_primary() {
    lab_compose exec -T node_a iptables -I OUTPUT -d "$PRIMARY_ADDR" -p tcp --dport "$CONTROL_PORT" -j DROP
}

restore_primary() {
    while lab_compose exec -T node_a iptables -C OUTPUT -d "$PRIMARY_ADDR" -p tcp --dport "$CONTROL_PORT" -j DROP >/dev/null 2>&1; do
        lab_compose exec -T node_a iptables -D OUTPUT -d "$PRIMARY_ADDR" -p tcp --dport "$CONTROL_PORT" -j DROP >/dev/null 2>&1 || break
    done
}

cleanup() {
    restore_primary >/dev/null 2>&1 || true
    lab_compose exec -T node_a "$LATCHET" --state-dir "$STATE_A" down >/dev/null 2>&1 || true
    lab_compose exec -T node_b "$LATCHET" --state-dir "$STATE_B" down >/dev/null 2>&1 || true
    lab_stop_helpers node_b >/dev/null 2>&1 || true
    lab_compose exec -T node_b sh -c "pkill -9 -f '[t]cp_echo.py' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_compose exec -T router_d nft delete table ip latchet_ctl_fwd >/dev/null 2>&1 || true
    lab_compose exec -T node_a sh -c "rm -rf '$STATE_A' '$STATE_A.out' '$STATE_A.log'" >/dev/null 2>&1 || true
    lab_compose exec -T node_b sh -c "rm -rf '$STATE_B' '$STATE_B.out' '$STATE_B.log'" >/dev/null 2>&1 || true
}
trap cleanup EXIT

lab_reset

# Set up the pure L4 nftables DNAT + masquerade forwarder on router_d.
# Only TCP :7300 is matched so UDP relay ports (7301/7302) stay untouched.
lab_compose exec -T router_d nft delete table ip latchet_ctl_fwd >/dev/null 2>&1 || true
if lab_compose exec -T router_d nft -f - <<EOF
table ip latchet_ctl_fwd {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        ip daddr $BACKUP_ADDR tcp dport $CONTROL_PORT counter dnat to $PRIMARY_ADDR:$CONTROL_PORT
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip daddr $PRIMARY_ADDR tcp dport $CONTROL_PORT counter masquerade
    }
}
EOF
then
    pass_step "forwarder-up"
else
    lab_result "$SCENARIO" false "nftables L4 forwarder could not be installed on router_d"
    exit 1
fi

# Initialize the server with primary (node_wan) and backup (router_d forwarder).
if ! lab_network_init_full --listen "0.0.0.0:$CONTROL_PORT" \
        --advertise "$PRIMARY_ADDR" --advertise "$BACKUP_ADDR"; then
    lab_result "$SCENARIO" false "init with primary and backup control endpoints failed"
    exit 1
fi
token="$LATCHET_LAB_TOKEN"
primary_u="$(token_field "$token" "doc.get('u','')")"
backup_m="$(token_field "$token" "','.join(doc.get('m') or [])")"
if [ "$primary_u" = "$PRIMARY_ADDR:$CONTROL_PORT" ] && [ "$backup_m" = "$BACKUP_ADDR:$CONTROL_PORT" ]; then
    pass_step "token-carries-m"
else
    fail_step "token-carries-m" "u=${primary_u:-none} m=${backup_m:-none}"
fi

if ! LAB_SERVER_LOG=info,latchet_server::state=debug lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi

# Start peer node_b on the primary control entry and expose a TCP echo service.
lab_exec_detached node_b sh -c "exec python3 /lab/tcp_echo.py server $ECHO_PORT >/dev/null 2>&1"
lab_exec_detached node_b sh -c \
    "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name peer-b --state-dir $STATE_B >$STATE_B.out 2>$STATE_B.log"
if ! wait_online peer-b 30; then
    lab_result "$SCENARIO" false "peer-b did not come online"
    exit 1
fi
if ! lab_compose exec -T node_b "$LATCHET" --state-dir "$STATE_B" expose add "$ECHO_PORT" >/dev/null 2>&1; then
    lab_result "$SCENARIO" false "peer-b could not expose TCP $ECHO_PORT"
    exit 1
fi

# Block node_a from reaching the primary control endpoint with iptables DROP.
if ! drop_primary; then
    lab_result "$SCENARIO" false "iptables drop rule could not be installed on node_a"
    exit 1
fi

# Start node_a with a short primary probe interval (5 s) so switchback can be
# verified quickly without waiting for the 5-minute production default.
lab_exec_detached node_a sh -c \
    "LATCHET_CONTROL_PRIMARY_PROBE_SECS=5 LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name cn-a --state-dir $STATE_A >$STATE_A.out 2>$STATE_A.log"

if wait_online cn-a 45; then
    fields="$(state_json_fields)"
    pkts="$(dnat_packets)"
    pkts="${pkts:-0}"
    has_warn=false
    if lab_compose exec -T node_a grep -qF "primary control endpoint unreachable; connected through backup endpoint" "$STATE_A.log" 2>/dev/null; then
        has_warn=true
    fi
    if [ "$fields" = "$BACKUP_ADDR:$CONTROL_PORT $PRIMARY_ADDR:$CONTROL_PORT $PRIMARY_ADDR:$CONTROL_PORT" ] \
        && [ "$pkts" -gt 0 ] \
        && [ "$has_warn" = true ]; then
        pass_step "failover-to-backup"
        detail="${detail}dnat_packets:${pkts};"
    else
        fail_step "failover-to-backup" "state=[$fields] pkts=$pkts warn=$has_warn"
    fi
else
    fail_step "failover-to-backup" "$(lab_compose exec -T node_a tail -5 "$STATE_A.log" 2>/dev/null | tr '\n' ' ')"
fi

# Verify end-to-end mesh traffic between cn-a and peer-b while cn-a is on backup.
if wait_for_service peer-b "$ECHO_PORT" \
    && lab_compose exec -T node_a "$LATCHET" --state-dir "$STATE_A" forward add "$ECHO_PORT" "peer-b:$ECHO_PORT" >/dev/null 2>&1 \
    && tcp_roundtrip "hello-via-backup"; then
    pass_step "peer-traffic-backup"
else
    fail_step "peer-traffic-backup" "TCP roundtrip to peer-b failed while on backup"
fi

# Wait past one probe tick while primary is still dropped; cn-a must stay online
# on the backup entry without flapping.
sleep 6
fields_still="$(state_json_fields)"
if [ "$(node_online cn-a)" = "yes" ] \
    && [ "$fields_still" = "$BACKUP_ADDR:$CONTROL_PORT $PRIMARY_ADDR:$CONTROL_PORT $PRIMARY_ADDR:$CONTROL_PORT" ]; then
    pass_step "stay-on-backup"
else
    fail_step "stay-on-backup" "online=$(node_online cn-a) state=[$fields_still]"
fi

# Both addresses reach the same server. Count publications from A so cached
# server state cannot hide a missing update on the new connection.
node_a_id="$(lab_exec node_a "$LATCHET" --json --state-dir "$STATE_A" status | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"])')"
endpoint_count() {
    lab_exec node_wan grep -F 'endpoints received' /tmp/server.log | grep -Fc "$node_a_id"
}
before_switch="$(endpoint_count)"

# Restore primary reachability; periodic probe must switch cn-a back to primary.
restore_primary
switched=false
deadline=$((SECONDS + 25))
while [ "$SECONDS" -lt "$deadline" ]; do
    fields_now="$(state_json_fields)"
    if [ "$fields_now" = "$PRIMARY_ADDR:$CONTROL_PORT $BACKUP_ADDR:$CONTROL_PORT -" ]; then
        switched=true
        break
    fi
    sleep 0.5
done

has_switchback_log=false
if lab_compose exec -T node_a grep -qF "primary control endpoint recovered; switched back to primary endpoint" "$STATE_A.log" 2>/dev/null; then
    has_switchback_log=true
fi
if [ "$switched" = true ] && [ "$has_switchback_log" = true ] && [ "$(node_online cn-a)" = "yes" ]; then
    pass_step "switchback-to-primary"
else
    fail_step "switchback-to-primary" "switched=$switched log=$has_switchback_log state=[$(state_json_fields)]"
fi

deadline=$((SECONDS + 8))
while [ "$SECONDS" -lt "$deadline" ] && [ "$(endpoint_count)" -le "$before_switch" ]; do
    sleep 0.5
done
if [ "$before_switch" -gt 0 ] && [ "$(endpoint_count)" -gt "$before_switch" ]; then
    pass_step republish-endpoints
else
    fail_step republish-endpoints "before=$before_switch after=$(endpoint_count)"
fi

# Verify mesh traffic still works cleanly after switching back to primary.
if tcp_roundtrip "hello-after-switchback"; then
    pass_step "peer-traffic-primary"
else
    fail_step "peer-traffic-primary" "TCP roundtrip to peer-b failed after switchback"
fi

if [ "$ok" = true ]; then
    lab_result "$SCENARIO" true "$detail"
else
    lab_result "$SCENARIO" false "$detail"
fi
[ "$ok" = true ]
