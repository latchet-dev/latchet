#!/usr/bin/env bash
# Exercise TUN traceroute in direct and relay topologies, with the system-stack
# and userspace terminators and all three probe protocols.
set -euo pipefail
source "$(dirname "$0")/../lib.sh"

scenario=tun-traceroute
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SECRETS="$LAB_SECRETS_DIR"
ok=true
state_dirs=(/tmp/t2-direct /tmp/t2-relay /tmp/t2-tun)
cleanup() {
    local result=$?
    for state in "${state_dirs[@]}"; do
        lab_compose exec -T node_a "$LATCHET" down --state-dir "$state" >/dev/null 2>&1 || true
    done
    lab_compose exec -T node_a2 "$LATCHET" down --state-dir /tmp/t2-direct >/dev/null 2>&1 || true
    lab_compose exec -T node_b "$LATCHET" down --state-dir /tmp/t2-relay >/dev/null 2>&1 || true
    lab_result "$scenario" "$ok" "${detail:-}"
    [ "$ok" = true ] || exit 1
    return "$result"
}
trap cleanup EXIT
record() { detail="${detail:-}$1:$2;"; [ "$2" = ok ] || ok=false; }

json_field() { python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null; }
wait_started() {
    local service=$1 file=$2
    lab_wait_for_text "$service" "$file" '"event":"started"' 60
}

fatal() { detail="$1;"; ok=false; exit 1; }

lab_reset
bash "$LAB_DIR/up.sh" --no-check >/dev/null 2>&1
if ! lab_network_init || ! lab_server_start; then
    fatal "control-plane"
fi
mkdir -p "$SECRETS"
direct_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags echo | json_field token)"
relay_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags echo | json_field token)"
saas_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags saas | json_field token)"
for pair in "direct:$direct_token" "relay:$relay_token" "saas:$saas_token"; do
    name=${pair%%:*}; token=${pair#*:}
    printf '%s' "$token" | lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/t2-$name.token"
done

lab_exec_detached node_a2 sh -c "LATCHET_JOIN=\$(cat /lab-secrets/t2-direct.token) $LATCHET up --name directpeer --state-dir /tmp/t2-direct --json >/tmp/t2-direct.out 2>/tmp/t2-direct.log"
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/t2-relay.token) $LATCHET up --name relaypeer --state-dir /tmp/t2-relay --json >/tmp/t2-relay.out 2>/tmp/t2-relay.log"
wait_started node_a2 /tmp/t2-direct.out || fatal "direct-peer-start"
wait_started node_b /tmp/t2-relay.out || fatal "relay-peer-start"
SUFFIX="$(sed -n "s/^pub const DOMAIN_SUFFIX: &str = \"\(.*\)\";/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"

cat > "$SECRETS/t2-policy.json" <<'JSON'
{"rules": [{"src": ["tag:saas"], "dst": ["tag:echo"], "ports": ["tcp:8000"]}], "tests": [], "endpoints": [], "routes": []}
JSON
cp "$SECRETS/t2-policy.json" "$SECRETS/t2-policy-proposed.json"
proposal="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /lab-secrets/t2-policy-proposed.json 2>&1)"
proposal_id="$(printf '%s' "$proposal" | json_field id)"
if [ -z "$proposal_id" ] || ! lab_embedded_policy_apply "$SERVER" "$DATA" "$proposal_id" >/dev/null 2>&1; then
    fatal "policy-apply"
fi

run_mode() {
    local mode=$1 mode_args=$2
    lab_compose exec -T node_a "$LATCHET" down --state-dir /tmp/t2-tun >/dev/null 2>&1 || true
    lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/t2-saas.token) $LATCHET up --name tun-$mode --tun $mode_args --state-dir /tmp/t2-tun --json >/tmp/t2-tun.out 2>/tmp/t2-tun.log"
    wait_started node_a /tmp/t2-tun.out || { record "$mode.daemon" FAIL; return; }
    record "$mode.daemon" ok
    local peer
    for peer in directpeer relaypeer; do
        local ready=false
        for _ in $(seq 1 30); do
            if lab_compose exec -T node_a "$LATCHET" ping "$peer" --state-dir /tmp/t2-tun >/dev/null 2>&1; then
                ready=true
                break
            fi
            sleep 1
        done
        if [ "$ready" = true ]; then record "$mode.settle-$peer" ok; else record "$mode.settle-$peer" FAIL; fi
    done
    sleep 3
    # The peers' addresses are the local ones the TUN node's hosts block names.
    local direct_ip relay_ip
    direct_ip="$(lab_compose exec -T node_a getent ahostsv4 "directpeer.$SUFFIX" 2>/dev/null | tr -d '\r' | awk 'NR==1 {print $1}')"
    relay_ip="$(lab_compose exec -T node_a getent ahostsv4 "relaypeer.$SUFFIX" 2>/dev/null | tr -d '\r' | awk 'NR==1 {print $1}')"
    if [ -z "$direct_ip" ] || [ -z "$relay_ip" ]; then
        record "$mode.peer-addresses" FAIL
        return
    fi
    local relay_hops="${direct_ip%.*.*}.0."
    local ip label
    for spec in "direct:$direct_ip:1" "relay:$relay_ip:2"; do
        label=${spec%%:*}; rest=${spec#*:}; ip=${rest%%:*}; want=${rest#*:}
        local flag
        for flag in "" "-I" "-T"; do
            local out hops first
            out="$(lab_compose exec -T node_a traceroute -n -m 5 -w 2 $flag "$ip" 2>&1 | tr -d "\r" || true)"
            printf '%s\n' "$out" > "/tmp/t2-$mode-$label-${flag:--U}.log"
            hops="$(printf '%s' "$out" | grep -c '^ *[0-9]' || true)"
            if [ "$hops" -eq "$want" ] && printf '%s' "$out" | grep -q "$ip"; then
                record "$mode.$label.${flag:--U}" ok
            else
                record "$mode.$label.${flag:--U}" FAIL
            fi
            if [ "$want" = 2 ]; then
                first="$(printf '%s' "$out" | grep -m1 '^ *[0-9]' || true)"
                if printf '%s' "$first" | grep -qF " $relay_hops"; then
                    record "$mode.$label.repaddr" ok
                else
                    record "$mode.$label.repaddr" FAIL
                fi
            fi
        done
    done
    lab_compose exec -T node_a "$LATCHET" down --state-dir /tmp/t2-tun >/dev/null 2>&1 || true
}

# The relay peer sits behind a symmetric NAT. Drop the direct UDP candidate
# on the client so the path has to go through the relay, whatever the NAT
# manages to preserve.
lab_compose exec -T node_a iptables -I OUTPUT 1 -p udp -d ${LAB_NET_WAN}.11 -j DROP

run_mode system ""
run_mode userspace "--tun-userspace"
