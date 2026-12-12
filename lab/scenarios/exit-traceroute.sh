#!/usr/bin/env bash
# exit-traceroute: real traceroute through an exit node showing the Latchet
# segment followed by 3 real routers behind the exit node and finally the target.
#
# Topology behind node_d (exiexit):
#   node_d (lan_d) -> router_d (Router 1: ${LAB_NET_LAN_D}.10 / ${LAB_NET_WAN}.13)
#                  -> pub_r1   (Router 2: ${LAB_NET_WAN}.71  / 198.51.<slot>.1)
#                  -> pub_r2   (Router 3: 198.51.<slot>.2    / 198.51.<slot>.65)
#                  -> pub_dst  (Target:   198.51.<slot>.66, loopback 203.0.113.9/32)
#
# Steps:
#   system.{U,I,T}       traceroute -n, -I, -T in system-stack TUN mode show
#                        Latchet hop(s) -> 3 routers -> 203.0.113.9 in order
#   userspace.{U,I,T}    same three probe protocols in userspace TUN mode
#   noicmp-doctor        exit with ping_group_range="1 0" warns in doctor
#   noicmp-traceroute    traceroute shows exit hop then * * * for hops after exit
#
# Usage: lab/scenarios/exit-traceroute.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="exit-traceroute"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SECRETS="$LAB_SECRETS_DIR"
SLOT_OCTET=$((100 + ${LAB_SLOT:-0}))
NET_HOP1="${LATCHET_LAB_PROJECT}_tr_hop1"
NET_HOP2="${LATCHET_LAB_PROJECT}_tr_hop2"
SUBNET_HOP1="198.51.${SLOT_OCTET}.0/26"
SUBNET_HOP2="198.51.${SLOT_OCTET}.64/26"
R1_WAN="${LAB_NET_WAN}.71"
# Avoid .1 and .65, which Docker assigns to the bridge gateway of each /26.
R1_HOP1="198.51.${SLOT_OCTET}.11"
R2_HOP1="198.51.${SLOT_OCTET}.12"
R2_HOP2="198.51.${SLOT_OCTET}.75"
DST_HOP2="198.51.${SLOT_OCTET}.76"
NOICMP_WAN="${LAB_NET_WAN}.72"
PUBLIC_IP=203.0.113.9
ROUTER1_IP="${LAB_NET_LAN_D}.10"
WAN_NETWORK="${LATCHET_LAB_PROJECT}_wan"
PUB_R1="${LATCHET_LAB_PROJECT}-tr-r1"
PUB_R2="${LATCHET_LAB_PROJECT}-tr-r2"
PUB_DST="${LATCHET_LAB_PROJECT}-tr-dst"
NOICMP_EXIT="${LATCHET_LAB_PROJECT}-tr-noicmp"
CLIENT_STATE=/tmp/exi2-client
EXIT_STATE=/tmp/exi2-exit
NOICMP_STATE=/tmp/exi2-noicmp

detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

client() { lab_compose exec -T node_a "$@"; }
SUFFIX="$(sed -n "s/^pub const DOMAIN_SUFFIX: &str = \"\(.*\)\";/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"

stop_client() {
    client ip route del "$PUBLIC_IP/32" dev latchet0 >/dev/null 2>&1 || true
    client "$LATCHET" --state-dir "$CLIENT_STATE" down >/dev/null 2>&1 || true
    local deadline=$((SECONDS + 10))
    while [ "$SECONDS" -lt "$deadline" ]; do
        client test -e "$CLIENT_STATE/daemon.sock" >/dev/null 2>&1 || break
        sleep 0.25
    done
    client sh -c "pkill -9 -f '[l]atchet up --name exi2client' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
}

cleanup() {
    stop_client
    lab_compose exec -T node_d "$LATCHET" --state-dir "$EXIT_STATE" down >/dev/null 2>&1 || true
    lab_compose exec -T node_d sh -c "pkill -9 -f '[l]atchet up --name exi2exit' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_compose exec -T router_d ip route del "$PUBLIC_IP/32" >/dev/null 2>&1 || true
    docker rm -f "$PUB_R1" "$PUB_R2" "$PUB_DST" "$NOICMP_EXIT" >/dev/null 2>&1 || true
    docker network rm "$NET_HOP1" "$NET_HOP2" >/dev/null 2>&1 || true
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}
trap 'cleanup' EXIT

wait_registered() {
    local runner="$1" service="$2" state="$3" deadline=$((SECONDS + 90)) out
    while [ "$SECONDS" -lt "$deadline" ]; do
        if [ "$runner" = "compose" ]; then
            out="$(lab_compose exec -T "$service" "$LATCHET" --json --state-dir "$state" status 2>/dev/null || true)"
        else
            out="$(docker exec "$service" "$LATCHET" --json --state-dir "$state" status 2>/dev/null || true)"
        fi
        if printf '%s' "$out" | python3 -c 'import json, sys
try:
    document = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
sys.exit(0 if document.get("control", {}).get("state") == "registered" else 1)' 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

apply_policy() {
    local json="$1" out pid apply_out
    printf '%s\n' "$json" > "$SECRETS/exi2-policy.json"
    out="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /lab-secrets/exi2-policy.json 2>&1 || true)"
    pid="$(printf '%s' "$out" | json_field id)"
    if [ -z "$pid" ]; then
        echo "apply_policy propose failed: $out" >&2
        return 1
    fi
    if ! apply_out="$(lab_embedded_policy_apply "$SERVER" "$DATA" "$pid" "${lock_args[@]}" 2>&1)"; then
        echo "apply_policy apply failed: $apply_out" >&2
        return 1
    fi
}

start_client() { # [extra flags]
    lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/exi2-client.token) $LATCHET up --name exi2client --tun --state-dir $CLIENT_STATE $* >/tmp/exi2-client.out 2>/tmp/exi2-client.log"
    wait_registered compose node_a "$CLIENT_STATE" || return 1
    local deadline=$((SECONDS + 30))
    until client ip -o link show latchet0 >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.25
    done
    client ip route replace "$PUBLIC_IP/32" dev latchet0
    for _ in $(seq 1 40); do
        client "$LATCHET" --json --state-dir "$CLIENT_STATE" routes 2>/dev/null | grep -q '"icmp"' && break
        sleep 0.25
    done
    # Warm the session to the exit router so the Latchet path class is settled.
    for _ in $(seq 1 20); do
        client "$LATCHET" --state-dir "$CLIENT_STATE" ping exi2exit >/dev/null 2>&1 && break
        sleep 0.5
    done
}

# Verifies that traceroute output lists the expected hops strictly in order:
#   [optional relay hop in the block's .0.0/24], exit_ip, router1, router2,
#   router3, target_ip; exit_ip is the local address the client gives exi2exit
check_trace_order() {
    local output="$1" exit_ip="$2" r1="$3" r2="$4" r3="$5" dst="$6"
    printf '%s\n' "$output" | python3 -c '
import re, sys
exit_ip, r1, r2, r3, dst = sys.argv[1:6]
hops = []
for line in sys.stdin:
    m = re.match(r"^\s*(\d+)\s+(.*)$", line)
    if not m:
        continue
    ips = re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", m.group(2))
    hops.append(ips[0] if ips else "*")

expected_tail = [exit_ip, r1, r2, r3, dst]
if hops == expected_tail:
    sys.exit(0)
relay_prefix = ".".join(exit_ip.split(".")[:2]) + ".0."
if len(hops) == len(expected_tail) + 1 and hops[0].startswith(relay_prefix) and hops[1:] == expected_tail:
    sys.exit(0)
sys.stderr.write(f"expected [opt relay]+{expected_tail}, got {hops}\n")
sys.exit(1)
' "$exit_ip" "$r1" "$r2" "$r3" "$dst"
}

lab_reset
for service in node_a node_d; do
    lab_compose exec -T "$service" sh -c 'pkill -9 -f "[l]atchet up" >/dev/null 2>&1; rm -rf /tmp/exi2-client /tmp/exi2-exit; true' >/dev/null 2>&1 || true
done
docker rm -f "$PUB_R1" "$PUB_R2" "$PUB_DST" "$NOICMP_EXIT" >/dev/null 2>&1 || true
docker network rm "$NET_HOP1" "$NET_HOP2" >/dev/null 2>&1 || true

if ! lab_network_init || ! lab_server_start; then
    fail_step "control-plane" "the control plane did not start"
    exit 1
fi
mapfile -t lock_args < <(lab_lock_args)
mkdir -p "$SECRETS"
exit_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags router "${lock_args[@]}" | json_field token)"
noicmp_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags router "${lock_args[@]}" | json_field token)"
client_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags client "${lock_args[@]}" | json_field token)"
printf '%s' "$exit_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/exi2-exit.token'
printf '%s' "$noicmp_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/exi2-noicmp.token'
printf '%s' "$client_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/exi2-client.token'
if [ -z "$exit_token" ] || [ -z "$noicmp_token" ] || [ -z "$client_token" ]; then
    fail_step "join-keys" "the join keys were not created"
    exit 1
fi

# --- 3-router public path behind router_d (Router 1 -> pub_r1 -> pub_r2 -> pub_dst) ---
docker network create --subnet "$SUBNET_HOP1" "$NET_HOP1" >/dev/null
docker network create --subnet "$SUBNET_HOP2" "$NET_HOP2" >/dev/null

docker run -d --name "$PUB_R1" --network "$WAN_NETWORK" --ip "$R1_WAN" \
    --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 \
    "$LATCHET_LAB_IMAGE" sleep infinity >/dev/null
docker network connect --ip "$R1_HOP1" "$NET_HOP1" "$PUB_R1"

docker run -d --name "$PUB_R2" --network "$NET_HOP1" --ip "$R2_HOP1" \
    --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 \
    "$LATCHET_LAB_IMAGE" sleep infinity >/dev/null
docker network connect --ip "$R2_HOP2" "$NET_HOP2" "$PUB_R2"

docker run -d --name "$PUB_DST" --network "$NET_HOP2" --ip "$DST_HOP2" \
    --cap-add NET_ADMIN \
    "$LATCHET_LAB_IMAGE" sleep infinity >/dev/null
docker exec "$PUB_DST" ip addr add "$PUBLIC_IP/32" dev lo

# Forward routes towards 203.0.113.9 and return routes back to the WAN subnet.
lab_compose exec -T router_d ip route replace "$PUBLIC_IP/32" via "$R1_WAN"
docker exec "$PUB_R1" ip route replace "$PUBLIC_IP/32" via "$R2_HOP1"
docker exec "$PUB_R2" ip route replace "$PUBLIC_IP/32" via "$DST_HOP2"
docker exec "$PUB_R2" ip route replace "${LAB_NET_WAN}.0/24" via "$R1_HOP1"
docker exec "$PUB_DST" ip route replace "${LAB_NET_WAN}.0/24" via "$R2_HOP2"

# --- Start exit router (node_d) and apply icmp-enabled exit route ------------
lab_exec_detached node_d sh -c "LATCHET_JOIN=\$(cat /lab-secrets/exi2-exit.token) $LATCHET up --name exi2exit --router --state-dir $EXIT_STATE >/tmp/exi2-exit.out 2>/tmp/exi2-exit.log"
if ! wait_registered compose node_d "$EXIT_STATE"; then
    fail_step "exit-registered" "exi2exit did not register"
    exit 1
fi

if ! apply_policy '{"rules":[],"tests":[],"endpoints":[],"routes":[{"name":"exit","via":"node:exi2exit","targets":["0.0.0.0/0"],"ports":["tcp:443","icmp"],"src":["tag:client"]}]}'; then
    fail_step "policy-apply" "failed to apply icmp exit route"
    exit 1
fi

run_mode() {
    local mode="$1"
    shift
    stop_client
    if ! start_client "$@"; then
        fail_step "${mode}.start" "client failed to start"
        return
    fi
    local label out exit_overlay_ip
    local -a tr_args
    # The exit router answers as the local address the client gives its name.
    exit_overlay_ip="$(client getent ahostsv4 "exi2exit.$SUFFIX" 2>/dev/null | tr -d '\r' | awk 'NR==1 {print $1}')"
    if [ -z "$exit_overlay_ip" ]; then
        fail_step "${mode}.exit-ip" "the client does not resolve exi2exit"
        return
    fi
    for label in U I T; do
        # Wait past the exit node's 1-second 20/s per-source ICMP rate-limit window
        # between consecutive concurrent traceroute bursts.
        sleep 1.2
        case "$label" in
            U) tr_args=(-n -m 8 -w 2 -q 2 "$PUBLIC_IP") ;;
            I) tr_args=(-n -m 8 -w 2 -q 2 -I "$PUBLIC_IP") ;;
            T) tr_args=(-n -m 8 -w 2 -q 2 -T "$PUBLIC_IP") ;;
        esac
        out="$(client traceroute "${tr_args[@]}" 2>&1 | tr -d '\r' || true)"
        if check_trace_order "$out" "$exit_overlay_ip" "$ROUTER1_IP" "$R1_WAN" "$R2_HOP1" "$PUBLIC_IP"; then
            pass_step "${mode}.${label}"
        else
            fail_step "${mode}.${label}" "$(printf '%s' "$out" | tr '\n' '|' | head -c 260)"
        fi
    done
}

# --- Phase 1 & 2: both TUN modes with UDP (-n), ICMP (-I), and TCP (-T) ------
run_mode system
run_mode userspace --tun-userspace

# --- Phase 3: exit node with ping_group_range="1 0" --------------------------
docker run -d --name "$NOICMP_EXIT" --network "$WAN_NETWORK" --ip "$NOICMP_WAN" \
    --cap-add NET_ADMIN \
    --sysctl net.ipv4.ping_group_range="1 0" \
    -v "$ROOT_DIR/target:/latchet-target:ro" \
    -v "$SECRETS:/lab-secrets:ro" \
    "$LATCHET_LAB_IMAGE" sleep infinity >/dev/null
docker exec "$NOICMP_EXIT" ip route replace "$PUBLIC_IP/32" via "$R1_WAN"
docker exec -d "$NOICMP_EXIT" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/exi2-noicmp.token) $LATCHET up --name exi2noicmp --router --state-dir $NOICMP_STATE >/tmp/exi2-noicmp.out 2>/tmp/exi2-noicmp.log"
if ! wait_registered docker "$NOICMP_EXIT" "$NOICMP_STATE"; then
    fail_step "noicmp-doctor" "exi2noicmp did not register"
    fail_step "noicmp-traceroute" "exi2noicmp did not register"
else
    if ! apply_policy '{"rules":[],"tests":[],"endpoints":[],"routes":[{"name":"exit-noicmp","via":"node:exi2noicmp","targets":["0.0.0.0/0"],"ports":["tcp:443","icmp"],"src":["tag:client"]}]}'; then
        fail_step "noicmp-doctor" "failed to apply exi2noicmp route"
        fail_step "noicmp-traceroute" "failed to apply exi2noicmp route"
    else
        for _ in $(seq 1 40); do
            client "$LATCHET" --json --state-dir "$CLIENT_STATE" routes 2>/dev/null | grep -q 'exi2noicmp' && break
            sleep 0.25
        done
        for _ in $(seq 1 20); do
            client "$LATCHET" --state-dir "$CLIENT_STATE" ping exi2noicmp >/dev/null 2>&1 && break
            sleep 0.5
        done
        # The exit router answers as the local address the client gives its name.
        noicmp_ip="$(client getent ahostsv4 "exi2noicmp.$SUFFIX" 2>/dev/null | tr -d '\r' | awk 'NR==1 {print $1}')"
        doc_out="$(docker exec "$NOICMP_EXIT" "$LATCHET" --json --state-dir "$NOICMP_STATE" doctor 2>&1 || true)"
        if printf '%s' "$doc_out" | python3 -c 'import json,sys
d = json.load(sys.stdin)
checks = {c["name"]: c for c in d.get("checks", [])}
c = checks.get("router-icmp")
ok = c is not None and c.get("verdict") == "warn" and "ping_group_range" in c.get("hint", "")
sys.exit(0 if ok else 1)' 2>/dev/null; then
            pass_step "noicmp-doctor"
        else
            fail_step "noicmp-doctor" "$(printf '%s' "$doc_out" | head -c 260 | tr '\n' ' ')"
        fi

        tr_noicmp="$(client traceroute -n -m 5 -w 1 -q 1 "$PUBLIC_IP" 2>&1 | tr -d '\r' || true)"
        if printf '%s\n' "$tr_noicmp" | python3 -c '
import re, sys
exit_ip, r1, r2, dst = sys.argv[1:5]
hops = []
for line in sys.stdin:
    m = re.match(r"^\s*(\d+)\s+(.*)$", line)
    if not m:
        continue
    ips = re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", m.group(2))
    hops.append(ips[0] if ips else "*")
if exit_ip not in hops:
    sys.stderr.write(f"exit ip {exit_ip} missing from {hops}\n")
    sys.exit(1)
idx = hops.index(exit_ip)
after = hops[idx + 1:]
if len(after) >= 2 and all(h == "*" for h in after) and not any(x in hops for x in (r1, r2, dst)):
    sys.exit(0)
sys.stderr.write(f"expected only * after exit {exit_ip}, got {hops}\n")
sys.exit(1)
' "$noicmp_ip" "$R1_WAN" "$R2_HOP1" "$PUBLIC_IP"; then
            pass_step "noicmp-traceroute"
        else
            fail_step "noicmp-traceroute" "$(printf '%s' "$tr_noicmp" | tr '\n' '|' | head -c 260)"
        fi
    fi
fi
