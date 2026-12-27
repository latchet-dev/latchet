#!/usr/bin/env bash
# exit-icmp: real unprivileged ICMP echo through an exit node, in both TUN modes.
#
# node_a (behind router_a) runs the daemon with --tun (first system-stack, then
# --tun-userspace) and routes 203.0.113.9/32 into latchet0. node_d (behind
# router_d) is the exit router. A throwaway container on the WAN owns the
# "public" address 203.0.113.9 and counts incoming ICMP echo requests.
#
# Steps:
#   policy-explain-denied    policy explain says route ports do not include icmp
#   denied-without-icmp      ping times out when route ports omit icmp
#   policy-explain-allowed   policy explain allows icmp once added to route ports
#   system-ping-ok           ping -c 3 succeeds in system-stack TUN mode with real RTT
#   userspace-ping-ok        ping -c 3 succeeds in userspace TUN mode with real RTT
#   system-block-gap-silent  once an exit route names the local block, the bridge
#   userspace-block-gap-silent  moves to another block (a route of the network
#                            leads to the old one); ping to an unissued address of
#                            the new block, which the exit route also covers, gets
#                            no reply and no echo reaches the exit node's network
#   ping-group-range-doctor  exit node with ping_group_range="1 0" warns in doctor
#   ping-group-range-silent  ping through that exit node stays silent
#
# Usage: lab/scenarios/exit-icmp.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="exit-icmp"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SECRETS="$LAB_SECRETS_DIR"
PUBLIC_IP=203.0.113.9
PUBLIC_HOST_IP="${LAB_NET_WAN}.62"
NOICMP_HOST_IP="${LAB_NET_WAN}.63"
PUBLIC_HOST="${LATCHET_LAB_PROJECT}-icmp-public"
NOICMP_EXIT="${LATCHET_LAB_PROJECT}-icmp-noicmp"
WAN_NETWORK="${LATCHET_LAB_PROJECT}_wan"
CLIENT_STATE=/tmp/exi-client
EXIT_STATE=/tmp/exi-exit
NOICMP_STATE=/tmp/exi-noicmp

detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

client() { lab_compose exec -T node_a "$@"; }

stop_client() {
    client ip route del "$PUBLIC_IP/32" dev latchet0 >/dev/null 2>&1 || true
    client "$LATCHET" --state-dir "$CLIENT_STATE" down >/dev/null 2>&1 || true
    local deadline=$((SECONDS + 10))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if client sh -c 'test ! -e "$1/daemon.sock" && test ! -e /sys/class/net/latchet0' sh "$CLIENT_STATE"; then
            return 0
        fi
        sleep 0.25
    done
    client sh -c "pkill -9 -f '[l]atchet up --name exiclient' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
}

cleanup() {
    stop_client
    lab_compose exec -T node_d "$LATCHET" --state-dir "$EXIT_STATE" down >/dev/null 2>&1 || true
    lab_compose exec -T node_d sh -c "pkill -9 -f '[l]atchet up --name exiexit' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_compose exec -T router_d ip route del "$PUBLIC_IP/32" >/dev/null 2>&1 || true
    docker rm -f "$PUBLIC_HOST" "$NOICMP_EXIT" >/dev/null 2>&1 || true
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
    printf '%s\n' "$json" > "$SECRETS/exi-policy.json"
    out="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /lab-secrets/exi-policy.json 2>&1 || true)"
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
    lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/exi-client.token) $LATCHET up --name exiclient --tun --state-dir $CLIENT_STATE $* >/tmp/exi-client.out 2>/tmp/exi-client.log"
    wait_registered compose node_a "$CLIENT_STATE" || return 1
    local deadline=$((SECONDS + 30))
    until client ip -o link show latchet0 >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.25
    done
    return 0
}

public_echo_count() { # [ADDRESS]
    docker exec "$PUBLIC_HOST" iptables -L INPUT -n -v -x 2>/dev/null \
        | awk -v ip="${1:-$PUBLIC_IP}" '$0 ~ /icmptype 8/ && index($0, ip) > 0 {print $1; exit}'
}

# The local block of the client, as status shows it.
client_block() {
    client "$LATCHET" --json --state-dir "$CLIENT_STATE" status 2>/dev/null | tr -d '\r' \
        | python3 -c 'import json,sys
try:
    print((json.load(sys.stdin).get("tun") or {}).get("local_block", ""))
except Exception:
    print("")'
}

# An address of the local block that no peer owns must neither be answered nor
# leave through an exit route. A route that names the block takes it from the
# bridge, which moves to the next free block; the old block's addresses then
# belong to the route. So the route names the block, the bridge is expected to
# move, and the unissued addresses of the new block, which the exit route covers
# too, are put behind the "public" host, where an echo that wrongly left the
# exit node would be counted.
check_block_gap() { # LABEL
    local label="$1" old block prefix address recv before after bad="" moves
    old="$(client_block)"
    if [ -z "$old" ] || [ "${old%%.0.0/16}" = "$old" ]; then
        fail_step "$label" "no local block in status: [$old]"
        return
    fi
    # The first block stays named, or the bridge would move back to it: the exit
    # node refuses that range anyway, so the silence below would prove nothing.
    named='"100.127.0.0/16"'
    [ "$old" = "100.127.0.0/16" ] || named="$named"',"'"$old"'"'
    if ! apply_policy '{"rules":[],"tests":[],"endpoints":[],"routes":[{"name":"exit","via":"node:exiexit","targets":["0.0.0.0/0",'"$named"'],"ports":["tcp:443","icmp"],"src":["tag:client"]}]}'; then
        fail_step "$label" "failed to apply the route naming the block"
        return
    fi
    block="$old"
    for _ in $(seq 1 120); do
        block="$(client_block)"
        [ -n "$block" ] && [ "$block" != "$old" ] && break
        sleep 0.5
    done
    moves="$(client "$LATCHET" --json --state-dir "$CLIENT_STATE" status 2>/dev/null | tr -d '\r' \
        | python3 -c 'import json,sys
try:
    print(" | ".join((json.load(sys.stdin).get("tun") or {}).get("moves", [])))
except Exception:
    print("")')"
    prefix="${block%%.0.0/16}"
    if [ "$block" = "$old" ] || [ "$block" = "100.127.0.0/16" ] || [ "$prefix" = "$block" ] || ! printf '%s' "$moves" | grep -q "leads to $old"; then
        fail_step "$label" "the bridge did not move off $old: block=[$block] moves=[$moves]"
        return
    fi
    # One address in the dynamic range and one in the pinned range, neither issued.
    for address in "$prefix.140.9" "$prefix.100.213"; do
        docker exec "$PUBLIC_HOST" ip addr replace "$address/32" dev lo
        docker exec "$PUBLIC_HOST" iptables -C INPUT -d "$address" -p icmp --icmp-type echo-request -j ACCEPT 2>/dev/null \
            || docker exec "$PUBLIC_HOST" iptables -I INPUT -d "$address" -p icmp --icmp-type echo-request -j ACCEPT
        lab_compose exec -T router_d ip route replace "$address/32" via "$PUBLIC_HOST_IP"
        before="$(public_echo_count "$address")"
        recv="$(parse_ping_received "$(client ping -c 2 -W 1 "$address" 2>&1 || true)")"
        after="$(public_echo_count "$address")"
        if [ "${recv:-99}" != "0" ] || [ "${before:-0}" != "${after:-1}" ]; then
            bad="${bad} ${address}(recv=${recv:-?} pkts=${before}->${after})"
        fi
        lab_compose exec -T router_d ip route del "$address/32" >/dev/null 2>&1 || true
    done
    if [ -z "$bad" ]; then pass_step "$label($old->$block)"; else fail_step "$label" "$old->$block$bad"; fi
}

parse_ping_received() {
    printf '%s\n' "$1" | sed -n 's/.* \([0-9][0-9]*\) received.*/\1/p' | head -n 1
}

parse_ping_avg_ms() {
    printf '%s\n' "$1" | python3 -c 'import re, sys
text = sys.stdin.read()
m = re.search(r"min/avg/max(?:/[a-z]+)?\s*=\s*[0-9.]+/([0-9.]+)/", text)
print(m.group(1) if m else "")' 2>/dev/null
}

parse_ping_min_ms() {
    printf '%s\n' "$1" | python3 -c 'import re, sys
text = sys.stdin.read()
m = re.search(r"min/avg/max(?:/[a-z]+)?\s*=\s*([0-9.]+)/[0-9.]+/", text)
print(m.group(1) if m else "")' 2>/dev/null
}

rtt_at_least() { # ACTUAL_MS FLOOR_MS [SCALE]
    python3 -c 'import sys
actual = float(sys.argv[1])
floor = float(sys.argv[2])
scale = float(sys.argv[3]) if len(sys.argv) > 3 else 1.0
sys.exit(0 if actual >= floor * scale else 1)' "$1" "$2" "${3:-1.0}" 2>/dev/null
}

lab_reset
for service in node_a node_d; do
    lab_compose exec -T "$service" sh -c 'pkill -9 -f "[l]atchet up" >/dev/null 2>&1; rm -rf /tmp/exi-client /tmp/exi-exit; true' >/dev/null 2>&1 || true
done
docker rm -f "$PUBLIC_HOST" "$NOICMP_EXIT" >/dev/null 2>&1 || true

if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    trap - EXIT
    exit 1
fi
mapfile -t lock_args < <(lab_lock_args)
mkdir -p "$SECRETS"
exit_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags router "${lock_args[@]}" | json_field token)"
noicmp_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags router "${lock_args[@]}" | json_field token)"
client_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags client "${lock_args[@]}" | json_field token)"
printf '%s' "$exit_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/exi-exit.token'
printf '%s' "$noicmp_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/exi-noicmp.token'
printf '%s' "$client_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/exi-client.token'
if [ -z "$exit_token" ] || [ -z "$noicmp_token" ] || [ -z "$client_token" ]; then
    lab_result "$SCENARIO" false "the join keys were not created"
    trap - EXIT
    exit 1
fi

# --- Public host (203.0.113.9) on the WAN ------------------------------------
docker run -d --name "$PUBLIC_HOST" --network "$WAN_NETWORK" --ip "$PUBLIC_HOST_IP" \
    --cap-add NET_ADMIN "$LATCHET_LAB_IMAGE" sleep infinity >/dev/null
docker exec "$PUBLIC_HOST" ip addr add "$PUBLIC_IP/32" dev lo
docker exec "$PUBLIC_HOST" iptables -I INPUT -d "$PUBLIC_IP" -p icmp --icmp-type echo-request -j ACCEPT
# Add an observable 40ms egress delay on the WAN target so exit-forwarded ping
# RTT is clearly distinguishable from any locally synthesized reply.
docker exec "$PUBLIC_HOST" tc qdisc replace dev eth0 root netem delay 40ms
lab_compose exec -T router_d ip route replace "$PUBLIC_IP/32" via "$PUBLIC_HOST_IP"

# --- Start exit router (node_d) ----------------------------------------------
lab_exec_detached node_d sh -c "LATCHET_JOIN=\$(cat /lab-secrets/exi-exit.token) $LATCHET up --name exiexit --router --state-dir $EXIT_STATE >/tmp/exi-exit.out 2>/tmp/exi-exit.log"
if ! wait_registered compose node_d "$EXIT_STATE"; then
    fail_step "exit-registered" "exiexit did not register"
    exit 1
fi

# --- Phase 1: exit route WITHOUT icmp ----------------------------------------
if ! apply_policy '{"rules":[],"tests":[],"endpoints":[],"routes":[{"name":"exit","via":"node:exiexit","targets":["0.0.0.0/0"],"ports":["tcp:443"],"src":["tag:client"]}]}'; then
    fail_step "apply-initial-policy" "failed to apply tcp-only exit route"
    exit 1
fi

if ! start_client; then
    fail_step "client-start" "exiclient did not start in system-stack mode"
    exit 1
fi
for _ in $(seq 1 30); do
    client "$LATCHET" --json --state-dir "$CLIENT_STATE" routes 2>/dev/null | grep -q '0.0.0.0/0' && break
    sleep 0.25
done

client ip route replace "$PUBLIC_IP/32" dev latchet0 || { fail_step "client-start" "missing TUN route"; exit 1; }

# Calls the client daemon's local policy_explain RPC over daemon.sock.
client_policy_explain() {
    local src="$1" dst="$2" port="$3"
    client python3 - "$CLIENT_STATE/daemon.sock" "$src" "$dst" "$port" <<'PY' 2>/dev/null || true
import json, socket, struct, sys
sock_path, src, dst, port = sys.argv[1:5]
req = json.dumps({"v": 2, "id": 1, "method": "policy_explain", "params": {"src": src, "dst": dst, "port": port}}).encode()
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sock_path)
s.sendall(struct.pack("!I", len(req)) + req)
hdr = b""
while len(hdr) < 4:
    chunk = s.recv(4 - len(hdr))
    if not chunk:
        sys.exit(1)
    hdr += chunk
n = struct.unpack("!I", hdr)[0]
body = b""
while len(body) < n:
    chunk = s.recv(n - len(body))
    if not chunk:
        sys.exit(1)
    body += chunk
resp = json.loads(body)
print(json.dumps(resp.get("result", resp)))
PY
}

# Verify policy explain (both server admin and client daemon) names missing icmp.
srv_explain="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy explain exiclient "$PUBLIC_IP" icmp 2>&1 || true)"
cli_explain="$(client_policy_explain exiclient "$PUBLIC_IP" icmp)"
if printf '%s' "$srv_explain" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("allowed") is False and "icmp" in d.get("hint","").lower() else 1)' 2>/dev/null \
   && printf '%s' "$cli_explain" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("allowed") is False and "icmp" in d.get("reason","").lower() else 1)' 2>/dev/null; then
    pass_step "policy-explain-denied"
else
    fail_step "policy-explain-denied" "srv=${srv_explain:0:140} cli=${cli_explain:0:140}"
fi

before_denied="$(public_echo_count)"
ping_denied="$(client ping -c 3 -W 1 "$PUBLIC_IP" 2>&1 || true)"
recv_denied="$(parse_ping_received "$ping_denied")"
after_denied="$(public_echo_count)"
if [ "${recv_denied:-99}" = "0" ] && [ "${before_denied:-0}" = "${after_denied:-1}" ]; then
    pass_step "denied-without-icmp"
else
    fail_step "denied-without-icmp" "recv=${recv_denied:-?} pkts=${before_denied}->${after_denied}"
fi

# --- Phase 2: exit route WITH icmp (system-stack TUN) ------------------------
if ! apply_policy '{"rules":[],"tests":[],"endpoints":[],"routes":[{"name":"exit","via":"node:exiexit","targets":["0.0.0.0/0"],"ports":["tcp:443","icmp"],"src":["tag:client"]}]}'; then
    fail_step "apply-icmp-policy" "failed to apply icmp exit route"
    exit 1
fi
for _ in $(seq 1 40); do
    client "$LATCHET" --json --state-dir "$CLIENT_STATE" routes 2>/dev/null | grep -q '"icmp"' && break
    sleep 0.25
done

srv_explain_ok="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy explain exiclient "$PUBLIC_IP" icmp 2>&1 || true)"
cli_explain_ok="$(client_policy_explain exiclient "$PUBLIC_IP" icmp)"
if printf '%s' "$srv_explain_ok" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("allowed") is True else 1)' 2>/dev/null \
   && printf '%s' "$cli_explain_ok" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("allowed") is True else 1)' 2>/dev/null; then
    pass_step "policy-explain-allowed"
else
    fail_step "policy-explain-allowed" "srv=${srv_explain_ok:0:140} cli=${cli_explain_ok:0:140}"
fi

# Measure BOTH real segment RTTs before asserting end-to-end exit ICMP RTT:
# 1. exit_seg_ms: exit node (node_d) -> public target (203.0.113.9), with 40ms netem.
# 2. c2e_ms: client (node_a) -> exit node (exiexit) session ping RTT.
exit_seg_ping="$(lab_compose exec -T node_d ping -c 3 -W 2 "$PUBLIC_IP" 2>&1 || true)"
exit_seg_avg="$(parse_ping_avg_ms "$exit_seg_ping")"
exit_seg_min="$(parse_ping_min_ms "$exit_seg_ping")"
c2e_json="$(client "$LATCHET" --json --state-dir "$CLIENT_STATE" ping exiexit 2>/dev/null || true)"
c2e_ms="$(printf '%s' "$c2e_json" | python3 -c 'import json,sys
d = json.load(sys.stdin)
val = d.get("rtt_ms")
if val is None:
    val = d.get("elapsed_ms")
print("" if val is None else val)' 2>/dev/null || true)"
if [ -z "$exit_seg_avg" ] || [ -z "$exit_seg_min" ] || [ -z "$c2e_ms" ] || ! rtt_at_least "$exit_seg_min" 35.0; then
    fail_step "rtt-baseline" "exit_seg=${exit_seg_min:-?}/${exit_seg_avg:-?}ms c2e=${c2e_ms:-?}ms"
else
    pass_step "rtt-baseline(exit_seg=${exit_seg_avg}ms,c2e=${c2e_ms}ms)"
fi

before_sys="$(public_echo_count)"
ping_sys="$(client ping -c 3 -W 2 "$PUBLIC_IP" 2>&1 || true)"
recv_sys="$(parse_ping_received "$ping_sys")"
avg_sys="$(parse_ping_avg_ms "$ping_sys")"
min_sys="$(parse_ping_min_ms "$ping_sys")"
after_sys="$(public_echo_count)"
delta_sys=$(( ${after_sys:-0} - ${before_sys:-0} ))
if [ "${recv_sys:-0}" = "3" ] && [ "$delta_sys" -ge 3 ] \
   && [ -n "$avg_sys" ] && [ -n "$min_sys" ] \
   && [ -n "$exit_seg_min" ] && [ -n "$c2e_ms" ] \
   && rtt_at_least "$min_sys" "$exit_seg_min" 0.90 \
   && rtt_at_least "$avg_sys" "$c2e_ms" 1.0 \
   && rtt_at_least "$min_sys" 35.0; then
    pass_step "system-ping-ok(min=${min_sys}ms,avg=${avg_sys}ms,exit_seg=${exit_seg_avg}ms,c2e=${c2e_ms}ms,pkts=${delta_sys})"
else
    fail_step "system-ping-ok" "recv=${recv_sys:-?} min=${min_sys:-?} avg=${avg_sys:-?} exit_seg=${exit_seg_min:-?}/${exit_seg_avg:-?} c2e=${c2e_ms:-?} pkts=${delta_sys}"
fi

check_block_gap "system-block-gap-silent"

# --- Phase 3: userspace TUN mode (--tun-userspace) ---------------------------
stop_client
if ! start_client --tun-userspace; then
    fail_step "userspace-ping-ok" "exiclient did not start in userspace mode"
else
    for _ in $(seq 1 40); do
        client "$LATCHET" --json --state-dir "$CLIENT_STATE" routes 2>/dev/null | grep -q '"icmp"' && break
        sleep 0.25
    done
    # The restart discarded the system-stack session. Establish a new
    # session to the exit, as for the system baseline, then install the
    # fixture route on the live device before counting public echoes.
    if ! client "$LATCHET" --json --state-dir "$CLIENT_STATE" ping exiexit >/dev/null ||
       ! client ip route replace "$PUBLIC_IP/32" dev latchet0; then
        fail_step "userspace-ping-ok" "exit session or TUN route unavailable"
        exit 1
    fi
    before_usr="$(public_echo_count)"
    ping_usr="$(client ping -c 3 -W 2 "$PUBLIC_IP" 2>&1 || true)"
    recv_usr="$(parse_ping_received "$ping_usr")"
    avg_usr="$(parse_ping_avg_ms "$ping_usr")"
    min_usr="$(parse_ping_min_ms "$ping_usr")"
    after_usr="$(public_echo_count)"
    delta_usr=$(( ${after_usr:-0} - ${before_usr:-0} ))
    if [ "${recv_usr:-0}" = "3" ] && [ "$delta_usr" -ge 3 ] \
       && [ -n "$avg_usr" ] && [ -n "$min_usr" ] \
       && [ -n "$exit_seg_min" ] && [ -n "$c2e_ms" ] \
       && rtt_at_least "$min_usr" "$exit_seg_min" 0.90 \
       && rtt_at_least "$avg_usr" "$c2e_ms" 1.0 \
       && rtt_at_least "$min_usr" 35.0; then
        pass_step "userspace-ping-ok(min=${min_usr}ms,avg=${avg_usr}ms,exit_seg=${exit_seg_avg}ms,c2e=${c2e_ms}ms,pkts=${delta_usr})"
    else
        fail_step "userspace-ping-ok" "recv=${recv_usr:-?} min=${min_usr:-?} avg=${avg_usr:-?} exit_seg=${exit_seg_min:-?}/${exit_seg_avg:-?} c2e=${c2e_ms:-?} pkts=${delta_usr}"
    fi
    check_block_gap "userspace-block-gap-silent"
fi

# --- Phase 4: exit node with ping_group_range disabled ("1 0") ---------------
# Spawn an ephemeral exit node on the WAN network with unprivileged ICMP disabled
# by the kernel sysctl and verify both doctor reporting and clean silence on ping.
docker run -d --name "$NOICMP_EXIT" --network "$WAN_NETWORK" --ip "$NOICMP_HOST_IP" \
    --cap-add NET_ADMIN \
    --sysctl net.ipv4.ping_group_range="1 0" \
    -v "$ROOT_DIR/target:/latchet-target:ro" \
    -v "$SECRETS:/lab-secrets:ro" \
    "$LATCHET_LAB_IMAGE" sleep infinity >/dev/null
docker exec "$NOICMP_EXIT" ip route replace "$PUBLIC_IP/32" via "$PUBLIC_HOST_IP"
docker exec -d "$NOICMP_EXIT" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/exi-noicmp.token) $LATCHET up --name exinoicmp --router --state-dir $NOICMP_STATE >/tmp/exi-noicmp.out 2>/tmp/exi-noicmp.log"
if ! wait_registered docker "$NOICMP_EXIT" "$NOICMP_STATE"; then
    fail_step "ping-group-range-doctor" "exinoicmp did not register"
    fail_step "ping-group-range-silent" "exinoicmp did not register"
else
    if ! apply_policy '{"rules":[],"tests":[],"endpoints":[],"routes":[{"name":"exit-noicmp","via":"node:exinoicmp","targets":["0.0.0.0/0"],"ports":["tcp:443","icmp"],"src":["tag:client"]}]}'; then
        fail_step "ping-group-range-doctor" "failed to apply exinoicmp route"
        fail_step "ping-group-range-silent" "failed to apply exinoicmp route"
    else
        for _ in $(seq 1 40); do
            client "$LATCHET" --json --state-dir "$CLIENT_STATE" routes 2>/dev/null | grep -q 'exinoicmp' && break
            sleep 0.25
        done
        doc_out="$(docker exec "$NOICMP_EXIT" "$LATCHET" --json --state-dir "$NOICMP_STATE" doctor 2>&1 || true)"
        if printf '%s' "$doc_out" | python3 -c 'import json,sys
d = json.load(sys.stdin)
checks = {c["name"]: c for c in d.get("checks", [])}
c = checks.get("router-icmp")
ok = (
    c is not None
    and c.get("verdict") == "warn"
    and "ping_group_range" in c.get("hint", "")
)
sys.exit(0 if ok else 1)' 2>/dev/null; then
            pass_step "ping-group-range-doctor"
        else
            fail_step "ping-group-range-doctor" "$(printf '%s' "$doc_out" | head -c 260 | tr '\n' ' ')"
        fi

        ping_noicmp="$(client ping -c 2 -W 1 "$PUBLIC_IP" 2>&1 || true)"
        recv_noicmp="$(parse_ping_received "$ping_noicmp")"
        if [ "${recv_noicmp:-99}" = "0" ]; then
            pass_step "ping-group-range-silent"
        else
            fail_step "ping-group-range-silent" "recv=${recv_noicmp:-?}"
        fi
    fi
fi
