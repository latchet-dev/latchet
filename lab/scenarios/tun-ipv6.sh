#!/usr/bin/env bash
# tun-ipv6: IPv6 overlay data path end to end across both TUN termination modes.
#
# Verifies:
# - SHA-256 deterministic IPv6 overlay address derivation for self and peers
# - DNS AAAA and *.ip6.arpa PTR answering for node names and custom names
# - IPv6 TCP (by node name, literal IPv6, and custom name mapped ULA)
# - IPv6 UDP echo roundtrip
# - ICMPv6 echo (online peer answers, unassigned address in /48 drops)
# - TCP refusal RST on unpublished IPv6 port (ECONNREFUSED)
# - IPv6 traceroute (direct 1 hop, relayed 2 hops with relay representative ULA)
# - Clean teardown of latchet0, IPv6 routes, /etc/hosts and /etc/resolv.conf
# - Host IPv6 disabled fallback (IPv4 continues working, doctor warns tun-ipv6)
# - Forged ip6 netmap rejected by node validation
#
# Usage: lab/scenarios/tun-ipv6.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="tun-ipv6"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
EVIL="$(lab_binary latchet-evil-server)"
NODE_WAIT="$(lab_binary node-wait)"
SUFFIX="$(sed -n "s/^pub const DOMAIN_SUFFIX: &str = \"\(.*\)\";/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"
RESOLVER_ADDR="$(sed -n "s/^pub const DNS_OVERLAY_ADDR: Ipv4Addr = Ipv4Addr::new(\(.*\));/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs" | tr -d ' ')"
RESOLVER="$(printf '%s' "$RESOLVER_ADDR" | awk -F, '{print $1"."$2"."$3"."$4}')"
DATA="$LATCHET_LAB_DATA"
SECRETS="$LAB_SECRETS_DIR"

STATE_DIRECT=/tmp/ip6-direct
STATE_RELAY=/tmp/ip6-relay
STATE_HOSTS=/tmp/ip6-hosts
STATE_DIS=/tmp/ip6-disabled
NO6_CONTAINER="${LATCHET_LAB_PROJECT}-no6"

detail=""
ok=true
pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

cleanup() {
    docker rm -f "$NO6_CONTAINER" >/dev/null 2>&1 || true
    lab_compose exec -T node_a iptables -D OUTPUT -p udp -d "${LAB_NET_WAN}.11" -j DROP >/dev/null 2>&1 || true
    for dir in /tmp/ip6-a-system /tmp/ip6-a-userspace "$STATE_HOSTS"; do
        lab_compose exec -T node_a "$LATCHET" down --state-dir "$dir" >/dev/null 2>&1 || true
    done
    lab_compose exec -T node_a2 "$LATCHET" down --state-dir "$STATE_DIRECT" >/dev/null 2>&1 || true
    lab_compose exec -T node_b "$LATCHET" down --state-dir "$STATE_RELAY" >/dev/null 2>&1 || true
    lab_compose exec -T node_a2 sh -c "pkill -9 -f '[h]ttp_probe.py' >/dev/null 2>&1; pkill -9 -f '[u]dp_echo.py' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_compose exec -T node_wan pkill -f latchet-evil-server >/dev/null 2>&1 || true
    lab_stop_helpers node_a node_a2 node_b node_wan
}
trap cleanup EXIT

if [ -z "$SUFFIX" ] || [ -z "$RESOLVER" ]; then
    lab_result "$SCENARIO" false "naming.rs missing suffix or resolver address"
    exit 1
fi

lab_reset
bash "$LAB_DIR/up.sh" --no-check >/dev/null 2>&1
if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "control plane failed to start"
    exit 1
fi
pass_step server

# --- 1. Direct peer (node_a2) and relayed peer (node_b) --------------------
lab_exec_detached node_a2 sh -c "python3 -u /lab/http_probe.py 8080 /tmp/http-ip6.log >/tmp/http-ip6.out 2>&1"
lab_exec_detached node_a2 sh -c "python3 -u /lab/udp_echo.py 9000 >/tmp/udp-ip6.out 2>&1"
lab_exec_detached node_a2 sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name b --state-dir $STATE_DIRECT --json >/tmp/ip6-b.out 2>/tmp/ip6-b.log"
if ! lab_wait_for_text node_a2 /tmp/ip6-b.out '"event":"started"' 60; then
    lab_compose exec -T node_a2 tail -20 /tmp/ip6-b.log >&2 || true
    lab_result "$SCENARIO" false "node_a2 daemon did not start"
    exit 1
fi
lab_compose exec -T node_a2 "$LATCHET" expose add 8000 --target 127.0.0.1:8080 --state-dir "$STATE_DIRECT" >/dev/null 2>&1 || fail_step expose-tcp failed
lab_compose exec -T node_a2 "$LATCHET" expose add 9000 --udp --target 127.0.0.1:9000 --state-dir "$STATE_DIRECT" >/dev/null 2>&1 || fail_step expose-udp failed

lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name rpeer --state-dir $STATE_RELAY --json >/tmp/ip6-r.out 2>/tmp/ip6-r.log"
if ! lab_wait_for_text node_b /tmp/ip6-r.out '"event":"started"' 60; then
    lab_compose exec -T node_b tail -20 /tmp/ip6-r.log >&2 || true
    lab_result "$SCENARIO" false "node_b daemon did not start"
    exit 1
fi

# Register a custom name pointing at b so AAAA/PTR mapping is verified.
if lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin name add api.example.com --node b >/dev/null 2>&1; then
    pass_step custom-name-add
else
    fail_step custom-name-add refused
fi

# Wait for b and rpeer to have derived ip6 addresses in status.
b_status="$(lab_compose exec -T node_a2 "$LATCHET" --json --state-dir "$STATE_DIRECT" status 2>/dev/null || true)"
r_status="$(lab_compose exec -T node_b "$LATCHET" --json --state-dir "$STATE_RELAY" status 2>/dev/null || true)"
b_ip6="$(printf '%s' "$b_status" | json_field ip6)"
r_ip6="$(printf '%s' "$r_status" | json_field ip6)"
if [ -n "$b_ip6" ] && [ -n "$r_ip6" ]; then
    pass_step peer-ip6-assigned
else
    fail_step peer-ip6-assigned "b_ip6=$b_ip6 r_ip6=$r_ip6"
    lab_result "$SCENARIO" false "$detail"
    exit 1
fi

# Independently verify SHA-256 address derivation against the spec formula.
if printf '%s' "$b_status" | python3 -c '
import base64, hashlib, ipaddress, json, sys
st = json.load(sys.stdin)
net_id_b64 = st["network"]["id"]
pad = "=" * ((4 - len(net_id_b64) % 4) % 4)
net_bytes = base64.urlsafe_b64decode(net_id_b64 + pad)
node_id = bytes.fromhex(st["node"])
got = ipaddress.IPv6Address(st["ip6"])
net_hash = hashlib.sha256(b"latchet overlay-ip6 network prefix v1" + net_bytes).digest()
prefix = bytes([0xfd]) + net_hash[:5]
host_hash = hashlib.sha256(b"latchet overlay-ip6 node suffix v1" + node_id).digest()
want = ipaddress.IPv6Address(prefix + host_hash[:10])
assert got == want, f"got {got}, want {want}"
' 2>/dev/null; then
    pass_step derivation-sha256
else
    fail_step derivation-sha256 mismatch
fi

# Force node_a -> node_b traffic through the relay for 2-hop IPv6 traceroute.
lab_compose exec -T node_a iptables -I OUTPUT 1 -p udp -d "${LAB_NET_WAN}.11" -j DROP

# Compute an unassigned address inside the same /48 overlay network.
unassigned_ip6="$(python3 -c "
import ipaddress, sys
addr = bytearray(ipaddress.IPv6Address(sys.argv[1]).packed)
addr[6:16] = b'\xff' * 10
print(ipaddress.IPv6Address(bytes(addr)))
" "$b_ip6")"

# --- 2. Run full IPv6 overlay suite in both TUN termination modes ----------
run_leg() {
    local label="$1"
    local mode_args="$2"
    local state="/tmp/ip6-a-$label"
    local out="/tmp/ip6-a-$label.out"
    local log="/tmp/ip6-a-$label.log"

    local hosts_before resolv_before
    hosts_before="$(lab_compose exec -T node_a md5sum /etc/hosts | tr -d '\r')"
    resolv_before="$(lab_compose exec -T node_a md5sum /etc/resolv.conf | tr -d '\r')"

    lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name a-$label --tun --dns=resolv-conf $mode_args --state-dir $state --json >$out 2>$log"
    if ! lab_wait_for_text node_a "$out" '"event":"started"' 60; then
        lab_compose exec -T node_a tail -20 "$log" >&2 || true
        fail_step "$label.daemon" "did not start"
        return
    fi

    # Wait for latchet0 IPv6 address, overlay6 route, and resolv.conf.
    local self_ip6=""
    local ready=false
    for _ in $(seq 1 40); do
        self_ip6="$(lab_compose exec -T node_a "$LATCHET" --json --state-dir "$state" status 2>/dev/null | json_field ip6)"
        if [ -n "$self_ip6" ] \
            && lab_compose exec -T node_a sh -c "ip -6 addr show dev latchet0 | grep -qi '$self_ip6'" \
            && lab_compose exec -T node_a sh -c "ip -6 route get $b_ip6 2>/dev/null | grep -q latchet0" \
            && lab_compose exec -T node_a sh -c "grep -q 'nameserver $RESOLVER' /etc/resolv.conf"; then
            ready=true
            break
        fi
        sleep 0.5
    done
    if [ "$ready" = true ]; then
        pass_step "$label.tun-v6-ready"
    else
        fail_step "$label.tun-v6-ready" "$(lab_compose exec -T node_a sh -c 'ip -6 addr show dev latchet0; ip -6 route show' 2>/dev/null | tr '\n' ' ')"
        lab_compose exec -T node_a "$LATCHET" down --state-dir "$state" >/dev/null 2>&1 || true
        return
    fi

    # Settle direct (b) and relayed (rpeer) sessions before data & traceroute checks.
    for peer in b rpeer; do
        local settled=false
        for _ in $(seq 1 30); do
            if lab_compose exec -T node_a "$LATCHET" ping "$peer" --state-dir "$state" >/dev/null 2>&1; then
                settled=true
                break
            fi
            sleep 1
        done
        if [ "$settled" = true ]; then
            pass_step "$label.settle-$peer"
        else
            fail_step "$label.settle-$peer" timeout
        fi
    done
    sleep 2

    # DNS AAAA + ip6.arpa PTR for peer node name.
    local aaaa ptr
    aaaa="$(lab_compose exec -T node_a dig +short +time=3 +tries=2 "@$RESOLVER" "b.$SUFFIX" AAAA 2>/dev/null | tr -d '\r' | head -1)"
    if [ "$aaaa" = "$b_ip6" ]; then
        pass_step "$label.dns-aaaa-node"
    else
        fail_step "$label.dns-aaaa-node" "got=$aaaa want=$b_ip6"
    fi
    ptr="$(lab_compose exec -T node_a dig +short +time=3 +tries=2 "@$RESOLVER" -x "$b_ip6" 2>/dev/null | tr -d '\r' | head -1)"
    if [ "$ptr" = "b.$SUFFIX." ]; then
        pass_step "$label.dns-ptr-node"
    else
        fail_step "$label.dns-ptr-node" "got=$ptr"
    fi

    # DNS AAAA + ip6.arpa PTR for custom name (mapped ULA fd81:a0f3:8d5a:1::/64).
    local custom_aaaa custom_ptr
    custom_aaaa="$(lab_compose exec -T node_a dig +short +time=3 +tries=2 "@$RESOLVER" "api.example.com" AAAA 2>/dev/null | tr -d '\r' | head -1)"
    case "$custom_aaaa" in
        fd81:a0f3:8d5a:1:*) pass_step "$label.dns-aaaa-custom" ;;
        *) fail_step "$label.dns-aaaa-custom" "got=$custom_aaaa" ;;
    esac
    if [ -n "$custom_aaaa" ]; then
        custom_ptr="$(lab_compose exec -T node_a dig +short +time=3 +tries=2 "@$RESOLVER" -x "$custom_aaaa" 2>/dev/null | tr -d '\r' | head -1)"
        if [ "$custom_ptr" = "api.example.com." ]; then
            pass_step "$label.dns-ptr-custom"
        else
            fail_step "$label.dns-ptr-custom" "got=$custom_ptr"
        fi
    else
        fail_step "$label.dns-ptr-custom" "no-aaaa"
    fi

    # TCP over IPv6: by node name, by literal IPv6, and by custom name.
    local code
    code="$(lab_compose exec -T node_a curl -6 -sS --max-time 8 -o /dev/null -w "%{http_code}" "http://b.$SUFFIX:8000/" 2>/dev/null | tr -d '\r')"
    if [ "$code" = "200" ]; then pass_step "$label.tcp-v6-name"; else fail_step "$label.tcp-v6-name" "http=$code"; fi

    code="$(lab_compose exec -T node_a curl -6 -sS --max-time 8 -o /dev/null -w "%{http_code}" "http://[$b_ip6]:8000/" 2>/dev/null | tr -d '\r')"
    if [ "$code" = "200" ]; then pass_step "$label.tcp-v6-literal"; else fail_step "$label.tcp-v6-literal" "http=$code"; fi

    code="$(lab_compose exec -T node_a curl -6 -sS --max-time 8 -o /dev/null -w "%{http_code}" "http://api.example.com:8000/" 2>/dev/null | tr -d '\r')"
    if [ "$code" = "200" ]; then pass_step "$label.tcp-v6-custom"; else fail_step "$label.tcp-v6-custom" "http=$code"; fi

    # TCP refusal on unpublished IPv6 port must return ECONNREFUSED (curl exit 7).
    local rc=0
    lab_compose exec -T node_a curl -6 -sS --max-time 5 -o /dev/null "http://[$b_ip6]:8001/" >/dev/null 2>&1 || rc=$?
    if [ "$rc" -eq 7 ]; then
        pass_step "$label.tcp-v6-refused"
    else
        fail_step "$label.tcp-v6-refused" "rc=$rc"
    fi

    # UDP over IPv6 echo roundtrip.
    if lab_compose exec -T node_a python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.settimeout(5)
payload = b'latchet-ip6-udp-hello'
s.sendto(payload, (sys.argv[1], 9000))
data, _ = s.recvfrom(4096)
assert data == payload, f'mismatch: {data!r}'
" "$b_ip6" 2>/dev/null; then
        pass_step "$label.udp-v6"
    else
        fail_step "$label.udp-v6" failed
    fi

    # ICMPv6 echo: online peer replies, unassigned address in /48 gets 0 replies.
    local ping_out
    ping_out="$(lab_compose exec -T node_a ping -6 -c 3 -W 2 "$b_ip6" 2>&1 | tr -d '\r')"
    if printf '%s' "$ping_out" | grep -q '3 received'; then
        pass_step "$label.ping6-online"
    else
        fail_step "$label.ping6-online" "$(printf '%s' "$ping_out" | tail -3 | tr '\n' ' ')"
    fi

    local ping_unassigned
    ping_unassigned="$(lab_compose exec -T node_a ping -6 -c 2 -W 1 "$unassigned_ip6" 2>&1 | tr -d '\r')"
    if printf '%s' "$ping_unassigned" | grep -q '0 received'; then
        pass_step "$label.ping6-unassigned"
    else
        fail_step "$label.ping6-unassigned" "$(printf '%s' "$ping_unassigned" | tail -3 | tr '\n' ' ')"
    fi

    # IPv6 traceroute: direct (1 hop) and relayed (2 hops with fd81:a0f3:8d5a:3::).
    local tr_direct hops_d
    tr_direct="$(lab_compose exec -T node_a traceroute -6 -n -m 5 -w 2 "$b_ip6" 2>&1 | tr -d '\r' || true)"
    hops_d="$(printf '%s' "$tr_direct" | grep -c '^ *[0-9]' || true)"
    if [ "$hops_d" -eq 1 ] && printf '%s' "$tr_direct" | grep -qi "$b_ip6"; then
        pass_step "$label.traceroute6-direct"
    else
        fail_step "$label.traceroute6-direct" "hops=$hops_d out=$(printf '%s' "$tr_direct" | tr '\n' ' ')"
    fi

    local tr_relay hops_r first_r
    tr_relay="$(lab_compose exec -T node_a traceroute -6 -n -m 5 -w 2 "$r_ip6" 2>&1 | tr -d '\r' || true)"
    hops_r="$(printf '%s' "$tr_relay" | grep -c '^ *[0-9]' || true)"
    first_r="$(printf '%s' "$tr_relay" | grep -m1 '^ *[0-9]' || true)"
    if [ "$hops_r" -eq 2 ] && printf '%s' "$tr_relay" | grep -qi "$r_ip6" && printf '%s' "$first_r" | grep -qi 'fd81:a0f3:8d5a:3:'; then
        pass_step "$label.traceroute6-relay"
    else
        fail_step "$label.traceroute6-relay" "hops=$hops_r first=$first_r"
    fi

    # Doctor reports tun-ipv6 ok while IPv6 is enabled.
    local doc_verdict
    doc_verdict="$(lab_compose exec -T node_a "$LATCHET" --json --state-dir "$state" doctor 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin)
for c in d.get("checks", []):
    if c.get("name") == "tun-ipv6":
        print(c.get("verdict", ""))
        break
' 2>/dev/null)"
    if [ "$doc_verdict" = "ok" ]; then
        pass_step "$label.doctor-v6-ok"
    else
        fail_step "$label.doctor-v6-ok" "verdict=$doc_verdict"
    fi

    # Teardown restores device, IPv6 routes, /etc/hosts, and /etc/resolv.conf.
    lab_compose exec -T node_a "$LATCHET" down --state-dir "$state" >/dev/null 2>&1 || true
    local clean=false
    for _ in $(seq 1 40); do
        local hosts_after resolv_after
        hosts_after="$(lab_compose exec -T node_a md5sum /etc/hosts | tr -d '\r')"
        resolv_after="$(lab_compose exec -T node_a md5sum /etc/resolv.conf | tr -d '\r')"
        if [ "$hosts_after" = "$hosts_before" ] \
            && [ "$resolv_after" = "$resolv_before" ] \
            && ! lab_check node_a ip -o link show latchet0 \
            && ! lab_compose exec -T node_a sh -c "ip -6 route show | grep -q latchet0"; then
            clean=true
            break
        fi
        sleep 0.5
    done
    if [ "$clean" = true ]; then pass_step "$label.cleanup"; else fail_step "$label.cleanup" "leftovers"; fi
}

run_leg system ""
run_leg userspace "--tun-userspace"

# --- 2b. Default hosts-block mode (no --dns) writes IPv6 into /etc/hosts ---
hosts_before_h="$(lab_compose exec -T node_a md5sum /etc/hosts | tr -d '\r')"
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name a-hosts --tun --state-dir $STATE_HOSTS --json >/tmp/ip6-hosts.out 2>/tmp/ip6-hosts.log"
if lab_wait_for_text node_a /tmp/ip6-hosts.out '"event":"started"' 60; then
    hosts_v6_ok=false
    for _ in $(seq 1 30); do
        if lab_compose exec -T node_a sh -c "grep -qi '$b_ip6' /etc/hosts"; then
            hosts_v6_ok=true
            break
        fi
        sleep 0.5
    done
    if [ "$hosts_v6_ok" = true ]; then pass_step hosts-mode.hosts-v6; else fail_step hosts-mode.hosts-v6 missing; fi
    code_h=""
    for _ in $(seq 1 20); do
        code_h="$(lab_compose exec -T node_a curl -6 -sS --max-time 5 -o /dev/null -w "%{http_code}" "http://b.$SUFFIX:8000/" 2>/dev/null | tr -d '\r')"
        [ "$code_h" = "200" ] && break
        sleep 1
    done
    if [ "$code_h" = "200" ]; then pass_step hosts-mode.tcp-v6; else fail_step hosts-mode.tcp-v6 "http=$code_h"; fi
else
    fail_step hosts-mode.daemon "did not start"
fi
lab_compose exec -T node_a "$LATCHET" down --state-dir "$STATE_HOSTS" >/dev/null 2>&1 || true
for _ in $(seq 1 30); do
    [ "$(lab_compose exec -T node_a md5sum /etc/hosts | tr -d '\r')" = "$hosts_before_h" ] && break
    sleep 0.5
done

# --- 3. Host IPv6 disabled fallback + doctor warning -----------------------
docker rm -f "$NO6_CONTAINER" >/dev/null 2>&1 || true
docker run -d --rm --name "$NO6_CONTAINER" \
    --init \
    --cap-add NET_ADMIN \
    --device /dev/net/tun \
    --sysctl net.ipv6.conf.all.disable_ipv6=1 \
    --sysctl net.ipv6.conf.default.disable_ipv6=1 \
    --network "${LATCHET_LAB_PROJECT}_wan" \
    -v "$SECRETS:/lab-secrets:ro" \
    -v "$ROOT_DIR/target:/latchet-target:ro" \
    "${LATCHET_LAB_IMAGE:-latchet-lab:local}" sleep infinity >/dev/null 2>&1

docker exec -d "$NO6_CONTAINER" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name a-no6 --tun --state-dir $STATE_DIS --json >/tmp/ip6-dis.out 2>/tmp/ip6-dis.log"
dis_started=false
for _ in $(seq 1 60); do
    if docker exec "$NO6_CONTAINER" grep -qF '"event":"started"' /tmp/ip6-dis.out 2>/dev/null; then
        dis_started=true
        break
    fi
    sleep 0.5
done
if [ "$dis_started" = true ]; then
    pass_step disabled-v6-starts
    # IPv4 HTTP still works even with host IPv6 disabled.
    code4=""
    for _ in $(seq 1 20); do
        code4="$(docker exec "$NO6_CONTAINER" curl -4 -sS --max-time 5 -o /dev/null -w "%{http_code}" "http://b.$SUFFIX:8000/" 2>/dev/null | tr -d '\r')"
        [ "$code4" = "200" ] && break
        sleep 1
    done
    if [ "$code4" = "200" ]; then pass_step disabled-v6-ipv4-works; else fail_step disabled-v6-ipv4-works "http=$code4"; fi

    dis_verdict="$(docker exec "$NO6_CONTAINER" "$LATCHET" --json --state-dir "$STATE_DIS" doctor 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin)
for c in d.get("checks", []):
    if c.get("name") == "tun-ipv6":
        print(c.get("verdict", ""))
        break
' 2>/dev/null)"
    if [ "$dis_verdict" = "warn" ]; then
        pass_step disabled-v6-doctor-warn
    else
        fail_step disabled-v6-doctor-warn "verdict=$dis_verdict"
    fi
else
    docker exec "$NO6_CONTAINER" tail -20 /tmp/ip6-dis.log >&2 || true
    fail_step disabled-v6-starts "failed"
fi
docker exec "$NO6_CONTAINER" "$LATCHET" down --state-dir "$STATE_DIS" >/dev/null 2>&1 || true
docker rm -f "$NO6_CONTAINER" >/dev/null 2>&1 || true

# --- 4. Forged ip6 netmap is rejected with exact netmap_invalid error code --
lab_compose exec -T node_wan sh -c 'head -c 32 /dev/urandom > /lab-secrets/evil-ip6.seed'
lab_compose exec -T node_wan sh -c "$EVIL token --seed /lab-secrets/evil-ip6.seed --endpoint ${LATCHET_LAB_WAN_IP}:7401 > /lab-secrets/evil-ip6.token"
lab_exec_detached node_wan sh -c "$EVIL serve --listen 0.0.0.0:7401 --seed /lab-secrets/evil-ip6.seed --attack forged-ip6 >/tmp/evil-ip6.out 2>/tmp/evil-ip6.log"
sleep 0.7
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/evil-ip6.token) RUST_LOG=latchet_core=debug,latchet=info $NODE_WAIT --name node --seconds 5 >/tmp/forged-ip6.out 2>/tmp/forged-ip6.log"
sleep 6
forged_out="$(lab_compose exec -T node_a cat /tmp/forged-ip6.out 2>/dev/null || true)"
forged_log="$(lab_compose exec -T node_a cat /tmp/forged-ip6.log 2>/dev/null || true)"
if printf '%s' "$forged_out" | grep -qF '"map_version":2'; then
    fail_step forged-ip6-rejected "forged-map-applied"
elif python3 -c '
import json, sys
out, log = sys.argv[1], sys.argv[2]
event_ok = False
for line in out.splitlines():
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        doc = json.loads(line)
    except ValueError:
        continue
    if doc.get("event") == "netmap_rejected" and doc.get("code") == "netmap_invalid" and "IPv6 overlay address" in doc.get("message", ""):
        event_ok = True
        break
log_ok = (
    "code=netmap_invalid" in log
    and "an IPv6 overlay address does not match the one derived from the node key" in log
    and "the node rejected a network map" in log
)
sys.exit(0 if (event_ok or log_ok) else 1)
' "$forged_out" "$forged_log" 2>/dev/null; then
    pass_step "forged-ip6-rejected(netmap_invalid)"
else
    fail_step forged-ip6-rejected "$(printf '%s | %s' "$(printf '%s' "$forged_out" | tail -3 | tr '\n' ' ')" "$(printf '%s' "$forged_log" | tail -3 | tr '\n' ' ')")"
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
