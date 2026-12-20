#!/usr/bin/env bash
# tun-dns: TUN mode with the built-in name answerer, in both termination
# modes.
#
# node_b publishes a TCP echo service. node_c is the router connected to the
# customer network where http.corp.internal lives. node_a runs the daemon with
# --tun --dns=resolv-conf once per termination mode: the answerer address of the
# local block answers queries for the network suffix as well as for the host
# names the route covers, which the managed hosts file cannot express.
#
# The first leg runs the build default (the system-stack rewrite once it is the
# default); the second leg runs the userspace stack when the binary offers its
# opt-in flag. Both legs run the same checks.
#
# Steps, per leg (prefix "<leg>."):
#   resolver-installed   the resolver file and the routes point at the device
#   answers-suffix       the answerer returns a pinned address of the block for
#                        the peer, the same one the hosts file carries
#   refuses-other-names  a name outside the suffix is refused, not dropped
#   nxdomain-under-suffix a name under the suffix nobody owns does not exist
#   app-by-name          an application reaches the peer through the tunnel
#   routed-host-name     http.corp.internal is resolved and routed end to end
#   down, restore        stopping the daemon restores the resolver and hosts files
#
# Usage: lab/scenarios/tun-dns.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="tun-dns"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
SUFFIX="$(sed -n "s/^pub const DOMAIN_SUFFIX: &str = \"\(.*\)\";/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"
DATA="$LATCHET_LAB_DATA"
SECRETS="$LAB_SECRETS_DIR"
EXAMPLE="$ROOT_DIR/examples/customer-connector"
COMPOSE=(docker compose -p latchet-lab-customer-connector -f "$EXAMPLE/compose.yml")
CUSTOMER_NET="latchet-lab-customer-connector_customer"
STATE_B=/tmp/dns-b
CONNECTOR=/tmp/dns-connector
# The answerer address and the peer's address depend on the local block the
# TUN daemon chose; each leg reads them from its own daemon.
RESOLVER=""
peer_ip=""

detail=""
ok=true
pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }

done_state_dirs() {
    local dir
    for dir in /tmp/dns-a-*; do
        lab_compose exec -T node_a "$LATCHET" down --state-dir "$dir" >/dev/null 2>&1 || true
    done
}

cleanup() {
    # The systemd-resolved leg installs a recording resolvectl and the runtime
    # directory the daemon probes; neither may survive the scenario.
    lab_compose exec -T node_a sh -c 'rm -f /usr/local/bin/resolvectl; if [ -e /usr/bin/resolvectl.lab-real ]; then mv -f /usr/bin/resolvectl.lab-real /usr/bin/resolvectl; fi; rm -rf /run/systemd/resolve' >/dev/null 2>&1 || true
    ! declare -F stand_in_resolved_stop >/dev/null || stand_in_resolved_stop
    for service in node_a node_b node_c; do
        lab_compose exec -T "$service" sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    done
    done_state_dirs
    lab_compose exec -T node_b "$LATCHET" down --state-dir "$STATE_B" >/dev/null 2>&1 || true
    lab_compose exec -T node_c "$LATCHET" down --state-dir "$CONNECTOR" >/dev/null 2>&1 || true
    lab_compose exec -T node_b sh -c "pkill -9 -f '[t]cp_echo.py' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    docker network disconnect -f "$CUSTOMER_NET" ${LATCHET_LAB_PROJECT}-node-c >/dev/null 2>&1 || true
    "${COMPOSE[@]}" down >/dev/null 2>&1 || true
    lab_stop_helpers node_a node_b node_c
}
trap cleanup EXIT

if [ -z "$SUFFIX" ]; then
    lab_result "$SCENARIO" false "naming.rs has no suffix or reserved address"
    exit 1
fi
json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}
wait_registered() {
    local service="$1" name="$2" deadline=$((SECONDS + 90))
    local out
    while [ "$SECONDS" -lt "$deadline" ]; do
        out="$(lab_compose exec -T "$service" "$LATCHET" --json --state-dir "/tmp/$name" status 2>/dev/null || true)"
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
    echo "tun-dns: $name on $service did not register; status was: $out" >&2
    lab_compose exec -T "$service" tail -20 "/tmp/$name.log" >&2 2>/dev/null || true
    return 1
}

lab_reset || exit 1
# --- 0. The binary has to know the flags -----------------------------------
# The lab binaries are shared build artifacts; a tree that changed since they
# were built would make this scenario test the previous behaviour, so build them
# under the lab lock when the flags are missing.
if ! lab_compose exec -T node_a "$LATCHET" up --help 2>/dev/null | grep -q -- '--dns'; then
    if [[ ${LAB_PARALLEL:-0} == 1 ]]; then
        lab_result "$SCENARIO" false "the prebuilt CLI did not report --dns"
        exit 1
    fi
    echo "tun-dns: rebuilding lab binaries for --dns" >&2
    if ! bash "$LAB_DIR/build-binaries.sh" >/tmp/s28-build.log 2>&1; then
        tail -20 /tmp/s28-build.log >&2 || true
        lab_result "$SCENARIO" false "the lab binaries did not build"
        exit 1
    fi
fi
if ! lab_compose exec -T node_a "$LATCHET" up --help 2>/dev/null | grep -q -- '--dns'; then
    lab_result "$SCENARIO" false "the rebuilt latchet binary still has no --dns flag"
    exit 1
fi
USERS_FLAG=""
if lab_compose exec -T node_a "$LATCHET" up --help 2>/dev/null | grep -q -- '--tun-userspace'; then
    USERS_FLAG="--tun-userspace"
fi

# --- 1. Topology, control plane, keys -------------------------------------
mkdir -p "$SECRETS"
"${COMPOSE[@]}" up -d >/dev/null 2>&1 || { lab_result "$SCENARIO" false "the customer network did not start"; exit 1; }
# A previous run of the router example may have left node_c attached; the check
# below is what matters, not whether this call changed anything.
docker network connect "$CUSTOMER_NET" ${LATCHET_LAB_PROJECT}-node-c >/dev/null 2>&1 || true
if ! lab_compose exec -T node_c sh -c 'ip -o -4 addr show | grep -q "10.20.0.[0-9]*/"'; then
    lab_result "$SCENARIO" false "node_c was not attached to the customer network"
    exit 1
fi
if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
lab_compose exec -T node_c sh -c 'printf "nameserver 10.20.0.3\n" > /etc/resolv.conf' >/dev/null 2>&1

# Each line is one argument: --network-key and its path, or neither.
mapfile -t lock_args < <(lab_lock_args)
connector_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags router "${lock_args[@]}" | json_field token)"
echo_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags echo "${lock_args[@]}" | json_field token)"
saas_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags saas --reusable "${lock_args[@]}" | json_field token)"
if [ -z "$connector_token" ] || [ -z "$echo_token" ] || [ -z "$saas_token" ]; then
    lab_result "$SCENARIO" false "the join keys were not created"
    exit 1
fi
for pair in "connector:$connector_token" "echo:$echo_token" "saas:$saas_token"; do
    name="${pair%%:*}"
    token="${pair#*:}"
    printf '%s' "$token" | lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/dns-$name.token"
done

# --- 2. The service node and the router -----------------------------------
lab_exec_detached node_b sh -c "python3 -u /lab/tcp_echo.py server 8000 >/tmp/dns-tcp-echo.out 2>&1"
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/dns-echo.token) $LATCHET up --name b --state-dir $STATE_B --json >/tmp/dns-b.out 2>/tmp/dns-b.log"
if ! lab_wait_for_text node_b /tmp/dns-b.out '"event":"started"' 60; then
    lab_compose exec -T node_b tail -20 /tmp/dns-b.log >&2 || true
    lab_result "$SCENARIO" false "the service node did not start"
    exit 1
fi
lab_compose exec -T node_b "$LATCHET" expose add 8000 --target 127.0.0.1:8000 --state-dir "$STATE_B" >/tmp/dns-expose.out 2>&1 || true
lab_exec_detached node_c sh -c "LATCHET_JOIN=\$(cat /lab-secrets/dns-connector.token) $LATCHET up --name connector1 --state-dir $CONNECTOR --router --json >/tmp/dns-connector.out 2>/tmp/dns-connector.log"
if ! wait_registered node_c "dns-connector"; then
    lab_result "$SCENARIO" false "the router did not register"
    exit 1
fi

cat > "$SECRETS/dns-policy.json" <<'JSON'
{
  "rules": [
    {"src": ["tag:saas"], "dst": ["tag:echo"], "ports": ["tcp:8000"]}
  ],
  "tests": [],
  "endpoints": [],
  "routes": [
    {"name": "crm-db", "via": "node:connector1",
     "targets": ["10.20.0.5", "10.20.0.0/24", "*.corp.internal"],
     "ports": ["tcp:5432", "tcp:8080"],
     "src": ["tag:saas"]}
  ]
}
JSON
cp "$SECRETS/dns-policy.json" "$SECRETS/dns-policy-proposed.json"
proposal="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /lab-secrets/dns-policy-proposed.json 2>&1)"
proposal_id="$(printf '%s' "$proposal" | json_field id)"
if [ -z "$proposal_id" ]; then
    lab_result "$SCENARIO" false "the policy proposal failed: $proposal"
    exit 1
fi
if ! lab_embedded_policy_apply "$SERVER" "$DATA" "$proposal_id" "${lock_args[@]}" >/dev/null 2>&1; then
    lab_result "$SCENARIO" false "the policy was not applied"
    exit 1
fi

# The local block a TUN daemon runs on, as status shows it (tun.local_block).
tun_block() { # STATE
    lab_compose exec -T node_a "$LATCHET" --json --state-dir "$1" status 2>/dev/null | tr -d '\r' \
        | python3 -c 'import json,sys
try:
    print((json.load(sys.stdin).get("tun") or {}).get("local_block", ""))
except Exception:
    print("")'
}

# --- 3. One leg: start the daemon in one mode and run the checks ----------
run_leg() {
    local label="$1"
    local mode_args="$2"
    local state="/tmp/dns-a-$label"
    local out="/tmp/dns-a-$label.out"
    local log="/tmp/dns-a-$label.log"

    local hosts_before resolv_before
    hosts_before="$(lab_compose exec -T node_a md5sum /etc/hosts | tr -d "\r")"
    resolv_before="$(lab_compose exec -T node_a md5sum /etc/resolv.conf | tr -d "\r")"
    # The inner shell parses the DNS mode as a separate argument.
    lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/dns-saas.token) $LATCHET up --name a-$label --tun --dns=resolv-conf $mode_args --state-dir $state --json >$out 2>$log"
    if ! lab_wait_for_text node_a "$out" '"event":"started"' 60; then
        lab_compose exec -T node_a tail -20 "$log" >&2 || true
        fail_step "$label.daemon" "the daemon did not start"
        return
    fi

    local block prefix
    block="$(tun_block "$state")"
    prefix="${block%%.0.0/16}"
    RESOLVER="$prefix.255.53"
    local installed=false
    for _ in $(seq 1 40); do
        if [ -n "$block" ] && lab_compose exec -T node_a sh -c "grep -q 'nameserver $RESOLVER' /etc/resolv.conf \
            && ip route get $RESOLVER 2>/dev/null | grep -q latchet0 \
            && ip route show 2>/dev/null | grep -q '^$block dev latchet0'"; then
            installed=true
            break
        fi
        sleep 0.5
    done
    if [ "$installed" = true ]; then pass_step "$label.resolver-installed"; else
        fail_step "$label.resolver-installed" "$(lab_compose exec -T node_a sh -c 'grep nameserver /etc/resolv.conf; ip route show; ip route show' 2>/dev/null | tr '\n' ' ')"
        lab_compose exec -T node_a "$LATCHET" down --state-dir "$state" >/dev/null 2>&1 || true
        return
    fi

    # The range proxy tools use for fake addresses stays free of anything the
    # TUN mode installs.
    local taken
    taken="$(lab_compose exec -T node_a sh -c 'ip -4 route show table all; ip -4 addr show; ip -4 rule show' 2>/dev/null | grep -E '(^|[ \t])198\.(18|19)\.' | tr '\n' ' ')"
    if [ -z "$taken" ]; then pass_step "$label.fake-ip-range-untouched"; else
        fail_step "$label.fake-ip-range-untouched" "$taken"
    fi

    # Of 100.64.0.0/10 Latchet routes at most its own block 100.127.0.0/16. The
    # rest belongs to the host and its uplink: no route through the device, the
    # kernel's own included, covers a range there.
    local wide
    wide="$(lab_compose exec -T node_a sh -c 'ip -4 route show table all dev latchet0' 2>/dev/null | awk '{print $1}' | grep '/' | grep -v '/32$' | grep -E '^100\.(6[4-9]|[7-9][0-9]|10[0-9]|11[0-9]|12[0-6])\.' | tr '\n' ' ')"
    if [ -z "$wide" ]; then pass_step "$label.shared-range-not-captured"; else
        fail_step "$label.shared-range-not-captured" "$wide"
    fi

    # The peer's address is the one the hosts block names it with.
    peer_ip="$(lab_compose exec -T node_a getent ahostsv4 "b.$SUFFIX" 2>/dev/null | tr -d '\r' | awk 'NR==1 {print $1}')"
    case "$peer_ip" in
        "$prefix".6[4-9].*|"$prefix".[7-9][0-9].*|"$prefix".1[01][0-9].*|"$prefix".12[0-7].*) pass_step "$label.pinned-address" ;;
        *) fail_step "$label.pinned-address" "block=$block b=$peer_ip" ;;
    esac
    local online
    online="$(lab_compose exec -T node_a ping -c 3 -W 2 "$peer_ip" 2>&1 | tr -d "\r")"
    if printf '%s' "$online" | grep -q '3 received'; then pass_step "$label.ping-online"; else
        fail_step "$label.ping-online" "$(printf '%s' "$online" | tail -3 | tr '\n' ' ')"
    fi
    local session_rtt icmp_avg
    session_rtt="$(lab_compose exec -T node_a "$LATCHET" --json ping b --state-dir "$state" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("rtt_ms", ""))' 2>/dev/null)"
    icmp_avg="$(printf '%s' "$online" | sed -n 's/.*rtt min\/avg\/max\/mdev = [0-9.]*\/\([0-9.]*\)\/.*/\1/p')"
    if [ -n "$session_rtt" ] && [ -n "$icmp_avg" ] && awk -v a="$icmp_avg" -v r="$session_rtt" 'BEGIN { exit !(a * 2 >= r) }'; then
        pass_step "$label.ping-rtt"
    else
        fail_step "$label.ping-rtt" "icmp_avg=$icmp_avg session_rtt=$session_rtt"
    fi

    local unassigned
    unassigned="$(lab_compose exec -T node_a ping -c 3 -W 2 "$prefix.100.200" 2>&1 | tr -d "\r")"
    if printf '%s' "$unassigned" | grep -q '0 received'; then pass_step "$label.ping-unassigned"; else
        fail_step "$label.ping-unassigned" "$(printf '%s' "$unassigned" | tail -3 | tr '\n' ' ')"
    fi

    local answer
    answer="$(lab_compose exec -T node_a dig +short +time=3 +tries=2 "@$RESOLVER" "b.$SUFFIX" 2>/dev/null | tr -d "\r" | head -1)"
    if [ -n "$peer_ip" ] && [ "$answer" = "$peer_ip" ]; then pass_step "$label.answers-suffix"; else
        fail_step "$label.answers-suffix" "answer=$answer peer=$peer_ip"
    fi

    local refused
    refused="$(lab_compose exec -T node_a dig +time=3 +tries=1 "@$RESOLVER" example.com 2>&1 | grep -o 'status: [A-Z]*' | head -1)"
    if [ "$refused" = "status: REFUSED" ]; then pass_step "$label.refuses-other-names"; else
        fail_step "$label.refuses-other-names" "status=$refused"
    fi

    # A name under the suffix that nobody owns does not exist, so the system
    # tries its next search domain and never asks the public DNS.
    local missing
    missing="$(lab_compose exec -T node_a dig +time=3 +tries=1 "@$RESOLVER" "typo.$SUFFIX" 2>&1 | grep -o 'status: [A-Z]*' | head -1)"
    if [ "$missing" = "status: NXDOMAIN" ]; then pass_step "$label.nxdomain-under-suffix"; else
        fail_step "$label.nxdomain-under-suffix" "status=$missing"
    fi

    local by_name=""
    for _ in $(seq 1 20); do
        by_name="$(lab_compose exec -T node_a python3 - "$SUFFIX" <<'PY' 2>/dev/null | tail -1
import socket, sys
sock = socket.socket()
sock.settimeout(5)
try:
    sock.connect(("b." + sys.argv[1], 8000))
    sock.sendall(b"dns-name-ping")
    print(sock.recv(64).decode("latin-1"))
except OSError as error:
    print("error", error)
PY
)"
        case "$by_name" in dns-name-ping) break ;; *) sleep 1 ;; esac
    done
    if [ "$by_name" = "dns-name-ping" ]; then pass_step "$label.app-by-name"; else
        fail_step "$label.app-by-name" "reply=$by_name"
    fi

    local body=""
    for _ in $(seq 1 30); do
        body="$(lab_compose exec -T node_a curl -sS -m 10 "http://http.corp.internal:8080/dns" 2>/dev/null | tail -1)"
        case "$body" in *customer-http*) break ;; *) sleep 1 ;; esac
    done
    if printf '%s' "$body" | grep -q 'customer-http'; then pass_step "$label.routed-host-name"; else
        fail_step "$label.routed-host-name" "body=$body"
    fi

    # A peer that stopped must not be answered from the stale map.
    lab_compose exec -T node_b "$LATCHET" down --state-dir "$STATE_B" >/dev/null 2>&1 || true
    local offline
    offline="$(lab_compose exec -T node_a ping -c 3 -W 2 "$peer_ip" 2>&1 | tr -d "\r")"
    if printf '%s' "$offline" | grep -q '0 received'; then pass_step "$label.ping-offline"; else
        fail_step "$label.ping-offline" "$(printf '%s' "$offline" | tail -3 | tr '\n' ' ')"
    fi
    # Put the service node back for the next mode.
    lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/dns-echo.token) $LATCHET up --name b --state-dir $STATE_B --json >/tmp/dns-b.out 2>/tmp/dns-b.log"
    if ! wait_registered node_b "dns-b"; then
        fail_step "$label.ping-restart" "the service node did not register again"
    else
        lab_compose exec -T node_b "$LATCHET" expose add 8000 --target 127.0.0.1:8000 --state-dir "$STATE_B" >/dev/null 2>&1 || true
    fi

    if lab_compose exec -T node_a "$LATCHET" down --state-dir "$state" >/tmp/dns-down-$label.out 2>&1; then
        pass_step "$label.down"
    else
        fail_step "$label.down" "$(tail -3 /tmp/dns-down-$label.out | tr '\n' ' ')"
    fi
    local restored=false
    for _ in $(seq 1 40); do
        if [ "$(lab_compose exec -T node_a md5sum /etc/hosts | tr -d "\r")" = "$hosts_before" ] \
            && [ "$(lab_compose exec -T node_a md5sum /etc/resolv.conf | tr -d "\r")" = "$resolv_before" ] \
            && ! lab_check node_a ip -o link show latchet0 \
            && ! lab_compose exec -T node_a sh -c "ip route get $RESOLVER 2>/dev/null | grep -q latchet0"; then
            restored=true
            break
        fi
        sleep 0.5
    done
    if [ "$restored" = true ]; then pass_step "$label.restore"; else
        fail_step "$label.restore" "hosts/resolv.conf differ or the device is left behind"
    fi
}

# --- 3b. A systemd-resolved machine: per-link configuration ---------------
# Real systemd-resolved needs systemd as PID 1 and D-Bus, which the lab
# containers do not run. The equivalent environment the plan allows is a
# running resolver interface: /run/systemd/resolve exists and resolvectl is in a
# system directory (the daemon does not look for it through PATH first, so the
# recording one replaces the real one for the length of the leg). The
# recording resolvectl below stands in for that interface, so the
# branch that matters is exercised end to end: the daemon configures the link
# and never touches /etc/resolv.conf.
#
# The daemon also wants proof that the service runs: the runtime directory and
# resolvectl outlive a stopped service, so they do not show it. It asks the
# service manager first, which these containers do not have (systemctl cannot
# connect, so it gives no answer), and then reads the process list. A copy of
# sleep under that name, in the same PID namespace, is the stand-in process
# (the kernel takes the process name from the executable's file name).
stand_in_resolved_stop() {
    lab_compose exec -T node_a sh -c 'pkill -9 -x systemd-resolve >/dev/null 2>&1; rm -f /tmp/systemd-resolved; true' >/dev/null 2>&1 || true
}

run_systemd_leg() {
    local state="/tmp/dns-a-systemd"
    local out="/tmp/dns-a-systemd.out"
    local log="/tmp/dns-a-systemd.log"
    local calls="/tmp/resolvectl.log"

    lab_compose exec -T node_a sh -c "rm -f $calls" >/dev/null 2>&1
    if ! lab_compose exec -T node_a sh -c 'cp "$(command -v sleep)" /tmp/systemd-resolved' >/dev/null 2>&1 \
        || ! lab_exec_detached node_a /tmp/systemd-resolved 3600 \
        || ! lab_compose exec -T node_a sh -c 'sleep 0.5; pgrep -x systemd-resolve >/dev/null'; then
        fail_step "systemd.environment" "the stand-in systemd-resolved process could not be started"
        stand_in_resolved_stop
        return
    fi
    if ! lab_compose exec -T node_a sh -c 'mkdir -p /run/systemd/resolve \
        && { [ -e /usr/bin/resolvectl.lab-real ] || mv /usr/bin/resolvectl /usr/bin/resolvectl.lab-real; } \
        && cp /lab/resolvectl /usr/bin/resolvectl \
        && chmod 755 /usr/bin/resolvectl'; then
        fail_step "systemd.environment" "the recording resolvectl could not be installed"
        stand_in_resolved_stop
        return
    fi

    local hosts_before resolv_before
    hosts_before="$(lab_compose exec -T node_a md5sum /etc/hosts | tr -d "\r")"
    resolv_before="$(lab_compose exec -T node_a md5sum /etc/resolv.conf | tr -d "\r")"
    lab_exec_detached node_a sh -c "PATH=/usr/local/bin:\$PATH LATCHET_JOIN=\$(cat /lab-secrets/dns-saas.token) $LATCHET up --name a-systemd --tun --dns --state-dir $state --json >$out 2>$log"
    if ! lab_wait_for_text node_a "$out" '"event":"started"' 60; then
        lab_compose exec -T node_a tail -20 "$log" >&2 || true
        fail_step "systemd.daemon" "the daemon did not start"
    else
        # This daemon has its own state, so its own seed and pinned addresses.
        local block
        block="$(tun_block "$state")"
        RESOLVER="${block%%.0.0/16}.255.53"
        peer_ip="$(lab_compose exec -T node_a getent ahostsv4 "b.$SUFFIX" 2>/dev/null | tr -d '\r' | awk 'NR==1 {print $1}')"
        local installed=false
        for _ in $(seq 1 40); do
            if lab_compose exec -T node_a sh -c "grep -qE '^dns latchet[0-9]+ $RESOLVER$' $calls \
                && grep -qE '^domain latchet[0-9]+ ~$SUFFIX' $calls" \
                && [ "$(lab_compose exec -T node_a md5sum /etc/resolv.conf | tr -d "\r")" = "$resolv_before" ] \
                && ! lab_check node_a sh -c 'ls /etc/resolv.conf.latchet*.bak'; then
                installed=true
                break
            fi
            sleep 0.5
        done
        if [ "$installed" = true ]; then
            pass_step "systemd.resolver-installed"
        else
            fail_step "systemd.resolver-installed" "$(lab_compose exec -T node_a sh -c "cat $calls 2>/dev/null; echo ---; grep nameserver /etc/resolv.conf" 2>/dev/null | tr '\n' ' ')"
        fi

        local answer
        answer="$(lab_compose exec -T node_a dig +short +time=3 +tries=2 "@$RESOLVER" "b.$SUFFIX" 2>/dev/null | tr -d "\r" | head -1)"
        if [ -n "$peer_ip" ] && [ "$answer" = "$peer_ip" ]; then
            pass_step "systemd.answers-suffix"
        else
            fail_step "systemd.answers-suffix" "answer=$answer peer=$peer_ip"
        fi

        if lab_compose exec -T node_a "$LATCHET" down --state-dir "$state" >/tmp/dns-down-systemd.out 2>&1; then
            pass_step "systemd.down"
        else
            fail_step "systemd.down" "$(tail -3 /tmp/dns-down-systemd.out | tr '\n' ' ')"
        fi
        local restored=false
        for _ in $(seq 1 40); do
            if lab_compose exec -T node_a sh -c "grep -qE '^revert latchet[0-9]+$' $calls" \
                && [ "$(lab_compose exec -T node_a md5sum /etc/resolv.conf | tr -d "\r")" = "$resolv_before" ] \
                && [ "$(lab_compose exec -T node_a md5sum /etc/hosts | tr -d "\r")" = "$hosts_before" ] \
                && ! lab_check node_a ip -o link show latchet0; then
                restored=true
                break
            fi
            sleep 0.5
        done
        if [ "$restored" = true ]; then
            pass_step "systemd.restore"
        else
            fail_step "systemd.restore" "the link was not reverted or the files changed"
        fi
    fi
    lab_compose exec -T node_a sh -c 'rm -f /usr/local/bin/resolvectl; if [ -e /usr/bin/resolvectl.lab-real ]; then mv -f /usr/bin/resolvectl.lab-real /usr/bin/resolvectl; fi; rm -rf /run/systemd/resolve' >/dev/null 2>&1 || true
    stand_in_resolved_stop
}

# --- 4. Both termination modes --------------------------------------------
# The shared image installs systemd-resolved for the systemd service, but this
# container runs without it. Its packaged runtime directory is not a resolver.
if ! lab_compose exec -T node_a rm -rf /run/systemd/resolve; then
    lab_result "$SCENARIO" false "could not prepare the non-systemd resolver fixture"
    exit 1
fi
run_leg "default" ""
if [ -n "$USERS_FLAG" ]; then
    run_leg "userspace" "$USERS_FLAG"
else
    # Before the mode flag exists the build default is the only mode there is.
    pass_step "userspace.not-offered"
fi
run_systemd_leg

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
