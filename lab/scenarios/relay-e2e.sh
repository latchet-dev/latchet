#!/usr/bin/env bash
# relay-e2e: two nodes behind different NATs talk only through the relay.
# The listener sits behind port preserving NAT, the dialer behind symmetric NAT;
# a 100 MB payload is echoed and hashed on both ends, the chosen path must be the
# relay, and the capture on the relay host must not contain the payload pattern.
# Usage: lab/scenarios/relay-e2e.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

LISTEN="$(lab_binary node-listen)"
DIAL="$(lab_binary node-dial)"
WAITNODE="$(lab_binary node-wait)"
TOKEN=""

detail=""
ok=true

cleanup() {
    local service
    for service in node_wan node_a node_b; do
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT
# A scenario starts from a known state: recreate the topology so no helper from
# an earlier run can hold a port or a stale session.
lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1
for service in node_wan node_a node_b; do
    lab_compose exec -T "$service" rm -rf /tmp/srv /tmp/relay.key /tmp/relay.out /tmp/relay.log /tmp/server.log /tmp/listen.log /tmp/dial.log /tmp/wait.log /tmp/cap.pcap /tmp/out.log /tmp/dbg.log >/dev/null 2>&1 || true
done

# 1. Initialise the control plane on the WAN node. With LAB_LOCKED=1 the
# network is created with a network key, and the printed token is a locked one.
init_lock_args=""
if [ "$LAB_LOCKED" = "1" ]; then
    LAB_NETWORK_KEY=/lab-secrets/network.key
    init_lock_args="--lock --network-key-out $LAB_NETWORK_KEY"
fi
init_json="$(lab_control_init --listen 0.0.0.0:7300 --advertise ${LAB_NET_WAN}.20 $init_lock_args 2>&1)"
TOKEN="$(printf "%s" "$init_json" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"join_token\"])" 2>/dev/null)"
server_key="$(printf "%s" "$init_json" | python3 -c "import json,sys; print(json.load(sys.stdin).get('server_key') or '')" 2>/dev/null)"
# A cloud adapter may keep the signing key; only the embedded control plane and
# a lab relay need it here.
if [ -z "$TOKEN" ] || { ! lab_cloud_mode && [ -z "$server_key" ]; }; then
    lab_result "relay-e2e" false "server init did not produce a token and a server key"
    exit 1
fi
detail="${detail}server-init:ok;"
mkdir -p "$LAB_SECRETS_DIR"
printf %s "$TOKEN" | lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/join.token"


# 2. Start the control plane, or ask the cloud adapter for a running one, and
# wait until it is usable.
if ! lab_server_start; then
    lab_result "relay-e2e" false "the control plane did not start"
    exit 1
fi
detail="${detail}server-run:ok;"

# 3. The control plane embeds a relay and registers it in the network map, so
# the nodes receive it with their first map. A cloud adapter brings its own
# relay, so there is no local log line to wait for.
if ! lab_cloud_mode; then
    if ! lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 30; then
        lab_result "relay-e2e" false "the embedded relay did not start"
        exit 1
    fi
    detail="${detail}relay-ready:ok;"
else
    detail="${detail}relay-ready:cloud;"
fi

# 4. Extra negative checks around fake tickets are covered by the relay crate
# tests; here the data path is what matters.

# 5. Listener behind port preserving NAT.
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LISTEN --port 8000 --name api >/tmp/listen.log 2>&1"
if ! lab_wait_for_text node_a /tmp/listen.log "listening" 30; then
    lab_result "relay-e2e" false "the listener did not start"
    exit 1
fi
detail="${detail}listener:ok;"

# 6. Watch the path from the symmetric NAT side.
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $WAITNODE --name probe >/tmp/wait.log 2>&1"
sleep 6
if ! lab_wait_for_text node_b /tmp/wait.log "\"name\":\"api\"" 30; then
    lab_result "relay-e2e" false "the dialer never saw the listener in its network map"
    exit 1
fi

# 7. Capture on the relay host while a 100 MB payload crosses it. In cloud mode
# the relay belongs to the adapter's deployment, so there is nothing to capture
# on this host; the payload and path checks below still apply.
if ! lab_cloud_mode; then
    lab_exec_detached node_wan sh -c "timeout 520 tcpdump -i any -w /tmp/cap.pcap udp port 7301 >/dev/null 2>&1"
fi
sleep 1
lab_compose exec -T node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $DIAL --target api --port 8000 --bytes 104857600 --timeout 460 >/tmp/dial.log 2>&1"
dial_status=$?
sleep 1
lab_compose exec -T node_wan pkill -f tcpdump >/dev/null 2>&1 || true

if [ "$dial_status" -ne 0 ]; then
    detail="${detail}dial:FAIL;"
    ok=false
    lab_compose exec -T node_b tail -5 /tmp/dial.log >&2 || true
elif lab_compose exec -T node_b grep -qF "\"match\":true" /tmp/dial.log; then
    detail="${detail}dial-100mb-sha256:ok;"
else
    detail="${detail}dial:hash-mismatch;"
    ok=false
fi

# 8. The chosen path must be the relay (no direct path exists in this milestone).
if lab_compose exec -T node_b grep -qF "relay:" /tmp/wait.log; then
    detail="${detail}path-relay:ok;"
else
    detail="${detail}path-relay:FAIL;"
    ok=false
fi

# 9. The capture must contain traffic but none of the payload pattern. The
# capture only exists when this host ran the relay.
if lab_cloud_mode; then
    detail="${detail}capture:skipped-cloud;"
else
    captured="$(lab_compose exec -T node_wan sh -c "wc -c < /tmp/cap.pcap 2>/dev/null" | tr -d " " || echo 0)"
    plain="$(lab_compose exec -T node_wan sh -c "grep -c -a latchet-lab-pattern /tmp/cap.pcap 2>/dev/null || true" | tr -d " " || echo 0)"
    if [ "${captured:-0}" -gt 1000 ] && [ "${plain:-0}" = "0" ]; then
        detail="${detail}capture-ciphertext-only:ok;"
    else
        detail="${detail}capture:FAIL bytes=${captured:-0} plaintext_hits=${plain:-0};"
        ok=false
    fi
fi

lab_result "relay-e2e" "$ok" "$detail"
[ "$ok" = true ]
