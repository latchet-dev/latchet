#!/usr/bin/env bash
# relay-session: a removed node keeps its relayed session only until the relay ticket
# expires. The server is initialised with a short ticket lifetime through its
# explicit configuration; the default lifetime is unchanged.
#
# The scenario removes a node that is mid-transfer and then watches the
# transfer: the session may keep forwarding until the ticket expires (that is
# what the ticket bounds), and must stop forwarding at exp. It is about the
# expiry, not about the transfer finishing.
# Usage: lab/scenarios/relay-session.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SERVER="$(lab_binary latchet-server)"
DATA="/tmp/srv"
# Long enough to observe the expiry, short enough for one scenario run.
TICKET_LIFETIME=60
# Large enough that the relayed transfer cannot finish before the ticket
# expires; the check is about forwarding stopping at exp, not completion.
BYTES=268435456

detail=""
ok=true

cleanup() {
    local service
    for service in node_wan node_a node_b; do
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT
lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1
for service in node_wan node_a node_b; do
    lab_compose exec -T "$service" rm -rf /tmp/srv /tmp/server.log /tmp/listen.log /tmp/dial.log >/dev/null 2>&1 || true
done

# 1. Explicit short ticket lifetime. This is a server configuration value,
# not a new default: without the flag the lifetime stays one hour.
init_json="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" init --listen 0.0.0.0:7300 --advertise ${LAB_NET_WAN}.20 --ticket-lifetime-secs "$TICKET_LIFETIME" 2>&1)"
TOKEN="$(printf "%s" "$init_json" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"join_token\"])" 2>/dev/null)"
if [ -z "$TOKEN" ]; then
    lab_result "relay-session" false "server init with an explicit ticket lifetime failed"
    exit 1
fi
detail="${detail}server-init:ok;"
mkdir -p "$LAB_SECRETS_DIR"
printf %s "$TOKEN" | lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/join.token"

# 2. Control plane with its embedded relay.
lab_exec_detached node_wan sh -c "$SERVER --data $DATA run >/tmp/server.log 2>&1"
lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 30 || {
    lab_result "relay-session" false "the embedded relay did not start"
    exit 1
}
detail="${detail}relay-ready:ok;"

# 3. Listener and dialer: the transfer runs over the relay.
lab_node_start node_a node-listen api --port 8000 --control-events
if ! lab_wait_for_text node_a /tmp/node-listen-node_a.out "listening" 30; then
    lab_result "relay-session" false "the listener did not start"
    exit 1
fi
detail="${detail}listener:ok;"
lab_node_start node_b node-dial seed --target api --port 8000 --bytes "$BYTES" --timeout 300
for _ in $(seq 1 60); do
    if lab_compose exec -T node_b grep -q '"progress"' /tmp/node-dial-node_b.out 2>/dev/null; then break; fi
    sleep 0.5
done
if ! lab_compose exec -T node_b grep -q '"progress"' /tmp/node-dial-node_b.out 2>/dev/null; then
    lab_result "relay-session" false "the relayed transfer never started"
    exit 1
fi
detail="${detail}transfer-started:ok;"

# 4. Remove the listener from the network while the transfer is in flight.
if lab_compose exec -T node_b grep -qF '"match":true' /tmp/node-dial-node_b.out 2>/dev/null; then
    detail="${detail}transfer-finished-before-removal:FAIL;"
    ok=false
fi
control_attempts() {
    lab_compose exec -T node_a awk '/"event":"control_connecting"/ { count++ } END { print count+0 }' /tmp/node-listen-node_a.out
}
initial_attempts="$(control_attempts)"
if lab_compose exec -T node_wan "$SERVER" --data "$DATA" admin node remove api >/dev/null 2>&1; then
    detail="${detail}removed:ok;"
else
    detail="${detail}removed:FAIL;"
    ok=false
fi
if lab_wait_for_text node_a /tmp/node-listen-node_a.out '"code":"node_removed","event":"control_failed"' 10; then
    detail="${detail}control-failed:ok;"
else
    detail="${detail}control-failed:FAIL;"
    ok=false
fi
before="$(lab_compose exec -T node_b sh -c "grep -o '\"received_bytes\":[0-9]*' /tmp/node-dial-node_b.out | tail -1 | cut -d: -f2" | tr -d '\r')"

# 5. Wait past the ticket expiry plus a margin, then sample twice: no datagram
# may be forwarded for a session whose ticket has expired. Two samples keep a
# slow-but-running transfer from passing as stopped.
sleep $((TICKET_LIFETIME + 20))
at_exp="$(lab_compose exec -T node_b sh -c "grep -o '\"received_bytes\":[0-9]*' /tmp/node-dial-node_b.out | tail -1 | cut -d: -f2" | tr -d '\r')"
sleep 6
at_exp_later="$(lab_compose exec -T node_b sh -c "grep -o '\"received_bytes\":[0-9]*' /tmp/node-dial-node_b.out | tail -1 | cut -d: -f2" | tr -d '\r')"
if [ "${at_exp_later:-0}" != "${at_exp:-0}" ]; then
    detail="${detail}stopped-at-expiry:FAIL-still-forwarding after_exp=${at_exp:-?} later=${at_exp_later:-?};"
    ok=false
elif [ "${at_exp:-0}" -le 0 ]; then
    detail="${detail}stopped-at-expiry:FAIL-no-data-at-expiry;"
    ok=false
else
    detail="${detail}stopped-at-expiry:ok before=${before:-?} at_exp=${at_exp:-?};"
fi

if final_attempts="$(control_attempts)" && [ -n "$initial_attempts" ] && [ "$final_attempts" = "$initial_attempts" ]; then
    detail="${detail}no-reconnect:ok;"
else
    detail="${detail}no-reconnect:FAIL;"
    ok=false
fi
lab_result "relay-session" "$ok" "$detail"
[ "$ok" = true ]
