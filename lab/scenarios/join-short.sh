#!/usr/bin/env bash
# join-short: joining with a short join key and its signed discovery document.
#
# Steps:
#   key-fits-one-line      admin key create --short prints a key of at most 80
#                          characters and writes the signed document
#   join-short             a node joins with the short key; the document is
#                          served over HTTPS with a self-signed certificate
#   restart-without-discovery
#                          with the HTTPS host stopped, the joined node restarts
#                          with the same key and reconnects from its state
#   tampered-rejected      a document whose control address was changed keeps
#                          its signature and is rejected as
#                          discovery_signature_invalid
#   other-key-rejected     a valid document signed by another server's key is
#                          rejected as discovery_key_mismatch
#   unreachable-rejected   a stopped HTTPS host and a name that does not resolve
#                          are both rejected as discovery_unreachable
#   secret-not-logged      no output or log of the node contains the secret part
#                          of the short key
#
# The discovery domain is a name only node_a resolves: the scenario writes it
# into node_a's /etc/hosts, pointing at the WAN host, where a small Python
# HTTPS server serves one directory.
#
# Usage: lab/scenarios/join-short.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SCENARIO="join-short"
DOMAIN="join.latchet.test"
WAN_ADDRESS="$LATCHET_LAB_WAN_IP"
WEB_ROOT="/tmp/j1-web"
DOC_PATH="$WEB_ROOT/.well-known/latchet-join"
OTHER_DATA="/tmp/j1-other"
JOIN_STATE="/tmp/j1-join"

ok=true
detail=""
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

node_online() {
    lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin node list 2>/dev/null | python3 -c "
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
    local deadline=$((SECONDS + ${2:-60}))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if [ "$(node_online "$1")" = "yes" ]; then return 0; fi
        sleep 0.3
    done
    return 1
}

# /etc/hosts is a bind mount inside the container, so it is rewritten in place.
set_domain() {
    lab_compose exec -T node_a sh -c \
        "grep -v '$DOMAIN' /etc/hosts > /tmp/j1-hosts; printf '%s $DOMAIN\\n' $WAN_ADDRESS >> /tmp/j1-hosts; cat /tmp/j1-hosts > /etc/hosts"
}

clear_domain() {
    lab_compose exec -T node_a sh -c \
        "grep -v '$DOMAIN' /etc/hosts > /tmp/j1-hosts; cat /tmp/j1-hosts > /etc/hosts"
}

stop_https() {
    lab_compose exec -T node_wan sh -c 'pkill -9 -f "[j]1-https.py" >/dev/null 2>&1; true' >/dev/null 2>&1 || true
}

# A static file host with a self-signed certificate. It answers HTTP/1.0 with a
# Content-Length, which is what an ordinary file host does.
start_https() {
    stop_https
    lab_compose exec -T node_wan sh -c "cat > /tmp/j1-https.py" <<'PY'
import functools, http.server, ssl, sys
root, cert, key = sys.argv[1:4]
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=root)
server = http.server.ThreadingHTTPServer(("0.0.0.0", 443), handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
PY
    lab_exec_detached node_wan sh -c \
        "python3 /tmp/j1-https.py $WEB_ROOT /tmp/j1-cert.pem /tmp/j1-key.pem >/tmp/j1-https.out 2>/tmp/j1-https.log"
    local deadline=$((SECONDS + 20))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_check node_wan sh -c "ss -ltn | grep -q ':443 '"; then return 0; fi
        sleep 0.2
    done
    lab_compose exec -T node_wan cat /tmp/j1-https.log >&2 2>/dev/null || true
    return 1
}

publish() { # FILE inside node_wan
    lab_compose exec -T node_wan sh -c "mkdir -p $WEB_ROOT/.well-known && cp $1 $DOC_PATH"
}

# Starts a node with the key in /lab-secrets/FILE in the foreground and prints
# its JSON output; a rejected key ends the process well before the timeout.
try_join() { # NAME KEY_FILE
    lab_compose exec -T node_a sh -c \
        "rm -rf /tmp/j1-try-$1; LATCHET_JOIN=\$(cat /lab-secrets/$2) timeout 40 $LATCHET --json up --name $1 --state-dir /tmp/j1-try-$1 >/tmp/j1-try-$1.out 2>/tmp/j1-try-$1.log; cat /tmp/j1-try-$1.out /tmp/j1-try-$1.log"
}

expect_code() { # STEP CODE NAME KEY_FILE
    local out
    out="$(try_join "$3" "$4" 2>&1)"
    if printf '%s' "$out" | grep -q "\"$2\""; then
        pass_step "$1"
    else
        fail_step "$1" "$(printf '%s' "$out" | tail -3 | tr '\n' ' ' | cut -c1-300)"
    fi
}

cleanup() {
    lab_compose exec -T node_a "$LATCHET" --state-dir "$JOIN_STATE" down >/dev/null 2>&1 || true
    stop_https
    lab_compose exec -T node_wan sh -c "pkill -9 -f '[j]1-other' >/dev/null 2>&1; rm -rf $OTHER_DATA $WEB_ROOT; true" >/dev/null 2>&1 || true
    lab_compose exec -T node_wan sh -c "rm -f /lab-secrets/j1-*.token; true" >/dev/null 2>&1 || true
    clear_domain >/dev/null 2>&1 || true
}
trap cleanup EXIT

lab_reset
if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
set_domain
lab_compose exec -T node_wan sh -c \
    "openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/j1-key.pem -out /tmp/j1-cert.pem -days 1 -subj /CN=$DOMAIN >/dev/null 2>&1" || {
    lab_result "$SCENARIO" false "the self-signed certificate could not be created"
    exit 1
}

# --- The key and the document ------------------------------------------------

created="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create \
    --short --discovery-domain "$DOMAIN" --discovery-out /tmp/j1-good.json 2>&1)"
key="$(printf '%s' "$created" | json_field token)"
secret_part="${key:9:26}"
if [ -n "$key" ] && [ "${#key}" -le 80 ] && [ "${key:0:9}" = "latchet1_" ] \
    && lab_check node_wan test -s /tmp/j1-good.json; then
    pass_step "key-fits-one-line"
    detail="${detail}key_chars:${#key};"
else
    fail_step "key-fits-one-line" "$(printf '%s' "$created" | tail -3 | tr '\n' ' ' | cut -c1-200)"
fi
printf '%s' "$key" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/j1-short.token'
# The same secret and fingerprint, pointed at a name nothing resolves.
printf '%s' "${key%%.$DOMAIN}.join.nowhere.test" \
    | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/j1-nowhere.token'

publish /tmp/j1-good.json
if ! start_https; then
    lab_result "$SCENARIO" false "the HTTPS host did not start"
    exit 1
fi

# --- Joining ------------------------------------------------------------------

lab_exec_detached node_a sh -c \
    "LATCHET_JOIN=\$(cat /lab-secrets/j1-short.token) $LATCHET up --name short-a --state-dir $JOIN_STATE >$JOIN_STATE.out 2>$JOIN_STATE.log"
if wait_online short-a 60; then
    pass_step "join-short"
else
    fail_step "join-short" "$(lab_compose exec -T node_a tail -3 "$JOIN_STATE.log" 2>/dev/null | tr '\n' ' ')"
fi

# A restart needs no document: the node already pins the server the key names.
stop_https
lab_compose exec -T node_a "$LATCHET" --state-dir "$JOIN_STATE" down >/dev/null 2>&1 || true
deadline=$((SECONDS + 20))
while [ "$SECONDS" -lt "$deadline" ] && [ "$(node_online short-a)" = "yes" ]; do sleep 0.3; done
lab_exec_detached node_a sh -c \
    "LATCHET_JOIN=\$(cat /lab-secrets/j1-short.token) $LATCHET up --name short-a --state-dir $JOIN_STATE >$JOIN_STATE.2.out 2>$JOIN_STATE.2.log"
if wait_online short-a 60; then
    pass_step "restart-without-discovery"
else
    fail_step "restart-without-discovery" "$(lab_compose exec -T node_a tail -3 "$JOIN_STATE.2.log" 2>/dev/null | tr '\n' ' ')"
fi
lab_compose exec -T node_a "$LATCHET" --state-dir "$JOIN_STATE" down >/dev/null 2>&1 || true

# --- Rejections -----------------------------------------------------------------

# The control address in the payload changes; the signature stays.
lab_compose exec -T node_wan python3 - /tmp/j1-good.json /tmp/j1-tampered.json "${LATCHET_LAB_PROXY_IP}:7300" <<'PY'
import base64, json, sys
doc = json.load(open(sys.argv[1]))
raw = doc["payload"] + "=" * (-len(doc["payload"]) % 4)
payload = json.loads(base64.urlsafe_b64decode(raw))
payload["u"] = [sys.argv[3]]
encoded = json.dumps(payload, separators=(",", ":")).encode()
doc["payload"] = base64.urlsafe_b64encode(encoded).decode().rstrip("=")
json.dump(doc, open(sys.argv[2], "w"))
PY
publish /tmp/j1-tampered.json
if start_https; then
    expect_code "tampered-rejected" "discovery_signature_invalid" tampered j1-short.token
else
    fail_step "tampered-rejected" "the HTTPS host did not start"
fi

# A second network on the same host signs a valid document with its own key.
lab_compose exec -T node_wan sh -c "rm -rf $OTHER_DATA; $SERVER --json --data $OTHER_DATA init --listen 127.0.0.1:7310 --no-relay --advertise $WAN_ADDRESS >/dev/null 2>&1"
lab_exec_detached node_wan sh -c "$SERVER --data $OTHER_DATA run >/tmp/j1-other.out 2>/tmp/j1-other.log"
deadline=$((SECONDS + 30))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_check node_wan test -S "$OTHER_DATA/admin.sock"; then break; fi
    sleep 0.3
done
lab_compose exec -T node_wan "$SERVER" --json --data "$OTHER_DATA" admin key create \
    --short --discovery-domain "$DOMAIN" --discovery-out /tmp/j1-other.json >/dev/null 2>&1
lab_compose exec -T node_wan sh -c "pkill -9 -f '[j]1-other' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
if lab_check node_wan test -s /tmp/j1-other.json; then
    publish /tmp/j1-other.json
    expect_code "other-key-rejected" "discovery_key_mismatch" otherkey j1-short.token
else
    fail_step "other-key-rejected" "the second network did not print a document"
fi

stop_https
expect_code "unreachable-rejected" "discovery_unreachable" stopped j1-short.token
out="$(try_join nowhere j1-nowhere.token 2>&1)"
if ! printf '%s' "$out" | grep -q '"discovery_unreachable"'; then
    fail_step "unreachable-rejected" "unresolvable name: $(printf '%s' "$out" | tail -2 | tr '\n' ' ' | cut -c1-200)"
fi

# Short secrets are base64url and may begin with '-'; keep grep from parsing them as flags.
if [ -n "$secret_part" ] && lab_compose exec -T node_a sh -c \
    "cat $JOIN_STATE.out $JOIN_STATE.log $JOIN_STATE.2.out $JOIN_STATE.2.log /tmp/j1-try-*.out /tmp/j1-try-*.log 2>/dev/null" \
    | grep -qF -- "$secret_part"; then
    fail_step "secret-not-logged" "the secret appears in a node output"
else
    pass_step "secret-not-logged"
fi

if [ "$ok" = true ]; then
    lab_result "$SCENARIO" true "$detail"
else
    lab_result "$SCENARIO" false "$detail"
fi
[ "$ok" = true ]
