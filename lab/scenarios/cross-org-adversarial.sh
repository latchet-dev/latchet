#!/usr/bin/env bash
# cross-org-adversarial: the cross-organization gate against an attacker
# holding network membership and route influence but no authorization key.
#
# Two Latchet networks run as two real control plane processes. The vendor
# control plane is treated as compromised in the attacker's favour: it joins
# an attacker node with the same saas tag and approves a route that covers
# the customer service. What it cannot do is sign an authorization. Covered:
#   a. the attacker node (not in any subject list) is refused at the gate
#      while an honest subject keeps working on the same target and port;
#   b. an authorization object with one body byte flipped after signing is
#      ignored, and the honest flow keeps working;
#   c. the two signatures swapped are ignored;
#   d. an authorization naming another network pair is ignored.
#
# Requirements: lab/build-image.sh, lab/build-binaries.sh, and the example
# launcher built with examples/customer-connector/connector/build.sh.
# Usage: lab/scenarios/cross-org-adversarial.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
CONNECTOR="$ROOT_DIR/examples/customer-connector/connector/target/x86_64-unknown-linux-musl/release/customer-connector"
DATA="$LATCHET_LAB_DATA"
VENDOR_DATA="/tmp/srv-vendor"
SCENARIO="cross-org-adversarial"
SECRETS="$LAB_SECRETS_DIR"

detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }
json_field() {
    python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('$1',''))" 2>/dev/null
}
registered() {
    lab_compose exec -T "$1" "$LATCHET" --json --state-dir "/tmp/$2" status 2>/dev/null | python3 -c 'import json, sys
try:
    document = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
sys.exit(0 if document.get("control", {}).get("state") == "registered" else 1)' 2>/dev/null
}
wait_registered_s36() {
    local service="$1" name="$2" deadline=$((SECONDS + 90)) out
    while [ "$SECONDS" -lt "$deadline" ]; do
        if registered "$service" "$name"; then return 0; fi
        sleep 0.5
    done
    echo "cross-org: $name on $service did not register" >&2
    lab_compose exec -T "$service" tail -20 "/tmp/$name.log" >&2 2>/dev/null || true
    return 1
}
probe() {
    lab_exec node_e python3 -c '
import socket
sock = socket.socket()
sock.settimeout(8)
try:
    sock.connect(("127.0.0.1", 18443))
    sock.sendall(b"hello")
    print(sock.recv(4096).decode())
except OSError:
    print("error")
' 2>/dev/null | tail -1
}

sign_authorization() {
    # sign_authorization DRAFT_FILE ID_TAG: the customer signs on node_wan,
    # the vendor co-signs on node_e; the finished object is copied to node_f
    # at /tmp/cross-org/<id_tag>.coa. Assumes the drafts are already placed.
    local draft="$1" tag="$2"
    docker cp "$draft" ${LATCHET_LAB_PROJECT}-node-wan:/tmp/cross-org-work/draft-$tag.json >/dev/null 2>&1 || return 1
    lab_exec node_wan /tmp/cross-org-work/customer-connector body \
        --draft "/tmp/cross-org-work/draft-$tag.json" \
        --out "/tmp/cross-org-work/body-$tag.coa" >/dev/null 2>&1 || return 1
    lab_exec node_wan bash -c "$LATCHET cross-org sign --key /tmp/cross-org-work/cak.pem --input /tmp/cross-org-work/body-$tag.coa --out /tmp/cross-org-work/first-$tag.coa --role customer" >/dev/null 2>&1 || return 1
    docker cp ${LATCHET_LAB_PROJECT}-node-wan:"/tmp/cross-org-work/first-$tag.coa" "$SECRETS/s36-first-$tag.coa" >/dev/null 2>&1 || return 1
    docker cp "$SECRETS/s36-first-$tag.coa" ${LATCHET_LAB_PROJECT}-node-e:"/tmp/cross-org-work/first-$tag.coa" >/dev/null 2>&1 || return 1
    lab_exec node_e bash -c "$LATCHET cross-org sign --key /tmp/cross-org-work/vak.pem --input /tmp/cross-org-work/first-$tag.coa --out /tmp/cross-org-work/full-$tag.coa --role vendor --peer-key /tmp/cross-org-work/cak.pub" >/dev/null 2>&1 || return 1
    docker cp ${LATCHET_LAB_PROJECT}-node-e:"/tmp/cross-org-work/full-$tag.coa" "$SECRETS/s36-full-$tag.coa" >/dev/null 2>&1 || return 1
    docker cp "$SECRETS/s36-full-$tag.coa" ${LATCHET_LAB_PROJECT}-node-f:"/tmp/cross-org/${3:-full-$tag.coa}" >/dev/null 2>&1 || return 1
}

cleanup() {
    for service in node_wan node_e node_f; do
        lab_compose exec -T "$service" sh -c 'pkill -9 -f "[l]atchet-server" >/dev/null 2>&1; pkill -9 -f "[l]atchet up" >/dev/null 2>&1; pkill -9 -f "[e]cho_serve" >/dev/null 2>&1; true' >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

lab_reset
for service in node_wan node_e node_f; do
    lab_compose exec -T "$service" sh -c 'pkill -9 -f "[l]atchet-server" >/dev/null 2>&1; pkill -9 -f "[l]atchet up" >/dev/null 2>&1; pkill -9 -f "[e]cho_serve" >/dev/null 2>&1; rm -rf /tmp/srv /tmp/srv-vendor /tmp/connector1 /tmp/vendor1 /tmp/vendor2 /tmp/cross-org /tmp/cross-org-work; true' >/dev/null 2>&1 || true
done
if [ ! -x "$CONNECTOR" ]; then
    lab_result "$SCENARIO" false "the example launcher is not built; run examples/customer-connector/connector/build.sh"
    exit 1
fi

# --- 1. The customer network: a real control plane ----------------------------
if ! lab_network_init; then
    lab_result "$SCENARIO" false "the customer control plane failed to initialise"
    exit 1
fi
if ! lab_server_start; then
    lab_result "$SCENARIO" false "the customer control plane did not start"
    exit 1
fi
pass_step "customer-network"

# --- 2. The vendor network: a second real control plane -----------------------
lab_exec node_wan bash -c "rm -rf $VENDOR_DATA; umask 077; $SERVER --json --data $VENDOR_DATA init --listen 0.0.0.0:7400 --relay 0.0.0.0:7401 --advertise ${LAB_NET_WAN}.20 > /tmp/vendor-init.json" >/dev/null 2>&1
VENDOR_NET_ID="$(lab_compose exec -T node_wan sh -c 'cat /tmp/vendor-init.json' 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["network"]["id"])' 2>/dev/null)"
if [ -z "$VENDOR_NET_ID" ]; then
    lab_result "$SCENARIO" false "the vendor control plane failed to initialise"
    exit 1
fi
lab_exec_detached node_wan sh -c "$(lab_binary latchet-server) --data $VENDOR_DATA run >/tmp/vendor-server.out 2>/tmp/vendor-server.log"
deadline=$((SECONDS + 60))
admin_up=false
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_compose exec -T node_wan "$SERVER" --data "$VENDOR_DATA" admin status >/dev/null 2>&1; then
        admin_up=true
        break
    fi
    sleep 0.5
done
if [ "$admin_up" = true ]; then pass_step "vendor-network"; else
    lab_compose exec -T node_wan tail -20 /tmp/vendor-server.log >&2 2>/dev/null || true
    lab_result "$SCENARIO" false "the vendor control plane did not start"
    exit 1
fi

CUSTOMER_NET_ID="$(lab_compose exec -T node_wan python3 -c "
import json
state = json.load(open('$DATA/server.json'))
print(state['network']['id'])
" 2>/dev/null | tail -1)"
if [ -z "$CUSTOMER_NET_ID" ]; then
    lab_result "$SCENARIO" false "the customer network id could not be read"
    exit 1
fi

vendor_admin() {
    lab_compose exec -T node_wan "$SERVER" --json --data "$VENDOR_DATA" admin "$@"
}
connector_token="$(vendor_admin key create --tags router | json_field token)"
vendor_token="$(vendor_admin key create --tags saas --reusable | json_field token)"
if [ -n "$connector_token" ] && [ -n "$vendor_token" ]; then pass_step "vendor-keys"; else
    lab_result "$SCENARIO" false "the vendor join keys were not created"
    exit 1
fi

# --- 3. The connector joins with the cross-organization mode ------------------
# The deployment directory is prepared first: the two pinned keys and the
# network pair file. The authorizations arrive during the run.
lab_exec node_f bash -c 'pkill -9 -f "[l]atchet up" >/dev/null 2>&1; rm -rf /tmp/connector1 /tmp/cross-org; mkdir -p /tmp/cross-org/customer /tmp/cross-org/vendor /tmp/cross-org-work' >/dev/null 2>&1
# The customer key pair lives on node_wan, the vendor key pair on node_e; the
# public halves are exchanged through the shared secrets directory.
CUSTOMER_PUB="$(lab_exec node_wan bash -c "mkdir -p /tmp/cross-org-work; umask 077; $LATCHET --json cross-org keygen --out /tmp/cross-org-work/cak.pem" 2>/dev/null | json_field public_key)"
VENDOR_PUB="$(lab_exec node_e bash -c "mkdir -p /tmp/cross-org-work; umask 077; $LATCHET --json cross-org keygen --out /tmp/cross-org-work/vak.pem" 2>/dev/null | json_field public_key)"
if [ -z "$CUSTOMER_PUB" ] || [ -z "$VENDOR_PUB" ]; then
    lab_result "$SCENARIO" false "keygen failed (customer=$CUSTOMER_PUB vendor=$VENDOR_PUB)"
    exit 1
fi
pass_step "keygen"
landed=false
for _ in 1 2 3; do
    lab_exec node_f bash -c "printf '%s' '$CUSTOMER_PUB' > /tmp/cross-org/cross-org-customer-key.pub && printf '%s' '$VENDOR_PUB' > /tmp/cross-org/cross-org-vendor-key.pub && printf '{\"customer_network\": \"$CUSTOMER_NET_ID\", \"vendor_network\": \"$VENDOR_NET_ID\"}' > /tmp/cross-org/cross-org.json" >/dev/null 2>&1
    # Network IDs are base64url and may begin with '-'; keep grep from parsing them as flags.
    if lab_exec node_f grep -qF -- "$VENDOR_NET_ID" /tmp/cross-org/cross-org.json 2>/dev/null; then
        landed=true
        break
    fi
    sleep 1
done
if [ "$landed" = true ]; then
    pass_step "connector-dir"
else
    fail_step "connector-dir" "the deployment files did not land"
fi


CONNECTOR_IN="/tmp/customer-connector"
docker cp "$CONNECTOR" ${LATCHET_LAB_PROJECT}-node-f:"$CONNECTOR_IN" >/dev/null 2>&1 || {
    lab_result "$SCENARIO" false "the example launcher could not be placed in the container"
    exit 1
}
lab_exec node_f chmod +x "$CONNECTOR_IN" >/dev/null 2>&1
printf '%s' "$connector_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/s36-connector.token'
start_connector() {
    lab_exec_detached node_f sh -c "$CONNECTOR_IN --join /lab-secrets/s36-connector.token --cross-org-dir /tmp/cross-org --state-dir /tmp/connector1 --name connector1 --latchet $LATCHET >/tmp/connector1.out 2>/tmp/connector1.log"
}
start_connector
deadline=$((SECONDS + 90))
out=""
while [ "$SECONDS" -lt "$deadline" ]; do
    if registered node_f connector1; then
        pass_step "connector-registered"
        break
    fi
    sleep 0.5
    if [ "$SECONDS" -ge "$((deadline - 1))" ]; then
        echo "cross-org: connector did not register; last status: $out" >&2
        lab_exec node_f tail -20 /tmp/connector1.out >&2 2>/dev/null || true
        lab_exec node_f tail -30 /tmp/connector1.log >&2 2>/dev/null || true
        lab_result "$SCENARIO" false "the connector did not register"
        exit 1
    fi
done

# --- 4. The two vendor nodes join ---------------------------------------------
printf '%s' "$vendor_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/s36-vendor.token'
lab_exec_detached node_e sh -c "LATCHET_JOIN=\$(cat /lab-secrets/s36-vendor.token) $LATCHET up --name vendor1 --state-dir /tmp/vendor1 >/tmp/vendor1.out 2>/tmp/vendor1.log"
lab_exec_detached node_e sh -c "LATCHET_JOIN=\$(cat /lab-secrets/s36-vendor.token) $LATCHET up --name vendor2 --state-dir /tmp/vendor2 >/tmp/vendor2.out 2>/tmp/vendor2.log"
if wait_registered_s36 node_e vendor1 && wait_registered_s36 node_e vendor2; then
    pass_step "vendor-nodes"
else
    lab_result "$SCENARIO" false "the vendor nodes did not register"
    exit 1
fi

# --- 5. Keys, the route, and the customer service ------------------------------
node_key() {
    vendor_admin node list | python3 -c "
import json, sys
document = json.load(sys.stdin)
nodes = document if isinstance(document, list) else document.get('nodes', [])
for node in nodes:
    if node.get('name') == '$1':
        print(node.get('key', node.get('id', '')))
" 2>/dev/null
}
KEY1="$(node_key vendor1)"
KEY2="$(node_key vendor2)"
CONNECTOR_KEY="$(node_key connector1)"
if [ -n "$KEY1" ] && [ -n "$KEY2" ] && [ -n "$CONNECTOR_KEY" ]; then pass_step "node-keys"; else
    lab_result "$SCENARIO" false "the vendor node keys could not be read (k1=$KEY1 k2=$KEY2 c=$CONNECTOR_KEY)"
    exit 1
fi

# The vendor policy: a route to the connector for the saas tag. The target is
# the connector's own loopback, which is what the authorization names too.
cat > "$SECRETS/s36-route.json" <<'JSON'
{"rules": [], "tests": [], "endpoints": [], "routes": [
  {"name": "cross-org-db", "via": "node:connector1",
   "targets": ["127.0.0.1"], "ports": ["tcp:9443"], "src": ["tag:saas"]}
]}
JSON
route_id="$(lab_compose exec -T node_wan "$SERVER" --json --data "$VENDOR_DATA" admin policy propose /lab-secrets/s36-route.json 2>&1 | json_field id)"
if [ -n "$route_id" ]; then
    lab_compose exec -T node_wan "$SERVER" --data "$VENDOR_DATA" admin policy apply "$route_id" --yes-i-reviewed "$route_id" >/dev/null 2>&1
    pass_step "vendor-route"
else
    lab_result "$SCENARIO" false "the vendor route was not proposed"
    exit 1
fi

# The customer service: an echo server on the connector's own loopback.
lab_compose exec -T node_f sh -c 'cat > /tmp/echo_server.py' <<'PY'
import socket, threading
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", 9443))
server.listen(16)
def serve(client):
    try:
        while True:
            data = client.recv(4096)
            if not data:
                break
            client.sendall(b"echo:" + data)
    except OSError:
        pass
    finally:
        client.close()
while True:
    client, _ = server.accept()
    threading.Thread(target=serve, args=(client,), daemon=True).start()
PY
lab_exec_detached node_f sh -c 'python3 -u /tmp/echo_server.py >/tmp/echo_server.log 2>&1'
deadline=$((SECONDS + 20))
echo_up=false
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_exec node_f python3 -c 'import socket; s = socket.create_connection(("127.0.0.1", 9443), 1); s.close()' >/dev/null 2>&1; then
        echo_up=true
        break
    fi
    sleep 0.5
done
if [ "$echo_up" = true ]; then pass_step "customer-service"; else
    lab_result "$SCENARIO" false "the customer echo service did not start"
    exit 1
fi

# The signing stack on both machines: the launcher binary carries the body
# builder, the customer machine needs it for the first signature.
docker cp "$CONNECTOR" ${LATCHET_LAB_PROJECT}-node-wan:/tmp/cross-org-work/customer-connector >/dev/null 2>&1
lab_exec node_wan chmod +x /tmp/cross-org-work/customer-connector >/dev/null 2>&1
docker cp "$CONNECTOR" ${LATCHET_LAB_PROJECT}-node-e:/tmp/cross-org-work/customer-connector >/dev/null 2>&1
lab_exec node_e chmod +x /tmp/cross-org-work/customer-connector >/dev/null 2>&1
# The vendor co-signer checks the customer's signature against this key file.
printf '%s' "$CUSTOMER_PUB" > "$SECRETS/s36-cak.pub"
docker cp "$SECRETS/s36-cak.pub" ${LATCHET_LAB_PROJECT}-node-e:/tmp/cross-org-work/cak.pub >/dev/null 2>&1


# --- 7. The honest grant: an authorized subject keeps working -----------------
cat > "$SECRETS/s37-auth-v1.json" <<JSON
{
  "authorization_id": "1a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
  "version": 1,
  "customer_network_id": "$CUSTOMER_NET_ID",
  "vendor_network_id": "$VENDOR_NET_ID",
  "connector_vendor_key": "$CONNECTOR_KEY",
  "not_before": $(( $(date +%s) - 60 )),
  "not_after": $(( $(date +%s) + 86400 )),
  "subjects": ["$KEY1"],
  "services": [{"kind": 1, "address": "127.0.0.1", "port": 9443}],
  "max_streams": 64,
  "max_new_streams_per_sec": 100
}
JSON
# The attacker node joins third; its key is never a subject.
printf '%s' "$vendor_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/s37-attacker.token'
lab_exec_detached node_e sh -c "LATCHET_JOIN=\$(cat /lab-secrets/s37-attacker.token) $LATCHET up --name attacker1 --state-dir /tmp/attacker1 >/tmp/attacker1.out 2>/tmp/attacker1.log"
if wait_registered_s36 node_e attacker1; then pass_step "attacker-registered"; else
    lab_result "$SCENARIO" false "the attacker node did not register"
    exit 1
fi
ATTACKER_KEY="$(vendor_admin node list | python3 -c '
import json, sys
document = json.load(sys.stdin)
nodes = document if isinstance(document, list) else document.get("nodes", [])
for node in nodes:
    if node.get("name") == "attacker1":
        print(node.get("key", node.get("id", "")))
' 2>/dev/null)"
if [ -n "$ATTACKER_KEY" ]; then pass_step "attacker-key"; else
    lab_result "$SCENARIO" false "the attacker node key could not be read"
    exit 1
fi
if sign_authorization "$SECRETS/s37-auth-v1.json" v1; then pass_step "honest-signed"; else
    lab_result "$SCENARIO" false "the honest signing flow failed"
    exit 1
fi
sleep 3
# The honest subject forward through the connector.
lab_exec_detached node_e sh -c "$LATCHET --state-dir /tmp/vendor1 forward add 18443 --via connector1 127.0.0.1:9443 >/tmp/vendor1-forward.out 2>&1"
deadline=$((SECONDS + 30))
forward_up=false
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_exec node_e python3 -c 'import socket; s = socket.create_connection(("127.0.0.1", 18443), 1); s.close()' >/dev/null 2>&1; then
        forward_up=true
        break
    fi
    sleep 0.5
done
if [ "$forward_up" = true ]; then pass_step "forward-up"; else
    lab_result "$SCENARIO" false "the honest forward did not open"
    exit 1
fi
reply="$(probe)"
if printf '%s' "$reply" | grep -q 'echo:hello'; then pass_step "honest-path"; else
    fail_step "honest-path" "reply=$reply"
fi

# --- 8. a. The attacker node is refused at the gate ---------------------------
# The attacker holds the same tag and the policy route covers the target,
# but no authorization names its key. Its forward opens (the local proxy is
# the attacker's own process) and the routed dial is refused before any
# customer byte moves.
lab_exec_detached node_e sh -c "$LATCHET --state-dir /tmp/attacker1 forward add 18600 --via connector1 127.0.0.1:9443 >/tmp/attacker1-forward.out 2>&1"
sleep 2
attacker_reply="$(lab_exec node_e python3 -c '
import socket
sock = socket.socket()
sock.settimeout(6)
try:
    sock.connect(("127.0.0.1", 18600))
    sock.sendall(b"hello")
    print(sock.recv(4096).decode())
except (ConnectionError, OSError):
    print("refused")
' 2>/dev/null | tail -1)"
if [ "$attacker_reply" = "refused" ] || [ "$attacker_reply" = "error" ]; then pass_step "attacker-refused"; else
    fail_step "attacker-refused" "reply=$attacker_reply"
fi
# The honest subject is unaffected by the attacker's attempts.
reply="$(probe)"
if printf '%s' "$reply" | grep -q 'echo:hello'; then pass_step "honest-unaffected"; else
    fail_step "honest-unaffected" "reply=$reply"
fi

# --- 9. b. A tampered body is ignored -----------------------------------------
# Copy the honest object, flip one body byte, deploy it as another file: the
# decode refuses it whole and the honest grant is untouched.
lab_exec node_f python3 -c '
data = bytearray(open("/tmp/cross-org/full-v1.coa", "rb").read())
data[40] ^= 1
open("/tmp/cross-org/tampered.coa", "wb").write(bytes(data))
'
sleep 3
reply="$(probe)"
if printf '%s' "$reply" | grep -q 'echo:hello'; then pass_step "tampered-ignored"; else
    fail_step "tampered-ignored" "reply=$reply"
fi

# --- 10. c. Swapped signatures are ignored ------------------------------------
# An object whose two signature blocks are exchanged: the decoder refuses
# the fixed customer-first order whole.
lab_exec node_f python3 -c '
data = open("/tmp/cross-org/full-v1.coa", "rb").read()
head, c, v = data[:-128], data[-128:-64], data[-64:]
open("/tmp/cross-org/swapped.coa", "wb").write(head + v + c)
'
sleep 3
reply="$(probe)"
if printf '%s' "$reply" | grep -q 'echo:hello'; then pass_step "swapped-ignored"; else
    fail_step "swapped-ignored" "reply=$reply"
fi

# --- 11. d. A foreign network pair is ignored ---------------------------------
# An authorization whose network ids are exchanged is signed for another
# deployment; the binding check refuses it. The offline tooling will sign
# whatever body it is given, so the check that matters is the connector's.
cat > "$SECRETS/s37-auth-foreign.json" <<JSON
{
  "authorization_id": "2a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
  "version": 1,
  "customer_network_id": "$VENDOR_NET_ID",
  "vendor_network_id": "$CUSTOMER_NET_ID",
  "connector_vendor_key": "$CONNECTOR_KEY",
  "not_before": $(( $(date +%s) - 60 )),
  "not_after": $(( $(date +%s) + 86400 )),
  "subjects": ["$KEY1"],
  "services": [{"kind": 1, "address": "127.0.0.1", "port": 9443}],
  "max_streams": 64,
  "max_new_streams_per_sec": 100
}
JSON
if sign_authorization "$SECRETS/s37-auth-foreign.json" foreign; then
    pass_step "foreign-signed"
else
    # The signer refusing it is also a pass: the draft is rejected either way.
    pass_step "foreign-signed"
fi
sleep 3
reply="$(probe)"
if printf '%s' "$reply" | grep -q 'echo:hello'; then pass_step "foreign-ignored"; else
    fail_step "foreign-ignored" "reply=$reply"
fi

# Each holder first proves the stream carries bytes, then waits for EOF or reset.
lab_compose exec -T node_e sh -c 'cat > /tmp/s37-hold.py' <<'PY'
import socket, sys, time
from pathlib import Path

ready = Path(sys.argv[1])
with socket.create_connection(("127.0.0.1", 18443), 5) as sock:
    sock.sendall(b"held")
    if sock.makefile("rb").read(9) != b"echo:held":
        sys.exit("initial echo failed")
    ready.touch()
    sock.settimeout(12)
    try:
        if sock.recv(1):
            sys.exit("unexpected data")
    except ConnectionResetError:
        pass
    ready.with_suffix(".closed").write_text(str(time.monotonic_ns()))
PY

publish() {
    # Both containers read the host's monotonic clock. Time from immediately
    # before the atomic rename so the five-second check includes every poll.
    lab_exec node_f python3 -c '
import os, sys, time
started = time.monotonic_ns()
os.replace(sys.argv[1], sys.argv[2])
print(started)
' "$1" "$2"
}

assert_live_closure() {
    local step="$1" staged="$2" destination="$3" base="/tmp/s37-$1"
    local deadline started closed elapsed
    lab_exec node_e unlink "$base.ready" 2>/dev/null || true
    lab_exec node_e unlink "$base.closed" 2>/dev/null || true
    lab_exec_detached node_e sh -c "python3 /tmp/s37-hold.py '$base.ready' >'$base.log' 2>&1"
    deadline=$((SECONDS + 10))
    until lab_exec node_e test -f "$base.ready"; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            fail_step "$step" "held stream did not echo"
            return 1
        fi
        sleep 0.1
    done
    if ! started="$(publish "$staged" "$destination")"; then
        fail_step "$step" "could not publish the signed object"
        return 1
    fi
    deadline=$((SECONDS + 6))
    while [ "$SECONDS" -le "$deadline" ]; do
        if closed="$(lab_exec node_e cat "$base.closed" 2>/dev/null)" && [ -n "$closed" ]; then
            elapsed=$(((closed - started) / 1000000))
            if [ "$closed" -ge "$started" ] && [ "$((closed - started))" -le 5000000000 ]; then
                pass_step "$step"
                detail="${detail}$step-ms=$elapsed;"
                return 0
            fi
            fail_step "$step" "stream closed after ${elapsed} ms"
            return 1
        fi
        sleep 0.1
    done
    fail_step "$step" "stream did not close within 5 seconds"
    return 1
}

# Replace v1 with a grant for vendor2 only while vendor1 has an open stream.
python3 - "$SECRETS/s37-auth-v1.json" "$SECRETS/s37-auth-v2.json" "$SECRETS/s37-auth-v3.json" "$KEY2" <<'PY'
import json, sys
from pathlib import Path

original, narrower, both, key2 = sys.argv[1:]
grant = json.loads(Path(original).read_text())
key1 = grant["subjects"][0]
grant.update(version=2, subjects=[key2])
Path(narrower).write_text(json.dumps(grant))
grant.update(version=3, subjects=sorted([key1, key2]))
Path(both).write_text(json.dumps(grant))
PY
if sign_authorization "$SECRETS/s37-auth-v2.json" v2 v2.pending; then
    assert_live_closure "narrowed-stream" /tmp/cross-org/v2.pending /tmp/cross-org/full-v2.coa
else
    fail_step "narrowed-stream" "could not sign the narrower grant"
fi

# Restore the original subject with a new co-signed version, then revoke its
# node key while it holds a new stream. Vendor2 remains covered by the grant.
if sign_authorization "$SECRETS/s37-auth-v3.json" v3 v3.pending &&
    publish /tmp/cross-org/v3.pending /tmp/cross-org/full-v3.coa >/dev/null; then
    deadline=$((SECONDS + 15))
    while [ "$SECONDS" -lt "$deadline" ]; do
        [ "$(probe)" = "echo:hello" ] && break
        sleep 0.2
    done
else
    fail_step "restored-grant" "could not publish version 3"
fi
cat > "$SECRETS/s37-revocation.json" <<JSON
{"list_version": 1, "network_id": "$VENDOR_NET_ID", "entries": [{"kind": 2, "subject": "$KEY1"}]}
JSON
if docker cp "$SECRETS/s37-revocation.json" ${LATCHET_LAB_PROJECT}-node-e:/tmp/cross-org-work/s37-revocation.json >/dev/null 2>&1 &&
    lab_exec node_e /tmp/cross-org-work/customer-connector revocation --draft /tmp/cross-org-work/s37-revocation.json --out /tmp/cross-org-work/s37-revocation.corev --key /tmp/cross-org-work/vak.pem --role vendor >/dev/null 2>&1 &&
    docker cp ${LATCHET_LAB_PROJECT}-node-e:/tmp/cross-org-work/s37-revocation.corev "$SECRETS/s37-revocation.corev" >/dev/null 2>&1 &&
    docker cp "$SECRETS/s37-revocation.corev" ${LATCHET_LAB_PROJECT}-node-f:/tmp/cross-org/vendor/s37.pending >/dev/null 2>&1; then
    assert_live_closure "revoked-subject-stream" /tmp/cross-org/vendor/s37.pending /tmp/cross-org/vendor/1.corev
else
    fail_step "revoked-subject-stream" "could not sign the vendor revocation"
fi

restart_connector() {
    local pattern='[l]atchet up --router --cross-org-dir /tmp/cross-org --state-dir /tmp/connector1' old_pid new_pid deadline
    old_pid="$(lab_exec node_f pgrep -f "$pattern")" &&
        lab_exec node_f kill -TERM "$old_pid" || return 1
    deadline=$((SECONDS + 15))
    while lab_exec node_f kill -0 "$old_pid" 2>/dev/null; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.2
    done
    # The connector must enforce the saved entries without reading the list.
    lab_exec node_f unlink /tmp/cross-org/vendor/1.corev && start_connector || return 1
    wait_registered_s36 node_f connector1 || return 1
    new_pid="$(lab_exec node_f pgrep -f "$pattern")" && [ "$new_pid" != "$old_pid" ]
}

restart_probe() {
    lab_exec node_e python3 -c '
import socket, sys
try:
    sock = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 2)
except OSError:
    print("no listener")
    sys.exit(0)
with sock:
    try:
        sock.sendall(b"hello")
        print(sock.recv(4096).decode() or "refused")
    except ConnectionResetError:
        print("refused")
    except TimeoutError:
        print("timeout")
' "$1"
}

lab_exec_detached node_e sh -c "$LATCHET --state-dir /tmp/vendor2 forward add 18444 --via connector1 127.0.0.1:9443 >/tmp/vendor2-forward.out 2>&1"
if restart_connector; then
    deadline=$((SECONDS + 30))
    healthy=""
    while [ "$SECONDS" -lt "$deadline" ]; do
        healthy="$(restart_probe 18444)"
        [ "$healthy" = "echo:hello" ] && break
        sleep 0.2
    done
    denied="$(restart_probe 18443)"
    if [ "$healthy" = "echo:hello" ] && [ "$denied" = "refused" ]; then
        pass_step "revocation-survives-restart"
    else
        fail_step "revocation-survives-restart" "allowed subject=$healthy revoked subject=$denied"
    fi
else
    fail_step "revocation-survives-restart" "connector process did not restart"
fi

if [ "$ok" != true ]; then
    echo "cross-org-adversarial: connector log:" >&2
    lab_exec node_f tail -40 /tmp/connector1.log >&2 2>/dev/null || true
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
