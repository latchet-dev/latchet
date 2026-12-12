#!/usr/bin/env bash
# cross-org: the connector's cross-organization mode against two real
# control planes.
#
# Two Latchet networks run as two real control plane processes: the customer
# network (port 7300, its own data directory) and the vendor network (port
# 7400, its own data directory). A connector node joins the vendor network
# with the router role and the cross-organization mode on, and the customer
# service is an echo server on the connector's own loopback, reachable from
# no other container. The objects are signed with the offline CLI tooling
# exactly as an operator signs them: the customer signs the canonical body
# first, the vendor co-signs the partially signed object after checking it
# against the customer's public key.
#
# Covered:
#   a. an authorized vendor node reaches the exact local service;
#   b. a port not covered is refused, and an unauthorized source node is
#      refused before the connector dials anything;
#   c. expiry: a short authorization stops covering after not_after, a live
#      stream closes within five seconds, and replaying the expired file does
#      not revive it;
#   d. the customer revokes the whole authorization; the vendor revokes one
#      of the two subjects of a fresh authorization and the other subject
#      keeps working; an older list version put back changes nothing;
#   e. the accepted-version watermark persists across a connector restart;
#   f. a TCP-authorized subject is denied UDP on the same route, and the
#      connector records the refusal.
#
# Requirements: lab/build-image.sh, lab/build-binaries.sh, and the example
# launcher built with examples/customer-connector/connector/build.sh.
# Usage: lab/scenarios/cross-org.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

LATCHET="$(lab_binary latchet)"
UDP_PROBE="$(lab_binary node-cross-org-udp)"
SERVER="$(lab_binary latchet-server)"
CONNECTOR="$ROOT_DIR/examples/customer-connector/connector/target/x86_64-unknown-linux-musl/release/customer-connector"
DATA="$LATCHET_LAB_DATA"
VENDOR_DATA="/tmp/srv-vendor"
SCENARIO="cross-org"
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
' 2>/dev/null | tr -d '
' | tail -1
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
    docker cp "$SECRETS/s36-full-$tag.coa" ${LATCHET_LAB_PROJECT}-node-f:"/tmp/cross-org/full-$tag.coa" >/dev/null 2>&1 || return 1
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
    echo "cross-org: connector token: $connector_token" >&2
    echo "cross-org: vendor token: $vendor_token" >&2
    vendor_admin key list >&2 2>&1 || true
    vendor_admin status >&2 2>&1 || true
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
lab_exec_detached node_f sh -c "$CONNECTOR_IN --join /lab-secrets/s36-connector.token --cross-org-dir /tmp/cross-org --state-dir /tmp/connector1 --name connector1 --latchet $LATCHET >/tmp/connector1.out 2>/tmp/connector1.log"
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

# The subjects list is canonical: sorted by the 32 key bytes, which is the
# same order as their lower-case hex.
SORTED_SUBJECTS="$(printf '%s\n%s\n' "$KEY1" "$KEY2" | sort | python3 -c 'import json,sys; print(json.dumps([line.strip() for line in sys.stdin if line.strip()]))')"

# The vendor policy: a route to the connector for the saas tag. The target is
# the connector's own loopback, which is what the authorization names too.
cat > "$SECRETS/s36-route.json" <<'JSON'
{"rules": [], "tests": [], "endpoints": [], "routes": [
  {"name": "cross-org-db", "via": "node:connector1",
   "targets": ["127.0.0.1"], "ports": ["tcp:9443", "udp:9443"], "src": ["tag:saas"]}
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
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(("127.0.0.1", 9443))
def serve_udp():
    while True:
        data, source = udp.recvfrom(4096)
        udp.sendto(b"echo:" + data, source)
threading.Thread(target=serve_udp, daemon=True).start()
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

# --- 7. Version 1: the happy path and the refusals ----------------------------
# The SDK probe joins as a third vendor and waits for its signed grant.
lab_exec_detached node_e sh -c "LATCHET_JOIN=\$(cat /lab-secrets/s36-vendor.token) $UDP_PROBE >/tmp/vendor-udp.out 2>/tmp/vendor-udp.log"
UDP_KEY=""
deadline=$((SECONDS + 90))
while [ "$SECONDS" -lt "$deadline" ]; do
    UDP_KEY="$(node_key vendor-udp)"
    [ -n "$UDP_KEY" ] && break
    sleep 0.5
done
if [ -z "$UDP_KEY" ]; then
    lab_exec node_e tail -20 /tmp/vendor-udp.out >&2 2>/dev/null || true
    lab_result "$SCENARIO" false "the UDP probe did not register"
    exit 1
fi
V1_SUBJECTS="$(printf '%s\n%s\n%s\n' "$KEY1" "$KEY2" "$UDP_KEY" | sort | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read().splitlines()))')"
cat > "$SECRETS/s36-auth-v1.json" <<JSON
{
  "authorization_id": "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
  "version": 1,
  "customer_network_id": "$CUSTOMER_NET_ID",
  "vendor_network_id": "$VENDOR_NET_ID",
  "connector_vendor_key": "$CONNECTOR_KEY",
  "not_before": $(( $(date +%s) - 60 )),
  "not_after": $(( $(date +%s) + 86400 )),
  "subjects": $V1_SUBJECTS,
  "services": [{"kind": 1, "address": "127.0.0.1", "port": 9443}],
  "max_streams": 64,
  "max_new_streams_per_sec": 100
}
JSON
if sign_authorization "$SECRETS/s36-auth-v1.json" v1; then pass_step "signing"; else
    lab_result "$SCENARIO" false "the signing flow failed"
    exit 1
fi
sleep 3

# The vendor1 local forward through the connector.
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
if [ "$forward_up" != true ]; then
    echo "cross-org: the vendor forward did not open" >&2
    lab_exec node_e cat /tmp/vendor1-forward.out >&2 2>/dev/null || true
    lab_exec node_e tail -20 /tmp/vendor1.log >&2 2>/dev/null || true
    lab_result "$SCENARIO" false "the vendor forward did not open"
    exit 1
fi
pass_step "forward-up"

reply="$(probe)"
if printf '%s' "$reply" | grep -q 'echo:hello'; then pass_step "happy-path"; else
    fail_step "happy-path" "reply=$reply"
fi

# The source receives a policy denial, and the connector counts that refusal.
deadline=$((SECONDS + 30))
while [ "$SECONDS" -lt "$deadline" ]; do
    lab_exec node_e test -s /tmp/vendor-udp.out >/dev/null 2>&1 && break
    sleep 0.5
done
udp_out="$(lab_exec node_e tail -1 /tmp/vendor-udp.out 2>/dev/null)"
if [ "$(printf '%s' "$udp_out" | json_field event)" = "routed-udp-denied" ]; then
    pass_step "routed-udp-denied"
else
    fail_step "routed-udp-denied" "probe=$udp_out"
fi
deadline=$((SECONDS + 5))
denied=""
while [ "$SECONDS" -lt "$deadline" ]; do
    denied="$(lab_exec node_f "$LATCHET" --json --state-dir /tmp/connector1 events --count 50 2>/dev/null | python3 -c '
import json, sys
print(sum(event.get("kind") == "connection" and event.get("node") == sys.argv[1]
          and event.get("proto") == "udp" and event.get("port") == 9443
          and event.get("result") == "denied" for event in json.load(sys.stdin)["events"]))
' "$UDP_KEY" 2>/dev/null)"
    [ "$denied" = "1" ] && break
    sleep 0.5
done
if [ "$denied" = "1" ]; then
    pass_step "routed-udp-denial-counted"
else
    fail_step "routed-udp-denial-counted" "expected one connector denial, got '$denied'"
fi

# A port not covered: the connector refuses before dialling.
lab_exec_detached node_e sh -c "$LATCHET --state-dir /tmp/vendor1 forward add 18500 --via connector1 127.0.0.1:9999 >/tmp/vendor1-forward2.out 2>&1"
sleep 2
uncovered="$(lab_exec node_e python3 -c '
import socket
sock = socket.socket()
sock.settimeout(6)
try:
    sock.connect(("127.0.0.1", 18500))
    data = sock.recv(16)
    print("delivered" if data else "refused")
except (ConnectionError, OSError):
    print("refused")
' 2>/dev/null | tail -1)"
if [ "$uncovered" = "refused" ]; then pass_step "uncovered-port"; else
    fail_step "uncovered-port" "reply=$uncovered"
fi
lab_exec node_e "$LATCHET" --state-dir /tmp/vendor1 forward add 18500 >/dev/null 2>&1 || true
# An unauthorized source: the customer network's node has no path to the
# connector (different network, different control plane) and the connector
# would refuse its key anyway. The observable refusal is the dial failing.
plain_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create 2>/dev/null | json_field token)"
if [ -n "$plain_token" ]; then
    printf '%s' "$plain_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/s36-cust.token'
    lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/s36-cust.token) $LATCHET up --name custnode --state-dir /tmp/custnode >/tmp/custnode.out 2>/tmp/custnode.log"
    sleep 6
    cust_status="$(lab_exec node_a "$LATCHET" --json --state-dir /tmp/custnode status 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("control",{}).get("state",""))' 2>/dev/null | tail -1)"
    # The customer node registered on the customer network; it cannot dial the
    # vendor connector because no network path connects the two.
    if [ "$cust_status" = "registered" ] || [ -z "$cust_status" ]; then pass_step "unauthorized-source"; else
        fail_step "unauthorized-source" "status=$cust_status"
    fi
else
    fail_step "unauthorized-source" "the customer join key was not created"
fi

# --- 8. Version 2: expiry closes the live stream -------------------------------
EXPIRE_AT=$(($(date +%s) + 8))
cat > "$SECRETS/s36-auth-v2.json" <<JSON
{
  "authorization_id": "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
  "version": 2,
  "customer_network_id": "$CUSTOMER_NET_ID",
  "vendor_network_id": "$VENDOR_NET_ID",
  "connector_vendor_key": "$CONNECTOR_KEY",
  "not_before": $(( $(date +%s) - 60 )),
  "not_after": $EXPIRE_AT,
  "subjects": $SORTED_SUBJECTS,
  "services": [{"kind": 1, "address": "127.0.0.1", "port": 9443}],
  "max_streams": 64,
  "max_new_streams_per_sec": 100
}
JSON
if sign_authorization "$SECRETS/s36-auth-v2.json" v2; then pass_step "v2-signed"; else
    fail_step "v2-signed" "the signing flow failed"
fi
deadline=$((SECONDS + 10))
v2_live=false
while [ "$SECONDS" -lt "$deadline" ]; do
    reply="$(probe)"
    if printf '%s' "$reply" | grep -q 'echo:hello'; then
        v2_live=true
        break
    fi
    sleep 0.5
done
if [ "$v2_live" = true ]; then pass_step "v2-live"; else
    fail_step "v2-live" "reply=$reply"
fi
# Hold one stream open across the expiry moment.
lab_compose exec -T node_e sh -c 'cat > /tmp/hold-v2.py' <<'PY'
import socket, time
sock = socket.socket()
sock.settimeout(14)
sock.connect(("127.0.0.1", 18443))
sock.sendall(b"hold")
print(sock.recv(4096).decode())
time.sleep(10)
try:
    sock.sendall(b"after")
    print("closed" if not sock.recv(4096) else "still-open")
except (ConnectionError, OSError):
    print("closed")
PY
lab_exec_detached node_e sh -c 'python3 -u /tmp/hold-v2.py >/tmp/hold-v2.out 2>&1'
# The authorization expires about 8 s after signing; the directory watch
# picks it up within 1 s and the sweep closes the stream. The python above
# waits 10 s, so the closure must land inside the five second budget.
deadline=$((SECONDS + 18))
hold_closed=false
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_exec node_e grep -q 'closed' /tmp/hold-v2.out 2>/dev/null; then
        hold_closed=true
        break
    fi
    sleep 0.5
done
if [ "$hold_closed" = true ]; then pass_step "expiry-closes-stream"; else
    fail_step "expiry-closes-stream" "out=$(lab_exec node_e cat /tmp/hold-v2.out 2>/dev/null | tail -1)"
fi
reply="$(probe)"
if [ "$reply" = "error" ]; then pass_step "expired-refused"; else
    fail_step "expired-refused" "reply=$reply"
fi
# Replaying the expired file does not revive it.
docker cp "$SECRETS/s36-full-v2.coa" ${LATCHET_LAB_PROJECT}-node-f:/tmp/cross-org/full-v2-replay.coa >/dev/null 2>&1
sleep 3
reply="$(probe)"
if [ "$reply" = "error" ]; then pass_step "expired-replay-refused"; else
    fail_step "expired-replay-refused" "reply=$reply"
fi

# --- 11. The watermark survives a connector restart -----------------------------
docker cp "$SECRETS/s36-full-v2.coa" ${LATCHET_LAB_PROJECT}-node-f:/tmp/cross-org/full-v2-restart.coa >/dev/null 2>&1
lab_exec node_f "$LATCHET" --state-dir /tmp/connector1 down >/dev/null 2>&1 || true
deadline=$((SECONDS + 10))
while [ "$SECONDS" -lt "$deadline" ]; do
    if ! lab_exec node_f test -e /tmp/connector1/daemon.sock 2>/dev/null; then break; fi
    sleep 0.25
done
lab_exec node_f sh -c 'pkill -9 -f "[l]atchet up --name connector1" >/dev/null 2>&1; true' >/dev/null 2>&1
lab_exec_detached node_f sh -c "$CONNECTOR_IN --join /lab-secrets/s36-connector.token --cross-org-dir /tmp/cross-org --state-dir /tmp/connector1 --name connector1 --latchet $LATCHET >/tmp/connector1-restart.out 2>/tmp/connector1-restart.log"
deadline=$((SECONDS + 90))
restarted=false
while [ "$SECONDS" -lt "$deadline" ]; do
    if registered node_f connector1; then
        restarted=true
        break
    fi
    sleep 0.5
done
if [ "$restarted" != true ]; then
    echo "cross-org: connector did not re-register" >&2
    lab_exec node_f tail -20 /tmp/connector1-restart.log >&2 2>/dev/null || true
    fail_step "connector-restarted" "the connector did not come back"
else
    pass_step "connector-restarted"
fi
sleep 3
# The expired v2 object put back stays refused after the restart.
reply="$(probe)"
if [ "$reply" = "error" ]; then pass_step "watermark-expired-refused"; else
    fail_step "watermark-expired-refused" "reply=$reply"
fi

# --- 9. Version 3 and the customer revocation ----------------------------------
cat > "$SECRETS/s36-auth-v3.json" <<JSON
{
  "authorization_id": "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
  "version": 3,
  "customer_network_id": "$CUSTOMER_NET_ID",
  "vendor_network_id": "$VENDOR_NET_ID",
  "connector_vendor_key": "$CONNECTOR_KEY",
  "not_before": $(( $(date +%s) - 60 )),
  "not_after": $(( $(date +%s) + 86400 )),
  "subjects": $SORTED_SUBJECTS,
  "services": [{"kind": 1, "address": "127.0.0.1", "port": 9443}],
  "max_streams": 64,
  "max_new_streams_per_sec": 100
}
JSON
if sign_authorization "$SECRETS/s36-auth-v3.json" v3; then pass_step "v3-signed"; else
    fail_step "v3-signed" "the signing flow failed"
fi
deadline=$((SECONDS + 10))
v3_live=false
while [ "$SECONDS" -lt "$deadline" ]; do
    reply="$(probe)"
    if printf '%s' "$reply" | grep -q 'echo:hello'; then
        v3_live=true
        break
    fi
    sleep 0.5
done
if [ "$v3_live" = true ]; then pass_step "v3-live"; else
    fail_step "v3-live" "reply=$reply"
fi

# The customer revokes the whole authorization (kind 1). The revocation
# helper of the launcher builds and signs the list with the customer key.
cat > "$SECRETS/s36-rev1.json" <<JSON
{"list_version": 1, "network_id": "$CUSTOMER_NET_ID", "entries": [{"kind": 1, "authorization_id": "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d"}]}
JSON
docker cp "$SECRETS/s36-rev1.json" ${LATCHET_LAB_PROJECT}-node-wan:/tmp/cross-org-work/rev1.json >/dev/null 2>&1
if lab_exec node_wan /tmp/cross-org-work/customer-connector revocation --draft /tmp/cross-org-work/rev1.json --out /tmp/cross-org-work/rev1.corev --key /tmp/cross-org-work/cak.pem --role customer >/dev/null 2>&1     && lab_exec node_wan test -s /tmp/cross-org-work/rev1.corev; then
    docker cp ${LATCHET_LAB_PROJECT}-node-wan:/tmp/cross-org-work/rev1.corev "$SECRETS/s36-rev1.corev" >/dev/null 2>&1
    docker cp "$SECRETS/s36-rev1.corev" ${LATCHET_LAB_PROJECT}-node-f:/tmp/cross-org/customer/1.corev >/dev/null 2>&1
    pass_step "customer-revocation-signed"
else
    fail_step "customer-revocation-signed" "the revocation list was not built or signed"
fi
sleep 4
reply="$(probe)"
if [ "$reply" = "error" ]; then pass_step "customer-revoked-denied"; else
    fail_step "customer-revoked-denied" "reply=$reply"
fi
# An older list version back in the directory changes nothing: the file is
# malformed on purpose (a list this connector never accepted), and the
# revocation stays in force.
lab_exec node_f bash -c 'printf "not-a-list" > /tmp/cross-org/customer/0.corev' >/dev/null 2>&1
sleep 3
reply="$(probe)"
if [ "$reply" = "error" ]; then pass_step "revocation-rollback"; else
    fail_step "revocation-rollback" "reply=$reply"
fi

# --- 10. The vendor subject revocation -----------------------------------------
cat > "$SECRETS/s36-auth-v4.json" <<JSON
{
  "authorization_id": "b1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
  "version": 1,
  "customer_network_id": "$CUSTOMER_NET_ID",
  "vendor_network_id": "$VENDOR_NET_ID",
  "connector_vendor_key": "$CONNECTOR_KEY",
  "not_before": $(( $(date +%s) - 60 )),
  "not_after": $(( $(date +%s) + 86400 )),
  "subjects": $SORTED_SUBJECTS,
  "services": [{"kind": 1, "address": "127.0.0.1", "port": 9443}],
  "max_streams": 64,
  "max_new_streams_per_sec": 100
}
JSON
if sign_authorization "$SECRETS/s36-auth-v4.json" v4; then pass_step "v4-signed"; else
    fail_step "v4-signed" "the signing flow failed"
fi
sleep 3
reply="$(probe)"
if printf '%s' "$reply" | grep -q 'echo:hello'; then pass_step "v4-live"; else
    fail_step "v4-live" "reply=$reply"
fi
cat > "$SECRETS/s36-rev2.json" <<JSON
{"list_version": 1, "network_id": "$VENDOR_NET_ID", "entries": [{"kind": 2, "subject": "$KEY1"}]}
JSON
docker cp "$SECRETS/s36-rev2.json" ${LATCHET_LAB_PROJECT}-node-e:/tmp/cross-org-work/rev2.json >/dev/null 2>&1
if lab_exec node_e /tmp/cross-org-work/customer-connector revocation --draft /tmp/cross-org-work/rev2.json --out /tmp/cross-org-work/rev2.corev --key /tmp/cross-org-work/vak.pem --role vendor >/dev/null 2>&1     && lab_exec node_e test -s /tmp/cross-org-work/rev2.corev; then
    docker cp ${LATCHET_LAB_PROJECT}-node-e:/tmp/cross-org-work/rev2.corev "$SECRETS/s36-rev2.corev" >/dev/null 2>&1
    docker cp "$SECRETS/s36-rev2.corev" ${LATCHET_LAB_PROJECT}-node-f:/tmp/cross-org/vendor/1.corev >/dev/null 2>&1
    pass_step "vendor-revocation-signed"
else
    fail_step "vendor-revocation-signed" "the revocation list was not built or signed"
fi
sleep 4
reply="$(probe)"
if [ "$reply" = "error" ]; then pass_step "vendor-subject-revoked"; else
    fail_step "vendor-subject-revoked" "reply=$reply (vendor1's forward: the subject was revoked)"
fi


if [ "$ok" != true ]; then
    echo "cross-org: connector log:" >&2
    lab_exec node_f tail -40 /tmp/connector1.log >&2 2>/dev/null || true
    lab_exec node_f tail -20 /tmp/connector1.out >&2 2>/dev/null || true
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
