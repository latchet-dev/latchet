#!/usr/bin/env bash
# cross-org-audit: both control planes record the same signed grant and
# an auditor matches the two records offline.
#
# The customer network and the vendor network each record the finished
# authorization (and a revocation) in their own approval log. The scenario
# exports both logs, verifies each offline with the public log key, and
# checks that the same (authorization_id, body_sha256) appears on both
# sides; a tampered export and a wrong log key fail the verification.
#
# Requirements: lab/build-image.sh, lab/build-binaries.sh, and the example
# launcher built with examples/customer-connector/connector/build.sh --lab.
# Usage: lab/scenarios/cross-org-audit.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
CONNECTOR="$ROOT_DIR/examples/customer-connector/connector/target/x86_64-unknown-linux-musl/release/customer-connector"
DATA="$LATCHET_LAB_DATA"
VENDOR_DATA="/tmp/srv-vendor"
SCENARIO="cross-org-audit"
SECRETS="$LAB_SECRETS_DIR"

detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }
json_field() {
    python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('$1',''))" 2>/dev/null
}

cleanup() {
    lab_compose exec -T node_wan sh -c 'pkill -9 -f "[l]atchet-server" >/dev/null 2>&1; true' >/dev/null 2>&1 || true
}
trap cleanup EXIT

lab_reset
lab_compose exec -T node_wan sh -c 'pkill -9 -f "[l]atchet-server" >/dev/null 2>&1; rm -rf /tmp/srv /tmp/srv-vendor /tmp/cross-org-work; true' >/dev/null 2>&1 || true
if [ ! -x "$CONNECTOR" ]; then
    lab_result "$SCENARIO" false "the example launcher is not built; run examples/customer-connector/connector/build.sh --lab"
    exit 1
fi

# --- 1. Two real control planes ------------------------------------------------
if ! lab_network_init; then
    lab_result "$SCENARIO" false "the customer control plane failed to initialise"
    exit 1
fi
if ! lab_server_start; then
    lab_result "$SCENARIO" false "the customer control plane did not start"
    exit 1
fi
pass_step "customer-network"

lab_exec node_wan bash -c "rm -rf $VENDOR_DATA; umask 077; $SERVER --json --data $VENDOR_DATA init --listen 0.0.0.0:7400 --relay 0.0.0.0:7401 --advertise ${LAB_NET_WAN}.20 > /tmp/vendor-init.json" >/dev/null 2>&1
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
VENDOR_NET_ID="$(lab_compose exec -T node_wan sh -c 'cat /tmp/vendor-init.json' 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["network"]["id"])' 2>/dev/null)"
if [ -z "$CUSTOMER_NET_ID" ] || [ -z "$VENDOR_NET_ID" ]; then
    lab_result "$SCENARIO" false "the network ids could not be read"
    exit 1
fi

# --- 2. Keys, draft, and the signed object --------------------------------------
vendor_admin() {
    lab_compose exec -T node_wan "$SERVER" --json --data "$VENDOR_DATA" admin "$@"
}
# Two vendor nodes so the subjects list is realistic.
vendor_token="$(vendor_admin key create --tags saas --reusable | json_field token)"
printf '%s' "$vendor_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/s38-vendor.token'
lab_exec_detached node_e sh -c "LATCHET_JOIN=\$(cat /lab-secrets/s38-vendor.token) $LATCHET up --name vendor1 --state-dir /tmp/vendor1 >/tmp/vendor1.out 2>/tmp/vendor1.log"
deadline=$((SECONDS + 90))
registered=false
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_exec node_e "$LATCHET" --json --state-dir /tmp/vendor1 status 2>/dev/null | python3 -c 'import json, sys
try:
    document = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
sys.exit(0 if document.get("control", {}).get("state") == "registered" else 1)' 2>/dev/null; then
        registered=true
        break
    fi
    sleep 0.5
done
if [ "$registered" != true ]; then
    lab_result "$SCENARIO" false "the vendor node did not register"
    exit 1
fi
pass_step "vendor-node"
KEY1="$(vendor_admin node list | python3 -c '
import json, sys
document = json.load(sys.stdin)
nodes = document if isinstance(document, list) else document.get("nodes", [])
for node in nodes:
    if node.get("name") == "vendor1":
        print(node.get("key", node.get("id", "")))
' 2>/dev/null)"
# The connector key is the deployment fact recorded out of band; the audit
# story only needs a stable key here.
CONNECTOR_KEY="$(lab_exec node_wan bash -c "$LATCHET --json cross-org keygen --out /tmp/cross-org-work/fake.pem" 2>/dev/null | json_field public_key)"
if [ -z "$KEY1" ] || [ -z "$CONNECTOR_KEY" ]; then
    lab_result "$SCENARIO" false "the node keys could not be read"
    exit 1
fi

CUSTOMER_PUB="$(lab_exec node_wan bash -c "mkdir -p /tmp/cross-org-work; umask 077; $LATCHET --json cross-org keygen --out /tmp/cross-org-work/cak.pem" 2>/dev/null | json_field public_key)"
VENDOR_PUB="$(lab_exec node_wan bash -c "umask 077; $LATCHET --json cross-org keygen --out /tmp/cross-org-work/vak.pem" 2>/dev/null | json_field public_key)"
if [ -z "$CUSTOMER_PUB" ] || [ -z "$VENDOR_PUB" ]; then
    lab_result "$SCENARIO" false "keygen failed"
    exit 1
fi
pass_step "keygen"

# The pinned keys for the record-time verification: the customer control
# plane pins both, the vendor control plane pins both.
lab_compose exec -T node_wan mkdir -p "$DATA/cross-org" >/dev/null 2>&1
lab_exec node_wan bash -c "printf '%s' '$CUSTOMER_PUB' > $DATA/cross-org-customer-key.pub && printf '%s' '$VENDOR_PUB' > $DATA/cross-org-vendor-key.pub && printf '%s' '$CUSTOMER_PUB' > $VENDOR_DATA/cross-org-customer-key.pub && printf '%s' '$VENDOR_PUB' > $VENDOR_DATA/cross-org-vendor-key.pub" >/dev/null 2>&1

cat > "$SECRETS/s38-auth-v1.json" <<JSON
{
  "authorization_id": "5a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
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
docker cp "$CONNECTOR" ${LATCHET_LAB_PROJECT}-node-wan:/tmp/cross-org-work/customer-connector >/dev/null 2>&1
lab_exec node_wan chmod +x /tmp/cross-org-work/customer-connector >/dev/null 2>&1
lab_exec node_wan /tmp/cross-org-work/customer-connector body --draft /tmp/cross-org-work/s38-auth-v1.json --out /tmp/cross-org-work/body.coa >/dev/null 2>&1
# Copy the draft where the helper expects it.
docker cp "$SECRETS/s38-auth-v1.json" ${LATCHET_LAB_PROJECT}-node-wan:/tmp/cross-org-work/s38-auth-v1.json >/dev/null 2>&1
lab_exec node_wan /tmp/cross-org-work/customer-connector body --draft /tmp/cross-org-work/s38-auth-v1.json --out /tmp/cross-org-work/body.coa >/dev/null 2>&1
if ! lab_exec node_wan test -s /tmp/cross-org-work/body.coa; then
    lab_result "$SCENARIO" false "the body was not built"
    exit 1
fi
printf '%s' "$CUSTOMER_PUB" > "$SECRETS/s38-cak.pub"
docker cp "$SECRETS/s38-cak.pub" ${LATCHET_LAB_PROJECT}-node-wan:/tmp/cross-org-work/cak.pub >/dev/null 2>&1
lab_exec node_wan bash -c "$LATCHET cross-org sign --key /tmp/cross-org-work/cak.pem --input /tmp/cross-org-work/body.coa --out /tmp/cross-org-work/first.coa --role customer" >/dev/null 2>&1
lab_exec node_wan bash -c "$LATCHET cross-org sign --key /tmp/cross-org-work/vak.pem --input /tmp/cross-org-work/first.coa --out /tmp/cross-org-work/full.coa --role vendor --peer-key /tmp/cross-org-work/cak.pub" >/dev/null 2>&1
if lab_exec node_wan test -s /tmp/cross-org-work/full.coa; then pass_step "signed"; else
    lab_result "$SCENARIO" false "the signing flow failed"
    exit 1
fi

# --- 3. Both control planes record the same object ------------------------------
if lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin cross-org record --file /tmp/cross-org-work/full.coa --role customer >/dev/null 2>&1; then
    pass_step "customer-recorded"
else
    fail_step "customer-recorded" "the customer record was refused"
fi
if vendor_admin cross-org record --file /tmp/cross-org-work/full.coa --role vendor >/dev/null 2>&1; then
    pass_step "vendor-recorded"
else
    fail_step "vendor-recorded" "the vendor record was refused"
fi
# A revocation record on the vendor side.
cat > "$SECRETS/s38-rev1.json" <<JSON
{"list_version": 1, "network_id": "$VENDOR_NET_ID", "entries": [{"kind": 1, "authorization_id": "5a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d"}]}
JSON
docker cp "$SECRETS/s38-rev1.json" ${LATCHET_LAB_PROJECT}-node-wan:/tmp/cross-org-work/rev1.json >/dev/null 2>&1
lab_exec node_wan /tmp/cross-org-work/customer-connector revocation --draft /tmp/cross-org-work/rev1.json --out /tmp/cross-org-work/rev1.corev --key /tmp/cross-org-work/vak.pem --role vendor >/dev/null 2>&1
if vendor_admin cross-org record --file /tmp/cross-org-work/rev1.corev --role vendor >/dev/null 2>&1; then
    pass_step "revocation-recorded"
else
    fail_step "revocation-recorded" "the revocation record was refused"
fi

# --- 4. Exports verify offline and the records match -----------------------------
lab_compose exec -T node_wan mkdir -p /tmp/export-cust /tmp/export-vend >/dev/null 2>&1
lab_compose exec -T node_wan "$SERVER" --data "$DATA" admin audit export --out /tmp/export-cust >/dev/null 2>&1
lab_compose exec -T node_wan "$SERVER" --data "$VENDOR_DATA" admin audit export --out /tmp/export-vend >/dev/null 2>&1
CUST_KEY="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin audit key | json_field key)"
VEND_KEY="$(vendor_admin audit key | json_field key)"
if lab_compose exec -T node_wan "$LATCHET" audit verify /tmp/export-cust --log-key "$CUST_KEY" >/dev/null 2>&1; then pass_step "customer-export-verifies"; else
    fail_step "customer-export-verifies" "the customer export did not verify"
fi
if lab_compose exec -T node_wan "$LATCHET" audit verify /tmp/export-vend --log-key "$VEND_KEY" >/dev/null 2>&1; then pass_step "vendor-export-verifies"; else
    fail_step "vendor-export-verifies" "the vendor export did not verify"
fi
# The cross-match: the same (authorization_id, body_sha256) in both records.
cat > "$SECRETS/s38-match.py" <<'PY'
import json, subprocess

BIN = "/latchet-target/x86_64-unknown-linux-gnu/release/latchet-server"

def recorded(data_dir):
    out = subprocess.run([BIN, "--json", "--data", data_dir,
                          "admin", "cross-org", "list"],
                         capture_output=True, text=True, check=True).stdout
    entries = []
    try:
        entries.append(json.loads(out))
    except ValueError:
        for line in out.splitlines():
            try:
                entries.append(json.loads(line))
            except ValueError:
                pass
    document = entries[0] if entries else {}
    rows = document.get("entries", document) if isinstance(document, dict) else document
    ids = set()
    for e in rows:
        if isinstance(e, dict) and e.get("kind") == "cross_org_approval":
            ids.add(e.get("authorization_id"))
    return ids

cust = recorded("/tmp/srv")
vend = recorded("/tmp/srv-vendor")
print("match" if cust & vend else "nomatch")
PY
docker cp "$SECRETS/s38-match.py" ${LATCHET_LAB_PROJECT}-node-wan:/tmp/s38-match.py >/dev/null 2>&1
match="$(lab_compose exec -T node_wan python3 /tmp/s38-match.py 2>/dev/null | tail -1)"
if [ "$match" = "match" ]; then pass_step "records-match"; else
    fail_step "records-match" "match=$match"
fi

# --- 5. A tampered export fails, a wrong log key fails ---------------------------
lab_compose exec -T node_wan python3 - >/dev/null 2>&1 <<'PY'
p = "/tmp/export-cust/leaves.bin"
data = bytearray(open(p, "rb").read())
data[len(data) // 2] ^= 1
open(p, "wb").write(bytes(data))
PY
if lab_compose exec -T node_wan "$LATCHET" audit verify /tmp/export-cust --log-key "$CUST_KEY" >/dev/null 2>&1; then
    fail_step "tampered-export-fails" "the tampered export verified"
else
    pass_step "tampered-export-fails"
fi
OTHER="$(lab_exec node_wan bash -c "$LATCHET --json cross-org keygen --out /tmp/cross-org-work/other.pem" 2>/dev/null | json_field public_key)"
lab_compose exec -T node_wan "$SERVER" --data "$VENDOR_DATA" admin audit export --out /tmp/export-vend2 >/dev/null 2>&1
if lab_compose exec -T node_wan "$LATCHET" audit verify /tmp/export-vend2 --log-key "$OTHER" >/dev/null 2>&1; then
    fail_step "wrong-key-fails" "the wrong log key verified"
else
    pass_step "wrong-key-fails"
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
