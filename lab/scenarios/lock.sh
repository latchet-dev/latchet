#!/usr/bin/env bash
# lock: a locked network, and the attacks a malicious control plane can try.
#
# Part A runs the ordinary path on a locked network: init with a network key, a
# locked join key per node, a signed policy applied through the admin tooling,
# and a TCP transfer between two nodes. Part B points a node at the adversarial
# control plane in lab/evil-server, which serves crafted maps; every attack must
# be rejected or ignored, and the legitimate map must apply.
#
# Usage: lab/scenarios/lock.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

if [ -z "${LAB_NODE_LOG:-}" ]; then
    LAB_NODE_LOG="latchet_core=debug,latchet=info"
fi
export LAB_NODE_LOG

NODES="node_wan node_a"
detail=""
ok=true

cleanup() {
    local service
    for service in $NODES; do
        lab_stop_helpers "$service"
    done
    lab_compose exec -T node_wan pkill -f latchet-evil-server >/dev/null 2>&1 || true
}
trap cleanup EXIT

mark() {
    local name="$1" passed="$2"
    if [ "$passed" = true ]; then
        detail="$detail$name:ok;"
    else
        detail="$detail$name:FAIL;"
        ok=false
    fi
}

# Waits until a node log inside SERVICE contains PATTERN.
wait_log() {
    local service="$1" file="$2" pattern="$3" seconds="$4"
    if [ -z "$seconds" ]; then
        seconds=20
    fi
    local deadline=$((SECONDS + seconds))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T "$service" grep -qF "$pattern" "$file" 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# Starts one node with a specific locked token: lab_node_start always uses the
# shared /lab-secrets/join.token, and this scenario needs one token per node.
start_node_with_token() {
    local service="$1" token_file="$2" binary="$3" name="$4"
    shift 4
    lab_exec_detached "$service" sh -c "LATCHET_JOIN=\$(cat $token_file) RUST_LOG=$LAB_NODE_LOG $(lab_binary "$binary") --name $name $* >/tmp/$binary-$service.out 2>/tmp/$binary-$service.log"
}

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1

# --- Part A: the legitimate locked network ---------------------------------

if ! lab_network_init --lock --network-key-out /lab-secrets/network.key; then
    lab_result "lock" false "locked init failed"
    exit 1
fi
if lab_compose exec -T node_wan test -f /lab-secrets/network.key.proof; then
    mark key-proof-file true
else
    mark key-proof-file false
fi
if lab_compose exec -T node_wan python3 -c '
import glob, os, sys
key = open("/lab-secrets/network.key", "rb").read()[:48]
for path in glob.glob("/tmp/srv/*"):
    if os.path.isfile(path) and key in open(path, "rb").read():
        sys.exit(1)
sys.exit(0)
'; then
    mark key-not-in-data-dir true
else
    mark key-not-in-data-dir false
fi
if ! lab_server_start; then
    mark server-started false
fi

# Scans the running server's address space for the network key's private bytes.
# The key file is a raw PKCS#8 v2 ed25519 document: the 16-byte prefix is
# followed by the 32-byte private seed, and the document ends with the 32-byte
# public key. Only the whole document and the seed are needles; searching the
# public key would match every process that legitimately stores it.
mem_scan() {
    lab_compose exec -T node_wan python3 -c '
import glob, os, sys

key = open("/lab-secrets/network.key", "rb").read()
needles = [key]
if len(key) >= 48:
    needles.append(key[16:48])
# Match the server by its executable, not by a command-line substring: the
# shell that wraps it carries the words too and scanning the shell would miss
# the process the scan is about.
pids = []
for path in glob.glob("/proc/[0-9]*/exe"):
    try:
        exe = os.readlink(path)
    except OSError:
        continue
    if os.path.basename(exe) == "latchet-server":
        pids.append(path.split("/")[2])
if not pids:
    print("no-server", file=sys.stderr)
    sys.exit(2)
print("key_len=" + str(len(key)) + " pids=" + ",".join(pids))
scanned = 0
hits = 0
for pid in pids:
    try:
        regions = open(f"/proc/{pid}/maps").read().splitlines()
    except OSError as error:
        print(f"maps: {error}", file=sys.stderr)
        sys.exit(3)
    try:
        mem = open(f"/proc/{pid}/mem", "rb", 0)
    except OSError as error:
        print(f"mem: {error}", file=sys.stderr)
        sys.exit(3)
    with mem:
        for line in regions:
            fields = line.split()
            if len(fields) < 2 or "r" not in fields[1]:
                continue
            low, high = (int(part, 16) for part in fields[0].split("-"))
            if high <= low or high - low > 512 * 1024 * 1024:
                continue
            try:
                mem.seek(low)
                data = mem.read(high - low)
            except OSError:
                continue
            scanned += 1
            for needle in needles:
                if needle in data:
                    hits += 1
print(f"scanned={scanned} hits={hits}")
sys.exit(0 if hits == 0 else 1)
'
}
if mem_scan >/tmp/mem-scan-start.out 2>&1; then
    mark nk-not-in-server-memory-start true
    echo "nk-scan-start: $(cat /tmp/mem-scan-start.out | tr '\n' ' ')" >&2
    echo "nk-scan-start: $(cat /tmp/mem-scan-start.out | tr '\n' ' ')" >&2
else
    mark nk-not-in-server-memory-start false
    cat /tmp/mem-scan-start.out >&2 2>/dev/null || true
fi

# One locked join key per role, created and signed on the operator's machine.
# The output has to be written inside node_wan: the admin command runs there and
# the token is read back there, while a host-side redirect would drop the file
# outside the container.
# The api node's key fixes its name, so the name the policy resolves by is
# part of what the network key signed.
if lab_compose exec -T node_wan sh -c "$(lab_binary latchet-server) --json --data $LATCHET_LAB_DATA admin key create --network-key /lab-secrets/network.key --tags svc --name api --reusable > /lab-secrets/key-api.json"; then
    mark fixed-name-key-created true
else
    mark fixed-name-key-created false
fi
lab_compose exec -T node_wan python3 -c "
import json
d = json.load(open('/lab-secrets/key-api.json'))
open('/lab-secrets/join-api.token', 'w').write(d['token'])
"
lab_compose exec -T node_wan sh -c "$(lab_binary latchet-server) --json --data $LATCHET_LAB_DATA admin key create --network-key /lab-secrets/network.key --tags app --reusable > /lab-secrets/key-sender.json"
lab_compose exec -T node_wan python3 -c "
import json
d = json.load(open('/lab-secrets/key-sender.json'))
open('/lab-secrets/join-sender.token', 'w').write(d['token'])
"
if lab_compose exec -T node_wan grep -q 'lock_grant' /tmp/srv/server.json; then
    mark key-grant-stored true
else
    mark key-grant-stored false
fi

# A policy that lets tag:app reach tag:svc on TCP 8080, applied as a signed
# object produced on the operator's machine.
lab_compose exec -T node_wan sh -c 'cat > /tmp/policy.json <<JSON
{"rules":[{"src":["tag:app"],"dst":["tag:svc"],"ports":["tcp:8080"]}],"tests":[],"endpoints":[]}
JSON'
lab_compose exec -T node_wan "$(lab_binary latchet-server)" --json --data "$LATCHET_LAB_DATA" \
    admin policy propose /tmp/policy.json > /tmp/proposal.json
if lab_embedded_policy_apply "$(lab_binary latchet-server)" "$LATCHET_LAB_DATA" 1 \
        --network-key /lab-secrets/network.key > /tmp/applied.out; then
    mark signed-policy-applied true
else
    mark signed-policy-applied false
fi
if lab_compose exec -T node_wan "$(lab_binary latchet-server)" --json --data "$LATCHET_LAB_DATA" \
        admin policy apply 1 --yes-i-reviewed 1 > /dev/null 2>&1; then
    mark unsigned-apply-refused false
else
    mark unsigned-apply-refused true
fi

# The two nodes share one container, so each needs its own state directory or
# the second would adopt the first node's saved identity.
lab_compose exec -T node_a rm -rf /tmp/state-api /tmp/state-sender >/dev/null 2>&1 || true
# A node that asks for a name the grant does not fix must be refused at
# start, with an error that says what happened and what to do.
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join-api.token) RUST_LOG=$LAB_NODE_LOG $(lab_binary node-wait) --name worker --seconds 4 >/tmp/wrong-name.out 2>/tmp/wrong-name.log"
if wait_log node_a /tmp/wrong-name.out '"code":"join_secret_invalid"' 25; then
    if lab_compose exec -T node_a grep -qF 'grant fixes the name' /tmp/wrong-name.out 2>/dev/null; then
        mark fixed-name-join-mismatch-rejected true
    else
        mark fixed-name-join-mismatch-rejected false
    fi
else
    mark fixed-name-join-mismatch-rejected false
    lab_compose exec -T node_a tail -5 /tmp/wrong-name.out >&2 2>/dev/null || true
fi
lab_stop_helpers node_a
start_node_with_token node_a /lab-secrets/join-api.token node-listen api --port 8080 --state-dir /tmp/state-api
if lab_wait_for_text node_a /tmp/node-listen-node_a.out '"listening"' 30; then
    mark api-listening true
else
    mark api-listening false
fi
start_node_with_token node_a /lab-secrets/join-sender.token node-dial sender \
    --target api --port 8080 --bytes 1048576 --timeout 120 --state-dir /tmp/state-sender
deadline=$((SECONDS + 180))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_compose exec -T node_a grep -q '"match"' /tmp/node-dial-node_a.out 2>/dev/null; then
        break
    fi
    sleep 1
done
if lab_compose exec -T node_a grep -qF '"match":true' /tmp/node-dial-node_a.out 2>/dev/null; then
    mark locked-transfer true
else
    mark locked-transfer false
    lab_compose exec -T node_a tail -5 /tmp/node-dial-node_a.log >&2 2>/dev/null || true
fi
# A second scan after a full transfer covers the steady state, not just startup.
if mem_scan >/tmp/mem-scan-live.out 2>&1; then
    mark nk-not-in-server-memory-live true
    echo "nk-scan-live: $(cat /tmp/mem-scan-live.out | tr '\n' ' ')" >&2
else
    mark nk-not-in-server-memory-live false
    cat /tmp/mem-scan-live.out >&2 2>/dev/null || true
fi
lab_stop_helpers node_a

# --- Part B: the hostile control plane -------------------------------------

lab_compose exec -T node_wan sh -c 'head -c 32 /dev/urandom > /lab-secrets/evil.seed'
lab_compose exec -T node_wan sh -c "$(lab_binary latchet-evil-server) token --network-key /lab-secrets/network.key --seed /lab-secrets/evil.seed --endpoint ${LATCHET_LAB_WAN_IP}:7400 --tags app > /lab-secrets/evil.token"

start_evil() {
    local attack="$1"
    lab_compose exec -T node_wan pkill -f latchet-evil-server >/dev/null 2>&1 || true
    sleep 0.3
    lab_exec_detached node_wan sh -c "$(lab_binary latchet-evil-server) serve --listen 0.0.0.0:7400 --seed /lab-secrets/evil.seed --network-key /lab-secrets/network.key --attack $attack >/tmp/evil.out 2>/tmp/evil.log"
    sleep 0.7
}

# Runs one attack: the node must log the expected line within the deadline.
run_attack() {
    local attack="$1" pattern="$2"
    start_evil "$attack"
    lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/evil.token) RUST_LOG=$LAB_NODE_LOG $(lab_binary node-wait) --name node >/tmp/evil-node.out 2>/tmp/evil-node.log"
    if wait_log node_a /tmp/evil-node.log "$pattern" 25; then
        mark "attack-$attack-rejected" true
    else
        mark "attack-$attack-rejected" false
        lab_compose exec -T node_a tail -5 /tmp/evil-node.log >&2 2>/dev/null || true
    fi
    lab_stop_helpers node_a
    lab_compose exec -T node_wan pkill -f latchet-evil-server >/dev/null 2>&1 || true
    sleep 0.3
}

# Runs an attack where the map's identity fields contradict the signed proof:
# the node must log the failed check and the forged peer must never reach its
# local view. FORGED is the map name the attack uses, checked to be absent.
run_forged_peer_attack() {
    local attack="$1" pattern="$2" forged="$3"
    start_evil "$attack"
    lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/evil.token) RUST_LOG=$LAB_NODE_LOG $(lab_binary node-wait) --name node --seconds 6 >/tmp/evil-node.out 2>/tmp/evil-node.log"
    if wait_log node_a /tmp/evil-node.log "$pattern" 25; then
        if [ -n "$forged" ] && lab_compose exec -T node_a grep -qF "\"name\":\"$forged\"" /tmp/evil-node.out 2>/dev/null; then
            mark "attack-$attack-rejected" false
        else
            mark "attack-$attack-rejected" true
        fi
    else
        mark "attack-$attack-rejected" false
        lab_compose exec -T node_a tail -5 /tmp/evil-node.log >&2 2>/dev/null || true
    fi
    lab_stop_helpers node_a
    lab_compose exec -T node_wan pkill -f latchet-evil-server >/dev/null 2>&1 || true
    sleep 0.3
}

# The legitimate map must still apply through the hostile server.
start_evil none
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/evil.token) RUST_LOG=$LAB_NODE_LOG $(lab_binary node-wait) --name node >/tmp/evil-node.out 2>/tmp/evil-node.log"
if wait_log node_a /tmp/evil-node.out '"map_version":2' 25; then
    mark evil-valid-map-applied true
else
    mark evil-valid-map-applied false
fi
lab_stop_helpers node_a
lab_compose exec -T node_wan pkill -f latchet-evil-server >/dev/null 2>&1 || true
sleep 0.3

# A grant that fixed another name cannot be paired with the name a policy
# uses: the chain fails the fixed-name check and the peer never appears.
start_evil fixed-name-other
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/evil.token) RUST_LOG=$LAB_NODE_LOG $(lab_binary node-wait) --name node --seconds 8 >/tmp/evil-node.out 2>/tmp/evil-node.log"
if wait_log node_a /tmp/evil-node.out '"map_version"' 25; then
    if lab_compose exec -T node_a grep -qF '"name":"db"' /tmp/evil-node.out 2>/dev/null; then
        mark attack-fixed-name-other-rejected false
    else
        mark attack-fixed-name-other-rejected true
    fi
else
    mark attack-fixed-name-other-rejected false
fi
lab_stop_helpers node_a
lab_compose exec -T node_wan pkill -f latchet-evil-server >/dev/null 2>&1 || true
sleep 0.3

# A peer that signed this node's own name: the map itself is valid, so only
# the duplicate-name rule can stop a selector that names this node from
# reaching the impostor. The impostor must stay invisible in the local view.
start_evil own-name-steal
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/evil.token) RUST_LOG=$LAB_NODE_LOG $(lab_binary node-wait) --name node --seconds 8 >/tmp/own-name.out 2>/tmp/own-name.log"
# The node's status must settle on a map version first, then the impostor that
# signed this node's own name must never appear as a reachable peer.
if wait_log node_a /tmp/own-name.out '"map_version":2' 25; then
    sleep 2
    if lab_compose exec -T node_a grep -qF '"peers":[{"name":"node"' /tmp/own-name.out 2>/dev/null; then
        mark attack-own-name-steal-unresolved false
    elif lab_compose exec -T node_a grep -q 'signed this node' /tmp/own-name.log 2>/dev/null; then
        mark attack-own-name-steal-unresolved true
    else
        mark attack-own-name-steal-unresolved false
    fi
else
    mark attack-own-name-steal-unresolved false
fi
lab_compose exec -T node_a sh -c 'tail -8 /tmp/own-name.log; echo ---; tail -3 /tmp/own-name.out' >&2 2>/dev/null || true
lab_stop_helpers node_a
lab_compose exec -T node_wan pkill -f latchet-evil-server >/dev/null 2>&1 || true
sleep 0.3

# Two members of an unfixed grant that both signed "db", both served under
# that name: the map is not a valid map, so the node rejects it whole and
# keeps the last verified one. A name two members signed resolves to nothing.
start_evil duplicate-name
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/evil.token) RUST_LOG=$LAB_NODE_LOG $(lab_binary node-wait) --name node --seconds 8 >/tmp/evil-node.out 2>/tmp/evil-node.log"
if wait_log node_a /tmp/evil-node.out '"map_version":2' 25; then
    mark attack-duplicate-name-rejected false
else
    if lab_compose exec -T node_a grep -qF '"name":"db"' /tmp/evil-node.out 2>/dev/null; then
        mark attack-duplicate-name-rejected false
    else
        mark attack-duplicate-name-rejected true
    fi
fi
lab_stop_helpers node_a
lab_compose exec -T node_wan pkill -f latchet-evil-server >/dev/null 2>&1 || true
sleep 0.3

# The map points the name db at a legitimate but disallowed node. The node
# must drop that peer from its local view, so db is not resolvable and a dial
# to it fails; the map's own name is never trusted for access.
start_evil name-redirect
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/evil.token) RUST_LOG=$LAB_NODE_LOG $(lab_binary node-wait) --name node --state-dir /tmp/redirect --seconds 8 >/tmp/evil-node.out 2>/tmp/evil-node.log"
if wait_log node_a /tmp/evil-node.out '"name":"aa"' 25; then
    if lab_compose exec -T node_a grep -qF '"name":"db"' /tmp/evil-node.out 2>/dev/null; then
        mark attack-name-redirect-db-dropped false
    else
        mark attack-name-redirect-db-dropped true
    fi
else
    mark attack-name-redirect-db-dropped false
fi
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/evil.token) RUST_LOG=$LAB_NODE_LOG $(lab_binary node-dial) --name node --target db --port 8080 --timeout 5 --state-dir /tmp/redirect-dial >/tmp/evil-dial.out 2>/tmp/evil-dial.log"
if wait_log node_a /tmp/evil-dial.out "error" 25; then
    if lab_compose exec -T node_a grep -qF '"match":true' /tmp/evil-dial.out 2>/dev/null; then
        mark attack-name-redirect-dial-denied false
    else
        mark attack-name-redirect-dial-denied true
    fi
else
    mark attack-name-redirect-dial-denied false
fi
lab_stop_helpers node_a
lab_compose exec -T node_wan pkill -f latchet-evil-server >/dev/null 2>&1 || true
sleep 0.3

# A map that changes a peer's tags must not change the access decision: the
# peer stays visible only because its verified grant carries tag svc, which the
# signed policy allows.
start_evil changed-tags
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/evil.token) RUST_LOG=$LAB_NODE_LOG $(lab_binary node-wait) --name node --seconds 8 >/tmp/evil-node.out 2>/tmp/evil-node.log"
if wait_log node_a /tmp/evil-node.out '"name":"db"' 25; then
    mark attack-changed-tags-ignored true
else
    mark attack-changed-tags-ignored false
fi
lab_stop_helpers node_a
lab_compose exec -T node_wan pkill -f latchet-evil-server >/dev/null 2>&1 || true
sleep 0.3

run_attack no-proof "arrived without a proof chain"
run_attack bad-signature "proof signatures failed verification"
run_attack unsigned-policy "rejected a network map under the network lock"
run_attack bad-policy "rejected a network map under the network lock"
run_attack old-policy "rejected a network map under the network lock"
run_attack hidden-revocations "rejected a network map under the network lock"
# A genuine proof chain published on another key must not admit that key.
run_attack proof-transplant "names a different node key"
# Renaming a member cannot move a node: selector, a route's via, or an ingress
# target; the forged peer is dropped from the local view every time.
run_forged_peer_attack name-rewrite-policy "names a different node name" target
run_forged_peer_attack name-rewrite-route "names a different node name" evilvia
run_forged_peer_attack name-rewrite-ingress "names a different node name" evilweb
# Renaming the node itself invalidates the whole map (the node logs the
# rejection with the NameMismatch reason and keeps the last verified map).
run_attack self-rename "rejected a network map under the network lock"

# --- Part C: admission after a rejected map and restart without the lock ---

# This mode sends a verified map followed by a signed policy rollback. The
# dial only tests outbound admission: the server advertises a synthetic peer.
if start_evil old-policy &&
    start_node_with_token node_a /lab-secrets/evil.token node-dial node \
        --target db --port 8080 --delay-secs 3 --timeout 5 &&
    wait_log node_a /tmp/node-dial-node_a.log 'The offered policy version 4 is older' 15 &&
    wait_log node_a /tmp/node-dial-node_a.out '"code":"netmap_invalid"' 10; then
    mark rollback-new-outbound-session-rejected true
else
    mark rollback-new-outbound-session-rejected false
    lab_compose exec -T node_a tail -5 /tmp/node-dial-node_a.out >&2 2>/dev/null || true
fi
lab_stop_helpers node_a

# Part A joined api with a persistent identity and stopped it before Part B.
# Keep the saved identity so this exercises a restart, not a fresh join.
if lab_compose exec -T node_a rm /tmp/state-api/lock.json &&
    start_node_with_token node_a /lab-secrets/join-api.token node-wait api \
        --once --state-dir /tmp/state-api &&
    wait_log node_a /tmp/node-wait-node_a.out '"code":"state_corrupt"' 10 &&
    lab_compose exec -T node_a grep -qF 'its lock file is missing' /tmp/node-wait-node_a.out &&
    lab_compose exec -T node_a grep -qF '"hint":"Restore the lock file or join with a new state directory."' /tmp/node-wait-node_a.out; then
    mark missing-lock-restart-rejected true
else
    mark missing-lock-restart-rejected false
    lab_compose exec -T node_a tail -5 /tmp/node-wait-node_a.out >&2 2>/dev/null || true
fi

if [ "$ok" != true ]; then
    echo "=== node logs ===" >&2
    lab_compose exec -T node_wan sh -c 'for f in /tmp/server.log /tmp/evil.log; do [ -e "$f" ] && { echo "--- $f"; tail -8 "$f"; }; done' >&2 2>/dev/null || true
    lab_compose exec -T node_a sh -c 'for f in /tmp/evil-node.log /tmp/node-dial-node_a.log; do [ -e "$f" ] && { echo "--- $f"; tail -8 "$f"; }; done' >&2 2>/dev/null || true
fi
lab_result "lock" "$ok" "$detail"
[ "$ok" = true ]
