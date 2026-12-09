#!/usr/bin/env bash
# key-rotation: the server changes its identity without interrupting the
# network, and refuses the paths that cannot follow it.
#
# Steps:
#   nodes-up                 three nodes register with the current key
#   rotation-declared        admin server-key rotate records a next key
#   transfer-before-switch   a relayed 1 MiB transfer completes and matches; the
#                            dialling node also receives the announcement
#   keys-marked-stale        admin key list marks the keys created before the
#                            switch and prints the switch time
#   announcement-received    the online node recorded the signed next key
#   announced-node-stopped   a second node received the announcement and is
#                            stopped before the switch
#   online-across-switch     the online node stays registered across the switch
#   transfer-after-switch    a relayed 1 MiB transfer works with tickets signed
#                            by the new key
#   listener-announcement    the listener recorded the signed next key
#   listener-after-switch    it comes back after the switch with the same identity
#   online-pins-next-key     after a reconnect the online node pins the new key
#   announcement-file-dropped
#                            the pinned node no longer keeps the announcement
#   old-token-rejected       a join key printed before the switch reports
#                            server_key_changed
#   never-announced-rejected a node stopped before the announcement cannot
#                            reconnect after the switch
#   offline-announced-connects
#                            a node that was offline during the switch but had
#                            the announcement connects afterwards
#   forged-announcement-ignored
#                            a next key signed by another key is ignored and the
#                            map is still applied
#   forged-not-recorded      the ignored announcement writes no state
#
# Part A uses a real control plane with a short rotation lead (the explicit lab
# setting; the default lead is one hour). Part B uses lab/evil-server as a
# hostile control plane for the forged announcement.
#
# Usage: lab/scenarios/key-rotation.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
EVIL="$(lab_binary latchet-evil-server)"
DATA="$LATCHET_LAB_DATA"
SCENARIO="key-rotation"
SECRETS="$LAB_SECRETS_DIR"
ONLINE_STATE="/tmp/s31-online"
ANNOUNCED_STATE="/tmp/s31-announced"
NEVER_STATE="/tmp/s31-never"
FORGED_STATE="/tmp/s31-forged"
DIAL_STATE="/tmp/s31-dial"
LISTEN_STATE="/tmp/s31-listen"

ok=true
detail=""
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

cleanup() {
    local service
    for service in node_a node_b node_c node_c2 node_e node_wan; do
        lab_stop_helpers "$service"
    done
    lab_compose exec -T node_wan pkill -f latchet-evil-server >/dev/null 2>&1 || true
    for dir in "$ONLINE_STATE" "$ANNOUNCED_STATE" "$NEVER_STATE" "$FORGED_STATE"; do
        lab_compose exec -T node_a "$LATCHET" --state-dir "$dir" down >/dev/null 2>&1 || true
        lab_compose exec -T node_c "$LATCHET" --state-dir "$dir" down >/dev/null 2>&1 || true
        lab_compose exec -T node_c2 "$LATCHET" --state-dir "$dir" down >/dev/null 2>&1 || true
    done
    lab_compose exec -T node_wan rm -f /lab-secrets/old.token /lab-secrets/evil.seed /lab-secrets/evil.token >/dev/null 2>&1 || true
}
trap cleanup EXIT

wait_registered() {
    local service="$1"
    local state_dir="$2"
    local deadline=$((SECONDS + 90))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T "$service" "$LATCHET" --json --state-dir "$state_dir" status 2>/dev/null \
            | grep -q '"state": *"registered"'; then
            return 0
        fi
        sleep 0.3
    done
    return 1
}

wait_file() {
    local service="$1"
    local file="$2"
    local timeout="${3:-45}"
    local deadline=$((SECONDS + timeout))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T "$service" test -f "$file" >/dev/null 2>&1; then return 0; fi
        sleep 0.3
    done
    return 1
}

wait_log() {
    local service="$1"
    local file="$2"
    local pattern="$3"
    local timeout="${4:-45}"
    lab_wait_for_text "$service" "$file" "$pattern" "$timeout"
}

# Runs one 1 MiB relayed transfer from node_e to node_b.
#
# Every run uses the same state directory: the first one learns the announced
# next key, so the run after the switch can still authenticate.
transfer() {
    local tag="$1"
    local attempt
    for attempt in 1 2 3; do
        # A node that already joined keeps its saved state: handing the old join
        # token to a restarted node would pin the key the token carries, which
        # is exactly the key the rotation is retiring.
        local join_env=""
        if ! lab_compose exec -T node_e test -f "$DIAL_STATE/state.json" >/dev/null 2>&1; then
            join_env="LATCHET_JOIN=\$(cat /lab-secrets/join.token) "
        fi
        lab_compose exec -T node_e sh -c "rm -f /tmp/s31-dial-$tag.out /tmp/s31-dial-$tag.log" >/dev/null 2>&1 || true
        lab_exec_detached node_e sh -c "${join_env}$(lab_binary node-dial) --target api --port 8000 --bytes 1048576 --timeout 120 --delay-secs 3 --state-dir $DIAL_STATE >/tmp/s31-dial-$tag.out 2>/tmp/s31-dial-$tag.log"
        lab_compose exec -T node_e sh -c "cp /tmp/s31-dial-$tag.out /tmp/s31-dial-$tag.$attempt.out 2>/dev/null; cp /tmp/s31-dial-$tag.log /tmp/s31-dial-$tag.$attempt.log 2>/dev/null" >/dev/null 2>&1 || true
        local deadline=$((SECONDS + 120))
        while [ "$SECONDS" -lt "$deadline" ]; do
            if lab_compose exec -T node_e grep -qq '"event":"done"\|"event":"error"' "/tmp/s31-dial-$tag.out" 2>/dev/null; then
                break
            fi
            sleep 0.5
        done
        if lab_compose exec -T node_e grep -qF '"match":true' "/tmp/s31-dial-$tag.out" 2>/dev/null; then
            return 0
        fi
        sleep 2
    done
    lab_compose exec -T node_e tail -3 "/tmp/s31-dial-$tag.out" >&2 2>/dev/null || true
    return 1
}

# The server key recorded in a node's state.json.
recorded_server_key() {
    lab_compose exec -T "$1" python3 -c "
import json
with open('$2/state.json') as handle:
    print(json.load(handle)['server_key'])
" 2>/dev/null | tr -d '\r' | tail -1
}

# True when the daemon in a state directory is registered.
status_registered() {
    lab_compose exec -T "$1" "$LATCHET" --json --state-dir "$2" status 2>/dev/null \
        | grep -q '"state": *"registered"'
}

mkdir -p "$SECRETS"
lab_reset

# --- Part A: a real server rotates its key ---------------------------------

if ! lab_network_init_full --listen "0.0.0.0:7300" --advertise ${LAB_NET_WAN}.20 \
        --rotation-lead-secs 5; then
    lab_result "$SCENARIO" false "init with a short rotation lead failed"
    exit 1
fi
current_key="$LATCHET_LAB_SERVER_KEY"
# A token printed now carries the current key; it is what the old-token check
# joins with after the switch.
lab_compose exec -T node_wan sh -c 'cp /lab-secrets/join.token /lab-secrets/old.token'
if ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi

# The listener and the relayed pair: symmetric NATs on both sides make the path
# go through the embedded relay, so the transfers also exercise relay tickets.
# The listener keeps a state directory: it is restarted after the switch with the
# same identity, and a saved state is what lets a node that followed the switch
# authenticate afterwards.
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-listen) --name api --port 8000 --state-dir $LISTEN_STATE >/tmp/node-listen-node_b.out 2>/tmp/node-listen-node_b.log"
if ! lab_wait_for_text node_b /tmp/node-listen-node_b.out '"listening"' 30; then
    lab_result "$SCENARIO" false "the listener did not start"
    exit 1
fi

# An online daemon that receives the announcement, one that receives it and is
# stopped before the switch, and one that is stopped before it can learn it.
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name online --state-dir $ONLINE_STATE >$ONLINE_STATE.out 2>$ONLINE_STATE.log"
lab_exec_detached node_c sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name announced --state-dir $ANNOUNCED_STATE >$ANNOUNCED_STATE.out 2>$ANNOUNCED_STATE.log"
lab_exec_detached node_c2 sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name never --state-dir $NEVER_STATE >$NEVER_STATE.out 2>$NEVER_STATE.log"
node_ok=true
wait_registered node_a "$ONLINE_STATE" || node_ok=false
wait_registered node_c "$ANNOUNCED_STATE" || node_ok=false
wait_registered node_c2 "$NEVER_STATE" || node_ok=false
if [ "$node_ok" = true ]; then
    pass_step "nodes-up"
else
    fail_step "nodes-up" "a node did not register"
fi
# The never node is stopped before the rotation, so it cannot see the
# announcement at all.
lab_compose exec -T node_c2 "$LATCHET" --state-dir "$NEVER_STATE" down >/dev/null 2>&1 || true

# Rotate, with the switch twenty seconds away (the configured lead is five).
rotated="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin server-key rotate --at +20 2>&1)"
next_key="$(printf '%s' "$rotated" | json_field next_server_key)"
switch_at="$(printf '%s' "$rotated" | json_field switch_at)"
if [ -n "$next_key" ] && [ -n "$switch_at" ] && [ "$next_key" != "$current_key" ]; then
    pass_step "rotation-declared"
else
    fail_step "rotation-declared" "$(printf '%s' "$rotated" | head -c 300 | tr '\n' ' ')"
    lab_result "$SCENARIO" false "$detail"
    exit 1
fi

# Before the switch: the transfer runs with the current key and its node records
# the announcement for the run after the switch.
if transfer before; then
    pass_step "transfer-before-switch"
else
    fail_step "transfer-before-switch" "the relayed transfer before the switch failed"
fi

listed="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key list 2>&1)"
if printf '%s' "$listed" | python3 -c "
import json, sys
doc = json.load(sys.stdin)
keys = doc.get('keys') or []
assert doc.get('server_key_switch_at') == $switch_at, doc.get('server_key_switch_at')
assert doc.get('server_key_next') == '$next_key', doc.get('server_key_next')
assert keys, 'no keys'
assert all(entry.get('server_key_changed') for entry in keys), keys
" 2>/dev/null; then
    pass_step "keys-marked-stale"
else
    fail_step "keys-marked-stale" "$(printf '%s' "$listed" | head -c 400 | tr '\n' ' ')"
fi

if wait_file node_a "$ONLINE_STATE/server-key-next.json" 30; then
    pass_step "announcement-received"
else
    fail_step "announcement-received" "the online node recorded no next key"
fi
if wait_file node_c "$ANNOUNCED_STATE/server-key-next.json" 30; then
    lab_compose exec -T node_c "$LATCHET" --state-dir "$ANNOUNCED_STATE" down >/dev/null 2>&1 || true
    pass_step "announced-node-stopped"
else
    fail_step "announced-node-stopped" "the announced node recorded no next key"
fi

# Wait for the switch, then check the online node never dropped.
deadline=$((switch_at + 3))
while [ "$(date +%s)" -lt "$deadline" ]; do sleep 0.5; done
if status_registered node_a "$ONLINE_STATE"; then
    pass_step "online-across-switch"
else
    fail_step "online-across-switch" "the online node is not registered"
fi
# The listener still holds the pre-switch QUIC session for the dialling node, and
# a second connection for the same identity is closed as a duplicate by design.
# Restarting it from its saved state is what a node that followed the switch
# does when it reconnects: same identity, new key, and a relay session with a
# ticket signed by the new key.
if wait_file node_b "$LISTEN_STATE/server-key-next.json" 20; then
    pass_step "listener-announcement"
else
    fail_step "listener-announcement" "the listener recorded no next key"
fi
lab_compose exec -T node_b sh -c 'pkill -f "[n]ode-listen" >/dev/null 2>&1; exit 0' >/dev/null 2>&1 || true
deadline=$((SECONDS + 20))
while [ "$SECONDS" -lt "$deadline" ]; do
    if ! lab_check node_b pgrep -f '[n]ode-listen'; then break; fi
    sleep 0.2
done
lab_exec_detached node_b sh -c "$(lab_binary node-listen) --name api --port 8000 --state-dir $LISTEN_STATE >/tmp/node-listen-node_b.out 2>/tmp/node-listen-node_b.log"
if lab_wait_for_text node_b /tmp/node-listen-node_b.out '"listening"' 30; then
    pass_step "listener-after-switch"
else
    fail_step "listener-after-switch" "the listener did not come back after the switch"
fi
# Relay tickets issued after the switch are signed by the new key; the dialling
# node learned it from the announcement during the first transfer.
if transfer after; then
    pass_step "transfer-after-switch"
else
    fail_step "transfer-after-switch" "the relayed transfer after the switch failed"
fi

# Force the online node to reconnect: it must accept the announced key, pin it
# and persist it, and drop the announcement file.
lab_compose exec -T node_wan sh -c 'pkill -9 -f "[l]atchet-server" >/dev/null 2>&1; true' >/dev/null 2>&1 || true
deadline=$((SECONDS + 20))
while [ "$SECONDS" -lt "$deadline" ]; do
    if ! lab_check node_wan pgrep -f '[l]atchet-server'; then break; fi
    sleep 0.2
done
lab_compose exec -T node_wan rm -f "$DATA/admin.sock" >/dev/null 2>&1 || true
if lab_server_start && wait_registered node_a "$ONLINE_STATE"; then
    deadline=$((SECONDS + 30))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if [ "$(recorded_server_key node_a "$ONLINE_STATE")" = "$next_key" ]; then break; fi
        sleep 0.3
    done
    if [ "$(recorded_server_key node_a "$ONLINE_STATE")" = "$next_key" ]; then
        pass_step "online-pins-next-key"
    else
        fail_step "online-pins-next-key" "pinned $(recorded_server_key node_a "$ONLINE_STATE")"
    fi
    if lab_compose exec -T node_a test -f "$ONLINE_STATE/server-key-next.json" >/dev/null 2>&1; then
        fail_step "announcement-file-dropped" "the old announcement file is still there"
    else
        pass_step "announcement-file-dropped"
    fi
else
    fail_step "online-pins-next-key" "the node did not reconnect"
fi

# A token printed before the switch carries the old key: a new node cannot join.
lab_exec_detached node_c2 sh -c "LATCHET_JOIN=\$(cat /lab-secrets/old.token) $LATCHET up --name late --state-dir /tmp/s31-late >/tmp/s31-late.out 2>/tmp/s31-late.log"
deadline=$((SECONDS + 60))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_compose exec -T node_c2 sh -c 'grep -q server_key_changed /tmp/s31-late.out /tmp/s31-late.log 2>/dev/null'; then break; fi
    sleep 0.3
done
if lab_compose exec -T node_c2 sh -c 'grep -q server_key_changed /tmp/s31-late.out /tmp/s31-late.log 2>/dev/null'; then
    pass_step "old-token-rejected"
else
    fail_step "old-token-rejected" "$(lab_compose exec -T node_c2 sh -c 'tail -n 3 /tmp/s31-late.out /tmp/s31-late.log 2>/dev/null' | tr '\n' ' ')"
fi

# A node that never received the announcement cannot authenticate either.
lab_compose exec -T node_c2 "$LATCHET" --state-dir /tmp/s31-late down >/dev/null 2>&1 || true
lab_exec_detached node_c2 sh -c "$LATCHET up --name never --state-dir $NEVER_STATE >/tmp/s31-never2.out 2>/tmp/s31-never2.log"
deadline=$((SECONDS + 60))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_compose exec -T node_c2 sh -c 'grep -q server_key_changed /tmp/s31-never2.out /tmp/s31-never2.log 2>/dev/null'; then break; fi
    sleep 0.3
done
if lab_compose exec -T node_c2 sh -c 'grep -q server_key_changed /tmp/s31-never2.out /tmp/s31-never2.log 2>/dev/null'; then
    pass_step "never-announced-rejected"
else
    fail_step "never-announced-rejected" "$(lab_compose exec -T node_c2 sh -c 'tail -n 3 /tmp/s31-never2.out /tmp/s31-never2.log 2>/dev/null' | tr '\n' ' ')"
fi

# A node that was offline during the switch but had the announcement reconnects
# with the new key and pins it.
lab_exec_detached node_c sh -c "$LATCHET up --name announced --state-dir $ANNOUNCED_STATE >/tmp/s31-announced2.out 2>/tmp/s31-announced2.log"
if wait_registered node_c "$ANNOUNCED_STATE"; then
    deadline=$((SECONDS + 20))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if [ "$(recorded_server_key node_c "$ANNOUNCED_STATE")" = "$next_key" ]; then break; fi
        sleep 0.3
    done
    if [ "$(recorded_server_key node_c "$ANNOUNCED_STATE")" = "$next_key" ]; then
        pass_step "offline-announced-connects"
    else
        fail_step "offline-announced-connects" "pinned $(recorded_server_key node_c "$ANNOUNCED_STATE")"
    fi
else
    fail_step "offline-announced-connects" "the node did not register"
fi

# --- Part B: a hostile control plane forges the announcement ---------------

lab_compose exec -T node_wan pkill -9 -f '[l]atchet-server' >/dev/null 2>&1 || true
if ! lab_network_init_full --listen "0.0.0.0:7300" --advertise ${LAB_NET_WAN}.20 \
        --lock --network-key-out /lab-secrets/network.key; then
    lab_result "$SCENARIO" false "the locked network for the forged phase failed to initialise"
    exit 1
fi
lab_compose exec -T node_wan sh -c 'head -c 32 /dev/urandom > /lab-secrets/evil.seed'
lab_compose exec -T node_wan sh -c "$EVIL token --network-key /lab-secrets/network.key --seed /lab-secrets/evil.seed --endpoint ${LAB_NET_WAN}.20:7400 --tags app > /lab-secrets/evil.token"
lab_exec_detached node_wan sh -c "$EVIL serve --listen 0.0.0.0:7400 --seed /lab-secrets/evil.seed --network-key /lab-secrets/network.key --attack forged-next-key >/tmp/s31-evil.out 2>/tmp/s31-evil.log"
sleep 1
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/evil.token) RUST_LOG=debug $(lab_binary node-wait) --name node --state-dir $FORGED_STATE --seconds 8 >/tmp/s31-forged.out 2>/tmp/s31-forged.log"
if wait_log node_a /tmp/s31-forged.log "ignoring an announced next server key" 40; then
    pass_step "forged-announcement-ignored"
else
    fail_step "forged-announcement-ignored" "$(lab_compose exec -T node_a tail -3 /tmp/s31-forged.log 2>/dev/null | tr '\n' ' ')"
fi
# The map itself is still applied: the node rejected the member, not the map.
if wait_log node_a /tmp/s31-forged.out '"map_version"' 20; then
    pass_step "forged-map-applied"
else
    fail_step "forged-map-applied" "the map was not applied"
fi
sleep 1
if lab_compose exec -T node_a test -f "$FORGED_STATE/server-key-next.json" >/dev/null 2>&1; then
    fail_step "forged-not-recorded" "a forged announcement was persisted"
else
    pass_step "forged-not-recorded"
fi
lab_compose exec -T node_wan pkill -f latchet-evil-server >/dev/null 2>&1 || true

if [ "$ok" = true ]; then
    lab_result "$SCENARIO" true "$detail"
else
    lab_result "$SCENARIO" false "$detail"
fi
[ "$ok" = true ]
