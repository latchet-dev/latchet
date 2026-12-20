#!/usr/bin/env bash
# settings: `latchet set` changes a saved setting of a running node, the change
# lasts across restarts, and a change that cannot start leaves the node running
# with what it had.
#
# node_a (st-host) runs with a state directory, as root with the TUN device and
# NET_ADMIN available; node_a2 (st-peer) is a second node to reach by name.
#
# Steps:
#   local-proxy-on    set local-proxy on starts the proxy without a new identity
#   restart-keeps     after a stop and a start with no options the proxy is back
#   local-proxy-off   set local-proxy off stops it
#   failed-reverts    a proxy address that is taken fails, set says why, and the
#                     node keeps running with the settings from before
#   tun-on-off        set tun on brings up the device and names resolve; off
#                     removes it
#   declared          a setting given to `up` wins and set refuses to change it
#   saved-offline     set without a running daemon saves for the next start
#   ephemeral         a temporary node refuses settings that need a new start
#
# Usage: lab/scenarios/settings.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
SCENARIO=settings
LATCHET="$(lab_binary latchet)"

HOST_STATE=/tmp/st-host
PEER_STATE=/tmp/st-peer
EPH_STATE=/tmp/st-eph
TAKEN=18799
step=topology
# Unlike a leading "!", this stops the scenario under errexit.
not() { if "$@"; then return 1; fi; }
cleanup() {
    local status=$?
    if [ "$status" -ne 0 ]; then
        lab_result "$SCENARIO" false "$step failed"
    fi
    stop_node node_a "$HOST_STATE" || true
    stop_node node_a2 "$PEER_STATE" || true
    stop_node node_a "$EPH_STATE" || true
    lab_compose exec -T node_a sh -c 'pkill -f "[s]t-taken-port" || true' >/dev/null 2>&1 || true
    lab_stop_helpers node_a
    lab_stop_helpers node_a2
}
trap cleanup EXIT

cli() { # SERVICE STATE ARGS...
    local service="$1" state="$2"
    shift 2
    lab_compose_timeout 90 exec -T "$service" "$LATCHET" --json --state-dir "$state" "$@"
}

field() { # PYTHON-EXPRESSION over the JSON on stdin as `d`
    python3 -c 'import json, sys; d = json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"
}

registered() { # SERVICE STATE
    cli "$1" "$2" status 2>/dev/null | python3 -c '
import json, sys
sys.exit(json.load(sys.stdin)["control"]["state"] != "registered")
' 2>/dev/null
}

wait_registered() { # SERVICE STATE
    local deadline=$((SECONDS + 40))
    until registered "$1" "$2"; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            lab_exec "$1" tail -20 "$2.log" >&2 || true
            return 1
        fi
        sleep 0.5
    done
}

start_node() { # SERVICE NAME STATE TOKEN-FILE [up flags...]
    local service="$1" name="$2" state="$3" token="$4"
    shift 4
    lab_exec_detached "$service" sh -c '
        token="$1" binary="$2" name="$3" state="$4"
        shift 4
        export LATCHET_JOIN="$(cat "$token")"
        exec "$binary" up --name "$name" --state-dir "$state" "$@" >>"$state.log" 2>&1
    ' sh "$token" "$LATCHET" "$name" "$state" "$@"
    wait_registered "$service" "$state"
}

stop_node() { # SERVICE STATE
    local service="$1" state="$2" deadline=$((SECONDS + 15))
    cli "$service" "$state" down >/dev/null 2>&1 || return 0
    while lab_compose exec -T "$service" test -e "$state/daemon.sock" >/dev/null 2>&1; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "$service daemon in $state did not stop" >&2
            return 1
        fi
        sleep 0.25
    done
}

listening() { # SERVICE PORT
    lab_compose_timeout 10 exec -T "$1" python3 -c '
import socket, sys
with socket.socket() as sock:
    sock.settimeout(2)
    sys.exit(sock.connect_ex(("127.0.0.1", int(sys.argv[1]))))
' "$2" >/dev/null 2>&1
}

node_id() { cli node_a "$HOST_STATE" status | field 'd["node"]'; }
setting() { cli node_a "$HOST_STATE" status | field "d['settings'].get('$1')"; }

lab_reset
lab_network_init --no-relay
lab_server_start
mapfile -t lock_args < <(lab_lock_args)
eph_token="$(lab_control_key_create "${lock_args[@]}" --ephemeral --reusable | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
printf '%s' "$eph_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/st-eph.token'
for service in node_a node_a2; do
    lab_compose exec -T "$service" sh -c 'rm -rf /tmp/st-*; true'
done

step=nodes
lab_exec node_a sh -c 'echo "relay on" > /tmp/st-node.conf'
start_node node_a st-host "$HOST_STATE" /lab-secrets/join.token --config /tmp/st-node.conf --relay off
start_node node_a2 st-peer "$PEER_STATE" /lab-secrets/join.token
identity=$(node_id)
not listening node_a 7378

step=relay-precedence
[ "$(setting relay)" = False ]

step=relay-reload
stop_node node_a "$HOST_STATE"
lab_exec node_a sh -c ': > /tmp/st-node.conf'
lab_exec_detached node_a "$LATCHET" up --state-dir "$HOST_STATE" --config /tmp/st-node.conf
wait_registered node_a "$HOST_STATE"
step=relay-ineligible
lab_exec node_a "$LATCHET" --state-dir "$HOST_STATE" status | grep -F 'Peer relay: ineligible'
step=relay-reload
lab_exec node_a sh -c 'echo "relay off" > /tmp/st-node.conf'
for _ in {1..20}; do [ "$(setting relay)" = False ] && break; sleep 0.5; done
[ "$(setting relay)" = False ]
[[ $(setting declared) == *relay* ]]
not cli node_a "$HOST_STATE" set relay on
lab_exec node_a sh -c ': > /tmp/st-node.conf'
for _ in {1..20}; do [[ $(setting declared) != *relay* ]] && break; sleep 0.5; done
cli node_a "$HOST_STATE" set relay on >/dev/null

step=local-proxy-on
out=$(cli node_a "$HOST_STATE" set local-proxy on)
[ "$(field 'd["local_proxy"]' <<<"$out")" = 127.0.0.1:7378 ]
listening node_a 7378
[ "$(node_id)" = "$identity" ]
[ "$(setting local_proxy)" = 127.0.0.1:7378 ]
lab_compose exec -T node_a grep -Fq '"local_proxy":"127.0.0.1:7378"' "$HOST_STATE/node-config.json"

step=restart-keeps
stop_node node_a "$HOST_STATE"
lab_exec_detached node_a sh -c 'exec "$1" up --state-dir "$2" >>"$2.log" 2>&1' sh "$LATCHET" "$HOST_STATE"
wait_registered node_a "$HOST_STATE"
listening node_a 7378
[ "$(node_id)" = "$identity" ]

step=local-proxy-off
cli node_a "$HOST_STATE" set local-proxy off >/dev/null
not listening node_a 7378
[ "$(setting local_proxy)" = None ]

step=failed-reverts
lab_exec_detached node_a python3 -c '
import socket, time, sys
sys.argv[0] = "st-taken-port"
sock = socket.socket()
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("127.0.0.1", int(sys.argv[1])))
sock.listen()
time.sleep(600)
' "$TAKEN"
for _ in $(seq 1 20); do listening node_a "$TAKEN" && break; sleep 0.25; done
result=0
out=$(cli node_a "$HOST_STATE" set local-proxy "127.0.0.1:$TAKEN") || result=$?
[ "$result" -eq 1 ]
[ -n "$(field 'd["message"]' <<<"$out")" ]
registered node_a "$HOST_STATE"
[ "$(node_id)" = "$identity" ]
[ "$(setting local_proxy)" = None ]
not lab_compose exec -T node_a grep -Fq local_proxy "$HOST_STATE/node-config.json"
lab_compose exec -T node_a sh -c 'pkill -f "[s]t-taken-port" || true'

step=tun-on-off
# The image carries systemd-resolved's runtime directory without a running
# resolver; without it the node writes the hosts file, as on a plain machine.
lab_compose exec -T node_a rm -rf /run/systemd/resolve
peer_name="st-peer.$(cli node_a "$HOST_STATE" status | field 'd["network"]["suffix"]')"
cli node_a "$HOST_STATE" set tun on >/dev/null
[ "$(node_id)" = "$identity" ]
[ "$(setting tun)" = True ]
lab_check node_a ip link show latchet0
ok=false
for _ in $(seq 1 30); do
    if lab_compose exec -T node_a ping -c 1 -W 2 "$peer_name" >/dev/null 2>&1; then
        ok=true
        break
    fi
    sleep 1
done
[ "$ok" = true ]
cli node_a "$HOST_STATE" set tun off >/dev/null
[ "$(setting tun)" = False ]
not lab_check node_a ip link show latchet0

step=declared
stop_node node_a "$HOST_STATE"
lab_exec_detached node_a sh -c 'exec "$1" up --state-dir "$2" --local-proxy >>"$2.log" 2>&1' sh "$LATCHET" "$HOST_STATE"
wait_registered node_a "$HOST_STATE"
listening node_a 7378
result=0
out=$(cli node_a "$HOST_STATE" set local-proxy off) || result=$?
[ "$result" -eq 1 ]
[ "$(field 'd["code"]' <<<"$out")" = invalid_argument ]
grep -Fq 'start' <<<"$(field 'd["message"]' <<<"$out")"
listening node_a 7378
cli node_a "$HOST_STATE" status | field '"local-proxy" in d["settings"]["declared"]' | grep -Fxq True

step=saved-offline
# Every change above started the node again, and the control server takes 10
# registrations per minute from one address; let the window drain.
sleep 60
stop_node node_a "$HOST_STATE"
out=$(cli node_a "$HOST_STATE" set router on)
[ "$(field 'd["router"]' <<<"$out")" = True ]
lab_exec_detached node_a sh -c 'exec "$1" up --state-dir "$2" >>"$2.log" 2>&1' sh "$LATCHET" "$HOST_STATE"
wait_registered node_a "$HOST_STATE"
[ "$(setting router)" = True ]
[ "$(node_id)" = "$identity" ]

step=ephemeral
start_node node_a st-eph "$EPH_STATE" /lab-secrets/st-eph.token --ephemeral
cli node_a "$EPH_STATE" set relay off >/dev/null
cli node_a "$EPH_STATE" set router on >/dev/null
cli node_a "$EPH_STATE" status | field 'd["settings"]["router"] and not d["settings"]["relay"]' | grep -Fxq True
result=0
out=$(cli node_a "$EPH_STATE" set tun on) || result=$?
[ "$result" -eq 1 ]
[ "$(field 'd["code"]' <<<"$out")" = invalid_argument ]
not lab_compose exec -T node_a test -e "$EPH_STATE/node-config.json"

step=finish
lab_result "$SCENARIO" true "local proxy on, kept, off; failed change reverted; tun on and off; declared refused; saved offline; ephemeral refused"
