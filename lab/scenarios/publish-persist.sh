#!/usr/bin/env bash
# publish-persist: ports published and forwards started by commands survive a
# daemon restart on a node that keeps state, and nothing survives on an
# ephemeral node.
#
# node_a (pp-host) publishes TCP ports and node_a2 (pp-client) forwards them,
# each in separate commands. Each daemon is then stopped and started again with
# the same state directory and no command is repeated.
#
# Steps:
#   expose-restart     a published port is still reachable through the client's
#                      forward after the host restarts
#   unexpose-restart   a port removed with `expose del` is not published after
#                      the host restarts
#   forward-restart    a forward comes back after the client restarts
#   unforward-restart  a forward removed with `forward del` stays closed
#   ephemeral          neither command writes anything on an ephemeral node,
#                      and neither survives its restart
#   status             `status` and `status --json` name the saved entries
#   declared           a declared port is applied at every start next to the
#                      saved ones, `expose del` refuses it, and a port that is
#                      both declared and saved stops the start with an error
#
# Usage: lab/scenarios/publish-persist.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
SCENARIO=publish-persist
LATCHET="$(lab_binary latchet)"

HOST_STATE=/tmp/pp-host
CLIENT_STATE=/tmp/pp-client
EPH_HOST_STATE=/tmp/pp-eph-host
EPH_CLIENT_STATE=/tmp/pp-eph-client
KEPT=18701
GONE=18702
EPH_PORT=18703
DECLARED=18704
SAVED_LATER=18705
FWD_KEPT=18711
FWD_GONE=18712
FWD_EPH=18713
step=topology
cleanup() {
    local status=$?
    if [ "$status" -ne 0 ]; then
        lab_result "$SCENARIO" false "$step failed"
    fi
    stop_node node_a "$HOST_STATE" || true
    stop_node node_a2 "$CLIENT_STATE" || true
    stop_node node_a "$EPH_HOST_STATE" || true
    stop_node node_a2 "$EPH_CLIENT_STATE" || true
    lab_stop_helpers node_a
    lab_stop_helpers node_a2
}
trap cleanup EXIT

cli() { # SERVICE STATE ARGS...
    local service="$1" state="$2"
    shift 2
    lab_compose_timeout 15 exec -T "$service" "$LATCHET" --json --state-dir "$state" "$@"
}

registered() { # SERVICE STATE
    cli "$1" "$2" status 2>/dev/null | python3 -c '
import json, sys
sys.exit(json.load(sys.stdin)["control"]["state"] != "registered")
' 2>/dev/null
}

start_node() { # SERVICE NAME STATE TOKEN-FILE [up flags...]
    local service="$1" name="$2" state="$3" token="$4" deadline=$((SECONDS + 40))
    shift 4
    lab_exec_detached "$service" sh -c '
        token="$1" binary="$2" name="$3" state="$4"
        shift 4
        export LATCHET_JOIN="$(cat "$token")"
        exec "$binary" up --name "$name" --state-dir "$state" "$@" >"$state.log" 2>&1
    ' sh "$token" "$LATCHET" "$name" "$state" "$@"
    until registered "$service" "$state"; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            lab_exec "$service" tail -20 "$state.log" >&2 || true
            return 1
        fi
        sleep 0.5
    done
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

tcp_roundtrip() { # SERVICE PORT
    lab_compose_timeout 15 exec -T "$1" python3 -c '
import socket, sys
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5) as sock:
    payload = b"publish-persist " + sys.argv[1].encode()
    sock.sendall(payload)
    got = b""
    while len(got) < len(payload):
        chunk = sock.recv(4096)
        if not chunk:
            break
        got += chunk
    sys.exit(0 if got == payload else "port " + sys.argv[1] + ": got " + repr(got))
' "$2"
}

wait_roundtrip() { # SERVICE PORT
    local deadline=$((SECONDS + 40))
    until tcp_roundtrip "$1" "$2" >/dev/null 2>&1; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            tcp_roundtrip "$1" "$2" >&2 || true
            return 1
        fi
        sleep 0.5
    done
}

# True when a request on TCP 127.0.0.1:PORT of SERVICE gets no echo within a few
# attempts spread over some seconds: closed, refused or dropped all count.
never_roundtrip() { # SERVICE PORT
    local _
    for _ in 1 2 3 4 5; do
        if tcp_roundtrip "$1" "$2" >/dev/null 2>&1; then
            return 1
        fi
        sleep 1
    done
}

# Ports the peer NAME publishes as seen from SERVICE, one per line.
peer_ports() { # SERVICE STATE PEER
    cli "$1" "$2" peers | python3 -c '
import json, sys
for entry in json.load(sys.stdin)["peers"]:
    if entry["name"] == sys.argv[1]:
        for service in entry["services"]:
            print(service["proto"] + ":" + str(service["port"]))
' "$3"
}

wait_peer_port() { # SERVICE STATE PEER PORT
    local deadline=$((SECONDS + 40))
    until peer_ports "$1" "$2" "$3" | grep -qx "tcp:$4"; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.5
    done
}

saved_json() { # SERVICE STATE -> "expose:PORT,..;forward:LOCAL,..", saved part of status
    cli "$1" "$2" status | python3 -c '
import json, sys
saved = json.load(sys.stdin).get("saved", {})
print("expose:" + ",".join(str(v["overlay_port"]) for v in saved.get("expose", []))
      + ";forward:" + ",".join(v["local"] for v in saved.get("forward", [])))
'
}

lab_reset
lab_network_init --no-relay
lab_server_start
mapfile -t lock_args < <(lab_lock_args)
eph_token="$(lab_control_key_create "${lock_args[@]}" --ephemeral --reusable | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
printf '%s' "$eph_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/pp-eph.token'
for service in node_a node_a2; do
    lab_compose exec -T "$service" sh -c 'rm -rf /tmp/pp-*; true'
done

step=nodes
start_node node_a pp-host "$HOST_STATE" /lab-secrets/join.token
start_node node_a2 pp-client "$CLIENT_STATE" /lab-secrets/join.token
for port in "$KEPT" "$GONE" "$EPH_PORT" "$DECLARED" "$SAVED_LATER"; do
    lab_exec_detached node_a sh -c 'exec python3 /lab/tcp_echo.py server "$1" >/dev/null 2>&1' sh "$port"
done
sleep 1

step=expose
cli node_a "$HOST_STATE" expose add "$KEPT" >/dev/null
cli node_a "$HOST_STATE" expose add "$GONE" >/dev/null
wait_peer_port node_a2 "$CLIENT_STATE" pp-host "$KEPT"
wait_peer_port node_a2 "$CLIENT_STATE" pp-host "$GONE"
cli node_a2 "$CLIENT_STATE" forward add "$FWD_KEPT" "pp-host:$KEPT" >/dev/null
cli node_a2 "$CLIENT_STATE" forward add "$FWD_GONE" "pp-host:$GONE" >/dev/null
wait_roundtrip node_a2 "$FWD_KEPT"
wait_roundtrip node_a2 "$FWD_GONE"
[ "$(saved_json node_a "$HOST_STATE")" = "expose:$KEPT,$GONE;forward:" ]
[ "$(saved_json node_a2 "$CLIENT_STATE")" = "expose:;forward:127.0.0.1:$FWD_KEPT,127.0.0.1:$FWD_GONE" ]

step=unexpose
cli node_a "$HOST_STATE" expose del "$GONE" >/dev/null
[ "$(saved_json node_a "$HOST_STATE")" = "expose:$KEPT;forward:" ]
step=unforward
cli node_a2 "$CLIENT_STATE" forward del "$FWD_GONE" >/dev/null
[ "$(saved_json node_a2 "$CLIENT_STATE")" = "expose:;forward:127.0.0.1:$FWD_KEPT" ]

step=expose-restart
stop_node node_a "$HOST_STATE"
start_node node_a pp-host "$HOST_STATE" /lab-secrets/join.token
wait_peer_port node_a2 "$CLIENT_STATE" pp-host "$KEPT"
wait_roundtrip node_a2 "$FWD_KEPT"
step=unexpose-restart
if peer_ports node_a2 "$CLIENT_STATE" pp-host | grep -qx "tcp:$GONE"; then
    echo "port $GONE is published again after the restart" >&2
    exit 1
fi
[ "$(saved_json node_a "$HOST_STATE")" = "expose:$KEPT;forward:" ]

step=forward-restart
stop_node node_a2 "$CLIENT_STATE"
start_node node_a2 pp-client "$CLIENT_STATE" /lab-secrets/join.token
wait_roundtrip node_a2 "$FWD_KEPT"
step=unforward-restart
never_roundtrip node_a2 "$FWD_GONE"

step=ephemeral
start_node node_a pp-eph-host "$EPH_HOST_STATE" /lab-secrets/pp-eph.token --ephemeral
start_node node_a2 pp-eph-client "$EPH_CLIENT_STATE" /lab-secrets/pp-eph.token --ephemeral
cli node_a "$EPH_HOST_STATE" expose add "$EPH_PORT" >/dev/null
wait_peer_port node_a2 "$EPH_CLIENT_STATE" pp-eph-host "$EPH_PORT"
cli node_a2 "$EPH_CLIENT_STATE" forward add "$FWD_EPH" "pp-eph-host:$EPH_PORT" >/dev/null
wait_roundtrip node_a2 "$FWD_EPH"
if lab_compose exec -T node_a test -e "$EPH_HOST_STATE/published.json" \
    || lab_compose exec -T node_a2 test -e "$EPH_CLIENT_STATE/published.json"; then
    echo "an ephemeral node wrote its published ports to disk" >&2
    exit 1
fi
[ "$(saved_json node_a "$EPH_HOST_STATE")" = "expose:;forward:" ]
stop_node node_a "$EPH_HOST_STATE"
stop_node node_a2 "$EPH_CLIENT_STATE"
start_node node_a pp-eph-host2 "$EPH_HOST_STATE" /lab-secrets/pp-eph.token --ephemeral
start_node node_a2 pp-eph-client2 "$EPH_CLIENT_STATE" /lab-secrets/pp-eph.token --ephemeral
[ "$(cli node_a "$EPH_HOST_STATE" services | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["published"]))')" = 0 ]
[ "$(cli node_a2 "$EPH_CLIENT_STATE" services | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["forward"]))')" = 0 ]
never_roundtrip node_a2 "$FWD_EPH"
stop_node node_a "$EPH_HOST_STATE"
stop_node node_a2 "$EPH_CLIENT_STATE"

step=status
human="$(lab_compose_timeout 15 exec -T node_a "$LATCHET" --state-dir "$HOST_STATE" status)"
grep -qF "saved    publishes tcp:$KEPT -> 127.0.0.1:$KEPT" <<<"$human"
human="$(lab_compose_timeout 15 exec -T node_a2 "$LATCHET" --state-dir "$CLIENT_STATE" status)"
grep -qF "saved    forwards 127.0.0.1:$FWD_KEPT -> pp-host:$KEPT" <<<"$human"

step=declared
cli node_a "$HOST_STATE" expose add "$SAVED_LATER" >/dev/null
stop_node node_a "$HOST_STATE"
# A port both declared and saved: the start stops and says what to do.
lab_exec_detached node_a sh -c '
    exec "$1" up --name pp-host --state-dir "$2" --expose "$3" >"$2.conflict.log" 2>&1
' sh "$LATCHET" "$HOST_STATE" "$SAVED_LATER"
deadline=$((SECONDS + 30))
until lab_compose exec -T node_a grep -q "expose del" "$HOST_STATE.conflict.log" >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$deadline" ] || { lab_exec node_a cat "$HOST_STATE.conflict.log" >&2 || true; exit 1; }
    sleep 0.5
done
lab_compose exec -T node_a grep -q "declared" "$HOST_STATE.conflict.log"
if registered node_a "$HOST_STATE"; then
    echo "the daemon runs although a declared port is also saved" >&2
    exit 1
fi
# A declared port that is not saved applies next to the saved ones.
start_node node_a pp-host "$HOST_STATE" /lab-secrets/join.token --expose "$DECLARED"
for port in "$KEPT" "$SAVED_LATER" "$DECLARED"; do
    wait_peer_port node_a2 "$CLIENT_STATE" pp-host "$port"
done
[ "$(saved_json node_a "$HOST_STATE")" = "expose:$KEPT,$SAVED_LATER;forward:" ]
if refusal="$(cli node_a "$HOST_STATE" expose del "$DECLARED" 2>&1)"; then
    echo "expose del removed a declared port" >&2
    exit 1
fi
grep -q "declared" <<<"$refusal"
stop_node node_a "$HOST_STATE"
start_node node_a pp-host "$HOST_STATE" /lab-secrets/join.token
wait_peer_port node_a2 "$CLIENT_STATE" pp-host "$SAVED_LATER"
if peer_ports node_a2 "$CLIENT_STATE" pp-host | grep -qx "tcp:$DECLARED"; then
    echo "a declared port stayed published after its declaration was dropped" >&2
    exit 1
fi

step=finish
lab_result "$SCENARIO" true "expose, unexpose, forward, unforward, ephemeral, status, declared"
