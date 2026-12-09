#!/usr/bin/env bash
# proxy-persist: the address `latchet proxy` hands out (port and token) survives
# a daemon restart, `latchet proxy --new` swaps the token on the same port, and
# an ephemeral node keeps nothing.
#
# node_a (pp-host) publishes a TCP echo port; node_a2 (pp-client) is the node
# whose proxy is used. Every check sends real bytes through the proxy to the
# echo port on pp-host.
#
# Steps:
#   address      the first `proxy` call hands out an address that carries
#                traffic, and the token file in the state directory is private
#   restart      after a daemon restart the same address carries traffic
#                without `proxy` being run again, and `proxy` repeats it
#   rotate       `proxy --new` keeps the port, the old address is refused at
#                once, the new one works and survives a restart
#   busy-port    a taken saved port stops the start with an error that names
#                the port; the address is back once the port is free
#   ephemeral    an ephemeral node writes no proxy file, and after its restart
#                the old address does not answer
#   logout       `down --logout` deletes the file
#
# Usage: lab/scenarios/proxy-persist.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
SCENARIO=proxy-persist
LATCHET="$(lab_binary latchet)"

HOST_STATE=/tmp/px-host
CLIENT_STATE=/tmp/px-client
EPH_STATE=/tmp/px-eph
ECHO_PORT=18801
step=topology
cleanup() {
    local status=$?
    if [ "$status" -ne 0 ]; then
        lab_result "$SCENARIO" false "$step failed"
    fi
    stop_node node_a "$HOST_STATE" || true
    stop_node node_a2 "$CLIENT_STATE" || true
    stop_node node_a2 "$EPH_STATE" || true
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

# Sends bytes through the proxy URL (HTTP CONNECT with the token as user name
# and password) to the echo port on pp-host. Prints "ok", the HTTP status the
# proxy answered, or "refused" when nothing listens on the proxy port.
via_proxy() { # SERVICE URL
    lab_compose_timeout 20 exec -T "$1" python3 -c '
import base64, socket, sys, urllib.parse
url = urllib.parse.urlparse(sys.argv[1])
try:
    sock = socket.create_connection((url.hostname, url.port), timeout=5)
except OSError:
    print("refused"); sys.exit(0)
auth = base64.b64encode(f"{url.username}:{url.password}".encode()).decode()
target = "pp-host:" + sys.argv[2]
sock.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {auth}\r\n\r\n".encode())
head = b""
while b"\r\n\r\n" not in head:
    chunk = sock.recv(4096)
    if not chunk:
        break
    head += chunk
status = head.split(b" ")[1].decode() if head.startswith(b"HTTP/") else "none"
if status != "200":
    print(status); sys.exit(0)
payload = b"proxy-persist"
sock.sendall(payload)
got = b""
while len(got) < len(payload):
    chunk = sock.recv(4096)
    if not chunk:
        break
    got += chunk
print("ok" if got == payload else "no-echo")
' "$2" "$ECHO_PORT" 2>/dev/null || echo error
}

wait_via_proxy() { # SERVICE URL: wait until traffic flows
    local deadline=$((SECONDS + 40)) result
    until [ "$(via_proxy "$1" "$2")" = ok ]; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            result=$(via_proxy "$1" "$2")
            echo "no traffic through the proxy: $result" >&2
            return 1
        fi
        sleep 0.5
    done
}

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

proxy_field() { # SERVICE STATE FIELD [proxy args...]
    local service="$1" state="$2" field="$3"
    shift 3
    cli "$service" "$state" proxy "$@" | python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$field"
}

lab_reset
lab_network_init --no-relay
lab_server_start
mapfile -t lock_args < <(lab_lock_args)
eph_token="$(lab_control_key_create "${lock_args[@]}" --ephemeral --reusable | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
printf '%s' "$eph_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/px-eph.token'
for service in node_a node_a2; do
    lab_compose exec -T "$service" sh -c 'rm -rf /tmp/px-*; true'
done

step=nodes
start_node node_a pp-host "$HOST_STATE" /lab-secrets/join.token
start_node node_a2 pp-client "$CLIENT_STATE" /lab-secrets/join.token
lab_exec_detached node_a sh -c 'exec python3 /lab/tcp_echo.py server "$1" >/dev/null 2>&1' sh "$ECHO_PORT"
sleep 1
cli node_a "$HOST_STATE" expose "$ECHO_PORT" >/dev/null
wait_peer_port node_a2 "$CLIENT_STATE" pp-host "$ECHO_PORT"

step=address
url1="$(proxy_field node_a2 "$CLIENT_STATE" http_url)"
port="$(proxy_field node_a2 "$CLIENT_STATE" port)"
wait_via_proxy node_a2 "$url1"
# Same permissions as the node key.
key_mode="$(lab_compose exec -T node_a2 stat -c %a "$CLIENT_STATE/node.key" | tr -d '\r')"
proxy_mode="$(lab_compose exec -T node_a2 stat -c %a "$CLIENT_STATE/proxy.json" | tr -d '\r')"
[ "$proxy_mode" = "$key_mode" ]
[ "$proxy_mode" = 600 ]
# Asking again does not change anything.
[ "$(proxy_field node_a2 "$CLIENT_STATE" http_url)" = "$url1" ]

step=restart
stop_node node_a2 "$CLIENT_STATE"
[ "$(via_proxy node_a2 "$url1")" = refused ]
start_node node_a2 pp-client "$CLIENT_STATE" /lab-secrets/join.token
# No `latchet proxy` has been run since the restart: the saved address is up.
wait_via_proxy node_a2 "$url1"
[ "$(proxy_field node_a2 "$CLIENT_STATE" http_url)" = "$url1" ]

step=rotate
url2="$(proxy_field node_a2 "$CLIENT_STATE" http_url --new)"
[ "$url2" != "$url1" ]
[ "$(proxy_field node_a2 "$CLIENT_STATE" port)" = "$port" ]
# The old token stops working at once; the new address works.
[ "$(via_proxy node_a2 "$url1")" = 407 ]
wait_via_proxy node_a2 "$url2"
stop_node node_a2 "$CLIENT_STATE"
start_node node_a2 pp-client "$CLIENT_STATE" /lab-secrets/join.token
wait_via_proxy node_a2 "$url2"
[ "$(via_proxy node_a2 "$url1")" = 407 ]

step=busy-port
stop_node node_a2 "$CLIENT_STATE"
lab_exec_detached node_a2 sh -c 'exec python3 -m http.server "$1" --bind 127.0.0.1 >/dev/null 2>&1' sh "$port"
sleep 1
lab_exec_detached node_a2 sh -c '
    token="$1" binary="$2" state="$3"
    export LATCHET_JOIN="$(cat "$token")"
    "$binary" up --name pp-client --state-dir "$state" >"$state.busy.log" 2>&1
' sh /lab-secrets/join.token "$LATCHET" "$CLIENT_STATE"
sleep 8
if registered node_a2 "$CLIENT_STATE"; then
    echo "the daemon started although the saved proxy port is taken" >&2
    exit 1
fi
grep -q "$port" <(lab_compose exec -T node_a2 cat "$CLIENT_STATE.busy.log")
grep -q "bind the loopback proxy" <(lab_compose exec -T node_a2 cat "$CLIENT_STATE.busy.log")
lab_compose exec -T node_a2 pkill -f "http.server $port" || true
sleep 1
start_node node_a2 pp-client "$CLIENT_STATE" /lab-secrets/join.token
wait_via_proxy node_a2 "$url2"

step=ephemeral
lab_exec_detached node_a2 sh -c '
    export LATCHET_JOIN="$(cat /lab-secrets/px-eph.token)"
    exec "$1" up --name px-eph --ephemeral --state-dir "$2" >"$2.log" 2>&1
' sh "$LATCHET" "$EPH_STATE"
deadline=$((SECONDS + 40))
until registered node_a2 "$EPH_STATE"; do
    [ "$SECONDS" -lt "$deadline" ] || { lab_exec node_a2 tail -20 "$EPH_STATE.log" >&2 || true; exit 1; }
    sleep 0.5
done
eph_url="$(proxy_field node_a2 "$EPH_STATE" http_url)"
wait_via_proxy node_a2 "$eph_url"
if lab_compose exec -T node_a2 test -e "$EPH_STATE/proxy.json"; then
    echo "an ephemeral node wrote a proxy file" >&2
    exit 1
fi
stop_node node_a2 "$EPH_STATE"
lab_exec_detached node_a2 sh -c '
    export LATCHET_JOIN="$(cat /lab-secrets/px-eph.token)"
    exec "$1" up --name px-eph --ephemeral --state-dir "$2" >"$2.log" 2>&1
' sh "$LATCHET" "$EPH_STATE"
deadline=$((SECONDS + 40))
until registered node_a2 "$EPH_STATE"; do
    [ "$SECONDS" -lt "$deadline" ] || exit 1
    sleep 0.5
done
[ "$(via_proxy node_a2 "$eph_url")" = refused ]
stop_node node_a2 "$EPH_STATE"

step=logout
cli node_a2 "$CLIENT_STATE" down --logout >/dev/null
sleep 1
if lab_compose exec -T node_a2 test -e "$CLIENT_STATE/proxy.json"; then
    echo "logout left the proxy address behind" >&2
    exit 1
fi

step=finish
lab_result "$SCENARIO" true "same address after restart, --new rotates the token on the same port, busy port stops the start, ephemeral keeps nothing, logout deletes it"
