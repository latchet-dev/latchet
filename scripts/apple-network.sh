#!/usr/bin/env bash
# A real Latchet network on the CI machine for the Apple and Android SDK tests:
# the control plane with its embedded relay and the Rust echo node, built from
# this checkout and run on loopback. The macOS test run and the iOS simulator
# (which shares the host's loopback) join it with the printed join key file.
#
# Usage: scripts/apple-network.sh start DIR   builds, starts, waits until ready
#        scripts/apple-network.sh stop DIR    stops what start launched
#
# DIR holds the server data, logs, pid files and DIR/join.token (mode 0600; the
# token is never printed). Set LATCHET_NETWORK_LAN=1 to listen on all
# interfaces and advertise the host's address instead of loopback, so an
# Android emulator (whose 127.0.0.1 is the guest) can reach it through its NAT;
# the emulator's alias for the host, 10.0.2.2, is advertised as well.
# Set LATCHET_NETWORK_PORT to run a second network next to the first, with
# another DIR; it takes that port and the next one. LATCHET_NETWORK_SUFFIX gives
# it names of its own.
# Set LATCHET_NETWORK_PROXY=1 to put a fault-injecting, packet-counting proxy
# in front of the control plane and relay (excluding rustecho by PID) and
# advertise primary/secondary control endpoints on port 17300.
# Set GITHUB_ENV to have the start export
# LATCHET_LAB=1, LATCHET_JOIN and the test ports to later workflow steps.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
ACTION="${1:-}"
DIR="${2:-}"
[ -n "$ACTION" ] && [ -n "$DIR" ] || { sed -n '2,21p' "$0" >&2; exit 2; }
mkdir -p "$DIR"
DIR=$(cd "$DIR" && pwd)
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
if [ "$(uname -s)" = Darwin ]; then
    LAN_IP=$(ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || ifconfig | awk '/inet / && $2 != "127.0.0.1" {print $2; exit}' || true)
else
    LAN_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}' || true)
fi
PORT="${LATCHET_NETWORK_PORT:-17300}"
CONTROL="127.0.0.1:$PORT"
RELAY="127.0.0.1:$((PORT + 1))"
ADVERTISE=127.0.0.1
if [ "${LATCHET_NETWORK_LAN:-}" = 1 ]; then
    [ -n "$LAN_IP" ] || { echo "apple-network: no LAN address found" >&2; exit 1; }
    ADVERTISE="$LAN_IP"
    CONTROL="0.0.0.0:$PORT"
    RELAY="0.0.0.0:$((PORT + 1))"
fi
ECHO_PORT=9100

wait_for() { # FILE TEXT SECONDS
    local deadline=$((SECONDS + $3))
    while [ "$SECONDS" -lt "$deadline" ]; do
        grep -q "$2" "$1" 2>/dev/null && return 0
        sleep 0.5
    done
    echo "apple-network: timed out waiting for '$2' in $1" >&2
    tail -20 "$1" >&2 || true
    return 1
}

stop() {
    local name pid
    for name in node server proxy; do
        if [ -f "$DIR/$name.pid" ]; then
            pid=$(cat "$DIR/$name.pid")
            kill "$pid" 2>/dev/null || true
            rm -f "$DIR/$name.pid"
        fi
    done
}

case "$ACTION" in
stop)
    stop
    ;;
start)
    stop
    ( cd "$ROOT" && cargo build --release -p latchet-server )
    ( cd "$ROOT" && cargo build --release --manifest-path lab/harness/Cargo.toml --bin node-listen )
    server="$TARGET_DIR/release/latchet-server"
    listen_bin="$TARGET_DIR/release/node-listen"
    [ -x "$listen_bin" ] || listen_bin="$ROOT/lab/harness/target/release/node-listen"

    rm -rf "$DIR/server"
    MULTI_ENDPOINT=0
    PROXY_ADMIN=""
    if [ "${LATCHET_NETWORK_PROXY:-}" = 1 ]; then
        CONTROL="[::1]:17300"
        RELAY="[::1]:17301"
        ADMIN_ADDR="127.0.0.1:17399"
        PROXY_ADMIN="http://$ADMIN_ADDR"
        proxy_args=(--control-target "[::1]:17300" --relay-target "[::1]:17301" --admin "$ADMIN_ADDR" --exclude-pid-file "$DIR/node.pid")
        [ -n "$LAN_IP" ] && proxy_args+=(--local-ip "$LAN_IP")
        init_args=(--listen "$CONTROL" --relay "$RELAY")
        if [ "${LATCHET_NETWORK_LAN:-}" = 1 ]; then
            [ -n "$LAN_IP" ] || { echo "apple-network: no LAN address for proxy LAN mode" >&2; exit 1; }
            RELAY_ADVERTISE="$LAN_IP:17301"
            init_args+=(--relay-advertise "$RELAY_ADVERTISE" --advertise "$LAN_IP" --advertise "10.0.2.2")
            proxy_args+=(--control-primary "$LAN_IP:17300" --control-secondary "127.0.0.1:17300" --relay-bind "$LAN_IP:17301" --relay-bind "127.0.0.1:17301")
            MULTI_ENDPOINT=1
        else
            RELAY_ADVERTISE="127.0.0.1:17301"
            init_args+=(--relay-advertise "$RELAY_ADVERTISE" --advertise "127.0.0.1")
            proxy_args+=(--control-primary "127.0.0.1:17300" --relay-bind "127.0.0.1:17301")
            if [ -n "$LAN_IP" ] && [ "$LAN_IP" != "127.0.0.1" ]; then
                init_args+=(--advertise "$LAN_IP")
                proxy_args+=(--control-secondary "$LAN_IP:17300")
                MULTI_ENDPOINT=1
            fi
        fi

        nohup python3 "$ROOT/scripts/apple-net-proxy.py" "${proxy_args[@]}" \
            > "$DIR/proxy.log" 2>&1 < /dev/null &
        echo $! > "$DIR/proxy.pid"
        wait_for "$DIR/proxy.log" "apple-net-proxy: listening" 30

        init=$("$server" --json --data "$DIR/server" init "${init_args[@]}")
        ( umask 077; printf '%s' "$init" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_key"], end="")' > "$DIR/join.token" )
        [ -s "$DIR/join.token" ] || { echo "apple-network: server init gave no join key" >&2; exit 1; }

        nohup "$server" --data "$DIR/server" run --relay-advertise "$RELAY_ADVERTISE" \
            --registration-attempts-per-minute 1000 > "$DIR/server.out" 2> "$DIR/server.log" < /dev/null &
        echo $! > "$DIR/server.pid"
        wait_for "$DIR/server.log" "embedded relay listening" 60

        nohup sh -c 'echo $$ > "$1"; shift; exec "$@"' _ "$DIR/node.pid" \
            env "LATCHET_JOIN=$(cat "$DIR/join.token")" "$listen_bin" \
            --name rustecho --port "$ECHO_PORT" --linger-ms 1000 \
            > "$DIR/node.out" 2> "$DIR/node.log" < /dev/null &
        wait_for "$DIR/node.out" '"event":"listening"' 60
        sleep 1
        curl -fsS "$PROXY_ADMIN/reset" >/dev/null
    else
        extra=()
        [ "${LATCHET_NETWORK_LAN:-}" = 1 ] && extra+=(--advertise 10.0.2.2)
        init=$("$server" --json --data "$DIR/server" init --listen "$CONTROL" --relay "$RELAY" --advertise "$ADVERTISE" ${extra[@]+"${extra[@]}"})
        ( umask 077; printf '%s' "$init" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_key"], end="")' > "$DIR/join.token" )
        [ -s "$DIR/join.token" ] || { echo "apple-network: server init gave no join key" >&2; exit 1; }

        nohup "$server" --data "$DIR/server" run > "$DIR/server.out" 2> "$DIR/server.log" < /dev/null &
        echo $! > "$DIR/server.pid"
        wait_for "$DIR/server.log" "embedded relay listening" 60
        [ -z "${LATCHET_NETWORK_SUFFIX:-}" ] ||
            "$server" --data "$DIR/server" admin suffix set "$LATCHET_NETWORK_SUFFIX" > /dev/null

        LATCHET_JOIN=$(cat "$DIR/join.token") nohup "$listen_bin" --name rustecho --port "$ECHO_PORT" \
            --linger-ms 1000 > "$DIR/node.out" 2> "$DIR/node.log" < /dev/null &
        echo $! > "$DIR/node.pid"
        wait_for "$DIR/node.out" '"event":"listening"' 60
    fi

    if [ -n "${GITHUB_ENV:-}" ]; then
        token=$(cat "$DIR/join.token")
        echo "::add-mask::$token"
        {
            echo "LATCHET_LAB=1"
            echo "LATCHET_JOIN=$token"
            echo "LATCHET_ECHO_TARGET=rustecho"
            echo "LATCHET_ECHO_PORT=$ECHO_PORT"
            echo "LATCHET_HTTP_PORT=9411"
            echo "LATCHET_EXPOSE_PORT=9412"
            echo "LATCHET_FORWARD_TARGET_PORT=9413"
            echo "LATCHET_LISTENER_PORT=9414"
            echo "LATCHET_UDP_PORT=9400"
            echo "LATCHET_LEAK_CYCLES=1000"
            echo "LATCHET_MULTI_ENDPOINT=$MULTI_ENDPOINT"
            [ -n "$PROXY_ADMIN" ] && echo "LATCHET_NET_PROXY_ADMIN=$PROXY_ADMIN"
        } >> "$GITHUB_ENV"
    fi
    echo "apple-network: control plane $CONTROL, relay $RELAY (proxy ${LATCHET_NETWORK_PROXY:-0}) and the echo node are up"
    ;;
*)
    echo "apple-network: unknown action $ACTION" >&2
    exit 2
    ;;
esac
