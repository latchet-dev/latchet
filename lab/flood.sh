#!/usr/bin/env bash
# Packet flood: at least one million random and mutated packets into every
# listening port that faces the network, then check that nothing crashed, that
# memory stayed bounded and that the network still works.
#
# Usage: lab/flood.sh
#
# Targets: a node's UDP path socket (from the same LAN), the relay's UDP and
# TCP/TLS ports and the control plane's TCP port (from another NAT).
# Prints one JSON line: {"event":"flood",...}.
set -uo pipefail

if [ "${LAB_LOCK_HELD:-}" != "1" ]; then
    export LAB_LOCK_HELD=1
    exec bash "$(dirname "$0")/lock.sh" bash "$0" "$@"
fi

source "$(dirname "$0")/lib.sh"

TARGET_DIR="/latchet-target/x86_64-unknown-linux-gnu/release"
SERVER="$TARGET_DIR/latchet-server"
LISTEN="$TARGET_DIR/node-listen"
BENCH="$TARGET_DIR/node-bench"
FLOOD="/lab/flood.py"
DATA="/tmp/srv"
SECRETS="$LAB_SECRETS_DIR"
# The acceptance number; FLOOD_PACKETS is only for a short smoke run of the same
# code path. A reported run always uses the default.
PACKETS="${FLOOD_PACKETS:-1000000}"
WAN=${LAB_NET_WAN}.20

cleanup() {
    local service
    for service in node_wan node_a node_a2 node_d; do
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT

# Match the binary's own command line, which starts with the mounted path. The
# "sh -c" wrapper that starts a helper also contains the name, and its RSS says
# nothing about the helper.
rss_kb() {
    lab_compose exec -T "$1" sh -c "pid=\$(pgrep -f '^$2' | head -1); [ -n \"\$pid\" ] && awk '/VmRSS/ {print \$2}' /proc/\$pid/status" 2>/dev/null | tr -d '\r' | head -1
}

alive() {
    lab_compose exec -T "$1" sh -c "pgrep -f '^$2' >/dev/null" >/dev/null 2>&1
}

if [ "${LAB_SKIP_RESET:-}" != "1" ]; then
    lab/down.sh >/dev/null 2>&1 || true
    lab/up.sh --no-check >/dev/null 2>&1 || { echo '{"event":"flood","ok":false,"detail":"topology failed"}' ; exit 1; }
fi
mkdir -p "$SECRETS/seeds"/{node,relay,control}
for service in node_wan node_a node_a2 node_d; do
    lab_stop_helpers "$service"
    lab_compose exec -T "$service" rm -rf /tmp/srv /tmp/server.log /tmp/listen.log /tmp/flood-*.log >/dev/null 2>&1 || true
done

# Seed the mutator from the fuzz corpora so the flood covers the real framing of
# each protocol rather than only uniform noise.
pick_seeds() {
    local target="$1" dest="$2" keep=8
    rm -rf "${dest:?}"/*
    mkdir -p "$dest"
    local file count=0
    for file in "$ROOT_DIR"/fuzz/corpus/"$target"/*; do
        [ -f "$file" ] || continue
        cp "$file" "$dest/"
        count=$((count + 1))
        [ "$count" -ge "$keep" ] && break
    done
}
pick_seeds path_ping "$SECRETS/seeds/node"
pick_seeds path_callme "$SECRETS/seeds/node"
pick_seeds udp_datagram "$SECRETS/seeds/node"
pick_seeds relay_message "$SECRETS/seeds/relay"
pick_seeds relay_tcp_frame "$SECRETS/seeds/relay"
pick_seeds control_frame "$SECRETS/seeds/control"
pick_seeds netmap "$SECRETS/seeds/control"
pick_seeds policy "$SECRETS/seeds/control"

seed_args() {
    local dir="$1"
    local file
    for file in "$SECRETS/seeds/$dir"/*; do
        [ -f "$file" ] || continue
        printf -- '--seed\n/lab-secrets/seeds/%s/%s\n' "$dir" "$(basename "$file")"
    done
}

init_json="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" init --listen 0.0.0.0:7300 --advertise "$WAN" 2>&1)"
TOKEN="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_token"])' 2>/dev/null)"
if [ -z "$TOKEN" ]; then
    echo '{"event":"flood","ok":false,"detail":"server init failed"}'
    exit 1
fi
printf '%s' "$TOKEN" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/join.token'
lab_exec_detached node_wan sh -c "$SERVER --data $DATA run >/tmp/server.log 2>&1"
for _ in $(seq 1 120); do
    lab_check node_wan test -S "$DATA/admin.sock" && break
    sleep 0.5
done
lab_check node_wan test -S "$DATA/admin.sock" || { echo '{"event":"flood","ok":false,"detail":"no admin socket"}'; exit 1; }
lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 30 >/dev/null || { echo '{"event":"flood","ok":false,"detail":"no embedded relay"}'; exit 1; }
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LISTEN --port 8000 --name api --count 100000 --linger-ms 2000 >/tmp/listen.log 2>&1"
lab_wait_for_text node_a /tmp/listen.log "listening" 30 >/dev/null || { echo '{"event":"flood","ok":false,"detail":"no listener"}'; exit 1; }

# The node's UDP path sockets, as seen inside its container.
udp_ports="$(lab_compose exec -T node_a sh -c "ss -ulpn 2>/dev/null | grep node-listen | awk '{print \$4}' | sed 's/.*://' | grep -v '^0$' | sort -un | tr '\n' ' '" | tr -d '\r')"
if [ -z "$udp_ports" ]; then
    echo '{"event":"flood","ok":false,"detail":"the node UDP port could not be discovered"}'
    exit 1
fi

server_rss_before="$(rss_kb node_wan '/latchet-target/.*/latchet-server')"
node_rss_before="$(rss_kb node_a '/latchet-target/.*/node-listen')"

mapfile -t node_args < <(seed_args node)
mapfile -t relay_args < <(seed_args relay)
mapfile -t control_args < <(seed_args control)

port_count=$(printf '%s\n' $udp_ports | wc -l)
node_packets=$(( (PACKETS + port_count - 1) / port_count ))
NODE_ROWS="$LAB_WORK_DIR/flood-node-rows.jsonl"
: >"$NODE_ROWS"
for port in $udp_ports; do
    line="$(lab_compose exec -T node_a2 python3 "$FLOOD" --mode udp --host ${LAB_NET_LAN_A}.20 --port "$port" --count "$node_packets" "${node_args[@]}" 2>/dev/null | tail -1)"
    if [ -z "$line" ]; then line='{"mode":"udp","packets":0}'; fi
    printf '%s\n' "$line" >>"$NODE_ROWS"
    sleep 0.5
done

relay_udp="$(lab_compose exec -T node_d python3 "$FLOOD" --mode udp --host "$WAN" --port 7301 --count "$PACKETS" "${relay_args[@]}" 2>/dev/null | tail -1)"
relay_tcp="$(lab_compose exec -T node_d python3 "$FLOOD" --mode tcp --host "$WAN" --port 7301 --count "$PACKETS" --burst 100 "${relay_args[@]}" 2>/dev/null | tail -1)"
control_tcp="$(lab_compose exec -T node_d python3 "$FLOOD" --mode tcp --host "$WAN" --port 7300 --count "$PACKETS" --burst 100 "${control_args[@]}" 2>/dev/null | tail -1)"
[ -n "$relay_udp" ] || relay_udp='{"mode":"udp","packets":0}'
[ -n "$relay_tcp" ] || relay_tcp='{"mode":"tcp","packets":0}'
[ -n "$control_tcp" ] || control_tcp='{"mode":"tcp","packets":0}'

# Let the rate limiters and queues settle before the memory sample.
sleep 3
server_rss_after="$(rss_kb node_wan '/latchet-target/.*/latchet-server')"
node_rss_after="$(rss_kb node_a '/latchet-target/.*/node-listen')"

server_alive=false; alive node_wan '/latchet-target/.*/latchet-server' && server_alive=true
node_alive=false; alive node_a '/latchet-target/.*/node-listen' && node_alive=true

panics="$(lab_compose exec -T node_wan sh -c "grep -c 'panicked at' /tmp/*.log 2>/dev/null | awk -F: '{sum += \$NF} END {print sum + 0}'" 2>/dev/null | tr -d '\r' | head -1)"
node_panics="$(lab_compose exec -T node_a sh -c "grep -c 'panicked at' /tmp/*.log 2>/dev/null | awk -F: '{sum += \$NF} END {print sum + 0}'" 2>/dev/null | tr -d '\r' | head -1)"

# The network must still work after the flood: a real dial and echo.
functional="$(lab_compose exec -T node_a2 sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $BENCH --mode measure --target api --port 8000 --bytes 1048576 --count 3 --name after-flood" 2>/dev/null | grep -F '"event":"measure"' | tail -1)"

python3 - "$NODE_ROWS" "$relay_udp" "$relay_tcp" "$control_tcp" "$server_alive" "$node_alive" "$server_rss_before" "$server_rss_after" "$node_rss_before" "$node_rss_after" "$panics" "$node_panics" "$functional" "$PACKETS" <<'PY'
import json
import sys

(node_rows_file, relay_udp, relay_tcp, control_tcp, server_alive, node_alive,
 server_before, server_after, node_before, node_after, panics, node_panics,
 functional, required) = sys.argv[1:15]


def parse(text):
    try:
        return json.loads(text)
    except ValueError:
        return {"raw": text}


def growth(before, after):
    try:
        before, after = int(before), int(after)
    except (TypeError, ValueError):
        return None
    if before <= 0:
        return None
    return round((after - before) / before * 100.0, 2)


node_floods = [parse(line) for line in open(node_rows_file) if line.strip()]
node_packets = sum(item.get("packets", 0) for item in node_floods)
relay_udp_row, relay_tcp_row, control_row = parse(relay_udp), parse(relay_tcp), parse(control_tcp)
functional_row = parse(functional) if functional.strip() else None

counts = {
    "node_udp": node_packets,
    "relay_udp": relay_udp_row.get("packets", 0),
    "relay_tcp": relay_tcp_row.get("packets", 0),
    "control_tcp": control_row.get("packets", 0),
}
enough = all(value >= int(required) for value in counts.values())
alive = server_alive == "true" and node_alive == "true"
no_panics = int(panics or 0) + int(node_panics or 0) == 0
functional_ok = functional_row is not None and functional_row.get("path") == "direct"
server_growth = growth(server_before, server_after)
node_growth = growth(node_before, node_after)
bounded = (server_growth is None or server_growth <= 50.0) and (node_growth is None or node_growth <= 50.0)
document = {
    "event": "flood",
    "required_per_target": int(required),
    "method": {
        "udp": "random and mutated datagrams, including oversize ones the socket must drop",
        "tcp": "mutated payload written in large chunks; a packet is one full-sized TCP segment "
               "because the listener rejects the first malformed TLS record and closes",
    },
    "counts": counts,
    "enough_packets": enough,
    "targets": {
        "node_udp": node_floods,
        "relay_udp": relay_udp_row,
        "relay_tcp": relay_tcp_row,
        "control_tcp": control_row,
    },
    "processes_alive": alive,
    "panics": int(panics or 0) + int(node_panics or 0),
    "no_panics": no_panics,
    "rss": {
        "server_before_kb": int(server_before) if server_before else None,
        "server_after_kb": int(server_after) if server_after else None,
        "server_growth_percent": server_growth,
        "node_before_kb": int(node_before) if node_before else None,
        "node_after_kb": int(node_after) if node_after else None,
        "node_growth_percent": node_growth,
    },
    "memory_bounded": bounded,
    "functional_after": functional_row,
    "functional": functional_ok,
    "ok": enough and alive and no_panics and bounded and functional_ok,
}
print(json.dumps(document))
PY
