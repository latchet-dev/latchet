#!/usr/bin/env bash
# lab: exclusive
# Host scheduling delays can bunch retransmissions into the 1.5 ms capture window.
# pq-kx: the post-quantum hybrid key exchange between nodes.
#
# A dialer joins, dials the listener directly (same LAN) and through the relay
# (symmetric NAT) and moves 1 MiB or more in both directions. The scenario then
# checks:
#   * the session group both nodes report: X25519MLKEM768;
#   * the group of the control connection the dialer reports;
#   * the packet capture of the dialer: the client's first flight is two
#     datagrams when it offers the hybrid share (one when it does not), and the
#     server's reply is two datagrams exactly when the hybrid group was selected.
#
# Set PQ_EXPECT=x25519 and PQ_NODE_ENV='GRAVIOLA_CPU_DISABLE_avx2=1' with
# LAB_TARGET_DIR pointing at a debug build to check the fall back on a CPU the
# hybrid group cannot run on: every group is then X25519 and every transfer
# still works.
#
# Usage: lab/scenarios/pq-kx.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="pq-kx"
EXPECT_HYBRID=X25519MLKEM768
[ "${PQ_EXPECT:-hybrid}" = x25519 ] && EXPECT_HYBRID=X25519
NODE_ENV="${PQ_NODE_ENV:-}"
BIN="$LAB_TARGET_DIR"
OUT="$LAB_WORK_DIR/pq-kx"
detail=""
ok=true

mkdir -p "$OUT"

cleanup() {
    local service
    for service in node_wan node_b node_b2 node_e; do
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT

note() { echo "pq-kx: $*" >&2; }
fail() { detail="${detail}$1:FAIL;"; ok=false; note "FAIL $1"; }

# Writes the first-flight and reply datagram counts of a capture to stdout.
summarize_capture() { # PCAP
    python3 - "$1" <<'PY'
import struct, sys
data = open(sys.argv[1], 'rb').read()
off, rows = 24, []
while off + 16 <= len(data):
    ts, tus, incl, _ = struct.unpack('<IIII', data[off:off + 16])
    off += 16
    frame = data[off:off + incl]
    off += incl
    if frame[12:14] != b'\x08\x00' or frame[14 + 9] != 17:
        continue
    ip = frame[14:]
    ihl = (ip[0] & 15) * 4
    payload = struct.unpack('>H', ip[ihl + 4:ihl + 6])[0] - 8
    if payload >= 1200:
        rows.append((ts + tus / 1e6, ip[12:16], payload))
if not rows:
    print("none none")
    sys.exit(0)
def count(first_index, source):
    t0, n = rows[first_index][0], 0
    for t, src, size in rows[first_index:]:
        if src == source and t - t0 < 0.0015:
            n += max(1, round(size / 1220))
    return n
client = rows[0][1]
client_flight = count(0, client)
reply = next((i for i, row in enumerate(rows) if row[1] != client), None)
server_flight = count(reply, rows[reply][1]) if reply is not None else 0
print(client_flight, server_flight)
PY
}

field() { # FILE KEY   last JSON line carrying KEY, printed raw
    python3 - "$1" "$2" <<'PY'
import json, sys
value = None
for line in open(sys.argv[1], errors='replace'):
    line = line.strip()
    if not line.startswith('{'):
        continue
    try:
        row = json.loads(line)
    except ValueError:
        continue
    if row.get(sys.argv[2]) is not None:
        value = row[sys.argv[2]]
print(value if value is not None else '')
PY
}

# Runs one dial and checks the groups and the capture.
run_dial() { # PATH SERVICE
    local path="$1" svc="$2"
    local tag="$path" bytes=1048576
    [ "$path" = direct ] && bytes=16777216
    local before
    before="$(lab_compose exec -T node_b sh -c 'wc -l < /tmp/pq-listen.out' 2>/dev/null | tr -d '[:space:]')"
    lab_exec_detached "$svc" sh -c "tcpdump -i eth0 -U -s 1600 -w /tmp/pq.pcap udp >/tmp/pq-tcpdump.log 2>&1"
    sleep 1
    lab_compose exec -T "$svc" sh -c "$NODE_ENV LATCHET_JOIN=\$(cat /lab-secrets/join.token) $BIN/node-dial --target api --port 8000 --bytes $bytes --timeout 90 >/tmp/pq-dial.out 2>/tmp/pq-dial.log"
    sleep 0.5
    lab_compose exec -T "$svc" sh -c "pkill -INT -f '[t]cpdump'; sleep 0.5; cat /tmp/pq.pcap; rm -f /tmp/pq.pcap" >"$OUT/$tag.pcap" 2>/dev/null
    lab_compose exec -T "$svc" cat /tmp/pq-dial.out >"$OUT/$tag.dial" 2>/dev/null
    lab_compose exec -T node_b sh -c "tail -n +$((before + 1)) /tmp/pq-listen.out" >"$OUT/$tag.listen" 2>/dev/null

    if ! grep -qF '"match":true' "$OUT/$tag.dial"; then
        fail "$tag:transfer"
        return
    fi
    local got_path
    got_path="$(field "$OUT/$tag.dial" path)"
    case "$path:$got_path" in
        direct:direct*|relay:relay*) ;;
        *) fail "$tag:path=$got_path"; return ;;
    esac

    local session="$EXPECT_HYBRID" kx control lkx
    kx="$(field "$OUT/$tag.dial" kx)"
    control="$(field "$OUT/$tag.dial" control_kx)"
    lkx="$(field "$OUT/$tag.listen" kx)"
    [ "$kx" = "$session" ] || fail "$tag:dialer-session=$kx(want $session)"
    [ "$control" = "$session" ] || fail "$tag:dialer-control=$control(want $session)"
    [ "$lkx" = "$session" ] || fail "$tag:listener-session=$lkx(want $session)"

    local flights want_client=1 want_server=1
    if [ "$session" = X25519MLKEM768 ]; then
        want_client=2
        want_server=2
    fi
    flights="$(summarize_capture "$OUT/$tag.pcap")"
    if [ "$flights" != "$want_client $want_server" ]; then
        fail "$tag:capture=$flights(want $want_client $want_server)"
    fi
    detail="${detail}$tag:session=$session,capture=$flights;"
    note "$tag ok-so-far session=$session capture=$flights"
}

start_listener() {
    local bin="$BIN"
    lab_stop_helpers node_b
    lab_compose exec -T node_b rm -f /tmp/pq-listen.out /tmp/pq-listen.log >/dev/null 2>&1 || true
    lab_exec_detached node_b sh -c "$NODE_ENV LATCHET_JOIN=\$(cat /lab-secrets/join.token) $bin/node-listen --name api --port 8000 --count 1000 --linger-ms 500 >/tmp/pq-listen.out 2>/tmp/pq-listen.log"
    lab_wait_for_text node_b /tmp/pq-listen.out '"listening"' 40
}

start_server() {
    for n in node_wan node_b node_b2 node_e; do lab_stop_helpers "$n"; done
    LAB_SERVER_BIN_DIR="$BIN" lab_network_init || return 1
    LAB_SERVER_BIN_DIR="$BIN" lab_server_start || return 1
}

lab_reset
if ! lab_compose exec -T node_wan which tcpdump >/dev/null 2>&1; then
    lab_result "$SCENARIO" false "tcpdump is not available in the lab image"
    exit 1
fi

start_server || { lab_result "$SCENARIO" false "the control plane did not start"; exit 1; }
start_listener || { lab_result "$SCENARIO" false "the listener did not start"; exit 1; }
run_dial direct node_b2
run_dial relay node_e

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
