#!/usr/bin/env bash
# CPU profile of a data path for the v0.2 performance report.
#
# Usage: lab/profile.sh direct|relay [SECONDS]
#
# direct: the whole workload (control plane, listener, dialer) runs in one
#         privileged container so perf can sample it; no lab window needed.
# relay:  uses the lab with a relay started from a debug-info build and two
#         symmetric NATs, and profiles the relayed forwarding path from a sidecar
#         that shares the relay container's PID namespace. Needs the lab.
#
# Writes a summary (top symbols, share of samples inside the kernel) to
# target/lab-work/perf/perf-v0.2-{direct,relay}.json and merges it into
# target/lab-work/perf-v0.2.json.
set -uo pipefail

if [ "${LAB_LOCK_HELD:-}" != "1" ] && [ "${1:-}" = "relay" ]; then
    export LAB_LOCK_HELD=1
    exec bash "$(dirname "$0")/lock.sh" bash "$0" "$@"
fi

source "$(dirname "$0")/lib.sh"

MODE="${1:-direct}"
SECONDS_TO_PROFILE="${2:-20}"
PERF_IMAGE="${LATCHET_PERF_IMAGE:-latchet-lab-perf:local}"
PROFILE_BIN="${PROFILE_BIN:-$LAB_WORK_DIR/prof-bin}"
OUT="$LAB_WORK_DIR/perf"
mkdir -p "$OUT"

ensure_perf_image() {
    if ! docker image inspect "$PERF_IMAGE" >/dev/null 2>&1; then
        bash "$LAB_DIR/perf/image.sh" >/dev/null
    fi
}

# Turns `perf report` output into a machine readable summary.
perf_summary() {
    local data="$1" name="$2"
    local extra=()
    if [ -d "$PROFILE_BIN" ]; then
        extra+=(-v "$PROFILE_BIN:/latchet-target/x86_64-unknown-linux-gnu/release:ro")
        extra+=(-v "$PROFILE_BIN:/tmp/prof-bin:ro")
    fi
    # A flat table: the call graph tree is kept in the data file for later
    # inspection, but the report needs one line per symbol.
    docker run --rm -v "$OUT:/out:ro" -v "$LAB_DIR/perf:/lab-perf:ro" "${extra[@]}" "$PERF_IMAGE" \
        perf report -i "/out/$(basename "$data")" --stdio -g none -F overhead,comm,dso,symbol --percent-limit 0.5 2>/dev/null \
        >"$OUT/$name.report"
    python3 - "$OUT/$name.report" "$OUT/perf-v0.2-$name.json" "$name" <<'PY'
import json
import sys

import re

report, out, name = sys.argv[1], sys.argv[2], sys.argv[3]

user = []
kernel = 0.0
samples = None
for line in open(report, errors="replace"):
    if line.startswith("# Samples:"):
        try:
            samples = int(line.split()[2].replace("K", "000").replace("M", "000000"))
        except (ValueError, IndexError):
            samples = None
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    # Columns are separated by runs of spaces. The shared object is the first
    # bracketed column, so the command is just before it and the symbol just
    # after; this survives the optional children column in front.
    parts = [part for part in re.split(r"\s{2,}", line) if part]
    if len(parts) < 4 or not parts[0].endswith("%"):
        continue
    try:
        percent = float(parts[0].rstrip("%"))
    except ValueError:
        continue
    symbol_index = next(
        (index for index, part in enumerate(parts) if part.startswith("[.") or part.startswith("[k]")),
        None,
    )
    if symbol_index is None or symbol_index < 2:
        continue
    comm, dso, symbol = parts[symbol_index - 2], parts[symbol_index - 1], parts[symbol_index]
    if "kernel" in dso or symbol.startswith("[k]"):
        kernel += percent
        continue
    user.append({"percent": round(percent, 2), "comm": comm, "symbol": symbol})
user.sort(key=lambda entry: -entry["percent"])
user_share = sum(entry["percent"] for entry in user)
document = {
    "path": name,
    "samples": samples,
    "kernel_share_percent": round(kernel, 2),
    "user_share_percent": round(user_share, 2),
    # Symbols under the reporting threshold are not itemised separately.
    "other_share_percent": round(max(0.0, 100.0 - kernel - user_share), 2),
    "top_symbols": user[:20],
}
open(out, "w").write(json.dumps(document, indent=2) + "\n")
print(json.dumps({"path": name, "kernel_share_percent": document["kernel_share_percent"],
                  "top": user[:8]}, indent=2))
PY
}

case "$MODE" in
direct)
    ensure_perf_image
    if [ ! -x "$PROFILE_BIN/latchet-server" ]; then
        echo "no profiling binaries in $PROFILE_BIN; run lab/profile-build.sh first" >&2
        exit 1
    fi
    docker run --rm --privileged \
        -v "$PROFILE_BIN:/latchet-target/x86_64-unknown-linux-gnu/release:ro" \
        -v "$OUT:/out" \
        -v "$LAB_DIR/perf:/lab-perf:ro" \
        "$PERF_IMAGE" bash -c "perf record -q -F 299 -g --call-graph dwarf -o /out/direct.data /lab-perf/direct.sh $SECONDS_TO_PROFILE" \
        >"$OUT/direct.log" 2>&1 || true
    perf_summary "$OUT/direct.data" direct
    rm -f "$OUT/direct.data"
    ;;
relay)
    ensure_perf_image
    TARGET_DIR_BIN="/latchet-target/x86_64-unknown-linux-gnu/release"
    SERVER="$TARGET_DIR_BIN/latchet-server"
    LISTEN="$TARGET_DIR_BIN/node-listen"
    BENCH="$TARGET_DIR_BIN/node-bench"
    DATA=/tmp/srv
    lab/down.sh >/dev/null 2>&1 || true
    lab/up.sh --no-check >/dev/null 2>&1 || { echo "the lab topology did not come up" >&2; exit 1; }
    for service in node_wan node_b node_e; do
        lab_stop_helpers "$service"
        lab_compose exec -T "$service" rm -rf /tmp/srv /tmp/server.log /tmp/listen.log >/dev/null 2>&1 || true
    done
    init_json="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" init --listen 0.0.0.0:7300 --relay 0.0.0.0:7301 --no-relay --advertise ${LAB_NET_WAN}.20 --relay-packets-per-second 200000 --relay-bytes-per-second 50000000 2>&1)"
    TOKEN="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_token"])' 2>/dev/null)"
    SERVER_KEY="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["server_key"])' 2>/dev/null)"
    [ -n "$TOKEN" ] || { echo "server init failed" >&2; exit 1; }
    printf '%s' "$TOKEN" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/join.token'
    printf '%s' "$SERVER_KEY" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /tmp/server.key'
    lab_exec_detached node_wan sh -c "$SERVER --data $DATA run >/tmp/server.log 2>&1"
    for _ in $(seq 1 120); do lab_check node_wan test -S "$DATA/admin.sock" && break; sleep 0.5; done
    lab_check node_wan test -S "$DATA/admin.sock" || { echo "the admin socket never appeared" >&2; exit 1; }
    # Run the relay from the profiling build so the profile has symbols.
    lab_compose exec -T node_wan sh -c "mkdir -p /tmp/prof-bin"
    docker cp "$PROFILE_BIN/latchet-relay" ${LATCHET_LAB_PROJECT}-node-wan:/tmp/prof-bin/latchet-relay >/dev/null
    lab_compose exec -T node_wan sh -c "chmod 0755 /tmp/prof-bin/latchet-relay"
    lab_exec_detached node_wan sh -c "/tmp/prof-bin/latchet-relay run --server-key \$(cat /tmp/server.key) --listen 0.0.0.0:7301 --advertise ${LAB_NET_WAN}.20:7301 --key-file /tmp/relay.key >/tmp/relay.log 2>&1"
    lab_wait_for_text node_wan /tmp/relay.log "relay-key:" 20 >/dev/null || { echo "the relay did not start" >&2; exit 1; }
    relay_key="$(lab_compose exec -T node_wan sh -c "grep '^relay-key: ' /tmp/relay.log | head -1 | cut -d' ' -f2" | tr -d '\r')"
    lab_compose exec -T node_wan "$SERVER" --data "$DATA" admin relay add r1 "$relay_key" --udp ${LAB_NET_WAN}.20:7301 --tcp ${LAB_NET_WAN}.20:7301 >/dev/null 2>&1
    lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LISTEN --port 8000 --name api --count 100000 --linger-ms 1000 >/tmp/listen.log 2>&1"
    lab_wait_for_text node_b /tmp/listen.log "listening" 30 >/dev/null || { echo "the listener did not start" >&2; exit 1; }
    relay_pid="$(lab_compose exec -T node_wan sh -c "pgrep -f '^/tmp/prof-bin/latchet-relay' | head -1" | tr -d '\r')"
    [ -n "$relay_pid" ] || { echo "the relay process was not found" >&2; exit 1; }
    docker run -d --rm --privileged --pid=container:${LATCHET_LAB_PROJECT}-node-wan --name latchet-lab-perf-relay \
        -v "$OUT:/out" "$PERF_IMAGE" \
        perf record -q -F 299 -g --call-graph dwarf -o /out/relay.data -p "$relay_pid" -- sleep "$SECONDS_TO_PROFILE" >/dev/null
    end=$((SECONDS + SECONDS_TO_PROFILE))
    while [ "$SECONDS" -lt "$end" ]; do
        lab_compose exec -T node_e sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $BENCH --mode measure --target api --port 8000 --bytes 2097152 --count 5 --name prof-relay" >/dev/null 2>&1
    done
    for _ in $(seq 1 60); do
        docker inspect latchet-lab-perf-relay >/dev/null 2>&1 || break
        sleep 1
    done
    perf_summary "$OUT/relay.data" relay
    rm -f "$OUT/relay.data"
    ;;
*)
    echo "usage: lab/profile.sh direct|relay [SECONDS]" >&2
    exit 2
    ;;
esac

python3 - "$OUT" "$LAB_WORK_DIR/perf-v0.2.json" <<'PY'
import json
import os
import sys

out, target = sys.argv[1], sys.argv[2]
document = {"event": "profile-v0.2", "paths": {}}
if os.path.exists(target):
    try:
        document = json.load(open(target))
    except ValueError:
        pass
for name in ["direct", "relay"]:
    path = os.path.join(out, f"perf-v0.2-{name}.json")
    if os.path.exists(path):
        document["paths"][name] = json.load(open(path))
open(target, "w").write(json.dumps(document, indent=2) + "\n")
print(json.dumps({"written": target, "paths": sorted(document["paths"])}, separators=(",", ":")))
PY
