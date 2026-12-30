#!/usr/bin/env bash
# lab: dedicated
# fleet-memory: what one more node costs when one process hosts many nodes.
#
# A gateway that stands in for many small devices runs one node per device in
# a single process. For each fleet size, the scenario starts a fresh network
# (control plane and relay on node_wan, an echo node on node_a2) and runs
# node-fleet on node_a with that many nodes on one Tokio runtime. It reads the
# process's VmRSS, RssAnon, thread count and tracked live Rust heap
# (LATCHET_HEAP_STAT_FILE) at two moments: idle, five seconds after every node
# joined; and active, five seconds after every node opened one stream to the
# echo node and started echoing a 32-byte message once a second on it. Each
# reading is the largest of three taken 0.5 s apart. Size 0 runs the same
# program without nodes: the runtime alone.
#
# The scenario writes target/lab-work/fleet-memory.json. It fails when a gate
# is missed at either moment: the cost per node beyond the first, (RSS at the
# largest size - RSS at size 1) / (largest size - 1), is at most 2 MiB, and the
# RSS at the largest size is at most 150 MB.
#
# Options (environment):
#   FLEET_MEMORY_SIZES  fleet sizes, space separated (0 1 10 50); 1 and the
#                       largest are needed for the gate
#
# Usage: bash lab/lock.sh lab/scenarios/fleet-memory.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="fleet-memory"
SIZES="${FLEET_MEMORY_SIZES:-0 1 10 50}"
OUT_JSON="$LAB_WORK_DIR/fleet-memory.json"
WORK="$LAB_WORK_DIR/fleet-memory"
ROWS="$WORK/rows.tsv"
ECHO_PORT=9400
SETTLE=5
FLEET="$(lab_binary node-fleet)"
detail=""
ok=true

cleanup() {
    local service
    for service in node_wan node_a node_a2; do
        lab_stop_helpers "$service"
        lab_compose exec -T "$service" sh -c "pkill -9 -f '[n]ode-fleet' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

# Largest VmRSS and RssAnon in kB, largest tracked live heap in KiB and largest
# thread count of the fleet process, from three readings 0.5 s apart.
sample() {
    lab_compose exec -T node_a sh -c 'rss=0; anon=0; heap=0; threads=0
for i in 1 2 3; do
    [ "$i" = 1 ] || sleep 0.5
    status=$(cat /proc/$(cat /tmp/fleet/pid)/status 2>/dev/null || true)
    v=$(printf "%s\n" "$status" | awk "/^VmRSS:/ {print \$2}")
    a=$(printf "%s\n" "$status" | awk "/^RssAnon:/ {print \$2}")
    t=$(printf "%s\n" "$status" | awk "/^Threads:/ {print \$2}")
    b=$(tr -dc "0-9" < /tmp/fleet/heap 2>/dev/null || true)
    h=$(( (${b:-0} + 512) / 1024 ))
    [ -n "$v" ] && [ "$v" -gt "$rss" ] && rss=$v
    [ -n "$a" ] && [ "$a" -gt "$anon" ] && anon=$a
    [ -n "$t" ] && [ "$t" -gt "$threads" ] && threads=$t
    [ "$h" -gt "$heap" ] && heap=$h
done
printf "%s %s %s %s\n" "$rss" "$anon" "$heap" "$threads"' | tr -d '\r'
}

wait_event() { # EVENT TIMEOUT
    local deadline=$((SECONDS + $2))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T node_a grep -q "\"event\":\"$1\"" /tmp/fleet/out 2>/dev/null; then
            return 0
        fi
        if lab_compose exec -T node_a grep -q '"event":"error"' /tmp/fleet/out 2>/dev/null; then
            lab_compose exec -T node_a grep '"event":"error"' /tmp/fleet/out | tail -1 | cut -c1-300 >&2
            return 1
        fi
        sleep 0.5
    done
    return 1
}

# Starts a fresh network with an echo node and a reusable key in
# /lab-secrets/fleet.token, so every size sees a network of its own size.
fresh_network() {
    lab_stop_helpers node_a2
    lab_network_init || return 1
    # The fleet registers every node from one address at once.
    lab_server_start --registration-attempts-per-minute 1000 --max-unregistered 256 || return 1
    local token
    token="$(lab_control_key_create --reusable --max-uses 1000 | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')" || return 1
    [ -n "$token" ] || return 1
    printf '%s' "$token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/fleet.token'
    lab_node_start node_a2 node-listen echo --port "$ECHO_PORT"
    lab_wait_for_text node_a2 /tmp/node-listen-node_a2.out '"event":"listening"' 90
}

measure() { # SIZE
    local size="$1" idle active
    lab_compose exec -T node_a sh -c "pkill -9 -f '[n]ode-fleet'; rm -rf /tmp/fleet; mkdir -p /tmp/fleet" >/dev/null 2>&1
    lab_compose exec -T node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/fleet.token) LATCHET_HEAP_STAT_FILE=/tmp/fleet/heap \
        $FLEET --count $size --ctl-dir /tmp/fleet --target echo --port $ECHO_PORT --name-prefix dev \
        >/tmp/fleet/out 2>/tmp/fleet/log & echo \$! >/tmp/fleet/pid"
    wait_event joined 300 || return 1
    sleep "$SETTLE"
    idle="$(sample)"
    lab_compose exec -T node_a touch /tmp/fleet/conns
    wait_event connections-open 300 || return 1
    sleep "$SETTLE"
    active="$(sample)"
    if lab_compose exec -T node_a grep -q '"event":"stream-closed"' /tmp/fleet/out; then
        echo "a stream closed while active" >&2
        return 1
    fi
    lab_compose exec -T node_a touch /tmp/fleet/quit
    printf '%s idle %s\n%s active %s\n' "$size" "$idle" "$size" "$active" >>"$ROWS"
    printf 'size %s idle %s active %s\n' "$size" "$idle" "$active" >&2
}

mkdir -p "$WORK"
: >"$ROWS"
lab/down.sh >/dev/null 2>&1 || true
if ! lab/up.sh --no-check >/dev/null 2>&1; then
    lab_result "$SCENARIO" false "the lab did not start"
    exit 1
fi

for size in $SIZES; do
    if ! fresh_network; then
        detail="${detail}network-$size:FAIL;"
        ok=false
        lab_collect_fail_logs "$SCENARIO" node_wan node_a node_a2
        break
    fi
    if ! measure "$size"; then
        detail="${detail}size-$size:FAIL;"
        ok=false
        lab_collect_fail_logs "$SCENARIO" node_wan node_a node_a2
        break
    fi
    detail="${detail}size-$size:ok;"
done

if [ "$ok" = true ]; then
    summary="$(python3 - "$ROWS" "$OUT_JSON" "$ROOT_DIR/scripts/size-budgets.json" <<'PY'
import json, sys

rows, out, budgets_path = sys.argv[1], sys.argv[2], sys.argv[3]
budgets = json.load(open(budgets_path))["mcu_gateway_memory"]
data = {}
for line in open(rows):
    size, moment, rss, anon, heap, threads = line.split()
    data.setdefault(moment, {})[int(size)] = {
        "rss_kib": int(rss), "rss_anon_kib": int(anon),
        "heap_kib": int(heap), "threads": int(threads),
    }
MIB = 1024
result = {"sizes": data, "gates": {}, "ok": True}
parts = []
for moment, by_size in data.items():
    largest = max(by_size)
    if 1 not in by_size or largest <= 1:
        result["ok"] = False
        parts.append(f"{moment}:sizes-missing")
        continue
    gate_cfg = budgets[moment]
    gate_per_node_mib = gate_cfg["max_per_node_mib"]
    gate_total_mb = gate_cfg["max_total_mb"]
    per_node = (by_size[largest]["rss_kib"] - by_size[1]["rss_kib"]) / (largest - 1) / MIB
    heap_per_node = (by_size[largest]["heap_kib"] - by_size[1]["heap_kib"]) / (largest - 1) / MIB
    total_mb = by_size[largest]["rss_kib"] * 1024 / 1e6
    passed = per_node <= gate_per_node_mib and total_mb <= gate_total_mb
    result["ok"] &= passed
    result["gates"][moment] = {
        "largest": largest, "per_node_mib": round(per_node, 3),
        "heap_per_node_mib": round(heap_per_node, 3), "total_mb": round(total_mb, 1),
        "ok": passed,
    }
    parts.append(f"{moment}:per_node_mib={per_node:.2f},heap_per_node_mib={heap_per_node:.2f},"
                 f"total_mb_{largest}={total_mb:.1f},{'ok' if passed else 'FAIL'}")
json.dump(result, open(out, "w"), indent=2)
print(("ok " if result["ok"] else "fail ") + ";".join(parts))
PY
)"
    case "$summary" in
    ok\ *) detail="${detail}${summary#ok };" ;;
    *) detail="${detail}${summary#fail };"; ok=false ;;
    esac
    if ! budget_err="$(python3 "$ROOT_DIR/scripts/check-size-budgets.py" \
        --budgets "$ROOT_DIR/scripts/size-budgets.json" \
        --fleet-memory-json "$OUT_JSON" 2>&1)"; then
        printf '%s\n' "$budget_err" >&2
        detail="${detail}budget-check:FAIL;"
        ok=false
    fi
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
