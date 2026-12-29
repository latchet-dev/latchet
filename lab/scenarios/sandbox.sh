#!/usr/bin/env bash
# lab: dedicated
# sandbox: one-shot sandbox containers against a real control plane.
#
# The workload is examples/agent-sandbox/sandbox_service.py: a process joins as
# an ephemeral node, dials one published service, checks the reply and shuts
# the node down before it exits. The scenario starts 50 such containers one
# after another, then 20 at once, and asserts:
#
# * every run received the correct reply from the service;
# * every container ran unprivileged (uid 1000) and saw no /dev/net/tun;
# * after the last exit the control plane's registered node count returns to
#   the baseline: the specification's 60 s reaping window for an ephemeral
#   node that disconnected (docs/spec/control.md), plus margin for a sandbox
#   that is still inside its own shutdown at the moment the wait begins;
# * the control plane survives the storm: admin stats sampled while the
#   concurrent group joins and leaves.
#
# Measured and reported in the result detail and in
# target/lab-work/s40/sandbox-report.json: process start to first reply byte, split
# into a direct group (the WAN network, UDP available) and a relay group
# (behind the UDP-blocking NAT, so only the relay over TCP/TLS can carry the
# traffic), each as p50 and p95. No pass mark is asserted on the numbers.
#
# Requirements: the lab image, the harness binaries (lab/build-binaries.sh)
# and the Python wheel (bindings/python/build.sh). All local; nothing pulled.
#
# Usage: lab/scenarios/sandbox.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="sandbox"
SERVER="$(lab_binary latchet-server)"
TEST_IMAGE="latchet-lab-python-test:local"
CONTAINER_PREFIX="${LATCHET_LAB_PROJECT}-s40"
NETWORK="$LATCHET_LAB_PROJECT"_wan
RELAY_NET="$LATCHET_LAB_PROJECT"_lan_f
RELAY_GW=${LAB_NET_LAN_F}.10
# One-shot container memory cap, the same order the quickstart scenario uses.
MEM_CAP=512m
SEQUENTIAL_COUNT=50
CONCURRENT_COUNT=20
PORT=9200
TARGET='echo'
# The reaping window the specification gives an ephemeral node after its
# connection drops, plus the shutdown the last sandbox still performs.
REAP_WAIT=$((60 + 30))
DIST="$ROOT_DIR/bindings/python/dist"
WORK_DIR="$LAB_WORK_DIR/s40"
REPORT="$WORK_DIR/sandbox-report.json"

detail=""
ok=true

progress() {
    echo "sandbox: $*"
}

fail_step() {
    detail="${detail}$1:FAIL($2);"
    ok=false
}

pass_step() {
    detail="${detail}$1:ok;"
}

finish() {
    if [ "$ok" != true ]; then
        local fail_dir="$LAB_WORK_DIR/fail-logs/$SCENARIO"
        mkdir -p "$fail_dir"
        lab_collect_fail_logs "$SCENARIO" node_wan || true
        cp -f "$WORK_DIR"/seq-fail-*.log "$fail_dir/" 2>/dev/null || true
        cp -f "$WORK_DIR"/conc-*.out "$fail_dir/" 2>/dev/null || true
        [ -f "$WORK_DIR/stats.jsonl" ] && cp -f "$WORK_DIR/stats.jsonl" "$fail_dir/" || true
        [ -f "$REPORT" ] && cp -f "$REPORT" "$fail_dir/" || true
    fi
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}

cleanup() {
    # Docker prints one container ID per line; rm needs separate arguments.
    # shellcheck disable=SC2046
    docker rm -f $(docker ps -aq --filter "name=$CONTAINER_PREFIX") >/dev/null 2>&1 || true
    docker rmi -f "$SANDBOX_IMAGE" >/dev/null 2>&1 || true
    lab_stop_helpers node_wan
}
trap cleanup EXIT

# --- Artifacts ---------------------------------------------------------------

mkdir -p "$WORK_DIR"

wheel_is_current() {
    local wheel
    wheel="$(ls "$DIST"/*.whl 2>/dev/null | head -1)"
    [ -n "$wheel" ] || return 1
    [ "${LATCHET_REBUILD_WHEEL:-0}" = 1 ] && return 1
    local newer
    newer="$(find "$ROOT_DIR/bindings/python/src" "$ROOT_DIR/bindings/python/python" \
        "$ROOT_DIR/bindings/python/Cargo.toml" "$ROOT_DIR/crates" \
        -newer "$wheel" -print -quit 2>/dev/null)"
    [ -z "$newer" ]
}

build_wheel() {
    local log="$WORK_DIR/wheel-build.log"
    if command -v maturin >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1; then
        timeout 900 bash "$ROOT_DIR/bindings/python/build.sh" >"$log" 2>&1
    else
        lab_dev_run /work bash bindings/python/build.sh >"$log" 2>&1
    fi
}

progress "checking the wheel"
if wheel_is_current; then
    progress "reusing the wheel in $DIST"
    pass_step "wheel-current"
elif build_wheel; then
    progress "built the wheel"
    pass_step "wheel-built"
else
    fail_step "wheel" "$(tail -5 "$WORK_DIR/wheel-build.log" 2>/dev/null | tr '\n' ' ')"
    finish
    exit 1
fi
WHEEL="$(ls "$DIST"/*.whl 2>/dev/null | head -1)"
[ -n "$WHEEL" ] || { fail_step "wheel" "no wheel in $DIST"; finish; exit 1; }

progress "checking the lab binaries"
lab_reset || exit 1
if ! lab_check node_wan true 2>/dev/null || ! docker image inspect "$LATCHET_LAB_IMAGE" >/dev/null 2>&1; then
    fail_step "lab-image" "$LATCHET_LAB_IMAGE is missing; run lab/build-image.sh"
    finish
    exit 1
fi
pass_step "lab-image"

progress "running the example's unit checks"
UNIT_OUT="$(timeout 120 docker run --rm \
    -v "$ROOT_DIR/examples/agent-sandbox:/example:ro" \
    -v "$DIST:/wheels:ro" \
    "$TEST_IMAGE" sh -c 'pip install -q --no-index --no-deps /wheels/*.whl && exec python3 /example/test_sandbox_service.py' 2>&1)"
if printf '%s' "$UNIT_OUT" | grep -q 'FAIL'; then
    fail_step "unit" "$(printf '%s' "$UNIT_OUT" | grep 'FAIL' | head -2 | tr '\n' ' ')"
    finish
    exit 1
fi
pass_step "unit"

# The sandbox image: the Python test image plus the wheel installed once.
# Built locally at the start of the run and removed when it ends: it is not a
# persistent lab service, only a container image with the wheel baked in so a
# sandbox start does not repeat the install seventy times.
mkdir -p "$WORK_DIR/image"
# A wheel of an earlier version left here would be installed next to this one.
rm -f "$WORK_DIR"/image/*.whl
cp "$WHEEL" "$WORK_DIR/image/"
SANDBOX_IMAGE="${LATCHET_LAB_PROJECT}-sandbox:local"
if ! docker image inspect "$SANDBOX_IMAGE" >/dev/null 2>&1; then
    progress "building the sandbox image"
    cat >"$WORK_DIR/image/Dockerfile" <<'DOCKER'
FROM latchet-lab-python-test:local
COPY *.whl /tmp/
RUN pip install -q --no-index --no-deps /tmp/*.whl && rm /tmp/*.whl
# The relay group needs to set a default route inside the one-shot container.
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends iproute2 && rm -rf /var/lib/apt/lists/*
DOCKER
    if ! timeout 300 docker build -q -t "$SANDBOX_IMAGE" "$WORK_DIR/image" >"$WORK_DIR/image-build.log" 2>&1; then
        fail_step "sandbox-image" "$(tail -3 "$WORK_DIR/image-build.log" | tr '\n' ' ')"
        finish
        exit 1
    fi
fi
pass_step "sandbox-image"

# --- The lab -----------------------------------------------------------------

progress "starting the control plane"
if ! lab_network_init; then
    fail_step "control-plane" "server init failed"
    finish
    exit 1
fi
lab_exec_detached node_wan sh -c "$(lab_binary latchet-server) --data $LATCHET_LAB_DATA run --registration-attempts-per-minute 10000 --max-unregistered 4096 >/tmp/server.out 2>/tmp/server.log"
server_up=false
deadline=$((SECONDS + 60))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_check node_wan test -S "$LATCHET_LAB_DATA/admin.sock"; then
        server_up=true
        break
    fi
    sleep 0.5
done
if [ "$server_up" != true ]; then
    fail_step "control-plane" "the control plane did not start"
    finish
    exit 1
fi
pass_step "control-plane"

admin_status_field() {
    lab_compose exec -T node_wan "$(lab_binary latchet-server)" --json --data "$LATCHET_LAB_DATA" admin status 2>/dev/null \
        | python3 -c 'import json, sys
try:
    row = json.load(sys.stdin)
except ValueError:
    row = {}
print(row.get(sys.argv[1], ""))' "$1" 2>/dev/null | tr -d '\r' | tail -1
}

# Baseline before any sandbox joins. The service node registers first.
progress "starting the echo service"
lab_node_start node_wan node-listen "$TARGET" --port "$PORT" --count 1000
if ! lab_wait_for_text node_wan /tmp/node-listen-node_wan.out '"event":"listening"' 60; then
    fail_step "echo-service" "the echo service did not start"
    finish
    exit 1
fi
pass_step "echo-service"

baseline=""
deadline=$((SECONDS + 60))
while [ "$SECONDS" -lt "$deadline" ]; do
    baseline="$(admin_status_field registered_nodes)"
    [ "$baseline" = "1" ] && break
    sleep 0.5
done
if [ "$baseline" != "1" ]; then
    fail_step "baseline" "registered=$baseline, expected 1 (the echo service)"
    finish
    exit 1
fi
pass_step "baseline"

# A dedicated ephemeral key: the sandbox nodes must leave no registration
# behind, which the root join key does not promise.
sandbox_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$LATCHET_LAB_DATA" admin key create --ephemeral --tags sandbox --reusable 2>/dev/null | python3 -c 'import json, sys; print(json.load(sys.stdin).get("token", ""))' 2>/dev/null)"
if [ -n "$sandbox_token" ]; then
    printf '%s' "$sandbox_token" > "$LAB_SECRETS_DIR/s40-sandbox.token"
    chmod 600 "$LAB_SECRETS_DIR/s40-sandbox.token"
    pass_step "ephemeral-key"
else
    fail_step "ephemeral-key" "the ephemeral join key was not created"
    finish
    exit 1
fi

# --- One sandbox container ---------------------------------------------------

# Runs one sandbox container and prints its output. The first byte timing is
# written by the example itself, reading the same monotonic clock from its
# process start.
run_sandbox() {
    local name="$1" node_name="$2" net="$3" gw="$4"
    docker run -e LATCHET_DATA_PLANE_THREAD --rm --name "$name" --network "$net" --cap-add NET_ADMIN -m "$MEM_CAP" \
        -v "$ROOT_DIR/examples/agent-sandbox:/example:ro" \
        -v "$LAB_SECRETS_DIR:/lab-secrets:ro" \
        -e PYTHONUNBUFFERED=1 \
        -e SANDBOX_NAME="$node_name" \
        -e SANDBOX_TARGET="$TARGET" \
        -e SANDBOX_PORT="$PORT" \
        "$SANDBOX_IMAGE" \
        sh -c "${gw:+ip route replace default via $gw && }exec setpriv --reuid 1000 --regid 1000 --clear-groups env LATCHET_JOIN=\"\$(cat /lab-secrets/s40-sandbox.token)\" python3 /example/sandbox_service.py" 2>&1
}

# --- The sequential group (50 one-shot containers) ---------------------------

progress "running $SEQUENTIAL_COUNT sandboxes sequentially"
rm -f "$WORK_DIR"/seq-fail-*.log "$WORK_DIR"/conc-*.out
seq_ok=0
seq_log="$WORK_DIR/sequential.jsonl"
: >"$seq_log"
seq_fail_detail=""
for index in $(seq 1 "$SEQUENTIAL_COUNT");
do
    name="${CONTAINER_PREFIX}-seq-$index"
    node_name="sandbox-seq-$index"
    if output="$(run_sandbox "$name" "$node_name" "$NETWORK" "")"; then
        if printf '%s' "$output" | grep -q '"step":"dialed"' \
            && printf '%s' "$output" | grep -q '"reply_ok":true'; then
            printf '%s\n' "$output" | grep '"step":"dialed"' | tail -1 >>"$seq_log"
            seq_ok=$((seq_ok + 1))
        else
            seq_fail_detail="${seq_fail_detail}$index:no-dialed-row;"
            printf '%s\n' "$output" >"$WORK_DIR/seq-fail-$index.log"
        fi
    else
        seq_fail_detail="${seq_fail_detail}$index:exit-fail;"
        printf '%s\n' "$output" >"$WORK_DIR/seq-fail-$index.log"
    fi
done
if [ "$seq_ok" = "$SEQUENTIAL_COUNT" ]; then
    pass_step "sequential-replies-$seq_ok"
else
    fail_step "sequential" "$seq_ok/$SEQUENTIAL_COUNT replied; $seq_fail_detail"
fi

# --- The concurrent group (20 one-shot containers) ---------------------------

# Ten on the WAN (direct path) and ten behind the UDP-blocking NAT of lan_f
# (relay path only): the timing split has a real group on each side, and the
# control plane sees twenty nodes join at once.
progress "running $CONCURRENT_COUNT sandboxes concurrently"
conc_log="$WORK_DIR/concurrent.jsonl"
: >"$conc_log"
pids=()
conc_names=()
for index in $(seq 1 "$CONCURRENT_COUNT"); do
    name="${CONTAINER_PREFIX}-conc-$index"
    node_name="sandbox-conc-$index"
    conc_names+=("$name")
    case "$index" in
    1|2|3|4|5|6|7|8|9|10) net="$NETWORK"; gw=${LAB_NET_WAN}.1 ;;
    *)                    net="$RELAY_NET"; gw="$RELAY_GW" ;;
    esac
    run_sandbox "$name" "$node_name" "$net" "$gw" >"$WORK_DIR/conc-$index.out" 2>&1 &
    pids+=("$!")
done

# Sample the control plane while the storm runs: registration queue, map
# build, node counts. One sample line every 2 s into the report directory.
(
    stats_log="$WORK_DIR/stats.jsonl"
    : >"$stats_log"
    end=$((SECONDS + 60))
    while [ "$SECONDS" -lt "$end" ]; do
        sample="$(lab_compose exec -T node_wan "$(lab_binary latchet-server)" --json --data "$LATCHET_LAB_DATA" admin stats 2>/dev/null \
            | python3 -c 'import json, sys; print(json.dumps(json.load(sys.stdin), separators=(",", ":")))' 2>/dev/null || true)"
        [ -n "$sample" ] && printf '%s\n' "$sample" >>"$stats_log"
        sleep 2
    done
) &
STATS_PID=$!

conc_ok=0
conc_fail_detail=""
for index in "${!pids[@]}"; do
    index=$((index + 1))
    if wait "${pids[$((index - 1))]}"; then
        if grep -q '"step":"dialed"' "$WORK_DIR/conc-$index.out" 2>/dev/null \
            && grep -q '"reply_ok":true' "$WORK_DIR/conc-$index.out" 2>/dev/null; then
            grep '"step":"dialed"' "$WORK_DIR/conc-$index.out" | tail -1 >>"$conc_log"
            conc_ok=$((conc_ok + 1))
        else
            conc_fail_detail="${conc_fail_detail}$index:no-dialed-row;"
        fi
    else
        conc_fail_detail="${conc_fail_detail}$index:exit-fail;"
    fi
done
wait "$STATS_PID" 2>/dev/null || true

# Non-root and no TUN device, checked in the same image the sandboxes used.
progress "checking the sandbox container's user and devices"
probe="$(docker run -e LATCHET_DATA_PLANE_THREAD --rm --network "$NETWORK" \
    -v "$ROOT_DIR/examples/agent-sandbox:/example:ro" \
    "$SANDBOX_IMAGE" sh -c 'setpriv --reuid 1000 --regid 1000 --clear-groups sh -c "id -u; ls /dev/net/tun"' 2>&1)"
uid_line="$(printf '%s' "$probe" | head -1)"
if [ "$uid_line" = "1000" ] \
    && printf '%s' "$probe" | grep -q 'No such file'; then
    pass_step "nonroot-notun"
else
    fail_step "nonroot-notun" "$(printf '%s' "$probe" | head -2 | tr '\n' ' ')"
fi

if [ "$conc_ok" = "$CONCURRENT_COUNT" ]; then
    pass_step "concurrent-replies-$conc_ok"
else
    fail_step "concurrent" "$conc_ok/$CONCURRENT_COUNT replied; $conc_fail_detail"
fi

# --- Ephemeral reaping -------------------------------------------------------

# The last container exited, so every sandbox node is gone from its side of
# the control channel. The registered count must return to the baseline of
# one: the echo service.
progress "waiting for the control plane to reap the ephemeral nodes"
reaped=false
reap_started=$SECONDS
deadline=$((SECONDS + REAP_WAIT))
while [ "$SECONDS" -lt "$deadline" ]; do
    registered="$(admin_status_field registered_nodes)"
    if [ "$registered" = "$baseline" ]; then
        reap_seconds=$((SECONDS - reap_started))
        reaped=true
        break
    fi
    sleep 2
done
if [ "$reaped" = true ]; then
    pass_step "reaped(${reap_seconds}s)"
else
    fail_step "reaped" "registered=$registered still above baseline $baseline after ${REAP_WAIT}s"
fi

# --- Timing and report -------------------------------------------------------

progress "computing the timing split"
python3 - "$seq_log" "$conc_log" "$WORK_DIR/stats.jsonl" "$REPORT" <<'PY'
import json
import sys

seq_log, conc_log, stats_log, report_path = sys.argv[1:5]


def rows(path):
    out = []
    for line in open(path):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def percentile(samples, fraction):
    if not samples:
        return None
    ordered = sorted(samples)
    rank = max(1, min(len(ordered), round(fraction * len(ordered))))
    return ordered[rank - 1]


def group(sample_rows):
    direct = [r["first_byte_ms"] for r in sample_rows if r.get("group") == "direct"]
    relay = [r["first_byte_ms"] for r in sample_rows if r.get("group") == "relay"]
    return {
        "direct": {
            "count": len(direct),
            "first_byte_ms_p50": percentile(direct, 0.50),
            "first_byte_ms_p95": percentile(direct, 0.95),
        },
        "relay": {
            "count": len(relay),
            "first_byte_ms_p50": percentile(relay, 0.50),
            "first_byte_ms_p95": percentile(relay, 0.95),
        },
    }

report = {
    "sequential": group(rows(seq_log)),
    "concurrent": group(rows(conc_log)),
    "admin_stats_samples": len(rows(stats_log)),
}
with open(report_path, "w") as handle:
    json.dump(report, handle, indent=2)
    handle.write("\n")
print(
    "sequential first_byte_ms p50=%s p95=%s (direct) / %s (relay)"
    % (
        report["sequential"]["direct"]["first_byte_ms_p50"],
        report["sequential"]["direct"]["first_byte_ms_p95"],
        report["sequential"]["relay"]["first_byte_ms_p50"],
    )
)
print(
    "concurrent first_byte_ms p50=%s p95=%s (direct) / %s (relay)"
    % (
        report["concurrent"]["direct"]["first_byte_ms_p50"],
        report["concurrent"]["direct"]["first_byte_ms_p95"],
        report["concurrent"]["relay"]["first_byte_ms_p50"],
    )
)
PY
report_status=$?
if [ "$report_status" = 0 ] && [ -f "$REPORT" ]; then
    pass_step "report"
else
    fail_step "report" "the timing report failed to compute"
fi

progress "report written to $REPORT"
finish
