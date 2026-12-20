#!/usr/bin/env bash
# lab: dedicated
# sdk-memory: resident memory of every SDK, in a small and in a large network.
#
# For each network size, one process per SDK (the Rust SDK, the CLI daemon, the
# Python, Node, Go, Kotlin and Swift SDKs) joins and has its VmRSS read from /proc at four
# moments: idle five seconds after joining; while it holds 100 open connections
# to an echo service; the peak while it moves 100 MB through the echo service;
# and after that transfer, once every connection is closed and it rested five
# seconds. Each reading is the largest of three taken 0.5 s apart, except the
# peak: the process's high-water mark is reset just before the transfer
# (/proc/<pid>/clear_refs) and VmHWM is read as soon as it ends, because a LAN
# transfer is over before periodic samples could catch its top. Python, Node, Go, Kotlin (on the JVM) and Swift (Linux) also run a control in the same
# container: a program of the same runtime that takes the same steps over plain
# sockets to a separate echo server process on loopback (lab/helpers/memory_control.*,
# bindings/kotlin/lab/memory/Control.kt, bindings/swift/lab/memory/Sources/control).
# Its readings are subtracted moment by moment, so what the language runtime and
# its allocator hold for an application that moves data is not charged to the
# SDK. The control does not depend on the network, so it runs once per runtime,
# in the first size, and that one reading is used for every size.
#
# The six libraries (Rust, Python, Node.js, Go, Kotlin, Swift) then move 100 MB seven more times
# in the same process, each time over a fresh stream and with the same rest and
# reading, and the scenario reads both VmRSS and a tracking allocator's net live
# Rust heap counter (`LATCHET_HEAP_STAT_FILE`), plus the process's open file
# descriptors at idle and after the last transfer. What glibc's multi-core arenas
# and language runtimes retain in RSS after bursts is recorded for reference; the
# leak gate checks the tracked live Rust heap delta so allocator arena retention
# on multi-core hosts is separated from library heap leaks.
#
# The echo service is a Rust node on node_a2. Background nodes fill the network
# up to the requested size; they sit idle on the other hosts and are paced under
# the control plane's per-address registration limit.
#
# The scenario writes target/lab-work/sdk-memory.json, from which
# scripts/gen-docs.py builds docs/resource-usage.md. It fails when a gate is
# missed: per SDK, over the control, idle is at most 30 MB, with 100 connections
# at most 60 MB, and idle in the largest network at most twice the one in the
# smallest. The libraries must also show no leak: the mean of the tracked live
# Rust heap after transfers 6 to 8 minus the mean after transfers 3 to 5 is at
# most the larger of 2 MB and a tenth of the idle heap, and the open descriptors
# are back at their idle number. A leak of L per transfer shows as 3L there,
# while noise is averaged down. The VmRSS plateaus after transfers 1 to 8 are
# still measured and recorded alongside it. The CLI daemon keeps its growth
# gate: from idle to after its single transfer at most half the idle figure.
#
# Options (environment):
#   SDK_MEMORY_SIZES    network sizes, space separated (10 200)
#   SDK_MEMORY_SDKS     SDKs to measure (rust cli python node go kotlin swift); add
#                       android to also run the Kotlin SDK in an x86_64 Android
#                       emulator (needs /dev/kvm and the Android SDK volume that
#                       lab/scenarios/sdk-kotlin.sh fills). The emulator sits
#                       on the lab WAN, as in sdk-kotlin, because its user-mode
#                       NAT inside node_a's namespace could not reach the echo
#                       node on the same LAN; the test reads its own
#                       process with dumpsys meminfo (PSS and RSS) at the same
#                       moments, plus 30 s after the transfer, and its gate is
#                       that this last PSS is at most the idle PSS + 2 MB
#   SDK_MEMORY_TRANSFERS  transfers per library process (8); the leak gate needs
#                       eight and reads the third to the eighth
#   SDK_MEMORY_SOURCE   tree holding bindings/ with the built wheel, Node package,
#                       and the Go, Kotlin and Swift sources (this checkout)
#   SDK_MEMORY_ENV      extra VAR=value settings for the measured SDK processes
#                       (not the controls), to compare allocator tunables
#   SDK_MEMORY_POSITIVE_CONTROL  set to 0 to skip the 1 MiB/round positive-control
#                       leak check on rust, python, and node (default 1)
#   SDK_MEMORY_NODE_IMAGE  Node image (node:26-slim, the current LTS)
#   LATCHET_KOTLIN_IMAGE, LATCHET_SWIFT_IMAGE  the Kotlin and Swift lab images
#                       (latchet-lab-kotlin:local, latchet-lab-swift:local); the JVM
#                       runs with default flags, and its version, collector and
#                       heap ceiling are recorded in the JSON platform block
#   LAB_NODE_BIN_DIR    in-container directory with latchet, node-listen,
#                       node-wait and node-memory
#
# Usage: bash lab/lock.sh lab/scenarios/sdk-memory.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="sdk-memory"
SIZES="${SDK_MEMORY_SIZES:-10 200}"
SDKS="${SDK_MEMORY_SDKS:-rust cli python node go kotlin swift}"
SOURCE="${SDK_MEMORY_SOURCE:-$ROOT_DIR}"
NODE_IMAGE="${SDK_MEMORY_NODE_IMAGE:-node:26-slim}"
GO_IMAGE="${LATCHET_GO_IMAGE:-latchet-lab-go:local}"
KOTLIN_IMAGE="${LATCHET_KOTLIN_IMAGE:-latchet-lab-kotlin:local}"
SWIFT_IMAGE="${LATCHET_SWIFT_IMAGE:-latchet-lab-swift:local}"
SECRETS_DIR="$LAB_SECRETS_DIR"
OUT_JSON="$LAB_WORK_DIR/sdk-memory.json"
WORK="$LAB_WORK_DIR/sdk-memory"

ECHO_PORT=9400
CONTROL_ECHO_PORT=19400
CONNECTIONS=100
TRANSFER_BYTES=104857600
SETTLE=5
LATCHET="$(lab_binary latchet)"
# The measured node sits on node_a; the echo service on node_a2 shares its LAN.
# Background nodes use the other NATs and the WAN host. The control plane admits
# 10 registrations per source address per minute, so each host starts one
# background node every SPACING seconds.
BASE_HOSTS="node_b node_c node_d node_e node_f node_wan"
HOSTS="$BASE_HOSTS node_j node_k node_l node_m node_p node_n node_o"
SPACING=7
PREFIX="${LATCHET_LAB_PROJECT}-p4-"
NODE_CTR="${PREFIX}node"
GO_CTR="${PREFIX}go"
KOTLIN_CTR="${PREFIX}kotlin"
SWIFT_CTR="${PREFIX}swift"
MEASURED_HOST="${LATCHET_LAB_PROJECT}-node-a"
ROWS="$WORK/rows.tsv"
POSITIVE_CONTROL="${SDK_MEMORY_POSITIVE_CONTROL:-1}"
POSITIVE_LEAK_BYTES=1048576
detail=""
ok=true

cleanup() {
    local service name
    for name in $(docker ps -a --format '{{.Names}}' | grep -E "^${PREFIX}" || true); do
        docker rm -f "$name" >/dev/null 2>&1 || true
    done
    for service in node_a node_a2 $HOSTS; do
        lab_stop_helpers "$service"
        lab_compose exec -T "$service" sh -c "pkill -9 -f '[b]g-' >/dev/null 2>&1; pkill -9 -f '[n]ode_probe.py' >/dev/null 2>&1; pkill -9 -f '[l]atchet up' >/dev/null 2>&1; pkill -9 -f '[n]ode-memory' >/dev/null 2>&1; pkill -9 -f '[m]em-tcp_echo.py' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    done
}
if [[ ${SDK_MEMORY_STAGE:-} != build && ${SDK_MEMORY_STAGE:-} != merge ]]; then
    trap cleanup EXIT
fi

# --- running things in a measured container -----------------------------------
# WHERE is svc:<compose service> or ctr:<container>.

box() {
    local where="$1"
    shift
    case "$where" in
    svc:*) lab_compose exec -T "${where#svc:}" "$@" ;;
    ctr:*) docker exec -i "${where#ctr:}" "$@" ;;
    esac
}

box_detached() {
    local where="$1"
    shift
    case "$where" in
    svc:*) lab_compose exec -T -d "${where#svc:}" "$@" ;;
    ctr:*) docker exec -d "${where#ctr:}" "$@" ;;
    esac
}

# Waits until the JSON event appears in /tmp/mem/out; fails on an error event.
wait_event() {
    local where="$1" event="$2" timeout="$3"
    local deadline=$((SECONDS + timeout)) out
    while [ "$SECONDS" -lt "$deadline" ]; do
        out="$(box "$where" cat /tmp/mem/out 2>/dev/null)"
        if printf '%s' "$out" | grep -Eq "\"event\": ?\"$event\""; then
            return 0
        fi
        if printf '%s' "$out" | grep -Eq '"event": ?"error"'; then
            printf '%s\n' "$out" | grep -E '"event": ?"error"' | tail -1 | cut -c1-300 >&2
            return 1
        fi
        sleep 0.5
    done
    return 1
}

# Largest VmRSS in kB, largest tracked live Rust heap in KiB (when /tmp/mem/heap
# exists), and largest thread count of the process in /tmp/mem/pid, from three
# readings 0.5 s apart. Outputs "rss|heap|threads" (pipe-delimited so an empty
# heap field is never collapsed by shell whitespace splitting).
sample_both() {
    box "$1" sh -c 'max_rss=0; max_heap=""; max_threads=0
for sample in 1 2 3; do
    [ "$sample" = 1 ] || sleep 0.5
    status=$(cat /proc/$(cat /tmp/mem/pid)/status 2>/dev/null || true)
    v=$(printf "%s\n" "$status" | awk "/^VmRSS:/ {print \$2}")
    t=$(printf "%s\n" "$status" | awk "/^Threads:/ {print \$2}")
    [ -n "$v" ] && [ "$v" -gt "$max_rss" ] && max_rss=$v
    [ -n "$t" ] && [ "$t" -gt "$max_threads" ] && max_threads=$t
    if [ -f /tmp/mem/heap ]; then
        b=$(tr -dc "0-9" < /tmp/mem/heap 2>/dev/null || true)
        b="${b#"${b%%[!0]*}"}"
        [ -z "$b" ] && [ -s /tmp/mem/heap ] && b=0
        if [ -n "$b" ]; then
            h=$(((b + 512) / 1024))
            if [ -z "$max_heap" ] || [ "$h" -gt "$max_heap" ]; then
                max_heap=$h
            fi
        fi
    fi
done
printf "%s|%s|%s\n" "$max_rss" "$max_heap" "$max_threads"' | tr -d '\r'
}

is_library() {
    case "$1" in
    rust|python|node|go|kotlin|swift) return 0 ;;
    *) return 1 ;;
    esac
}

# Resets the high-water mark of the process in /tmp/mem/pid, so VmHWM read
# later is the peak since this moment.
peak_reset() {
    box "$1" sh -c 'echo 5 > /proc/$(cat /tmp/mem/pid)/clear_refs' >/dev/null 2>&1
}

# VmHWM in kB of the process in /tmp/mem/pid: its peak since peak_reset.
peak_read() {
    box "$1" sh -c 'awk "/VmHWM/ {print \$2}" /proc/$(cat /tmp/mem/pid)/status 2>/dev/null' | tr -d '\r'
}

# An interface dump opens a temporary NETLINK_ROUTE socket. Under bridge
# churn it can wait on the routing lock during the sample. Wait for the dump
# to finish, then count every descriptor, including the route subscription.
fd_count() {
    box "$1" sh -ec '
        proc=/proc/$(cat /tmp/mem/pid)
        for i in $(seq 1 40); do
            before=$(ls -ln "$proc/fd") || continue
            queries=$(awk "\$2 == 0 && \$3 != 0 && \$4 == 0 {print \$10}" "$proc/net/netlink")
            after=$(ls -ln "$proc/fd") || continue
            busy=false
            for inode in $queries; do
                case "$after" in *"socket:[$inode]"*) busy=true ;; esac
            done
            if [ "$before" = "$after" ] && [ "$busy" = false ]; then
                printf "%s\n" "$after" | grep -c "^l"
                exit
            fi
            sleep 0.25
        done
        exit 1'
}

row() { # SIZE SDK MOMENT KB
    printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >>"$ROWS"
}

stop_measured() {
    box "$1" sh -c 'kill -9 $(cat /tmp/mem/pid) 2>/dev/null; pkill -9 -f "[m]emory_client.py" 2>/dev/null; pkill -9 -f "[l]atchet up" 2>/dev/null; true' >/dev/null 2>&1 || true
}

# Runs one SDK, or its control when PREFIX is control_, through the three
# moments. START is the shell text that starts the process under test and leaves
# its pid in /tmp/mem/pid. REPEAT is the number of transfers; above one, the
# process is read after each, and its open descriptors at idle and at the end.
measure_sdk() { # SIZE SDK WHERE START [PREFIX] [REPEAT] [LEAK_BYTES] [ROWS_FILE]
    local size="$1" sdk="$2" where="$3" start="$4" prefix="${5:-}" repeat="${6:-1}" leak_bytes="${7:-}" rows_file="${8:-$ROWS}"
    local ROWS="$rows_file"
    local idle conns peak after heap_idle="" heap_conns="" heap_after="" fds_idle="" fds_after="" round readings="" heap_readings=""
    local threads_idle="" threads_conns="" threads_after=""
    local track=false
    if is_library "$sdk" && [ -z "$prefix" ]; then
        track=true
    fi
    box "$where" sh -c 'rm -rf /tmp/mem; mkdir -p /tmp/mem' >/dev/null
    {
        # Compare the same Tokio runtime in the Rust probe and its control.
        # A cpuset otherwise changes the thread count and the RSS baseline.
        if [[ $sdk == rust && -n ${LAB_CPUSET:-} ]]; then
            printf 'export TOKIO_WORKER_THREADS=%s\n' "$(nproc)"
        fi
        if [ "$track" = true ]; then
            printf 'export LATCHET_HEAP_STAT_FILE=/tmp/mem/heap\n'
        fi
        if [ -n "$leak_bytes" ]; then
            printf 'export LATCHET_TRACK_ALLOC_LEAK_BYTES=%s\n' "$leak_bytes"
        elif [ "$track" = true ]; then
            printf 'unset LATCHET_TRACK_ALLOC_LEAK_BYTES\n'
        fi
        printf '%s\n' "$start"
    } | box "$where" sh -c 'cat > /tmp/mem/start.sh'
    box_detached "$where" sh /tmp/mem/start.sh
    if ! wait_event "$where" joined 240; then
        record "$sdk${prefix:+-control}@$size" "FAIL(did not join)"
        stop_measured "$where"
        return
    fi
    sleep "$SETTLE"
    IFS='|' read -r idle heap_idle threads_idle <<EOF
$(sample_both "$where")
EOF
    if [ "$track" = true ] && [ -z "$heap_idle" ]; then
        record "$sdk@$size" "FAIL(tracking allocator heap reading missing at idle)"
        stop_measured "$where"
        return
    fi
    if [ "$repeat" -gt 1 ] && ! fds_idle="$(fd_count "$where")"; then
        record "$sdk@$size" "FAIL(could not sample descriptors at idle)"
        stop_measured "$where"
        return
    fi
    box "$where" touch /tmp/mem/conns
    if ! wait_event "$where" connections-open 300; then
        record "$sdk${prefix:+-control}@$size" "FAIL(connections did not open)"
        stop_measured "$where"
        return
    fi
    IFS='|' read -r conns heap_conns threads_conns <<EOF
$(sample_both "$where")
EOF
    if [ "$track" = true ] && [ -z "$heap_conns" ]; then
        record "$sdk@$size" "FAIL(tracking allocator heap reading missing at connections)"
        stop_measured "$where"
        return
    fi
    if ! peak_reset "$where"; then
        record "$sdk${prefix:+-control}@$size" "FAIL(the peak could not be reset)"
        stop_measured "$where"
        return
    fi
    box "$where" touch /tmp/mem/transfer
    if ! wait_event "$where" closed 900; then
        record "$sdk${prefix:+-control}@$size" "FAIL(transfer did not finish)"
        stop_measured "$where"
        return
    fi
    peak="$(peak_read "$where")"
    sleep "$SETTLE"
    IFS='|' read -r after heap_after threads_after <<EOF
$(sample_both "$where")
EOF
    if [ "$track" = true ] && [ -z "$heap_after" ]; then
        record "$sdk@$size" "FAIL(tracking allocator heap reading missing after transfer)"
        stop_measured "$where"
        return
    fi
    for round in $(seq 2 "$repeat"); do
        local round_rss round_heap _round_threads
        box "$where" touch "/tmp/mem/transfer$round"
        if ! wait_event "$where" "closed-$round" 900; then
            record "$sdk@$size" "FAIL(transfer $round did not finish)"
            stop_measured "$where"
            return
        fi
        sleep "$SETTLE"
        IFS='|' read -r round_rss round_heap _round_threads <<EOF
$(sample_both "$where")
EOF
        if [ "$track" = true ] && [ -z "$round_heap" ]; then
            record "$sdk@$size" "FAIL(tracking allocator heap reading missing after transfer $round)"
            stop_measured "$where"
            return
        fi
        readings="$readings $round_rss"
        if [ "$track" = true ]; then
            heap_readings="$heap_readings $round_heap"
        fi
    done
    if [ "$repeat" -gt 1 ] && ! fds_after="$(fd_count "$where")"; then
        record "$sdk@$size" "FAIL(could not sample descriptors after transfer)"
        stop_measured "$where"
        return
    fi
    box "$where" touch /tmp/mem/quit
    sleep 1
    stop_measured "$where"
    row "$size" "$sdk" "${prefix}idle" "$idle"
    row "$size" "$sdk" "${prefix}connections" "$conns"
    row "$size" "$sdk" "${prefix}peak" "$peak"
    row "$size" "$sdk" "${prefix}transfer" "$after"
    [ -n "$threads_idle" ] && row "$size" "$sdk" "${prefix}threads_idle" "$threads_idle"
    [ -n "$threads_conns" ] && row "$size" "$sdk" "${prefix}threads_connections" "$threads_conns"
    [ -n "$threads_after" ] && row "$size" "$sdk" "${prefix}threads_transfer" "$threads_after"
    if [ "$track" = true ]; then
        row "$size" "$sdk" heap_idle "$heap_idle"
        row "$size" "$sdk" heap_connections "$heap_conns"
        row "$size" "$sdk" heap_transfer "$heap_after"
    fi
    if [ "$repeat" -gt 1 ]; then
        round=2
        for reading in $readings; do
            row "$size" "$sdk" "transfer$round" "$reading"
            round=$((round + 1))
        done
        if [ "$track" = true ]; then
            round=2
            for reading in $heap_readings; do
                row "$size" "$sdk" "heap_transfer$round" "$reading"
                round=$((round + 1))
            done
            echo "sdk-memory: size=$size $sdk tracked heap: idle=${heap_idle}kB conns=${heap_conns}kB transfers: $heap_after $heap_readings kB" >&2
        fi
        row "$size" "$sdk" fds_idle "$fds_idle"
        row "$size" "$sdk" fds_after "$fds_after"
        echo "sdk-memory: size=$size $sdk transfers: $after $readings kB; descriptors idle=$fds_idle after=$fds_after" >&2
    fi
    echo "sdk-memory: size=$size $sdk${prefix:+ (control)} idle=${idle}kB connections=${conns}kB peak=${peak}kB after=${after}kB threads=${threads_idle:-?}/${threads_conns:-?}/${threads_after:-?}" >&2
}

# Garbage-collected runtimes (Go, JVM) swing by several MB between runs with
# the collector's timing, so their process is measured GC_RUNS times from a cold
# start and every reading is the median of the runs, the control included, since
# the budget is the difference of the two.
GC_RUNS=3
measure_gc_sdk() { # SIZE SDK WHERE START [PREFIX]
    local size="$1" sdk="$2" where="$3" start="$4" prefix="${5:-}" run files=()
    for run in $(seq 1 "$GC_RUNS"); do
        local f="$WORK/rows-$sdk-$size-$run.tsv"
        : >"$f"
        measure_sdk "$size" "$sdk" "$where" "$start" "$prefix" "$([ -z "$prefix" ] && echo "$TRANSFERS" || echo 1)" "" "$f"
        files+=("$f")
    done
    python3 - "$ROWS" "${files[@]}" <<'PY' >&2
import statistics, sys
out, files = sys.argv[1], sys.argv[2:]
vals, order = {}, []
for f in files:
    for line in open(f):
        size, sdk, moment, kb = line.rstrip("\n").split("\t")
        key = (size, sdk, moment)
        if key not in vals:
            order.append(key)
        vals.setdefault(key, []).append(int(kb))
with open(out, "a") as o:
    for key in order:
        median = int(statistics.median(vals[key]))
        o.write("\t".join(key) + "\t%d\n" % median)
        if key[2] in ("idle", "control_idle"):
            print("sdk-memory: size=%s %s idle runs %s kB, median %d kB" % (key[0], key[1], vals[key], median))
PY
}

record() {
    detail="${detail}$1:$2;"
    ok=false
}

# --- the SDK processes ----------------------------------------------------------

JOIN='LATCHET_JOIN=$(cat /lab-secrets/join.token)'
# Extra VAR=value settings for the measured processes, e.g. an allocator tunable.
JOIN="$JOIN ${SDK_MEMORY_ENV:-}"
TRANSFERS="${SDK_MEMORY_TRANSFERS:-8}"
ARGS="--target echo --port $ECHO_PORT --ctl-dir /tmp/mem --connections $CONNECTIONS --bytes $TRANSFER_BYTES --transfers $TRANSFERS"

start_rust() {
    printf 'echo $$ > /tmp/mem/pid\nexport %s\nexec %s --name memory-rust %s >/tmp/mem/out 2>/tmp/mem/err\n' \
        "$JOIN" "$(lab_binary node-memory)" "$ARGS"
}

# The daemon is the measured process; a Python client drives traffic through a
# forwarded local port, with the same steps the SDK probes take.
start_cli() {
    cat <<EOF
export $JOIN
$LATCHET up --state-dir /tmp/mem/state --name memory-cli >/tmp/mem/daemon.out 2>&1 &
echo \$! > /tmp/mem/pid
for _ in \$(seq 1 240); do
    $LATCHET status --json --state-dir /tmp/mem/state 2>/dev/null | grep -Eq '"state": ?"registered"' && break
    sleep 0.5
done
$LATCHET forward add 18700 echo:$ECHO_PORT --state-dir /tmp/mem/state >/dev/null 2>&1 || exit 1
echo '{"event":"joined"}' >/tmp/mem/out
exec python3 /tmp/mem/memory_client.py 18700 /tmp/mem $CONNECTIONS $TRANSFER_BYTES >>/tmp/mem/out 2>/tmp/mem/err
EOF
}

start_python() {
    printf 'echo $$ > /tmp/mem/pid\nexport %s LATCHET_PYTHON_WHEEL=/tmp/pysdk/latchet.whl\nexec python3 /tmp/pysdk/node_probe.py --mode memory --name memory-python %s >/tmp/mem/out 2>/tmp/mem/err\n' \
        "$JOIN" "$ARGS"
}

start_node() {
    printf 'echo $$ > /tmp/mem/pid\nexport %s LATCHET_NODE_PACKAGE=latchet\ncd /app\nexec node /app/lab/node-lab.mjs memory --name memory-node %s >/tmp/mem/out 2>/tmp/mem/err\n' \
        "$JOIN" "$ARGS"
}

CONTROL_ARGS="/tmp/mem $CONNECTIONS $TRANSFER_BYTES $CONTROL_ECHO_PORT"

control_start() { # COMMAND
    printf 'echo $$ > /tmp/mem/pid\nexec %s %s >/tmp/mem/out 2>/tmp/mem/err\n' "$1" "$CONTROL_ARGS"
}

start_go() {
    printf 'echo $$ > /tmp/mem/pid\nexport %s\nexec /probes/memory --name memory-go %s >/tmp/mem/out 2>/tmp/mem/err\n' \
        "$JOIN" "$ARGS"
}

# The JVM runs with its default flags: no heap size, no collector chosen. The
# class path is the directory the Gradle task memoryDist fills.
start_kotlin() {
    printf 'echo $$ > /tmp/mem/pid\nexport %s\nexec java -cp "/work/bindings/kotlin/jvm/build/memory-dist/*" dev.latchet.lab.Memory --name memory-kotlin %s >/tmp/mem/out 2>/tmp/mem/err\n' \
        "$JOIN" "$ARGS"
}

start_swift() {
    printf 'echo $$ > /tmp/mem/pid\nexport %s\nexec /swiftbuild/release/memory --name memory-swift %s >/tmp/mem/out 2>/tmp/mem/err\n' \
        "$JOIN" "$ARGS"
}

# --- artifacts and containers -----------------------------------------------------

wanted() {
    case " $SDKS " in
    *" $1 "*) return 0 ;;
    *) return 1 ;;
    esac
}

build_go() {
    if ! docker image inspect "$GO_IMAGE" >/dev/null 2>&1; then
        return 1
    elif ! timeout 1800 docker run --rm -v "$SOURCE":/work -w /work \
        -v "$ROOT_DIR/target/lab-memory-go":/target -e CARGO_TARGET_DIR=/target \
        "$GO_IMAGE" bash bindings/go/build.sh --track-alloc >"$WORK/go-build.log" 2>&1; then
        return 1
    fi
    mkdir -p "$WORK/go-bin"
    docker run --rm -v "$SOURCE/bindings/go":/app:ro -v "$SOURCE/lab/helpers":/helpers:ro \
        -v "$WORK/go-bin":/out "$GO_IMAGE" bash -c 'mkdir -p /tmp/control-src && cd /tmp/control-src && cp /helpers/memory_control.go main.go && printf "module control\n\ngo 1.21\n" > go.mod && go build -o /out/control . && cd /app && go build -o /out/memory ./lab/memory' >>"$WORK/go-build.log" 2>&1
}

build_kotlin() {
    if ! docker image inspect "$KOTLIN_IMAGE" >/dev/null 2>&1; then
        return 1
    elif ! timeout 3000 docker run --rm -v "$SOURCE":/work -w /work/bindings/kotlin \
        -v latchet-cargo-registry:/usr/local/cargo/registry -v latchet-cargo-git:/usr/local/cargo/git \
        -v latchet-kotlin-cargo-target:/target -e CARGO_TARGET_DIR=/target \
        -v latchet-kotlin-gradle:/gradle-home:ro -e GRADLE_RO_DEP_CACHE=/gradle-home/caches \
        -e GRADLE_USER_HOME=/work/target/gradle-home \
        "$KOTLIN_IMAGE" bash -c 'bash build.sh --jvm --track-alloc && gradle --no-daemon --console=plain :jvm:memoryDist' >"$WORK/kotlin-build.log" 2>&1; then
        return 1
    fi
}

build_android() {
    if [ ! -e /dev/kvm ]; then
        return 1
    elif ! prepare_android; then
        return 1
    fi
}

build_swift() {
    if ! docker image inspect "$SWIFT_IMAGE" >/dev/null 2>&1; then
        return 1
    elif ! timeout 3000 docker run --rm -v "$SOURCE":/work -w /work/bindings/swift \
        -v latchet-swift-cargo-registry:/usr/local/cargo/registry -v latchet-swift-cargo-git:/usr/local/cargo/git \
        -v latchet-swift-cargo-target:/target -e CARGO_TARGET_DIR=/target -v latchet-swift-memory-build:/swiftbuild \
        "$SWIFT_IMAGE" bash -c 'bash build.sh --track-alloc && cd lab/memory && swift build -c release --scratch-path /swiftbuild -Xlinker -L/work/bindings/swift/lib/linux-x86_64' >"$WORK/swift-build.log" 2>&1; then
        return 1
    fi
}

# Finds or builds the tracking-allocator library probes (without touching shipped
# dist wheels or npm tarballs). Containers come per network size, because each
# size recreates the lab.
find_artifacts() {
    local dev_image="${LATCHET_DEV_IMAGE:-latchet-lab-dev:local}"
    # Separate target directories let these builds overlap. Python and Node
    # share a Cargo target, as do the two Kotlin variants.
    local sdk
    local -A builds=()
    for sdk in go kotlin swift; do
        if wanted "$sdk"; then
            "build_$sdk" &
            builds[$sdk]=$!
        fi
    done
    WHEEL="${SDK_MEMORY_PYTHON_WHEEL:-}"
    PACKAGE="${SDK_MEMORY_NODE_PACKAGE:-}"
    if wanted python; then
        if [ -n "$WHEEL" ]; then
            if [ ! -f "$WHEEL" ]; then
                record python "FAIL(no wheel at $WHEEL)"
                SDKS="${SDKS/python/}"
            fi
        else
            mkdir -p "$WORK/python-dist"
            if command -v maturin >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1; then
                timeout 900 bash "$SOURCE/bindings/python/build.sh" --track-alloc --out-dir "$WORK/python-dist" >"$WORK/python-build.log" 2>&1 || true
            elif bash "$LAB_DIR/build-dev-image.sh" >"$WORK/python-build.log" 2>&1; then
                timeout 1800 docker run --rm -v "$SOURCE":/work -v "$WORK":/out -w /work \
                    -v latchet-cargo-registry:/usr/local/cargo/registry \
                    -v latchet-cargo-git:/usr/local/cargo/git \
                    -v latchet-track-cargo-target:/target -e CARGO_TARGET_DIR=/target \
                    "$dev_image" bash bindings/python/build.sh --track-alloc --out-dir /out/python-dist >>"$WORK/python-build.log" 2>&1 || true
            fi
            WHEEL="$(ls -t "$WORK/python-dist"/latchet-*abi3*.whl 2>/dev/null | head -1)"
            if [ -z "$WHEEL" ] || [ ! -f "$WHEEL" ]; then
                record python "FAIL(tracking wheel did not build; see $WORK/python-build.log)"
                SDKS="${SDKS/python/}"
            fi
        fi
    fi
    if wanted node; then
        if [ -n "$PACKAGE" ]; then
            if [ ! -f "$PACKAGE" ]; then
                record node "FAIL(no package at $PACKAGE)"
                SDKS="${SDKS/node/}"
            fi
        else
            mkdir -p "$WORK/node-dist"
            if command -v npm >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1; then
                timeout 900 bash "$SOURCE/bindings/node/build.sh" --track-alloc --pack --out-dir "$WORK/node-dist" >"$WORK/node-build.log" 2>&1 || true
            elif bash "$LAB_DIR/build-dev-image.sh" >"$WORK/node-build.log" 2>&1; then
                timeout 1800 docker run --rm -v "$SOURCE":/work -v "$WORK":/out -w /work \
                    -v latchet-cargo-registry:/usr/local/cargo/registry \
                    -v latchet-cargo-git:/usr/local/cargo/git \
                    -v latchet-track-cargo-target:/target -e CARGO_TARGET_DIR=/target \
                    "$dev_image" bash bindings/node/build.sh --track-alloc --pack --out-dir /out/node-dist >>"$WORK/node-build.log" 2>&1 || true
            fi
            PACKAGE="$(ls -t "$WORK/node-dist"/*.tgz 2>/dev/null | head -1)"
            if [ -z "$PACKAGE" ] || [ ! -f "$PACKAGE" ]; then
                record node "FAIL(tracking package did not build; see $WORK/node-build.log)"
                SDKS="${SDKS/node/}"
            fi
        fi
    fi
    for sdk in "${!builds[@]}"; do
        if ! wait "${builds[$sdk]}"; then
            record "$sdk" "FAIL(probe build failed; see $WORK/$sdk-build.log)"
            SDKS="${SDKS/$sdk/}"
        fi
    done
    if wanted android && ! build_android; then
        record android "FAIL(Android probe build failed; check /dev/kvm and $WORK/android-build.log)"
        SDKS="${SDKS/android/}"
    fi
}

prepare_python() {
    box svc:node_a sh -c 'mkdir -p /tmp/pysdk'
    box svc:node_a sh -c 'cat > /tmp/pysdk/node_probe.py' <"$SOURCE/bindings/python/lab/node_probe.py"
    box svc:node_a sh -c 'cat > /tmp/pysdk/latchet.whl' <"$WHEEL"
    box svc:node_a sh -c 'cat > /tmp/pysdk/memory_control.py' <"$SOURCE/lab/helpers/memory_control.py"
}

# The Node and Go containers share node_a's network namespace, so their nodes sit
# on the same LAN and behind the same NAT as the Rust and Python ones.
prepare_node() {
    docker rm -f "$NODE_CTR" >/dev/null 2>&1 || true
    timeout 120 docker run -e LATCHET_DATA_PLANE_THREAD -d --name "$NODE_CTR" --network "container:$MEASURED_HOST" \
        -v "$(cd "$(dirname "$PACKAGE")" && pwd)":/dist:ro -v "$SOURCE/bindings/node/lab":/lab:ro -v "$SOURCE/lab/helpers":/helpers:ro -v "$SECRETS_DIR":/lab-secrets:ro \
        "$NODE_IMAGE" sh -c "set -e; mkdir -p /app; cd /app; npm install --no-audit --no-fund --offline /dist/$(basename "$PACKAGE") >/dev/null; cp -r /lab /app/lab; touch /app/installed; exec sleep infinity" >/dev/null || return 1
    local deadline=$((SECONDS + 180))
    until docker exec "$NODE_CTR" test -e /app/installed >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 1
    done
}

prepare_go() {
    docker rm -f "$GO_CTR" >/dev/null 2>&1 || true
    timeout 120 docker run -e LATCHET_DATA_PLANE_THREAD -d --name "$GO_CTR" --network "container:$MEASURED_HOST" \
        -v "$SOURCE/bindings/go":/app:ro -v "$SOURCE/lab/helpers":/helpers:ro -v "$SECRETS_DIR":/lab-secrets:ro -w /app \
        -v "${SDK_MEMORY_GO_BIN:-$WORK/go-bin}":/probes:ro "$GO_IMAGE" sleep infinity >/dev/null
}

# The JVM and Swift containers join node_a's network namespace too. The JVM
# one mounts the checkout read-only; what runs was built by find_artifacts.
prepare_kotlin() {
    docker rm -f "$KOTLIN_CTR" >/dev/null 2>&1 || true
    timeout 120 docker run -e LATCHET_DATA_PLANE_THREAD -d --name "$KOTLIN_CTR" --network "container:$MEASURED_HOST" \
        -v "$SOURCE":/work:ro -v "$SECRETS_DIR":/lab-secrets:ro \
        "$KOTLIN_IMAGE" sleep infinity >/dev/null
}

prepare_swift() {
    docker rm -f "$SWIFT_CTR" >/dev/null 2>&1 || true
    timeout 120 docker run -e LATCHET_DATA_PLANE_THREAD -d --name "$SWIFT_CTR" --network "container:$MEASURED_HOST" \
        -v latchet-swift-memory-build:/swiftbuild:ro -v "$SECRETS_DIR":/lab-secrets:ro \
        "$SWIFT_IMAGE" sleep infinity >/dev/null
}

# Builds the Android native libraries (arm64-v8a and x86_64) in the Kotlin image.
prepare_android() {
    timeout 3000 docker run --rm -v "$SOURCE":/work -w /work/bindings/kotlin \
        -v latchet-cargo-registry:/usr/local/cargo/registry -v latchet-cargo-git:/usr/local/cargo/git \
        -v latchet-kotlin-cargo-target:/target -e CARGO_TARGET_DIR=/target \
        -v latchet-kotlin-android-sdk:/opt/android-sdk \
        -v latchet-kotlin-gradle:/gradle-home:ro -e GRADLE_RO_DEP_CACHE=/gradle-home/caches \
        -e GRADLE_USER_HOME=/work/target/gradle-home \
        -e ANDROID_NDK_HOME=/opt/android-sdk/ndk/27.2.12479018 \
        "$KOTLIN_IMAGE" bash -c 'bash build.sh --android' >"$WORK/android-build.log" 2>&1
}

# Runs the memory test in the emulator and turns its lines into rows: moment
# pss_<moment> and rss_<moment> of the SDK "android".
measure_android() { # SIZE
    local size="$1" out="$WORK/android-$1.txt" moment pss rss
    if ! EMULATOR_ECHO_TARGET="echo" timeout 3000 bash "$SOURCE/bindings/kotlin/lab/emulator-test.sh" \
        "${LATCHET_LAB_PROJECT}_wan" "$KOTLIN_IMAGE" "$ECHO_PORT" memory "$out" >"$WORK/android-$size.log" 2>&1; then
        record "android@$size" "FAIL(the emulator test did not pass; see $WORK/android-$size.log)"
        return
    fi
    while read -r moment pss rss _; do
        case "$moment" in memory=echo) continue ;; memory=*) ;; *) continue ;; esac
        row "$size" android "pss_${moment#memory=}" "${pss#pss=}"
        row "$size" android "rss_${moment#memory=}" "${rss#rss=}"
    done <"$out"
    echo "sdk-memory: size=$size android $(tr '\n' ';' <"$out")" >&2
}

# --- one network size ---------------------------------------------------------------

# Starts COUNT idle node-wait processes on SERVICE, each with its own state.
start_background() {
    local service="$1" first="$2" count="$3"
    lab_exec_detached "$service" sh -c "
        i=$first
        while [ \$i -lt $((first + count)) ]; do
            LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-wait) \
                --name bg-\$i --state-dir /tmp/bg-\$i --interval-ms 600000 >/dev/null 2>&1 &
            i=\$((i + 1))
            sleep $SPACING
        done
        wait"
}

# Peers the network map lists, read by one short-lived node on node_a.
map_size() {
    lab_compose exec -T node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-wait) --name map-check --seconds 8 --interval-ms 2000" 2>/dev/null |
        python3 -c '
import json, sys
best = 0
for line in sys.stdin:
    if line.startswith("{"):
        row = json.loads(line)
        if row.get("event") == "status":
            best = max(best, len(row.get("peers", [])))
print(best)'
}

build_network() { # SIZE
    local size="$1" background=$(($1 - 2)) per_host first=0 count service seen=0
    docker rm -f "$NODE_CTR" "$GO_CTR" "$KOTLIN_CTR" "$SWIFT_CTR" >/dev/null 2>&1 || true
    local LAB_SERVICES="node_wan node_a2" lan lans="a b c d e f"
    if (( size > 10 )); then
        lans+=" j k l m p n o"
        LAB_SERVICES+=" router_ni router_oi"
    fi
    for lan in $lans; do LAB_SERVICES+=" router_$lan node_$lan"; done
    export LAB_SERVICES
    lab_reset || return 1
    lab_network_init || return 1
    lab_server_start || return 1
    lab_node_start node_a2 node-listen echo --port "$ECHO_PORT"
    lab_wait_for_text node_a2 /tmp/node-listen-node_a2.out '"event":"listening"' 90 || return 1
    # Preserve the small-network budget fixture. Only large networks
    # benefit from distributing registrations over additional NATs.
    local hosts="$BASE_HOSTS"
    if (( size > 10 )); then hosts="$HOSTS"; fi
    set -- $hosts
    per_host=$(((background + $# - 1) / $#))
    for service in "$@"; do
        count=$per_host
        if [ $((first + count)) -gt "$background" ]; then
            count=$((background - first))
        fi
        [ "$count" -gt 0 ] && start_background "$service" "$first" "$count"
        first=$((first + count))
    done
    # The last batch starts after per_host - 1 intervals. The map is
    # authoritative once those joins have started.
    if (( size <= 10 )); then
        sleep $((per_host * SPACING + 30))
    elif (( per_host > 1 )); then
        sleep $(((per_host - 1) * SPACING))
    fi
    # The map check joins as one more node, then the measured node and the echo
    # service are both listed, so a full map holds the background nodes and the
    # echo service.
    for _ in 1 2 3 4 5 6 7 8; do
        seen="$(map_size)"
        [ "${seen:-0}" -ge $((background + 1)) ] && break
        sleep 20
    done
    echo "sdk-memory: size=$size map lists $seen peers (wanted at least $((background + 1)))" >&2
    [ "${seen:-0}" -ge $((background + 1)) ]
}

measure_size() { # SIZE
    local size="$1" python_ready=false node_ready=false
    if ! build_network "$size"; then
        record "network@$size" "FAIL(the network of $size nodes did not come up)"
        return
    fi
    box svc:node_a sh -c 'cat > /tmp/mem-memory_client.py' <"$SOURCE/lab/helpers/memory_client.py"
    if [ "$size" = "${SIZES%% *}" ]; then
        # Run the control echo server in a separate process on node_a (shared
        # loopback namespace with all sidecar containers) so control processes
        # only measure client-side memory, symmetric with the SDK probes.
        # Kill any previous echo server in a separate command so the copy
        # command line never contains its own target pattern and triggers pkill.
        box svc:node_a pkill -9 -f '[m]em-tcp_echo.py' >/dev/null 2>&1 || true
        box svc:node_a sh -c 'cat > /tmp/mem-tcp_echo.py' <"$SOURCE/lab/helpers/tcp_echo.py"
        box_detached svc:node_a python3 /tmp/mem-tcp_echo.py server "$CONTROL_ECHO_PORT"
        if ! box svc:node_a python3 -c "
import socket, time
for _ in range(50):
    try:
        s = socket.create_connection(('127.0.0.1', $CONTROL_ECHO_PORT), timeout=1)
        s.close()
        break
    except OSError:
        time.sleep(0.1)
else:
    raise SystemExit('control echo server did not start')
"; then
            record "control@$size" "FAIL(control echo server did not start)"
            return
        fi
    fi
    if wanted rust; then
        if [ "$size" = "${SIZES%% *}" ]; then
            measure_sdk "$size" rust svc:node_a "$(control_start "$(lab_binary memory-control)")" control_
        fi
        measure_sdk "$size" rust svc:node_a "$(start_rust)" "" "$TRANSFERS"
    fi
    if wanted cli; then
        # The measurement wipes /tmp/mem first, so the client is copied in as
        # part of the start text.
        measure_sdk "$size" cli svc:node_a "$(printf 'cp /tmp/mem-memory_client.py /tmp/mem/memory_client.py\n%s' "$(start_cli)")"
    fi
    if wanted python; then
        if prepare_python; then
            python_ready=true
            if [ "$size" = "${SIZES%% *}" ]; then
                measure_sdk "$size" python svc:node_a "$(control_start 'python3 /tmp/pysdk/memory_control.py')" control_
            fi
            measure_sdk "$size" python svc:node_a "$(start_python)" "" "$TRANSFERS"
        else
            record "python@$size" "FAIL(probe not installed)"
        fi
    fi
    if wanted node; then
        if prepare_node; then
            node_ready=true
            if [ "$size" = "${SIZES%% *}" ]; then
                measure_sdk "$size" node ctr:"$NODE_CTR" "$(control_start 'node /helpers/memory_control.mjs')" control_
            fi
            measure_sdk "$size" node ctr:"$NODE_CTR" "$(start_node)" "" "$TRANSFERS"
        else
            record "node@$size" "FAIL(container did not start)"
        fi
    fi
    if wanted go; then
        if prepare_go; then
            if [ "$size" = "${SIZES%% *}" ]; then
                measure_gc_sdk "$size" go ctr:"$GO_CTR" "$(control_start /probes/control)" control_
            fi
            measure_gc_sdk "$size" go ctr:"$GO_CTR" "$(start_go)"
        else
            record "go@$size" "FAIL(Go programs did not build; see $WORK/go-build.log)"
        fi
    fi
    if wanted kotlin; then
        if prepare_kotlin; then
            if [ "$size" = "${SIZES%% *}" ]; then
                measure_gc_sdk "$size" kotlin ctr:"$KOTLIN_CTR" "$(control_start 'java -cp "/work/bindings/kotlin/jvm/build/memory-dist/*" dev.latchet.lab.Control')" control_
            fi
            measure_gc_sdk "$size" kotlin ctr:"$KOTLIN_CTR" "$(start_kotlin)"
        else
            record "kotlin@$size" "FAIL(container did not start)"
        fi
    fi
    if wanted android; then
        measure_android "$size"
    fi
    if wanted swift; then
        if prepare_swift; then
            if [ "$size" = "${SIZES%% *}" ]; then
                measure_sdk "$size" swift ctr:"$SWIFT_CTR" "$(control_start /swiftbuild/release/control)" control_
            fi
            measure_sdk "$size" swift ctr:"$SWIFT_CTR" "$(start_swift)" "" "$TRANSFERS"
        else
            record "swift@$size" "FAIL(container did not start)"
        fi
    fi
    if [ "$size" = "${SIZES%% *}" ] && [ "$POSITIVE_CONTROL" = 1 ]; then
        case "${SDK_MEMORY_ENV:-}" in
        *LATCHET_TRACK_ALLOC_LEAK_BYTES=*) ;;
        *) verify_positive_control "$size" "$python_ready" "$node_ready" ;;
        esac
    fi
}

# --- positive leak control ------------------------------------------------------------

# Verifies that enabling the `track-alloc`-only 1 MiB/round SDK retention switch
# triggers the leak gate with a ~3 MiB delta on rust, python, and node while the
# switch-off runs pass on the exact same evaluator.
verify_positive_control() { # SIZE PYTHON_READY NODE_READY
    local size="$1" python_ready="$2" node_ready="$3"
    local pos_rows="$WORK/positive-rows.tsv" pos_sdks="" pos_summary pos_gates pos_line
    : >"$pos_rows"
    if wanted rust; then
        pos_sdks="$pos_sdks rust"
        grep -E "^${size}"$'\t'"rust"$'\t'"control_" "$ROWS" >>"$pos_rows" || true
        measure_sdk "$size" rust svc:node_a "$(start_rust)" "" "$TRANSFERS" "$POSITIVE_LEAK_BYTES" "$pos_rows"
    fi
    if wanted python && [ "$python_ready" = true ]; then
        pos_sdks="$pos_sdks python"
        grep -E "^${size}"$'\t'"python"$'\t'"control_" "$ROWS" >>"$pos_rows" || true
        measure_sdk "$size" python svc:node_a "$(start_python)" "" "$TRANSFERS" "$POSITIVE_LEAK_BYTES" "$pos_rows"
    fi
    if wanted node && [ "$node_ready" = true ]; then
        pos_sdks="$pos_sdks node"
        grep -E "^${size}"$'\t'"node"$'\t'"control_" "$ROWS" >>"$pos_rows" || true
        measure_sdk "$size" node ctr:"$NODE_CTR" "$(start_node)" "" "$TRANSFERS" "$POSITIVE_LEAK_BYTES" "$pos_rows"
    fi
    pos_sdks="${pos_sdks# }"
    if [ -z "$pos_sdks" ]; then
        return 0
    fi
    pos_summary="$(evaluate_rows "$pos_rows" "-" "$size" "$pos_sdks" positive)"
    echo "$pos_summary" >&2
    pos_gates="$(printf '%s\n' "$pos_summary" | sed -n 's/^gates: //p')"
    pos_line="$(printf '%s\n' "$pos_summary" | sed -n 's/^positive: //p')"
    if [ "$pos_gates" != "all met" ]; then
        record "positive-control@$size" "FAIL($pos_gates)"
    elif [ -n "$pos_line" ]; then
        detail="${detail}positive-control: ${pos_line}; "
    fi
}

# Evaluates memory & leak gates across SIZES and SDKS; writes JSON when OUT_PATH != "-".
evaluate_rows() { # ROWS_PATH OUT_PATH SIZES SDKS [MODE]
    local rows_path="$1" out_path="$2" eval_sizes="$3" eval_sdks="$4" mode="${5:-normal}"
    python3 - "$rows_path" "$out_path" "$CONNECTIONS" "$TRANSFER_BYTES" "$eval_sizes" "$eval_sdks" "$TRANSFERS" "$mode" <<PY
import json, sys

rows_path, out_path, connections, transfer, sizes, sdks, transfers_arg, mode = sys.argv[1:9]
facts = dict(line.split("\t", 1) for line in """${FACTS:-}""".strip().splitlines() if "\t" in line)
data = {}
for line in open(rows_path, encoding="utf-8"):
    size, sdk, moment, kb = line.rstrip("\n").split("\t")
    data.setdefault(size, {}).setdefault(sdk, {})[moment] = int(kb)

result = {
    "version": facts.get("version", ""),
    "platform": {
        "kernel": facts.get("kernel", ""),
        "arch": facts.get("arch", ""),
        "cpus": int(facts.get("cpus", "0") or 0),
        "container_image": facts.get("lab_image", ""),
        "python": facts.get("python", ""),
        "node": facts.get("node", ""),
        "go": facts.get("go", ""),
        "jvm": facts.get("jvm", ""),
        "jvm_flags": facts.get("jvm_flags", ""),
        "swift": facts.get("swift", ""),
    },
    "method": {
        "source": "VmRSS in /proc/<pid>/status",
        "samples": 3,
        "sample_interval_s": 0.5,
        "reading": "largest of the samples",
        "connections": int(connections),
        "transfer_bytes": int(transfer),
        "settle_s": 5,
        "control": "measured once per runtime, in the first size, and subtracted at every size",
        "transfers": int(transfers_arg),
        "peak": "VmHWM read when the first transfer ends, after resetting it through /proc/<pid>/clear_refs just before",
        "leak_gate": "libraries only: mean of the tracked live Rust heap after transfers 6-8 minus the mean after transfers 3-5 at most max(2 MB, 10% of idle heap), and open descriptors back at the idle count; VmRSS plateaus after all 8 transfers are recorded separately",
        "heap_source": "System-wrapping tracking allocator counter in the library probes (LATCHET_HEAP_STAT_FILE)",
    },
    "sizes": {size: data.get(size, {}) for size in sizes.split() if size in data},
}
RUNTIMES = ("rust", "python", "node", "go", "kotlin", "swift")
MOMENTS = ("idle", "connections", "peak", "transfer")
LIBRARIES = ("rust", "python", "node", "go", "kotlin", "swift")
TRANSFERS = int(transfers_arg)
REPEATED = (
    tuple(f"transfer{n}" for n in range(2, TRANSFERS + 1))
    + ("heap_idle", "heap_connections", "heap_transfer")
    + tuple(f"heap_transfer{n}" for n in range(2, TRANSFERS + 1))
    + ("fds_idle", "fds_after")
)
first = sizes.split()[0]
def needed(sdk, size):
    # The control is measured once per runtime, in the first size.
    return (MOMENTS + (tuple("control_" + m for m in MOMENTS) if sdk in RUNTIMES and size == first else ())
            + (REPEATED if sdk in LIBRARIES else ()))
complete = all(
    set(needed(sdk, size)) <= set(data.get(size, {}).get(sdk, {}))
    for size in sizes.split() for sdk in sdks.split() if sdk != "android"
)
if out_path != "-" and complete:
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2, sort_keys=True)
        handle.write("\n")

MB = 1024
problems = []
parts = []
leak_deltas = {}
leak_triggered = {}
def delta(size, sdk, moment):
    return data[size][sdk][moment] - data[first][sdk].get("control_" + moment, 0)
ANDROID = ("harness", "idle", "connections", "peak", "after", "settled")
for size in sizes.split():
    for sdk in sdks.split():
        if sdk == "android":
            row = data.get(size, {}).get("android", {})
            if not all(f"{kind}_{m}" in row for kind in ("pss", "rss") for m in ANDROID):
                problems.append(f"android@{size}: no measurement")
                continue
            parts.append(f"android@{size} PSS " + ", ".join(f"{m} {row['pss_' + m] / MB:.1f}" for m in ANDROID)
                         + " MB; RSS " + ", ".join(f"{m} {row['rss_' + m] / MB:.1f}" for m in ANDROID) + " MB")
            if row["pss_settled"] > row["pss_idle"] + 2 * MB:
                problems.append(f"android@{size}: PSS 30 s after the transfer {row['pss_settled'] / MB:.1f} MB, over idle {row['pss_idle'] / MB:.1f} + 2")
            continue
        if sdk not in data.get(size, {}) or not set(needed(sdk, size)) <= set(data[size][sdk]):
            problems.append(f"{sdk}@{size}: no measurement, or no control")
            continue
        idle, conns, peak, after = (delta(size, sdk, m) for m in ("idle", "connections", "peak", "transfer"))
        row_entry = data[size][sdk]
        threads_note = ""
        if "threads_idle" in row_entry:
            t_i = row_entry.get("threads_idle", "?")
            t_c = row_entry.get("threads_connections", "?")
            t_a = row_entry.get("threads_transfer", "?")
            ct_i = data[first][sdk].get("control_threads_idle")
            ctrl_note = f" (control {ct_i})" if ct_i is not None else ""
            threads_note = f", threads {t_i}/{t_c}/{t_a}{ctrl_note}"
        parts.append(f"{sdk}@{size} idle {idle / MB:.1f} MB, 100 connections {conns / MB:.1f} MB, "
                     f"transfer peak {peak / MB:.1f} MB, after transfer {after / MB:.1f} MB{threads_note}")
        if idle > 30 * MB:
            problems.append(f"{sdk}@{size}: idle {idle / MB:.1f} MB over 30")
        if conns > 60 * MB:
            problems.append(f"{sdk}@{size}: 100 connections {conns / MB:.1f} MB over 60")
        if sdk in LIBRARIES:
            row = data[size][sdk]
            heap_idle = row["heap_idle"]
            allowed = max(2 * MB, 0.1 * heap_idle)
            if TRANSFERS < 8:
                problems.append(f"{sdk}@{size}: the leak gate needs 8 transfers, {TRANSFERS} were run")
                heap_leak = 0
                rss_leak = 0
            else:
                heap_early = sum(row[f"heap_transfer{n}"] for n in (3, 4, 5)) / 3
                heap_late = sum(row[f"heap_transfer{n}"] for n in (6, 7, 8)) / 3
                heap_leak = heap_late - heap_early
                rss_early = sum(row[f"transfer{n}"] for n in (3, 4, 5)) / 3
                rss_late = sum(row[f"transfer{n}"] for n in (6, 7, 8)) / 3
                rss_leak = rss_late - rss_early
            leak_deltas[(size, sdk)] = heap_leak / MB
            parts.append(
                f"{sdk}@{size} tracked heap idle {heap_idle / MB:.1f} MB, "
                f"mean of transfers 6-8 minus 3-5 {heap_leak / MB:+.2f} MB (limit {allowed / MB:.1f}); "
                f"RSS growth over the first two transfers {(row['transfer2'] - row['idle']) / MB:.1f} MB, "
                f"RSS 6-8 minus 3-5 {rss_leak / MB:+.1f} MB (arena retention, not gated), "
                f"descriptors {row['fds_idle']} idle, {row['fds_after']} after"
            )
            if heap_leak > allowed:
                leak_triggered[(size, sdk)] = True
                problems.append(f"{sdk}@{size}: tracked heap after transfers 6-8 averaged {heap_leak / MB:.2f} MB over transfers 3-5, over {allowed / MB:.1f}")
            if row["fds_after"] != row["fds_idle"]:
                problems.append(f"{sdk}@{size}: {row['fds_after']} open descriptors after the transfers, {row['fds_idle']} at idle")
        elif after - idle > 0.5 * idle:
            problems.append(f"{sdk}@{size}: growth after transfer {(after - idle) / MB:.1f} MB over half of idle {idle / MB:.1f}")
ordered = sizes.split()
if len(ordered) > 1:
    small, large = ordered[0], ordered[-1]
    for sdk in sdks.split():
        if sdk in data.get(small, {}) and sdk in data.get(large, {}) and "idle" in data[small][sdk] and "idle" in data[large][sdk]:
            a, b = delta(small, sdk, "idle"), delta(large, sdk, "idle")
            if b > 2 * a:
                problems.append(f"{sdk}: idle {b / MB:.1f} MB at {large} nodes over twice {a / MB:.1f} MB at {small}")
if mode == "positive":
    pos_problems = []
    pos_notes = []
    for sdk in sdks.split():
        key = (first, sdk)
        if not leak_triggered.get(key):
            pos_problems.append(f"{sdk}@{first}: leak switch did not trip the leak gate ({', '.join(problems) or 'passed unexpectedly'})")
            continue
        delta_mb = leak_deltas.get(key, 0.0)
        if not (2.5 <= delta_mb <= 3.5):
            pos_problems.append(f"{sdk}@{first}: positive-control delta {delta_mb:+.2f} MB outside expected 2.50..=3.50 MB")
            continue
        non_leak = [p for p in problems if p.startswith(f"{sdk}@{first}:") and "tracked heap after transfers 6-8" not in p]
        if non_leak:
            pos_problems.extend(non_leak)
            continue
        pos_notes.append(f"{sdk}={delta_mb:+.2f}MB")
    print("gates:" + (" all met" if not pos_problems else " " + "; ".join(pos_problems)))
    print("positive: " + " ".join(pos_notes) + (" (caught)" if not pos_problems else ""))
    print("measured: " + "; ".join(parts))
else:
    print("gates:" + (" all met" if not problems else " " + "; ".join(problems)))
    print("measured: " + "; ".join(parts))
    print("json:" + ("written" if complete else "not written, the run is incomplete"))
PY
}

# --- main ---------------------------------------------------------------------------------

mkdir -p "$WORK"
stage="${SDK_MEMORY_STAGE:-}"
if [[ $stage == merge ]]; then
    FACTS=""
    ROWS="$WORK/combined.tsv"
    : >"$ROWS"
    for slot in $SDK_MEMORY_PARTS; do
        part="$ROOT_DIR/target/lab-work-$slot/sdk-memory"
        cat "$part/rows.tsv" >>"$ROWS" || exit 1
        FACTS+="$(cat "$part/facts")"$'\n'
        detail+="$(cat "$part/detail")"
    done
    if [[ $SDK_MEMORY_FAILED == 1 ]]; then ok=false; fi
else
    : >"$ROWS"
    if [[ $stage == measure ]]; then
        read -r WHEEL <"$SOURCE/target/wheel"
        read -r PACKAGE <"$SOURCE/target/package"
    else
        find_artifacts
        if [[ $stage == build ]]; then
            echo "$detail" >&2
            [[ $ok == true ]] || exit 1
            printf '%s\n' "$WHEEL" >"$SOURCE/target/wheel"
            printf '%s\n' "$PACKAGE" >"$SOURCE/target/package"
            exit 0
        fi
    fi

    for size in ${SDK_MEMORY_PART_SIZES:-$SIZES}; do
        measure_size "$size"
    done

    # Platform facts for the report header, read where the processes ran.
    FACTS="$(
        printf 'kernel\t%s\n' "$(box svc:node_a uname -sr | tr -d '\r')"
        printf 'arch\t%s\n' "$(box svc:node_a uname -m | tr -d '\r')"
        printf 'cpus\t%s\n' "$(box svc:node_a nproc | tr -d '\r')"
        printf 'version\t%s\n' "$(box svc:node_a "$LATCHET" --version | tr -d '\r')"
        printf 'lab_image\t%s\n' "$LATCHET_LAB_IMAGE"
        printf 'python\t%s\n' "$(box svc:node_a python3 --version 2>&1 | tr -d '\r')"
        if docker exec "$NODE_CTR" true >/dev/null 2>&1; then printf 'node\t%s\n' "$(docker exec "$NODE_CTR" node --version | tr -d '\r')"; fi
        if docker exec "$GO_CTR" true >/dev/null 2>&1; then printf 'go\t%s\n' "$(docker exec "$GO_CTR" go version | tr -d '\r')"; fi
        if docker exec "$KOTLIN_CTR" true >/dev/null 2>&1; then
            printf 'jvm\t%s\n' "$(docker exec "$KOTLIN_CTR" java -version 2>&1 | head -1 | tr -d '\r"')"
            # No flags are given; the JVM picks a collector and a heap ceiling from the machine.
            printf 'jvm_flags\t%s\n' "$(docker exec "$KOTLIN_CTR" java -XX:+PrintFlagsFinal -version 2>/dev/null |
                awk '/ (UseG1GC|UseSerialGC|UseParallelGC) / && $4 == "true" {gc = $2} / MaxHeapSize / {heap = $4 / 1048576}
                    END {printf "none given; defaults chose %s with a maximum heap of %d MiB", gc, heap}')"
        fi
        if docker exec "$SWIFT_CTR" true >/dev/null 2>&1; then printf 'swift\t%s\n' "$(docker exec "$SWIFT_CTR" swift --version 2>&1 | head -1 | tr -d '\r"')"; fi
    )"

    if [[ $stage == measure ]]; then
        printf '%s\n' "$FACTS" >"$WORK/facts"
        printf '%s\n' "$detail" >"$WORK/detail"
        echo "$detail" >&2
        [[ $ok == true ]]
        exit $?
    fi
fi

summary="$(evaluate_rows "$ROWS" "$OUT_JSON" "$SIZES" "$SDKS" normal)"
echo "$summary" >&2
gates="$(printf '%s\n' "$summary" | sed -n 's/^gates: //p')"
if [ "$gates" != "all met" ]; then
    ok=false
fi
if ! budget_err="$(python3 "$ROOT_DIR/scripts/check-size-budgets.py" --budgets "$ROOT_DIR/scripts/size-budgets.json" --memory-json "$OUT_JSON" 2>&1)"; then
    echo "$budget_err" >&2
    ok=false
    detail="${detail}budgets: ${budget_err//$'\n'/; }; "
fi
detail="${detail}gates: ${gates}; $(printf '%s\n' "$summary" | sed -n 's/^json://p')"
lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
