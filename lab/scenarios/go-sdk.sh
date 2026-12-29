#!/usr/bin/env bash
# go-sdk: the Go SDK against a real control plane, relay and the other SDKs.
#
# Builds the C library for Linux amd64 and arm64, then:
#   - go vet, staticcheck and the unit tests;
#   - the C ABI smoke program natively and on arm64 under qemu;
#   - go test -race with the network suite: Go dials Rust, Python, Node and CLI
#     nodes, transfers 100 MB with a SHA-256 check, serves and calls HTTP,
#     forwards a local port, exposes a local service and whois-es the peer, and
#     opens and closes 1000 connections while watching descriptors and memory;
#   - the same suite with the node written in Go instead of the C library;
#   - Rust, Python, Node and the CLI dialling the Go node;
#   - the quick start in a fresh golang container.
#
# Usage: bash lab/lock.sh lab/scenarios/go-sdk.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

ROOT="$ROOT_DIR"
BIN="/latchet-target/x86_64-unknown-linux-gnu/release"
GO_DIR="$ROOT/bindings/go"
SECRETS="$LAB_SECRETS_DIR"
GO_IMAGE="${LATCHET_GO_IMAGE:-latchet-lab-go:local}"
GO_BASE_IMAGE="${LATCHET_GO_BASE_IMAGE:-}"
NETWORK="${LATCHET_LAB_PROJECT}_wan"
PYTHON_DIR="$ROOT/bindings/python"
NODE_DIR="$ROOT/bindings/node"
DEV_IMAGE="${LATCHET_DEV_IMAGE:-latchet-lab-dev:local}"
SCENARIO="go-sdk"
PREFIX="${LATCHET_LAB_PROJECT}-s16-"

ECHO_PORT=9310
HTTP_PORT=9311
EXPOSE_PORT=9312
FORWARD_OVERLAY_PORT=9313
LISTENER_PORT=9314
CLI_EXPOSE_PORT=9315
PYTHON_ECHO_PORT=9316
NODE_ECHO_PORT=9317
ROUTE_UDP_PORT=9318
FORWARD_LOCAL_PORT=15432
CLI_FORWARD_ECHO_PORT=18080
CLI_FORWARD_HTTP_PORT=18081
TRANSFER_BYTES=104857600

detail=""
ok=true

progress() {
    echo "go-sdk: $*"
}

fail_step() {
    detail="${detail}$1:FAIL($2);"
    ok=false
}

pass_step() {
    detail="${detail}$1:ok;"
}

finish() {
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}

cleanup() {
    local name
    for name in $(docker ps -a --format '{{.Names}}' | grep -E "^${PREFIX}" || true); do
        docker rm -f "$name" >/dev/null 2>&1 || true
    done
    lab_compose exec -T node_c pkill -9 -f '[s]ocat TCP-LISTEN:7000' >/dev/null 2>&1 || true
    lab_compose exec -T node_c pkill -9 -f '[s]16-udp-echo' >/dev/null 2>&1 || true
    lab_compose exec -T node_c "$BIN/latchet" down --state-dir /tmp/s16-cli >/dev/null 2>&1 || true
    lab_stop_helpers node_a
    lab_stop_helpers node_b
    lab_stop_helpers node_c
}
trap cleanup EXIT

# Use the selected Go image or the default public base.
go_base_image() {
    printf '%s\n' "${GO_BASE_IMAGE:-$(lab_registry_prefix)golang:1.25-bookworm}"
}

# The JSON field of the first line with the given event in a string of lines.
event_field() {
    printf '%s' "$1" | python3 -c '
import json, sys
event, field = sys.argv[1], sys.argv[2]
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        row = json.loads(line)
    except ValueError:
        continue
    if row.get("event") == event:
        print(row.get(field, ""))
        break
' "$2" "$3"
}

# Waits until FILE inside SERVICE holds a JSON line with the given event name.
# The peers write JSON in their own spacing, so the line is parsed instead of
# matched as text.
wait_for_json_event() {
    local service="$1" file="$2" event="$3" timeout="${4:-60}"
    local deadline=$((SECONDS + timeout))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T "$service" python3 -c '
import json, sys
path, wanted = sys.argv[1], sys.argv[2]
try:
    lines = open(path, encoding="utf-8")
except OSError:
    sys.exit(1)
for line in lines:
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        row = json.loads(line)
    except ValueError:
        continue
    if row.get("event") == wanted:
        sys.exit(0)
sys.exit(1)
' "$file" "$event" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.5
    done
    lab_compose exec -T "$service" tail -20 "$file" >&2 2>/dev/null || true
    return 1
}

wait_for_log() {
    local container="$1" pattern="$2" timeout="${3:-120}"
    local deadline=$((SECONDS + timeout))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if docker logs "$container" 2>&1 | grep -qF "$pattern"; then
            return 0
        fi
        sleep 0.5
    done
    docker logs "$container" >&2 2>&1 | tail -20 || true
    return 1
}

run_in_build_env() {
    if command -v cargo >/dev/null 2>&1; then
        (cd "$ROOT" && bash -c "$1")
    else
        docker run --rm -v "$ROOT":/work -w /work "$DEV_IMAGE" bash -c "$1"
    fi
}

# The Go image carries the Rust toolchain; its registry is a volume so a build
# does not download the same crates again on every run.
CARGO_REGISTRY_VOLUME="latchet-cargo-registry"
CARGO_GIT_VOLUME="latchet-cargo-git"
# A separate target directory keeps the Go build off the shared repository
# target directory (other work builds there) and keeps the archives built with
# this image's C library between runs.
GO_TARGET_VOLUME="${LATCHET_LAB_PROJECT}-s16-cargo-target"
GO_TARGET_DIR="/target"

# Runs one command in the Go build image with the repository mounted.
run_go_image() {
    docker run --rm -v "$ROOT":/work -w /work \
        -v "$CARGO_REGISTRY_VOLUME":/usr/local/cargo/registry \
        -v "$CARGO_GIT_VOLUME":/usr/local/cargo/git \
        -v "$GO_TARGET_VOLUME":"$GO_TARGET_DIR" -e CARGO_TARGET_DIR="$GO_TARGET_DIR" \
        "$GO_IMAGE" bash -c "$1"
}

# --- preconditions -----------------------------------------------------------

mkdir -p "$SECRETS"
if [ ! -x "$ROOT/target/x86_64-unknown-linux-gnu/release/latchet-server" ]; then
    lab_result "$SCENARIO" false "run lab/build-binaries.sh first"
    exit 1
fi
if [ -z "$(go_base_image)" ]; then
    lab_result "$SCENARIO" false "no golang image is available locally"
    exit 1
fi

progress "checking the Go build image"
if docker image inspect "$GO_IMAGE" >/dev/null 2>&1; then
    pass_step "go-image-present"
else
    if timeout 1200 docker build -q \
        --build-arg GO_IMAGE="$(go_base_image)" \
        -t "$GO_IMAGE" "$GO_DIR/lab" >/tmp/s16-image.log 2>&1; then
        pass_step "go-image-built"
    else
        fail_step "go-image" "$(tail -3 /tmp/s16-image.log | tr '\n' ' ')"
        finish
        exit 1
    fi
fi

# --- archives and static checks ---------------------------------------------

progress "building the C library for linux/amd64 and linux/arm64"
if [[ ${LAB_PARALLEL:-0} == 1 ]] || run_go_image 'bash bindings/go/build.sh --targets "linux/amd64 linux/arm64"' >/tmp/s16-build.log 2>&1; then
    amd64_size=$(wc -c < "$GO_DIR/lib/linux_amd64/liblatchet_ffi.a" 2>/dev/null || echo 0)
    arm64_size=$(wc -c < "$GO_DIR/lib/linux_arm64/liblatchet_ffi.a" 2>/dev/null || echo 0)
    if [ "$amd64_size" -gt 0 ] && [ "$arm64_size" -gt 0 ]; then
        pass_step "archives-amd64-$((amd64_size / 1024 / 1024))MiB-arm64-$((arm64_size / 1024 / 1024))MiB"
        # The size target is a performance goal, not a functional gate: report
        # the measured number and let the report carry the verdict.
        if [ "$amd64_size" -gt $((15 * 1024 * 1024)) ] || [ "$arm64_size" -gt $((15 * 1024 * 1024)) ]; then
            echo "go-sdk: note: an archive is above the 15 MiB size target ($((amd64_size / 1024 / 1024)) MiB amd64, $((arm64_size / 1024 / 1024)) MiB arm64)"
        fi
    else
        fail_step "archives" "one archive is missing after the build"
    fi
else
    fail_step "archives" "$(tail -3 /tmp/s16-build.log | tr '\n' ' ')"
    finish
    exit 1
fi

progress "running go vet, staticcheck and the unit tests"
if run_go_image 'cd bindings/go && CGO_ENABLED=1 go vet ./... && staticcheck ./... && CGO_ENABLED=1 go test -count=1 ./...' >/tmp/s16-vet.log 2>&1; then
    pass_step "vet-staticcheck-unit"
else
    fail_step "vet-staticcheck-unit" "$(tail -6 /tmp/s16-vet.log | tr '\n' ' ')"
fi

# --- the C ABI from C, on both architectures --------------------------------

progress "running the C ABI smoke program"
cat > /tmp/s16-abi-smoke.sh <<'SCRIPT'
set -e
cd /work
flags="-I bindings/go/include"
libs="-lpthread -ldl -lm"
gcc -O2 $flags -o /tmp/abi_smoke_amd64 bindings/go/lab/c/abi_smoke.c \
    bindings/go/lib/linux_amd64/liblatchet_ffi.a $libs
/tmp/abi_smoke_amd64
# The arm64 archive is linked with the cross compiler and executed with qemu so
# the second architecture is covered without an arm64 machine.
aarch64-linux-gnu-gcc -O2 $flags -o /tmp/abi_smoke_arm64 bindings/go/lab/c/abi_smoke.c \
    bindings/go/lib/linux_arm64/liblatchet_ffi.a $libs
qemu-aarch64-static -L /usr/aarch64-linux-gnu /tmp/abi_smoke_arm64
SCRIPT
if docker run --rm -v "$ROOT":/work -v /tmp/s16-abi-smoke.sh:/tmp/s16-abi-smoke.sh:ro -w /work \
    "$GO_IMAGE" bash /tmp/s16-abi-smoke.sh >/tmp/s16-abi.log 2>&1; then
    if grep -q '"failures":0' /tmp/s16-abi.log; then
        pass_step "c-abi-amd64-arm64"
    else
        fail_step "c-abi" "$(tail -3 /tmp/s16-abi.log | tr '\n' ' ')"
    fi
else
    fail_step "c-abi" "$(tail -3 /tmp/s16-abi.log | tr '\n' ' ')"
fi

# --- the lab ----------------------------------------------------------------

progress "recreating the lab topology"
lab_reset
if ! lab_network_init; then
    fail_step "control-plane" "server init failed"
    finish
    exit 1
fi
if ! lab_server_start; then
    fail_step "control-plane" "the control plane did not start"
    finish
    exit 1
fi
if ! lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 60; then
    fail_step "control-plane" "the embedded relay did not start"
    finish
    exit 1
fi
pass_step "control-plane"

lab_node_start node_a node-listen rustecho --port "$ECHO_PORT" --linger-ms 1000
if ! lab_wait_for_text node_a /tmp/node-listen-node_a.out '"event":"listening"' 30; then
    fail_step "rust-echo" "the Rust echo node did not start"
    finish
    exit 1
fi
pass_step "rust-echo"

# --- the Go node in a container ---------------------------------------------

progress "starting the Go echo node"
docker rm -f "${PREFIX}server" >/dev/null 2>&1 || true
docker run -e LATCHET_DATA_PLANE_THREAD -d --name "${PREFIX}server" --network "$NETWORK" \
    -v "$GO_DIR":/app:ro -v "$SECRETS":/lab-secrets:ro \
    -w /app "$GO_IMAGE" \
    bash -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) go run ./lab/echo --port $ECHO_PORT --http-port $HTTP_PORT --name goecho --seconds 1200" >/dev/null
if wait_for_log "${PREFIX}server" '"event":"listening"' 180 && wait_for_log "${PREFIX}server" '"event":"http-listening"' 60; then
    pass_step "go-server"
else
    fail_step "go-server" "the Go node did not start"
    finish
    exit 1
fi

# --- peers: Python, Node and the CLI ---------------------------------------

python_ready=false
python_wheel="$(ls -t "$PYTHON_DIR"/dist/latchet-*abi3*.whl 2>/dev/null | head -1)"
if [ -z "$python_wheel" ]; then
    progress "building the Python wheel the peer needs"
    if [[ ${LAB_PARALLEL:-0} == 1 ]] || run_in_build_env 'cd bindings/python && bash build.sh' >/tmp/s16-python.log 2>&1; then
        python_wheel="$(ls -t "$PYTHON_DIR"/dist/latchet-*abi3*.whl 2>/dev/null | head -1)"
    fi
fi
if [ -n "$python_wheel" ] && [ -f "$PYTHON_DIR/lab/node_probe.py" ]; then
    for peer in node_a node_b; do
        lab_compose exec -T "$peer" sh -c 'mkdir -p /tmp/pysdk' >/dev/null 2>&1
        lab_compose exec -T "$peer" sh -c 'cat > /tmp/pysdk/node_probe.py' < "$PYTHON_DIR/lab/node_probe.py"
        lab_compose exec -T "$peer" sh -c 'cat > /tmp/pysdk/latchet.whl' < "$python_wheel"
    done
    lab_compose exec -T node_a rm -f /tmp/py-echo.out /tmp/py-echo.log >/dev/null 2>&1 || true
    lab_compose exec -T -d node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) LATCHET_PYTHON_WHEEL=/tmp/pysdk/latchet.whl python3 /tmp/pysdk/node_probe.py --mode echo-server --port $PYTHON_ECHO_PORT --name pyecho --connections 4 --seconds 1800 >/tmp/py-echo.out 2>/tmp/py-echo.log"
    python_ready=true
fi
if [ "$python_ready" = true ] && wait_for_json_event node_a /tmp/py-echo.out listening 90; then
    pass_step "python-echo"
else
    fail_step "python-echo" "the Python echo node did not start"
fi

node_ready=false
node_package="$(ls -t "$NODE_DIR"/dist/*.tgz 2>/dev/null | head -1)"
if [ -z "$node_package" ]; then
    progress "building the Node package the peer needs"
    if [[ ${LAB_PARALLEL:-0} == 1 ]] || run_in_build_env 'cd bindings/node && bash build.sh --pack' >/tmp/s16-node.log 2>&1; then
        node_package="$(ls -t "$NODE_DIR"/dist/*.tgz 2>/dev/null | head -1)"
    fi
fi
if [ -n "$node_package" ] && [ -f "$NODE_DIR/lab/node-lab.mjs" ]; then
    node_package="$(basename "$node_package")"
fi
# The Node peer runs in a node image, which the Node SDK scenario already uses.
for candidate in node:26-slim node:22-slim; do
    if [ -n "$node_package" ] && docker image inspect "$candidate" >/dev/null 2>&1; then
        docker rm -f "${PREFIX}node" >/dev/null 2>&1 || true
        docker run -e LATCHET_DATA_PLANE_THREAD -d --name "${PREFIX}node" --network "$NETWORK" \
            -v "$NODE_DIR/dist":/dist:ro -v "$NODE_DIR/lab":/lab:ro -v "$SECRETS":/lab-secrets:ro \
            -e LATCHET_NODE_PACKAGE=latchet -w /app "$candidate" \
            bash -c "mkdir -p /app && cd /app && npm install --no-audit --no-fund --offline /dist/$node_package >/dev/null && cp -r /lab /app/lab && exec node /app/lab/node-lab.mjs server --name nodeecho --local-port 8080 --overlay-port 80 --echo-port $NODE_ECHO_PORT --seconds 1200" >/dev/null
        node_ready=true
        break
    fi
done
if [ "$node_ready" = true ] && wait_for_log "${PREFIX}node" '"event":"ready"' 180; then
    pass_step "node-echo"
else
    fail_step "node-echo" "the Node echo node did not start"
fi

cli_ready=false
route_udp=""
lab_compose exec -T node_c sh -c 'rm -rf /tmp/s16-cli /tmp/s16-cli.out /tmp/s16-cli.log' >/dev/null 2>&1 || true
lab_compose exec -T node_c pkill -9 -f '[s]ocat TCP-LISTEN:7000' >/dev/null 2>&1 || true
lab_compose exec -T node_c pkill -9 -f '[s]16-udp-echo' >/dev/null 2>&1 || true
lab_compose exec -T -d node_c sh -c 'socat TCP-LISTEN:7000,fork,reuseaddr EXEC:/bin/cat >/tmp/s16-socat.log 2>&1'
lab_exec_detached node_c python3 -u -c '
import socket, sys
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", int(sys.argv[1])))
while True:
    data, addr = sock.recvfrom(65535)
    sock.sendto(data, addr)
' "$ROUTE_UDP_PORT" s16-udp-echo
lab_exec_detached node_c sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) exec $BIN/latchet up --state-dir /tmp/s16-cli --name clinode --router --json >/tmp/s16-cli.out 2>/tmp/s16-cli.log"
for _ in $(seq 1 80); do
    if lab_check node_c test -S /tmp/s16-cli/daemon.sock; then
        cli_state="$(lab_compose exec -T node_c "$BIN/latchet" status --json --state-dir /tmp/s16-cli 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("control",{}).get("state",""))' 2>/dev/null)"
        if [ "$cli_state" = "registered" ]; then
            cli_ready=true
            break
        fi
    fi
    sleep 0.5
done
if [ "$cli_ready" = true ]; then
    expose_out="$(lab_compose exec -T node_c "$BIN/latchet" expose add "$CLI_EXPOSE_PORT" --target 127.0.0.1:7000 --json --state-dir /tmp/s16-cli 2>&1)"
    overlay_port="$(printf '%s' "$expose_out" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("overlay_port",""))' 2>/dev/null)"
    if [ "$overlay_port" = "$CLI_EXPOSE_PORT" ]; then
        pass_step "cli-echo"
    else
        fail_step "cli-echo" "$(printf '%s' "$expose_out" | tail -1)"
    fi
    cat > "$SECRETS/s16-policy.json" <<JSON
{"rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}],
 "tests": [], "endpoints": [],
 "routes": [{"name": "go-route-udp", "via": "node:clinode",
             "targets": ["127.0.0.1"], "ports": ["udp:$ROUTE_UDP_PORT"], "src": ["*"]}]}
JSON
    mapfile -t lock_args < <(lab_lock_args)
    route_proposal="$(lab_control_policy_propose /lab-secrets/s16-policy.json 2>&1)"
    route_pid="$(printf '%s' "$route_proposal" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("id",""))' 2>/dev/null)"
    if [ -n "$route_pid" ] && lab_control_policy_apply "$route_pid" "${lock_args[@]}" >/dev/null 2>&1; then
        route_udp="clinode:127.0.0.1:$ROUTE_UDP_PORT"
        pass_step "route-udp-policy"
    else
        fail_step "route-udp-policy" "$(printf '%s' "$route_proposal" | tail -1)"
    fi
else
    fail_step "cli-echo" "the CLI daemon did not register"
fi

# --- the Go test suite ------------------------------------------------------

progress "running the Go network test suite with the race detector"
peers=""
[ "$python_ready" = true ] && peers="${peers}pyecho:$PYTHON_ECHO_PORT;"
[ "$node_ready" = true ] && peers="${peers}nodeecho:$NODE_ECHO_PORT;"
[ "$cli_ready" = true ] && peers="${peers}clinode:$CLI_EXPOSE_PORT;"
# Runs the suite and keeps its status in go_status: go_suite LOG [go test flags...]
go_suite() {
    local log="$1"
    shift
    docker rm -f "${PREFIX}tests" >/dev/null 2>&1 || true
    if timeout 1800 docker run -e LATCHET_DATA_PLANE_THREAD --rm --name "${PREFIX}tests" --network "$NETWORK" \
        -v "$GO_DIR":/app:ro -v "$SECRETS":/lab-secrets:ro -w /app \
        -e LATCHET_LAB=1 \
        -e LATCHET_ECHO_TARGET=rustecho -e LATCHET_ECHO_PORT="$ECHO_PORT" \
        -e LATCHET_HTTP_PORT="$HTTP_PORT" -e LATCHET_EXPOSE_PORT="$EXPOSE_PORT" \
        -e LATCHET_LISTENER_PORT="$LISTENER_PORT" \
        -e LATCHET_FORWARD_TARGET_PORT="$FORWARD_OVERLAY_PORT" \
        -e LATCHET_FORWARD_LOCAL_PORT="$FORWARD_LOCAL_PORT" \
        -e LATCHET_TRANSFER_BYTES="$TRANSFER_BYTES" \
        -e LATCHET_LEAK_CYCLES=1000 \
        -e LATCHET_PEERS="$peers" \
        -e LATCHET_ROUTE_UDP="$route_udp" \
        "$GO_IMAGE" bash -c 'LATCHET_JOIN="$(cat /lab-secrets/join.token)" CGO_ENABLED=1 go test -race -count=1 -v '"$*"' ./...' \
        >"$log" 2>&1; then
        go_status=0
    else
        go_status=$?
    fi
}
go_suite /tmp/s16-go-test.log
if [ "$go_status" -ne 0 ] || grep -q 'DATA RACE' /tmp/s16-go-test.log; then
    fail_step "go-test-race" "status=$go_status $(grep -E '^(--- FAIL|FAIL|DATA RACE)' /tmp/s16-go-test.log | head -3 | tr '\n' ' ')"
else
    pass_step "go-test-race"
fi
passes=$(grep -c '^--- PASS' /tmp/s16-go-test.log 2>/dev/null)
if [ "$passes" -ge 9 ]; then
    pass_step "go-tests-$passes"
else
    fail_step "go-tests" "only $passes tests passed"
fi
if grep -q '"event":"leak-check"' /tmp/s16-go-test.log; then
    # The line carries the go test log prefix; keep just the JSON object.
    leak="$(grep -o '{[^{}]*"event":"leak-check"[^{}]*}' /tmp/s16-go-test.log | tail -1)"
    fds_before="$(printf '%s' "$leak" | python3 -c 'import json,sys; print(json.load(sys.stdin)["fds_before"])' 2>/dev/null)"
    fds_after="$(printf '%s' "$leak" | python3 -c 'import json,sys; print(json.load(sys.stdin)["fds_after"])' 2>/dev/null)"
    rss_before="$(printf '%s' "$leak" | python3 -c 'import json,sys; print(json.load(sys.stdin)["rss_kb_before"])' 2>/dev/null)"
    rss_after="$(printf '%s' "$leak" | python3 -c 'import json,sys; print(json.load(sys.stdin)["rss_kb_after"])' 2>/dev/null)"
    if [ -n "$fds_after" ] && [ $((fds_after - fds_before)) -le 16 ]; then
        pass_step "leak-1000-fds-$fds_before-$fds_after-rss-$rss_before-$rss_after"
    else
        fail_step "leak-fds" "fds $fds_before -> $fds_after"
    fi
else
    fail_step "leak-check" "the leak check reported no numbers"
fi
if grep -q 'transferred 104857600 bytes' /tmp/s16-go-test.log; then
    pass_step "transfer-100mb"
else
    fail_step "transfer-100mb" "the 100 MB transfer did not report"
fi

# The same suite with the node written in Go. The race detector needs cgo, so a
# tag selects that node instead of CGO_ENABLED=0.
progress "running the Go network test suite against the node written in Go"
go_suite /tmp/s16-go-pure-test.log -tags latchet_purego
if [ "$go_status" -ne 0 ] || grep -q 'DATA RACE' /tmp/s16-go-pure-test.log; then
    fail_step "go-pure-test-race" "status=$go_status $(grep -E '^(--- FAIL|FAIL|DATA RACE)' /tmp/s16-go-pure-test.log | head -3 | tr '\n' ' ')"
else
    pass_step "go-pure-tests-$(grep -c '^--- PASS' /tmp/s16-go-pure-test.log)"
fi

# --- the other languages dial the Go node -----------------------------------

out="$(lab_compose exec -T node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) timeout 150 $BIN/node-dial --target goecho --port $ECHO_PORT --bytes 1048576" 2>&1)"
if printf '%s' "$out" | grep -q '"match":true'; then
    pass_step "rust-dial-go"
else
    fail_step "rust-dial-go" "$(printf '%s' "$out" | tail -1)"
fi

if [ "$python_ready" = true ]; then
    out="$(lab_compose exec -T node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) LATCHET_PYTHON_WHEEL=/tmp/pysdk/latchet.whl timeout 150 python3 /tmp/pysdk/node_probe.py --mode dial --name pydial --target goecho --port $ECHO_PORT --bytes 1048576" 2>&1)"
    if [ "$(event_field "$out" 'done' match)" = "True" ]; then
        pass_step "python-dial-go"
    else
        fail_step "python-dial-go" "$(printf '%s' "$out" | tail -1)"
    fi
else
    fail_step "python-dial-go" "no Python wheel"
fi

if [ "$node_ready" = true ]; then
    out="$(timeout 180 docker exec "${PREFIX}node" node /app/lab/node-lab.mjs dial --name nodedial --target goecho --port "$ECHO_PORT" --bytes 1048576 2>&1)"
    if [ "$(event_field "$out" 'done' match)" = "True" ]; then
        pass_step "node-dial-go"
    else
        fail_step "node-dial-go" "$(printf '%s' "$out" | tail -1)"
    fi
else
    fail_step "node-dial-go" "the Node client is not running"
fi

if [ "$cli_ready" = true ]; then
    lab_compose exec -T node_c "$BIN/latchet" forward add "$CLI_FORWARD_ECHO_PORT" goecho:"$ECHO_PORT" --json --state-dir /tmp/s16-cli >/dev/null 2>&1
    lab_compose exec -T node_c "$BIN/latchet" forward add "$CLI_FORWARD_HTTP_PORT" goecho:"$HTTP_PORT" --json --state-dir /tmp/s16-cli >/dev/null 2>&1
    out="$(lab_compose exec -T node_c sh -c "head -c 1048576 /dev/urandom > /tmp/s16-payload && timeout 120 nc -N -w 60 127.0.0.1 $CLI_FORWARD_ECHO_PORT < /tmp/s16-payload > /tmp/s16-echoed && cmp -s /tmp/s16-payload /tmp/s16-echoed && echo match" 2>&1)"
    if printf '%s' "$out" | grep -q 'match'; then
        pass_step "cli-forward-dial-go"
    else
        fail_step "cli-forward-dial-go" "$(printf '%s' "$out" | tail -1)"
    fi
    body=""
    for _ in $(seq 1 20); do
        body="$(lab_compose exec -T node_c sh -c "curl -s --max-time 30 http://127.0.0.1:$CLI_FORWARD_HTTP_PORT/http-through-cli" 2>&1)"
        printf '%s' "$body" | grep -q '"ok":true' && break
        sleep 1
    done
    if printf '%s' "$body" | grep -q '"ok":true'; then
        pass_step "http-through-cli"
    else
        fail_step "http-through-cli" "$(printf '%s' "$body" | tail -1)"
    fi
else
    fail_step "cli-dial-go" "the CLI daemon is not running"
fi

# --- quick start in a fresh golang container --------------------------------

progress "running the quick start in a fresh golang container"
quick_image="$(go_base_image)"
quick_out="$(timeout 400 docker run -e LATCHET_DATA_PLANE_THREAD --rm --network "$NETWORK" \
    -v "$GO_DIR":/app:ro -v "$SECRETS":/lab-secrets:ro -w /app \
    -e GOFLAGS=-buildvcs=false \
    -e LATCHET_QUICKSTART_TARGET=rustecho -e LATCHET_QUICKSTART_PORT="$ECHO_PORT" \
    -e LATCHET_QUICKSTART_BYTES=262144 \
    "$quick_image" bash -c 'LATCHET_JOIN="$(cat /lab-secrets/join.token)" CGO_ENABLED=1 go run ./lab/quickstart' 2>&1)"
if printf '%s' "$quick_out" | grep -q '"match":true'; then
    pass_step "quickstart-$quick_image"
else
    fail_step "quickstart" "$(printf '%s' "$quick_out" | tail -2 | tr '\n' ' ')"
fi

finish
