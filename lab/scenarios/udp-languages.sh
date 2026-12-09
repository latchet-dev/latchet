#!/usr/bin/env bash
# udp-languages: UDP echo between every language form the repository ships.
#
# One UDP echo service per form - Rust SDK harness, Python SDK, the CLI daemon's
# UDP exposure - and one client per form: each client sends datagrams to every
# server that is not itself and checks that the same bytes come back. The CLI TUN
# daemon is the client form for the operating system: its host socket sends
# through the userspace stack and the reply arrives the same way. The C ABI and
# the Go SDK run as their own containers: the Go echo server and the C echo server
# are members like any other, and each groups sends datagrams to the Rust and to
# each other's echo service, so a datagram crosses the two surfaces in both
# directions. Python, Node, Go and the C ABI reject an oversized datagram with the
# documented error instead of dropping it silently, and Go and the C ABI report
# the same code for a port nobody publishes, so the scenario checks both codes.
#
# The Node, Go and C groups add their server and client legs through the hooks
# marked below; the file is otherwise self-contained. The scenario must be run
# under lab/lock.sh.
#
# Usage: lab/scenarios/udp-languages.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="udp-languages"
LATCHET="$(lab_binary latchet)"
SUFFIX="$(sed -n "s/^pub const DOMAIN_SUFFIX: &str = \"\(.*\)\";/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"
ROOT="$ROOT_DIR"
PY_PROBE="$ROOT/bindings/python/lab/node_probe.py"
PY_WHEEL="$(ls -t "$ROOT"/bindings/python/dist/latchet-*abi3*.whl 2>/dev/null | head -1)"
# Overlay UDP ports, one per server form.
RUST_PORT=9202
PY_PORT=9201
CLI_PORT=9203
NODE_PORT=9204
GO_PORT=9205
C_PORT=9206
STATE_CLI=/tmp/s19-cli
STATE_TUN=/tmp/s19-tun
WORK_DIR="$LAB_WORK_DIR/s19"
detail=""
ok=true

record() {
    local name="$1" state="$2"
    detail="${detail}${name}:${state};"
    case "$state" in
        ok | skipped*) ;;
        *) ok=false ;;
    esac
}

# The first value of FIELD in the last EVENT line of FILE inside SERVICE.
event_field() {
    local service="$1" file="$2" event="$3" field="$4"
    lab_compose exec -T "$service" python3 -c '
import json, sys
path, wanted, field = sys.argv[1], sys.argv[2], sys.argv[3]
value = ""
for line in open(path, encoding="utf-8"):
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        row = json.loads(line)
    except ValueError:
        continue
    if row.get("event") == wanted:
        value = row.get(field, "")
print(value)
' "$file" "$event" "$field" 2>/dev/null | tr -d "\r" | tail -1
}

# Waits until EVENT appears in FILE inside SERVICE.
wait_event() {
    local service="$1" file="$2" event="$3" timeout="${4:-60}"
    local deadline=$((SECONDS + timeout))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T "$service" python3 -c '
import json, sys
path, wanted = sys.argv[1], sys.argv[2]
for line in open(path, encoding="utf-8"):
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
    lab_compose exec -T "$service" tail -5 "$file" >&2 2>/dev/null || true
    return 1
}

# Copies the wheel and the Python lab entrypoint into a lab container.
copy_python_probe() {
    local service="$1"
    lab_compose exec -T "$service" sh -c 'mkdir -p /tmp/pysdk'
    lab_compose exec -T "$service" sh -c 'cat > /tmp/pysdk/node_probe.py' < "$PY_PROBE"
    lab_compose exec -T "$service" sh -c 'cat > /tmp/pysdk/latchet.whl' < "$PY_WHEEL"
}

# Runs a Rust harness UDP client and records whether the echo matched.
run_rust_client() {
    local name="$1" target="$2" port="$3"
    local out
    out="$(lab_compose exec -T node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-sdk) --mode udp-client --target $target --port $port --name $name" 2>&1)"
    if printf '%s' "$out" | python3 -c '
import json, sys
ok = False
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        row = json.loads(line)
    except ValueError:
        continue
    if row.get("match") is True:
        ok = True
sys.exit(0 if ok else 1)
'; then
        record "rust-to-$target" ok
    else
        record "rust-to-$target" "FAIL($(printf '%s' "$out" | tail -1 | head -c 200))"
    fi
}

# Runs the Python probe as a UDP client and records whether the echo matched.
run_python_client() {
    local name="$1" target="$2" port="$3" extra="${4:-}"
    local out status=0
    # shellcheck disable=SC2086
    out="$(lab_compose exec -T node_c sh -c "LATCHET_PYTHON_WHEEL=/tmp/pysdk/latchet.whl python3 /tmp/pysdk/node_probe.py --mode udp-client --target $target --port $port --name $name $extra" 2>&1)"
    status=$?
    if [ "$status" -eq 0 ] && printf '%s' "$out" | grep -q '"match": true'; then
        record "python-to-$target" ok
    else
        record "python-to-$target" "FAIL($(printf '%s' "$out" | tail -1 | head -c 200))"
    fi
}

# Runs the TUN form as a client: a host UDP socket on the TUN node sends through
# the userspace stack and the reply comes back the same way.
run_tun_client() {
    local name="$1" target="$2" port="$3"
    local state=FAIL
    for _ in $(seq 1 30); do
        if lab_compose exec -T node_a python3 /lab/udp_roundtrip.py "$target.$SUFFIX" "$port" 5 >/tmp/s19-tun-$name.out 2>&1; then
            state=ok
            break
        fi
        sleep 1
    done
    record "tun-to-$target" "$state"
}

# --- Hooks for the Node SDK legs ---------------------------------------------
# The Node SDK owner fills these three functions with the Node server start, the
# Node client legs and the Node cleanup. The container is started and removed
# inside those functions (latchet-lab-s19-node); this file does not touch it.

NODE_CONTAINER="${LATCHET_LAB_PROJECT}-s19-node"
NODE_DIST="$ROOT/bindings/node/dist"
NODE_LAB="$ROOT/bindings/node/lab"
NODE_IMAGE="${LATCHET_NODE_IMAGE:-node:26-slim}"
NODE_DEV_IMAGE="${LATCHET_DEV_IMAGE:-latchet-lab-dev:local}"
NODE_PACKAGE=""

# Builds the npm tarball unless one is already present, with the host toolchain
# when there is one and in the project build image otherwise.
node_build_package() {
    local package newest
    mkdir -p "$WORK_DIR"
    package="$(ls -t "$NODE_DIST"/*.tgz 2>/dev/null | head -1)"
    if [ -n "$package" ]; then
        # A tarball older than the binding or core sources would not carry the current code,
        # so only a current one is reused.
        newest="$(find "$ROOT/bindings/node/src" "$ROOT/bindings/node/index.js" \
            "$ROOT/bindings/node/index.d.ts" "$ROOT/bindings/node/native.js" \
            "$ROOT/bindings/node/Cargo.toml" "$ROOT/crates" -newer "$package" -print -quit 2>/dev/null)"
        if [ -z "$newest" ]; then
            NODE_PACKAGE="$(basename "$package")"
            return 0
        fi
    fi
    if command -v cargo >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then
        (cd "$ROOT/bindings/node" && bash build.sh --pack) >"$WORK_DIR/node-build.log" 2>&1 || return 1
    else
        docker run --rm -v "$ROOT":/work -w /work \
            -v latchet-cargo-registry:/usr/local/cargo/registry \
            -v latchet-cargo-git:/usr/local/cargo/git \
            "$NODE_DEV_IMAGE" \
            bash -c 'cd bindings/node && bash build.sh --pack' >"$WORK_DIR/node-build.log" 2>&1 || return 1
    fi
    package="$(ls -t "$NODE_DIST"/*.tgz 2>/dev/null | head -1)"
    [ -n "$package" ] || return 1
    NODE_PACKAGE="$(basename "$package")"
}

# Waits until CONTAINER has logged PATTERN (fixed string) or the timeout expires.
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

# The JSON field of the first line with the given event in a string of lines.
# The Node, Go and C groups all parse a driver's output this way.
json_event_field() {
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

node_start_server() {
    if ! command -v docker >/dev/null 2>&1; then
        echo "node: docker is not available on the host" >&2
        return 1
    fi
    if ! docker image inspect "$NODE_IMAGE" >/dev/null 2>&1; then
        echo "node: the $NODE_IMAGE image is not available locally" >&2
        return 1
    fi
    if ! node_build_package; then
        echo "node: the latchet package could not be built (see $WORK_DIR/node-build.log)" >&2
        return 1
    fi
    docker rm -f "$NODE_CONTAINER" >/dev/null 2>&1 || true
    docker run -e LATCHET_DATA_PLANE_THREAD -d --name "$NODE_CONTAINER" --network ${LATCHET_LAB_PROJECT}_wan \
        -v "$NODE_DIST:/dist:ro" -v "$NODE_LAB:/lab:ro" -v "$LAB_SECRETS_DIR:/lab-secrets:ro" \
        -e LATCHET_NODE_PACKAGE=latchet "$NODE_IMAGE" \
        sh -c "set -e; mkdir -p /app; cd /app; npm install --no-audit --no-fund --offline /dist/$NODE_PACKAGE >/dev/null; cp -r /lab /app/lab; exec node /app/lab/node-lab.mjs udp-echo --name nodeudp --port $NODE_PORT --seconds 900" >/dev/null || {
        echo "node: the Node UDP container did not start" >&2
        return 1
    }
    local deadline=$((SECONDS + 120))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if docker logs "$NODE_CONTAINER" 2>&1 | grep -q '"event":"udp-listening"'; then
            return 0
        fi
        sleep 0.5
    done
    echo "node: the Node UDP echo server did not report listening" >&2
    docker logs "$NODE_CONTAINER" 2>&1 | tail -10 >&2 || true
    return 1
}

# Runs one Node UDP client; pass --oversize to include the oversize check.
node_run_client() {
    local name="$1" target="$2" port="$3" over="${4:-}"
    local out status match
    out="$(docker exec "$NODE_CONTAINER" node /app/lab/node-lab.mjs udp-dial --name "$name" --target "$target" --port "$port" $over 2>&1)"
    status=$?
    match="$(json_event_field "$out" udp-done match)"
    if [ "$status" -eq 0 ] && [ "$match" = "True" ]; then
        record "node-to-$target" ok
    else
        record "node-to-$target" "FAIL($(printf '%s' "$out" | tail -1 | head -c 200))"
    fi
    if [ "$over" = "--oversize" ]; then
        if [ "$(json_event_field "$out" udp-oversize code)" = "frame_too_large" ]; then
            record node-oversize ok
        else
            record node-oversize "FAIL($(json_event_field "$out" udp-oversize code))"
        fi
    fi
}

node_client_legs() {
    node_run_client node2rust rustudp "$RUST_PORT" --oversize
    node_run_client node2py pyudp "$PY_PORT"
    node_run_client node2cli cliudp "$CLI_PORT"
    # The Node echo server checks the send side of the limit on its first
    # datagram, so by now its log must hold the documented code.
    local code
    code="$(json_event_field "$(docker logs "$NODE_CONTAINER" 2>&1)" udp-oversize-sendto code)"
    if [ "$code" = "frame_too_large" ]; then
        record node-oversize-sendto ok
    else
        record node-oversize-sendto "FAIL(${code:-none})"
    fi
}

node_cleanup_hook() {
    docker rm -f "$NODE_CONTAINER" >/dev/null 2>&1 || true
}
NODE_SERVER=false
# --- Hooks for the Go and C groups --------------------------------------------
# Both groups run in the project's Go build image: it carries the Go toolchain,
# gcc and the Rust toolchain the static library is built with, so the Go driver and
# the C ABI driver link against the same archive. The containers are started and
# removed inside these functions (latchet-lab-s19-go, latchet-lab-s19-c); this file
# does not touch the compose topology.

GO_CONTAINER="${LATCHET_LAB_PROJECT}-s19-go"
C_CONTAINER="${LATCHET_LAB_PROJECT}-s19-c"
GO_SOURCE="$ROOT/bindings/go"
GO_IMAGE="${LATCHET_GO_IMAGE:-latchet-lab-go:local}"
GO_BASE_IMAGE="${LATCHET_GO_BASE_IMAGE:-}"
GO_ARCHIVE="$GO_SOURCE/lib/linux_amd64/liblatchet_ffi.a"
SECRETS_DIR="$LAB_SECRETS_DIR"
UDP_LANGUAGES_WAN="${LATCHET_LAB_PROJECT}_wan"

# Use the selected Go image or the default public base.
go_base_image() {
    printf '%s\n' "${GO_BASE_IMAGE:-$(lab_registry_prefix)golang:1.25-bookworm}"
}

# Builds the Go build image when it is not there yet.
go_ensure_image() {
    mkdir -p "$WORK_DIR"
    if docker image inspect "$GO_IMAGE" >/dev/null 2>&1; then
        return 0
    fi
    local base
    base="$(go_base_image)"
    [ -n "$base" ] || return 1
    timeout 1800 docker build -q --build-arg GO_IMAGE="$base" -t "$GO_IMAGE" "$GO_SOURCE/lab" \
        >"$WORK_DIR/go-image.log" 2>&1
}

# True when the existing static archive and header are newer than their sources.
go_archive_is_current() {
    [ -f "$GO_ARCHIVE" ] && [ -f "$GO_SOURCE/include/latchet.h" ] || return 1
    local newer
    newer="$(find "$ROOT/crates" "$GO_SOURCE/Cargo.toml" "$GO_SOURCE/build.sh" \
        -newer "$GO_ARCHIVE" -print -quit 2>/dev/null)"
    [ -z "$newer" ]
}

# Builds the static library and the generated header both drivers link against.
go_ensure_archive() {
    mkdir -p "$WORK_DIR"
    if go_archive_is_current; then
        return 0
    fi
    timeout 1800 docker run --rm -v "$ROOT":/work -w /work \
        -v latchet-cargo-registry:/usr/local/cargo/registry \
        -v latchet-cargo-git:/usr/local/cargo/git \
        -v "${LATCHET_LAB_PROJECT}-s19-cargo-target:/target" -e CARGO_TARGET_DIR=/target \
        "$GO_IMAGE" \
        bash -c 'bash bindings/go/build.sh' >"$WORK_DIR/go-archive.log" 2>&1 && [ -f "$GO_ARCHIVE" ]
}

# Starts the Go UDP echo server in its own container and waits until it listens.
go_start_server() {
    if ! go_ensure_image; then
        echo "go: the Go build image is not available" >&2
        return 1
    fi
    if ! go_ensure_archive; then
        echo "go: the static library did not build (see $WORK_DIR/go-archive.log)" >&2
        return 1
    fi
    docker rm -f "$GO_CONTAINER" >/dev/null 2>&1 || true
    docker run -e LATCHET_DATA_PLANE_THREAD -d --name "$GO_CONTAINER" --network "$UDP_LANGUAGES_WAN" \
        -v "$GO_SOURCE":/app:ro -v "$SECRETS_DIR":/lab-secrets:ro -w /app \
        "$GO_IMAGE" bash -c "set -e; go build -o /tmp/udp ./lab/udp; exec env LATCHET_JOIN=\$(cat /lab-secrets/join.token) /tmp/udp --mode echo --name goudp --port $GO_PORT --seconds 900" \
        >/dev/null || return 1
    wait_for_log "$GO_CONTAINER" '"event":"udp-listening"' 240
}

# Starts the C ABI UDP echo server in its own container and waits until it listens.
c_start_server() {
    if ! go_ensure_image; then
        echo "c: the Go build image is not available" >&2
        return 1
    fi
    if ! go_ensure_archive; then
        echo "c: the static library did not build (see $WORK_DIR/go-archive.log)" >&2
        return 1
    fi
    docker rm -f "$C_CONTAINER" >/dev/null 2>&1 || true
    docker run -e LATCHET_DATA_PLANE_THREAD -d --name "$C_CONTAINER" --network "$UDP_LANGUAGES_WAN" \
        -v "$GO_SOURCE":/app:ro -v "$SECRETS_DIR":/lab-secrets:ro -w /app \
        "$GO_IMAGE" bash -c "set -e; gcc -O2 -I /app/include -o /tmp/udp_lab /app/lab/c/udp_lab.c /app/lib/linux_amd64/liblatchet_ffi.a -lpthread -ldl -lm; exec env LATCHET_JOIN=\$(cat /lab-secrets/join.token) /tmp/udp_lab echo --name cudp --port $C_PORT --seconds 900" \
        >/dev/null || return 1
    wait_for_log "$C_CONTAINER" '"event":"udp-listening"' 240
}

# Runs one Go UDP client from the Go container. Extra flags are appended;
# --oversize checks the reported payload limit and --unpublished PORT checks the
# code a port nobody publishes reports.
go_run_client() {
    local name="$1" target="$2" port="$3" extra="$4" label="$5"
    local out status match
    # shellcheck disable=SC2086
    out="$(docker exec "$GO_CONTAINER" bash -c "exec env LATCHET_JOIN=\$(cat /lab-secrets/join.token) /tmp/udp --mode dial --name $name --target $target --port $port $extra" 2>&1)"
    status=$?
    match="$(json_event_field "$out" udp-done match)"
    if [ "$status" -eq 0 ] && [ "$match" = "True" ]; then
        record "go-to-$label" ok
    else
        record "go-to-$label" "FAIL($(printf '%s' "$out" | tail -1 | head -c 200))"
    fi
    case "$extra" in
        *--oversize*)
            if [ "$(json_event_field "$out" udp-oversize code)" = "frame_too_large" ]; then
                record go-oversize ok
            else
                record go-oversize "FAIL($(json_event_field "$out" udp-oversize code))"
            fi
            ;;
    esac
    case "$extra" in
        *--unpublished*)
            if [ "$(json_event_field "$out" udp-unpublished code)" = "port_not_published" ]; then
                record go-unpublished ok
            else
                record go-unpublished "FAIL($(json_event_field "$out" udp-unpublished code))"
            fi
            ;;
    esac
}

# Runs one C ABI UDP client from the C container, with the same flags as the Go
# client.
c_run_client() {
    local name="$1" target="$2" port="$3" extra="$4" label="$5"
    local out status match
    # shellcheck disable=SC2086
    out="$(docker exec "$C_CONTAINER" bash -c "exec env LATCHET_JOIN=\$(cat /lab-secrets/join.token) /tmp/udp_lab dial --name $name --target $target --port $port $extra" 2>&1)"
    status=$?
    match="$(json_event_field "$out" udp-done match)"
    if [ "$status" -eq 0 ] && [ "$match" = "True" ]; then
        record "c-to-$label" ok
    else
        record "c-to-$label" "FAIL($(printf '%s' "$out" | tail -1 | head -c 200))"
    fi
    case "$extra" in
        *--oversize*)
            if [ "$(json_event_field "$out" udp-oversize code)" = "frame_too_large" ]; then
                record c-oversize ok
            else
                record c-oversize "FAIL($(json_event_field "$out" udp-oversize code))"
            fi
            ;;
    esac
    case "$extra" in
        *--unpublished*)
            if [ "$(json_event_field "$out" udp-unpublished code)" = "port_not_published" ]; then
                record c-unpublished ok
            else
                record c-unpublished "FAIL($(json_event_field "$out" udp-unpublished code))"
            fi
            ;;
    esac
}

go_cleanup_hook() {
    docker rm -f "$GO_CONTAINER" >/dev/null 2>&1 || true
}

c_cleanup_hook() {
    docker rm -f "$C_CONTAINER" >/dev/null 2>&1 || true
}
GO_SERVER=false
C_SERVER=false


cleanup() {
    local exit_status=$?
    if [ "$exit_status" -ne 0 ] || [ "$ok" != true ]; then
        local fail_dir="$LAB_WORK_DIR/fail-logs/$SCENARIO"
        mkdir -p "$fail_dir"
        for cname in "$NODE_CONTAINER" "$GO_CONTAINER" "$C_CONTAINER"; do
            if docker inspect -f '{{.Name}}' "$cname" >/dev/null 2>&1; then
                docker logs "$cname" >"$fail_dir/${cname}.log" 2>&1 || true
            fi
        done
        lab_collect_fail_logs "$SCENARIO" node_wan node_a node_b node_c node_d || true
    fi
    lab_compose exec -T node_a "$LATCHET" down --state-dir "$STATE_TUN" >/dev/null 2>&1 || true
    lab_compose exec -T node_d "$LATCHET" down --state-dir "$STATE_CLI" >/dev/null 2>&1 || true
    lab_compose exec -T node_a sh -c "pkill -9 -f '[n]ode_probe.py' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_compose exec -T node_c sh -c "pkill -9 -f '[n]ode_probe.py' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_compose exec -T node_d sh -c "pkill -9 -f '[u]dp_echo.py' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    node_cleanup_hook
    go_cleanup_hook
    c_cleanup_hook
    lab_stop_helpers node_wan
    lab_stop_helpers node_a
    lab_stop_helpers node_b
    lab_stop_helpers node_c
    lab_stop_helpers node_d
}
trap cleanup EXIT

if [ -z "$SUFFIX" ]; then
    lab_result "$SCENARIO" false "naming.rs has no network suffix"
    exit 1
fi
if [ -z "$PY_WHEEL" ]; then
    lab_result "$SCENARIO" false "the Python wheel is not built; run bindings/python/build.sh"
    exit 1
fi

mkdir -p "$WORK_DIR"
# Build language artifacts before resetting the lab or starting short-lived echo servers.
if command -v docker >/dev/null 2>&1 && docker image inspect "$NODE_IMAGE" >/dev/null 2>&1; then
    node_build_package || true
fi
if command -v docker >/dev/null 2>&1 && go_ensure_image; then
    go_ensure_archive || true
fi

lab_reset
if ! lab_network_init; then
    lab_result "$SCENARIO" false "the control plane could not be initialised"
    exit 1
fi
if ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
record control-plane ok

# --- UDP echo servers, one per form ------------------------------------------

lab_node_start node_b node-sdk rustudp --mode udp-echo --port "$RUST_PORT"
if wait_event node_b /tmp/node-sdk-node_b.out udp-ready 60; then
    record rust-echo ok
else
    record rust-echo FAIL
fi

copy_python_probe node_c
lab_exec_detached node_c sh -c "LATCHET_PYTHON_WHEEL=/tmp/pysdk/latchet.whl python3 /tmp/pysdk/node_probe.py --mode udp-echo --port $PY_PORT --name pyudp --seconds 900 >/tmp/s19-pyudp.out 2>/tmp/s19-pyudp.log"
if wait_event node_c /tmp/s19-pyudp.out udp-listening 90; then
    record python-echo ok
else
    record python-echo "FAIL($(lab_compose exec -T node_c tail -2 /tmp/s19-pyudp.log 2>/dev/null | tr '\n' ' '))"
fi

lab_compose exec -T node_d sh -c "rm -rf $STATE_CLI /tmp/s19-cli-daemon.out /tmp/s19-cli-daemon.log" >/dev/null 2>&1 || true
lab_exec_detached node_d sh -c "python3 -u /lab/udp_echo.py $CLI_PORT >/tmp/s19-udp-echo.out 2>&1"
lab_exec_detached node_d sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) exec $LATCHET up --state-dir $STATE_CLI --name cliudp >/tmp/s19-cli-daemon.out 2>/tmp/s19-cli-daemon.log"
cli_socket=false
for _ in $(seq 1 120); do
    if lab_check node_d test -S "$STATE_CLI/daemon.sock"; then
        cli_socket=true
        break
    fi
    sleep 0.5
done
if [ "$cli_socket" = true ] &&
    lab_compose exec -T node_d "$LATCHET" expose add "$CLI_PORT" --udp --target "127.0.0.1:$CLI_PORT" --state-dir "$STATE_CLI" >/tmp/s19-expose.out 2>&1; then
    record cli-echo ok
else
    record cli-echo "FAIL($(lab_compose exec -T node_d tail -2 /tmp/s19-cli-daemon.log 2>/dev/null | tr '\n' ' '))"
fi

if node_start_server; then
    NODE_SERVER=true
    record node-echo ok
else
    record node-echo "skipped(no Node UDP probe yet)"
fi

if go_start_server; then
    GO_SERVER=true
    record go-echo ok
else
    record go-echo "skipped(no Go build image or static library)"
fi

if c_start_server; then
    C_SERVER=true
    record c-echo ok
else
    record c-echo "skipped(no Go build image or static library)"
fi

# --- Clients ----------------------------------------------------------------

run_rust_client rust2py pyudp "$PY_PORT"
if [ "$NODE_SERVER" = true ]; then
    run_rust_client rust2node nodeudp "$NODE_PORT"
fi
run_rust_client rust2cli cliudp "$CLI_PORT"

run_python_client py2rust rustudp "$RUST_PORT" "--oversize"
# The Python echo server itself checks send_to on its first datagram; the code of
# that check is the same one the client asserts for its own socket.
if [ "$(event_field node_c /tmp/s19-pyudp.out udp-oversize-sendto code)" = "frame_too_large" ]; then
    record python-oversize-sendto ok
else
    record python-oversize-sendto "FAIL($(event_field node_c /tmp/s19-pyudp.out udp-oversize-sendto code))"
fi
if [ "$NODE_SERVER" = true ]; then
    run_python_client py2node nodeudp "$NODE_PORT"
fi
run_python_client py2cli cliudp "$CLI_PORT"

lab_compose exec -T node_a sh -c "rm -rf $STATE_TUN /tmp/s19-tun.out /tmp/s19-tun.log" >/dev/null 2>&1 || true
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) exec $LATCHET up --name s19tun --tun --state-dir $STATE_TUN >/tmp/s19-tun.out 2>/tmp/s19-tun.log"
tun_ready=false
for _ in $(seq 1 60); do
    if lab_check node_a ip -o link show latchet0 &&
        lab_compose exec -T node_a test -f /etc/hosts &&
        lab_compose exec -T node_a sh -c "grep -q 'pyudp.$SUFFIX' /etc/hosts" 2>/dev/null; then
        tun_ready=true
        break
    fi
    sleep 0.5
done
if [ "$tun_ready" = true ]; then
    record tun-device ok
    run_tun_client rustudp rustudp "$RUST_PORT"
    run_tun_client pyudp pyudp "$PY_PORT"
    run_tun_client cliudp cliudp "$CLI_PORT"
    if [ "$NODE_SERVER" = true ]; then
        run_tun_client nodeudp nodeudp "$NODE_PORT"
    fi
else
    record tun-device "FAIL($(lab_compose exec -T node_a tail -2 /tmp/s19-tun.log 2>/dev/null | tr '\n' ' '))"
fi

# --- The Node SDK client legs (their owner fills the hook) -------------------
if [ "$NODE_SERVER" = true ]; then
    node_client_legs
else
    record node-client "skipped(no Node UDP probe yet)"
fi

# --- The Go and C ABI groups -------------------------------------------------
# Cross-language datagrams are the point of the two groups: the Go driver reaches
# the Rust echo server and the C echo server, the C driver reaches Rust and Go,
# and each driver reaches its own server so the surface is covered on both ends.
if [ "$GO_SERVER" = true ]; then
    go_run_client go2rust rustudp "$RUST_PORT" "" rust
    go_run_client go2go goudp "$GO_PORT" "" go
    if [ "$C_SERVER" = true ]; then
        go_run_client go2c cudp "$C_PORT" "" c
    else
        record go-to-c "skipped(no C server)"
    fi
    # The limit and the unpublished-port code are the same ones the other SDKs
    # report; the client prints them and the scenario compares them here.
    go_run_client go2rust-limit rustudp "$RUST_PORT" "--oversize --unpublished 9999" rust-limit
else
    record go-client "skipped(no Go server)"
fi

if [ "$C_SERVER" = true ]; then
    c_run_client c2rust rustudp "$RUST_PORT" "" rust
    c_run_client c2c cudp "$C_PORT" "" c
    if [ "$GO_SERVER" = true ]; then
        c_run_client c2go goudp "$GO_PORT" "" go
    else
        record c-to-go "skipped(no Go server)"
    fi
    c_run_client c2rust-limit rustudp "$RUST_PORT" "--oversize --unpublished 9999" rust-limit
else
    record c-client "skipped(no C server)"
fi

# The Rust SDK reaches both new servers, so a datagram crosses in the other
# direction too.
if [ "$GO_SERVER" = true ]; then
    run_rust_client rust2go goudp "$GO_PORT"
else
    record rust-to-goudp "skipped(no Go server)"
fi
if [ "$C_SERVER" = true ]; then
    run_rust_client rust2c cudp "$C_PORT"
else
    record rust-to-cudp "skipped(no C server)"
fi

# Each new echo server reports the two mistakes on its first datagram: a reply to
# a peer that has no association, and a payload over the protocol limit.
for group in "go:$GO_CONTAINER:$GO_SERVER" "c:$C_CONTAINER:$C_SERVER"; do
    group_name="${group%%:*}"
    group_rest="${group#*:}"
    group_container="${group_rest%%:*}"
    group_started="${group_rest##*:}"
    if [ "$group_started" != true ]; then
        record "$group_name-oversize-sendto" "skipped(no server)"
        record "$group_name-unknown-peer" "skipped(no server)"
        continue
    fi
    group_logs="$(docker logs "$group_container" 2>&1)"
    if [ "$(json_event_field "$group_logs" udp-oversize-sendto code)" = "frame_too_large" ]; then
        record "$group_name-oversize-sendto" ok
    else
        record "$group_name-oversize-sendto" "FAIL($(json_event_field "$group_logs" udp-oversize-sendto code))"
    fi
    if [ "$(json_event_field "$group_logs" udp-unknown-peer code)" = "not_found" ]; then
        record "$group_name-unknown-peer" ok
    else
        record "$group_name-unknown-peer" "FAIL($(json_event_field "$group_logs" udp-unknown-peer code))"
    fi
done

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
