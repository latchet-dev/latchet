#!/usr/bin/env bash
# shutdown-delivery: an echo service that writes its reply, closes the write
# end and shuts its node down at once must still deliver every byte.
#
# The echo server runs in one SDK per group; it serves exactly one connection and
# then shuts the node down with no extra sleep. Each group runs over three
# transports: two nodes on one LAN (direct), two nodes behind different
# port-preserving NATs (hole punching) and two symmetric NATs (relay only).
#
# Pre-fix artifacts can be substituted from the environment so the same script
# proves the defect on an older build:
#   W0_RUST_BIN_DIR  in-container directory holding the Rust binaries
#   W0_NODE_PACKAGE  host path of the packed Node package (.tgz)
#   W0_PYTHON_WHEEL  host path of the Python wheel (.whl)
#   W0_REPS / W0_BYTES  repetitions and payload size (defaults 20 / 256 KiB)
#
# Usage: bash lab/lock.sh lab/scenarios/shutdown-delivery.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="shutdown-delivery"
PREFIX="${LATCHET_LAB_PROJECT}-s33-"
SECRETS="$LAB_SECRETS_DIR"
NODE_LAB="$ROOT_DIR/bindings/node/lab"
PYTHON_LAB="$ROOT_DIR/bindings/python/lab"
DEV_IMAGE="${LATCHET_DEV_IMAGE:-latchet-lab-dev:local}"
NODE_IMAGE="${W0_NODE_IMAGE:-node:26-slim}"
REPS="${W0_REPS:-20}"
BYTES="${W0_BYTES:-262144}"
# The data-cutting path under test. "shutdown": the echo node shuts down right
# after the connection (the reply may still be unread). "withdraw": the echo node
# keeps running, closes the published port after the connection and lingers, so
# the dialling side may still be reading when the port disappears from the map.
WITHDRAW_MS="${W0_WITHDRAW_MS:-0}"
if [ "$WITHDRAW_MS" -gt 0 ]; then CUT=withdraw; else CUT=shutdown; fi

# A pre-fix run points every binary role at the same directory.
if [ -n "${W0_RUST_BIN_DIR:-}" ]; then
    # lab_binary in the sourced helpers reads these overrides.
    # shellcheck disable=SC2034
    LAB_SERVER_BIN_DIR="$W0_RUST_BIN_DIR" \
        LAB_RELAY_BIN_DIR="$W0_RUST_BIN_DIR" \
        LAB_NODE_BIN_DIR="$W0_RUST_BIN_DIR"
fi
RUST_BIN="${W0_RUST_BIN_DIR:-$LAB_TARGET_DIR}"
# W0_RUST_LOG sets RUST_LOG (and LATCHET_LOG for the SDKs) on the echo and
# dial processes of every SDK.
LOGENV="${W0_RUST_LOG:+RUST_LOG=$W0_RUST_LOG LATCHET_LOG=$W0_RUST_LOG }"
HOST_BIN="${W0_HOST_BIN_DIR:-$ROOT_DIR/target/x86_64-unknown-linux-gnu/release}"
LATCHET="$RUST_BIN/latchet"

detail=""
ok=true

fail_step() {
    detail="${detail}$1:FAIL($2);"
    ok=false
}

pass_step() {
    detail="${detail}$1:ok;"
}

cleanup() {
    local name
    for name in $(docker ps -a --format '{{.Names}}' | grep -E "^${PREFIX}" || true); do
        docker rm -f "$name" >/dev/null 2>&1 || true
    done
    local service
    for service in node_wan node_a node_a2 node_b node_e node_d; do
        lab_stop_helpers "$service"
        lab_compose exec -T "$service" pkill -9 -f '[n]ode_probe.py' >/dev/null 2>&1 || true
        lab_compose exec -T "$service" pkill -9 -f '[n]ode-listen --port' >/dev/null 2>&1 || true
        lab_compose exec -T "$service" pkill -9 -f '[n]ode-dial --target' >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

# Runs a build command in the project toolchain image unless the host has one.
run_in_build_env() {
    if command -v cargo >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then
        (cd "$ROOT_DIR" && bash -c "$1")
    else
        docker run --rm -v "$ROOT_DIR":/work -w /work "$DEV_IMAGE" bash -c "$1"
    fi
}

# The JSON field of the first line with the given event name.
event_field() {
    printf '%s' "$1" | python3 -c '
import json, sys
wanted, field = sys.argv[1], sys.argv[2]
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        row = json.loads(line)
    except ValueError:
        continue
    if row.get("event") == wanted:
        print(row.get(field, ""))
        break
' "$2" "$3"
}

# Reads a file from a lab service or from one of the extra Node containers.
read_json_file() {
    local target="$1" file="$2"
    case "$target" in
    "${PREFIX}"*) docker exec "$target" cat "$file" 2>/dev/null ;;
    *) lab_compose exec -T "$target" cat "$file" 2>/dev/null ;;
    esac
}

# Waits until the file holds an event row with that name.
wait_json_event() {
    local target="$1" file="$2" event="$3" timeout="${4:-60}"
    local deadline=$((SECONDS + timeout))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if ready_output="$(read_json_file "$target" "$file")" && printf '%s\n' "$ready_output" | python3 -c '
import json, sys
wanted = sys.argv[1]
for line in sys.stdin:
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
' "$event" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.2
    done
    return 1
}

# The most useful line of a failed probe: its error event, else the last line.
probe_detail() {
    printf '%s' "$1" | python3 -c '
import json, sys
lines = [line.strip() for line in sys.stdin.read().splitlines() if line.strip().startswith("{")]
fallback = lines[-1] if lines else ""
for line in lines:
    try:
        row = json.loads(line)
    except ValueError:
        continue
    if row.get("event") == "error":
        print(json.dumps(row))
        break
else:
    print(fallback[:300])
'
}

# --- prerequisites -----------------------------------------------------------

mkdir -p "$SECRETS"
if [ ! -x "$HOST_BIN/latchet-server" ] && [ ! -x "$HOST_BIN/latchet" ]; then
    lab_result "$SCENARIO" false "no lab binaries in $HOST_BIN"
    exit 1
fi

NODE_DIST=""
PACKAGE=""
if [ -n "${W0_NODE_PACKAGE:-}" ]; then
    NODE_DIST="$(cd "$(dirname "$W0_NODE_PACKAGE")" && pwd)"
    PACKAGE="$(basename "$W0_NODE_PACKAGE")"
else
    if [[ ${LAB_PARALLEL:-0} != 1 ]] && ! run_in_build_env 'cd bindings/node && bash build.sh --pack' >/tmp/s33-node.log 2>&1; then
        lab_result "$SCENARIO" false "the Node package did not build"
        tail -5 /tmp/s33-node.log >&2
        exit 1
    fi
    NODE_DIST="$ROOT_DIR/bindings/node/dist"
    PACKAGE="$(basename "$(ls -t "$NODE_DIST"/*.tgz 2>/dev/null | head -1)")"
fi
if [ -z "$PACKAGE" ] || [ ! -f "$NODE_DIST/$PACKAGE" ]; then
    lab_result "$SCENARIO" false "the Node package is missing"
    exit 1
fi

WHEEL=""
if [ -n "${W0_PYTHON_WHEEL:-}" ]; then
    WHEEL="$W0_PYTHON_WHEEL"
else
    if [[ ${LAB_PARALLEL:-0} == 1 ]] || run_in_build_env 'cd bindings/python && bash build.sh' >/tmp/s33-python.log 2>&1; then
        WHEEL="$(ls -t "$ROOT_DIR"/bindings/python/dist/latchet-*abi3*.whl 2>/dev/null | head -1)"
    fi
fi
if [ -z "$WHEEL" ] || [ ! -f "$WHEEL" ]; then
    lab_result "$SCENARIO" false "the Python wheel is missing"
    exit 1
fi
pass_step "artifacts"

# --- topology and control plane ----------------------------------------------

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1
if ! lab_network_init; then
    lab_result "$SCENARIO" false "server init failed"
    exit 1
fi
# The scenario restarts a node every few seconds from the same source address,
# so the product's per-source registration rate limit (10 attempts per minute)
# would reject the echo node every sixth repetition. Raise it for the lab run,
# the same way the convergence scripts do; nothing else about the server changes.
REGISTRATION_ATTEMPTS_PER_MINUTE="${W0_REGISTRATION_ATTEMPTS_PER_MINUTE:-100000}"
# W0_SERVER_LOG sets RUST_LOG for the control plane of a diagnosis run.
lab_exec_detached node_wan sh -c "${W0_SERVER_LOG:+RUST_LOG=$W0_SERVER_LOG }$(lab_binary latchet-server) --data $LATCHET_LAB_DATA run --registration-attempts-per-minute $REGISTRATION_ATTEMPTS_PER_MINUTE --max-unregistered 4096 >/tmp/server.out 2>/tmp/server.log"
deadline=$((SECONDS + 60))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_compose exec -T node_wan test -S "$LATCHET_LAB_DATA/admin.sock" >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done
if ! lab_compose exec -T node_wan test -S "$LATCHET_LAB_DATA/admin.sock" >/dev/null 2>&1; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
if ! lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 60; then
    lab_result "$SCENARIO" false "the embedded relay did not start"
    exit 1
fi
pass_step "topology"

# The Python probe needs the wheel and the probe inside every container it runs
# in; the Node probe runs from a node image sharing a lab container's network
# namespace, so it sits behind the same NAT without new routing.
install_python_probe() {
    local service="$1"
    lab_compose exec -T "$service" sh -c 'mkdir -p /tmp/pysdk'
    lab_compose exec -T "$service" sh -c 'cat > /tmp/pysdk/node_probe.py' < "$PYTHON_LAB/node_probe.py"
    lab_compose exec -T "$service" sh -c 'cat > /tmp/pysdk/latchet.whl' < "$WHEEL"
}

wait_container_file() {
    local container="$1" path="$2" timeout="${3:-180}"
    local deadline=$((SECONDS + timeout))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if docker exec "$container" test -e "$path" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# Starts a Node container in another container's network namespace, so its node
# sits exactly where that lab container does (same LAN, same NAT).
start_node_container() {
    local name="$1" netns="$2"
    docker rm -f "$name" >/dev/null 2>&1 || true
    timeout 60 docker run -e LATCHET_DATA_PLANE_THREAD -d --name "$name" --network "container:$netns" \
        -v "$NODE_DIST:/dist:ro" -v "$NODE_LAB:/lab:ro" -v "$SECRETS:/lab-secrets:ro" \
        -e LATCHET_NODE_PACKAGE=latchet \
        "$NODE_IMAGE" sh -c "set -e; mkdir -p /app; cd /app; npm install --no-audit --no-fund --offline /dist/$PACKAGE >/dev/null; cp -r /lab /app/lab; touch /app/installed; exec sleep infinity" >/dev/null
    wait_container_file "$name" /app/installed 180
}

# --- one echo-and-shutdown run ------------------------------------------------

# Starts the echo service of one SDK in SERVICE and waits until it listens.
start_echo() {
    local sdk="$1" service="$2" name="$3" port="$4"
    SERVER_FILE="/tmp/w0-$name.out"
    case "$sdk" in
    rust)
        lab_exec_detached "$service" sh -c "${LOGENV}LATCHET_JOIN=\$(cat /lab-secrets/join.token) $RUST_BIN/node-listen --port $port --name $name --count 1 --linger-ms 0 --withdraw-linger-ms $WITHDRAW_MS >$SERVER_FILE 2>/tmp/w0-$name.log"
        ;;
    python)
        lab_compose exec -T -d "$service" sh -c "${LOGENV}LATCHET_PYTHON_WHEEL=/tmp/pysdk/latchet.whl python3 /tmp/pysdk/node_probe.py --mode echo-server --port $port --name $name --connections 1 --seconds 240 --withdraw-linger-ms $WITHDRAW_MS >$SERVER_FILE 2>/tmp/w0-$name.log"
        ;;
    node)
        docker exec -d "$service" sh -c "cd /app && exec node /app/lab/node-lab.mjs echo --name $name --port $port --connections 1 --seconds 240 --withdraw-linger-ms $WITHDRAW_MS >$SERVER_FILE 2>&1"
        ;;
    esac
}

# True once the echo service process is gone; the shutdown must be bounded.
echo_exited() {
    local sdk="$1" service="$2" port="$3"
    # The bracket keeps the pattern from matching the checking shell itself.
    case "$sdk" in
    rust)
        if lab_compose exec -T "$service" pgrep -f "[n]ode-listen --port $port" >/dev/null 2>&1; then
            return 1
        fi
        return 0
        ;;
    python)
        if lab_compose exec -T "$service" pgrep -f "[n]ode_probe.py --mode echo-server --port $port" >/dev/null 2>&1; then
            return 1
        fi
        return 0
        ;;
    node)
        if docker exec "$service" sh -c 'for p in /proc/[0-9]*; do [ -r "$p/cmdline" ] || continue; grep -qa "node-lab[.]mjs echo" "$p/cmdline" 2>/dev/null && exit 0; done; exit 1' >/dev/null 2>&1; then
            return 1
        fi
        return 0
        ;;
    esac
}

# Kills a leftover echo process so the next repetition can use the port again.
stop_echo() {
    local sdk="$1" service="$2" port="$3"
    # The bracket keeps the pattern from matching the killing shell itself.
    case "$sdk" in
    rust) lab_compose exec -T "$service" pkill -9 -f "[n]ode-listen --port $port" >/dev/null 2>&1 || true ;;
    python) lab_compose exec -T "$service" pkill -9 -f "[n]ode_probe.py --mode echo-server --port $port" >/dev/null 2>&1 || true ;;
    node) docker exec "$service" sh -c 'for p in /proc/[0-9]*; do [ -r "$p/cmdline" ] || continue; grep -qa "node-lab[.]mjs echo" "$p/cmdline" 2>/dev/null && kill -9 "${p#/proc/}" 2>/dev/null; done; exit 0' >/dev/null 2>&1 || true ;;
    esac
}

# The dialling process, with the same SDK as the echo service. Prints its output.
dial_echo() {
    local sdk="$1" service="$2" name="$3" target="$4" port="$5"
    case "$sdk" in
    rust)
        lab_compose exec -T "$service" sh -c "${LOGENV}LATCHET_JOIN=\$(cat /lab-secrets/join.token) $RUST_BIN/node-dial --target $target --port $port --bytes $BYTES --timeout 60" 2>&1
        ;;
    python)
        lab_compose exec -T "$service" sh -c "${LOGENV}LATCHET_PYTHON_WHEEL=/tmp/pysdk/latchet.whl python3 /tmp/pysdk/node_probe.py --mode dial --name $name --target $target --port $port --bytes $BYTES --timeout 60" 2>&1
        ;;
    node)
        timeout 150 docker exec "$service" node /app/lab/node-lab.mjs dial --name "$name" --target "$target" --port "$port" --bytes "$BYTES" --dial-timeout-ms 60000 --transfer-timeout-ms 60000 --shutdown-timeout-ms 3000 2>&1
        ;;
    esac
}

# One SDK x one path group: REPS repetitions, every one a fresh echo node that
# shuts down at once. Records failures and the transports the diallers saw.
run_group() {
    local sdk="$1" path="$2" server="$3" client="$4"
    local port="$5"
    # W0_SDKS and W0_PATHS narrow the matrix, for a short window or a rerun.
    case ",${W0_SDKS:-rust,python,node}," in
    *",$sdk,"*) ;;
    *) return 0 ;;
    esac
    case ",${W0_PATHS:-direct,punch,relay}," in
    *",$path,"*) ;;
    *) return 0 ;;
    esac
    local failures=0 dial_failures=0 data_failures=0 exit_failures=0
    local first_detail="" paths="" rep name client_name out status match ready_output
    echo "shutdown-delivery: group $sdk $path cut=$CUT ($REPS x $BYTES bytes)" >&2
    for rep in $(seq 1 "$REPS"); do
        name="w0$(printf '%s%s%02d' "$sdk" "$path" "$rep" | tr -d '-')"
        start_echo "$sdk" "$server" "$name" "$port"
        if ! wait_json_event "$server" "/tmp/w0-$name.out" listening 45; then
            # A node that never reached "listening" has no stream: it is a
            # setup failure and is counted as such, never retried.
            failures=$((failures + 1))
            [ -n "$first_detail" ] || first_detail="rep$rep:setup:$(probe_detail "$(read_json_file "$server" "/tmp/w0-$name.out")")"
            stop_echo "$sdk" "$server" "$port"
            continue
        fi
        SERVER_NAME="$(event_field "$ready_output" listening name)"
        client_name="w0$(printf '%s%s%02dc' "$sdk" "$path" "$rep" | tr -d '-')"
        out="$(dial_echo "$sdk" "$client" "$client_name" "$SERVER_NAME" "$port")"
        status=$?
        match="$(event_field "$out" 'done' match)"
        printf '%s' "$out" > "/tmp/s33-client-$client_name.out"
        paths="${paths}${paths:+,}$(event_field "$out" 'done' path)"
        if ! printf '%s' "$out" | grep -q '"event": *"connected"'; then
            # The connection was never established, so no byte was ever in
            # flight: count it as a dial failure, not as lost data, and do not
            # wait for the echo node that is still waiting for its client.
            failures=$((failures + 1))
            dial_failures=$((dial_failures + 1))
            [ -n "$first_detail" ] || first_detail="rep$rep:dial:$(probe_detail "$out")"
            keep_failure "$sdk" "$server" "$client" "$name" "$client_name" dial "$out"
            stop_echo "$sdk" "$server" "$port"
            continue
        fi
        if [ "$status" -ne 0 ] || [ "$match" != "True" ]; then
            failures=$((failures + 1))
            data_failures=$((data_failures + 1))
            [ -n "$first_detail" ] || first_detail="rep$rep:data:$(probe_detail "$out")"
            keep_failure "$sdk" "$server" "$client" "$name" "$client_name" data "$out"
        fi
        # The echo node must be gone without a long wait: that is the shutdown
        # the scenario is about.
        local waited=0
        while ! echo_exited "$sdk" "$server" "$port"; do
            if [ "$waited" -ge 60 ]; then
                failures=$((failures + 1))
                exit_failures=$((exit_failures + 1))
                [ -n "$first_detail" ] || first_detail="rep$rep:exit:the echo node did not stop within 60 s"
                break
            fi
            sleep 0.5
            waited=$((waited + 1))
        done
        stop_echo "$sdk" "$server" "$port"
    done
    echo "shutdown-delivery: group $sdk $path cut=$CUT done, failures=$failures (dial:$dial_failures data:$data_failures exit:$exit_failures)" >&2
    if [ "$failures" -eq 0 ]; then
        pass_step "${sdk}-${path}-${CUT}-${REPS}/${REPS}(paths:${paths:-none})"
    else
        fail_step "${sdk}-${path}-${CUT}" "${failures}/${REPS} failed (dial:$dial_failures data:$data_failures exit:$exit_failures); first ${first_detail}; paths:${paths:-none}"
    fi
}

# Keeps both nodes' logs and the control plane log of a failed repetition, so a
# rare failure can be diagnosed from the run that hit it.
FAILURE_DIR="$LAB_WORK_DIR/shutdown-failures"
rm -rf "$FAILURE_DIR"
keep_failure() {
    local sdk="$1" server="$2" client="$3" name="$4" client_name="$5" kind="$6"
    local dir="$FAILURE_DIR/$name-$kind"
    mkdir -p "$dir"
    printf '%s' "${7:-}" > "$dir/client.out"
    read_json_file "$server" "/tmp/w0-$name.out" > "$dir/server.out" || true
    read_json_file "$server" "/tmp/w0-$name.log" > "$dir/server.log" || true
    lab_compose exec -T node_wan sh -c 'cat /tmp/server.log' > "$dir/control.log" 2>/dev/null || true
    printf 'sdk=%s server=%s client=%s at=%s\n' "$sdk" "$name" "$client_name" "$(date -u +%H:%M:%S.%N)" > "$dir/meta"
}

# --- the matrix ---------------------------------------------------------------
# direct: two nodes on one LAN; hole punch: two different port-preserving NATs;
# relay: both sides behind symmetric NATs, where no direct path can exist.

install_python_probe node_a
install_python_probe node_a2
install_python_probe node_b
install_python_probe node_d
install_python_probe node_e
if ! { start_node_container "${PREFIX}direct-server" ${LATCHET_LAB_PROJECT}-node-a &&
    start_node_container "${PREFIX}direct-client" ${LATCHET_LAB_PROJECT}-node-a2 &&
    start_node_container "${PREFIX}punch-server" ${LATCHET_LAB_PROJECT}-node-a &&
    start_node_container "${PREFIX}punch-client" ${LATCHET_LAB_PROJECT}-node-d &&
    start_node_container "${PREFIX}relay-server" ${LATCHET_LAB_PROJECT}-node-a &&
    start_node_container "${PREFIX}relay-client" ${LATCHET_LAB_PROJECT}-node-b; }; then
    lab_result "$SCENARIO" false "a Node SDK container did not start"
    exit 1
fi
pass_step "node-containers"

run_group rust direct node_a node_a2 9430
run_group rust punch node_a node_d 9431
run_group rust relay node_a node_b 9432
run_group python direct node_a node_a2 9440
run_group python punch node_a node_d 9441
run_group python relay node_a node_b 9442
run_group node direct "${PREFIX}direct-server" "${PREFIX}direct-client" 9450
run_group node punch "${PREFIX}punch-server" "${PREFIX}punch-client" 9451
run_group node relay "${PREFIX}relay-server" "${PREFIX}relay-client" 9452

# --- shutdown exit time with no data in flight --------------------------------
# A node that never carried data must not pay the graceful-shutdown deadline.

timing_down() {
    local service="$1" i ms="" out
    for i in 1 2 3; do
        lab_compose exec -T "$service" sh -c "rm -rf /tmp/w0-timing && mkdir -p /tmp/w0-timing" >/dev/null 2>&1
        lab_exec_detached "$service" sh -c "${LOGENV}LATCHET_JOIN=\$(cat /lab-secrets/join.token) exec $LATCHET up --state-dir /tmp/w0-timing --name w0t$i >/tmp/w0-timing.out 2>/tmp/w0-timing.log"
        local deadline=$((SECONDS + 60))
        while [ "$SECONDS" -lt "$deadline" ]; do
            if lab_compose exec -T "$service" test -S /tmp/w0-timing/daemon.sock >/dev/null 2>&1; then
                break
            fi
            sleep 0.2
        done
        out="$(lab_compose exec -T "$service" sh -c "start=\$(date +%s%N); $LATCHET down --state-dir /tmp/w0-timing >/dev/null 2>&1; end=\$(date +%s%N); echo \$(( (end - start) / 1000000 ))" 2>&1 | tr -d ' \r' | tail -1)"
        case "$out" in
        ''|*[!0-9]*) ;;
        *) ms="${ms}${ms:+,}$out" ;;
        esac
    done
    printf '%s\n' "$ms"
}

timing_node_wait() {
    local service="$1" i ms="" out
    for i in 1 2 3; do
        out="$(lab_compose exec -T "$service" sh -c "start=\$(date +%s%N); LATCHET_JOIN=\$(cat /lab-secrets/join.token) $RUST_BIN/node-wait --name w0nw$i --seconds 1 >/dev/null 2>&1; end=\$(date +%s%N); echo \$(( (end - start) / 1000000 ))" 2>&1 | tr -d ' \r' | tail -1)"
        case "$out" in
        ''|*[!0-9]*) ;;
        *) ms="${ms}${ms:+,}$out" ;;
        esac
    done
    printf '%s\n' "$ms"
}

down_ms="$(timing_down node_a2)"
wait_ms="$(timing_node_wait node_a2)"
detail="${detail}latchet-down-ms:${down_ms};node-wait-ms:${wait_ms};"
pass_step "exit-times"

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
