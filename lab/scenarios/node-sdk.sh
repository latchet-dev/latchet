#!/usr/bin/env bash
# node-sdk: the Node.js SDK against a real control plane, relay and other SDKs.
#
# Covers the Node-only surface (listen, dial, expose, forward, the loopback
# proxy, whois, the event stream and clean shutdown), interop with the Rust and
# Python nodes in both directions, and an install of the packed package in fresh
# node:22-slim and node:26-slim containers followed by a quick start.
#
# The Node SDK nodes run in node:* containers joined to the lab networks; the
# Rust and Python nodes run in the lab containers. Join keys are read from the
# shared /lab-secrets volume, never from a command line.
#
# Usage: bash lab/lock.sh lab/scenarios/node-sdk.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

ROOT="$ROOT_DIR"
BIN="/latchet-target/x86_64-unknown-linux-gnu/release"
NODE_LAB="$ROOT/bindings/node/lab"
NODE_DIST="$ROOT/bindings/node/dist"
SECRETS="$LAB_SECRETS_DIR"
PYTHON_DIR="$ROOT/bindings/python"
DEV_IMAGE="${LATCHET_DEV_IMAGE:-latchet-lab-dev:local}"
IMAGE_22="node:22-slim"
IMAGE_26="node:26-slim"
SCENARIO="node-sdk"
PREFIX="${LATCHET_LAB_PROJECT}-s13-"
PACKAGE=""

detail=""
ok=true

fail_step() {
    detail="${detail}$1:FAIL($2);"
    ok=false
}

pass_step() {
    detail="${detail}$1:ok;"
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

cleanup() {
    local name
    for name in $(docker ps -a --format '{{.Names}}' | grep -E "^${PREFIX}" || true); do
        docker rm -f "$name" >/dev/null 2>&1 || true
    done
    lab_stop_helpers node_a
    lab_stop_helpers node_b
    lab_stop_helpers node_c
    lab_compose exec -T node_a pkill -9 -f '[n]ode_probe.py' >/dev/null 2>&1 || true
    lab_compose exec -T node_b pkill -9 -f '[n]ode_probe.py' >/dev/null 2>&1 || true
    lab_compose exec -T node_c pkill -9 -f '[s]ocat TCP-LISTEN:7000' >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Runs one shell command in the repository with the project toolchain: directly
# when the host has one, otherwise in the project build image the lab binaries
# are built with.
run_in_build_env() {
    if command -v cargo >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then
        (cd "$ROOT" && bash -c "$1")
    else
        docker run --rm -v "$ROOT":/work -w /work "$DEV_IMAGE" bash -c "$1"
    fi
}

# The shell fragment that installs the packed package inside a node container
# and copies the lab probes next to it. The probes import latchet from the
# installed package, not from the repository.
install_probes() {
    printf '%s' "set -e; mkdir -p /app; cd /app; npm install --no-audit --no-fund --offline /dist/${PACKAGE} >/dev/null; cp -r /lab /app/lab; touch /app/installed"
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

wait_for_file() {
    local container="$1" path="$2" timeout="${3:-120}"
    local deadline=$((SECONDS + timeout))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if docker exec "$container" test -e "$path" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# Waits until FILE inside SERVICE holds a JSON line with the given event name.
# It parses the file instead of grepping, so the exact JSON spacing does not
# matter: every implementation writes it differently.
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

# The deadline for one step that waits on another node or the network. A step
# that hangs must fail by name instead of stopping the whole scenario.
STEP_TIMEOUT=60

# Runs one node-lab mode inside the client container and prints its output.
# Usage: client_step [--timeout SECONDS] MODE [args...]
client_step() {
    local limit="$STEP_TIMEOUT"
    if [ "$1" = "--timeout" ]; then
        limit="$2"
        shift 2
    fi
    timeout "$limit" docker exec "${PREFIX}client" node /app/lab/node-lab.mjs "$@" 2>&1
}

# The most useful line of a probe run: its error event, else the last line.
probe_detail() {
    printf '%s' "$1" | python3 -c '
import json, sys
text = sys.stdin.read()
lines = [line.strip() for line in text.splitlines() if line.strip().startswith("{")]
fallback = lines[-1] if lines else text.strip().splitlines()[-1] if text.strip() else ""
for line in lines:
    try:
        row = json.loads(line)
    except ValueError:
        continue
    if row.get("event") == "error":
        print(json.dumps(row))
        break
else:
    print(fallback)
'
}

# Fails the named step when the command above hit its deadline (timeout's 124).
fail_if_timed_out() {
    local name="$1" status="$2" limit="$3"
    if [ "$status" -eq 124 ]; then
        fail_step "$name" "timed out after ${limit}s"
        return 0
    fi
    return 1
}

# --- preconditions -----------------------------------------------------------

mkdir -p "$SECRETS"
if [ ! -x "$ROOT/target/x86_64-unknown-linux-gnu/release/latchet-server" ]; then
    lab_result "$SCENARIO" false "run lab/build-binaries.sh first"
    exit 1
fi
for image in "$IMAGE_22" "$IMAGE_26"; do
    if ! docker image inspect "$image" >/dev/null 2>&1; then
        lab_result "$SCENARIO" false "the $image image is not available locally"
        exit 1
    fi
done

# The package is built from the repository with the project toolchain, the same
# way the lab binaries are built.
if [[ ${LAB_PARALLEL:-0} != 1 ]] && ! run_in_build_env 'cd bindings/node && bash build.sh --pack' >/tmp/s13-build.log 2>&1; then
    lab_result "$SCENARIO" false "the Node package did not build"
    tail -20 /tmp/s13-build.log >&2
    exit 1
fi
PACKAGE="$(ls -t "$NODE_DIST"/*.tgz 2>/dev/null | head -1)"
if [ -z "$PACKAGE" ]; then
    lab_result "$SCENARIO" false "the Node package tarball is missing"
    exit 1
fi
PACKAGE="$(basename "$PACKAGE")"
pass_step "package-built"

# --- topology and Rust nodes -------------------------------------------------

if ! lab_network_init; then
    lab_result "$SCENARIO" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
if ! lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 60; then
    lab_result "$SCENARIO" false "the embedded relay did not start"
    exit 1
fi
pass_step "control-plane"

lab_node_start node_a node-listen rustecho --port 9100 --linger-ms 1000
if ! lab_wait_for_text node_a /tmp/node-listen-node_a.out '"event":"listening"' 30; then
    lab_result "$SCENARIO" false "the Rust echo node did not start"
    exit 1
fi
pass_step "rust-echo"

# --- Node nodes --------------------------------------------------------------

timeout 60 docker run -e LATCHET_DATA_PLANE_THREAD -d --name "${PREFIX}server" --network ${LATCHET_LAB_PROJECT}_wan \
    -v "$NODE_DIST:/dist:ro" -v "$NODE_LAB:/lab:ro" -v "$SECRETS:/lab-secrets:ro" \
    -e LATCHET_NODE_PACKAGE=latchet "$IMAGE_26" \
    sh -c "$(install_probes); exec node /app/lab/node-lab.mjs server --name nodeserver --local-port 8080 --overlay-port 80 --echo-port 9102 --seconds 420" >/dev/null
if ! wait_for_log "${PREFIX}server" '"event":"ready"' 120; then
    fail_step "node-server" "the Node server node did not become ready"
else
    pass_step "node-server"
fi

timeout 60 docker run -e LATCHET_DATA_PLANE_THREAD -d --name "${PREFIX}client" --network ${LATCHET_LAB_PROJECT}_wan \
    -v "$NODE_DIST:/dist:ro" -v "$NODE_LAB:/lab:ro" -v "$SECRETS:/lab-secrets:ro" \
    -e LATCHET_NODE_PACKAGE=latchet "$IMAGE_26" \
    sh -c "$(install_probes); exec sleep infinity" >/dev/null
if ! wait_for_file "${PREFIX}client" /app/installed 120; then
    lab_result "$SCENARIO" false "the Node client container did not install the package"
    exit 1
fi
pass_step "node-package-install"

# --- the Node SDK integration suite ------------------------------------------

# sdk.test.mjs is a node:test suite: it joins the network, dials the Rust and
# Node echo nodes, forwards a local port (checking whois), reaches the target
# through both proxy protocols, checks the port_not_published code and shuts the
# node down. A non-zero exit code fails the step.
out="$(timeout 300 docker exec "${PREFIX}client" node --test --test-reporter=tap /app/lab/sdk.test.mjs 2>&1)"
status=$?
passes="$(printf '%s' "$out" | sed -n 's/^# pass \([0-9][0-9]*\)/\1/p' | tail -1)"
fails="$(printf '%s' "$out" | sed -n 's/^# fail \([0-9][0-9]*\)/\1/p' | tail -1)"
if fail_if_timed_out "node-test-suite" "$status" 300; then
    :
elif [ "$status" -eq 0 ] && [ "${passes:-0}" -ge 8 ] && [ "${fails:-1}" -eq 0 ]; then
    pass_step "node-test-suite-${passes}tests"
else
    fail_step "node-test-suite" "status=$status pass=${passes:-0} fail=${fails:-?} $(printf '%s' "$out" | grep -E '^not ok' | head -2 | tr '\n' ' ')"
fi

# --- a refused connection: code and event on the dialer side -----------------

out="$(client_step dial --name nodeunpub --target nodeserver --port 9999 --bytes 1024)"
status=$?
if fail_if_timed_out "unpublished-port-code-and-event" "$status" "$STEP_TIMEOUT"; then
    :
elif [ "$status" -ne 0 ] &&
    printf '%s' "$out" | grep -q '"code":"port_not_published"' &&
    printf '%s' "$out" | grep -q '"type":"connection"' &&
    printf '%s' "$out" | grep -q '"result":"not_published"'; then
    pass_step "unpublished-port-code-and-event"
else
    fail_step "unpublished-port-code-and-event" "status=$status $(probe_detail "$out")"
fi

# --- Rust and Python to Node -------------------------------------------------

out="$(lab_compose_timeout 120 exec -T node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $BIN/node-dial --target nodeserver --port 9102 --bytes 1048576" 2>&1)"
status=$?
if fail_if_timed_out "rust-dial-node" "$status" 120; then
    :
elif printf '%s' "$out" | grep -q '"match":true'; then
    pass_step "rust-dial-node"
else
    fail_step "rust-dial-node" "$(printf '%s' "$out" | tail -1)"
fi

# The Python leg needs the lab entrypoint and the built wheel from the Python
# SDK task; without them the interop check cannot run.
copy_python_probes() {
    local service
    for service in node_a node_b; do
        lab_compose exec -T "$service" sh -c 'mkdir -p /tmp/pysdk'
        lab_compose exec -T "$service" sh -c 'cat > /tmp/pysdk/node_probe.py' < "$PYTHON_DIR/lab/node_probe.py"
        lab_compose exec -T "$service" sh -c 'cat > /tmp/pysdk/latchet.whl' < "$1"
    done
}

python_ready=false
python_wheel=""
if [ -f "$PYTHON_DIR/lab/node_probe.py" ]; then
    # The wheel must come from this tree: a wheel left from an older build would
    # make the Python leg run a different SDK than the Node and Rust legs.
    python_wheel=""
    if [[ ${LAB_PARALLEL:-0} == 1 ]] || run_in_build_env 'cd bindings/python && bash build.sh' >/tmp/s13-python.log 2>&1; then
        python_wheel="$(ls -t "$PYTHON_DIR"/dist/latchet-*abi3*.whl 2>/dev/null | head -1)"
    fi
    if [ -n "$python_wheel" ]; then
        copy_python_probes "$python_wheel" && python_ready=true
    fi
fi

if [ "$python_ready" = true ]; then
    lab_compose exec -T node_a rm -f /tmp/py-echo.out /tmp/py-echo.log >/dev/null 2>&1 || true
    lab_compose exec -T -d node_a sh -c 'LATCHET_PYTHON_WHEEL=/tmp/pysdk/latchet.whl python3 /tmp/pysdk/node_probe.py --mode echo-server --port 9104 --name pyecho --connections 1 --seconds 180 >/tmp/py-echo.out 2>/tmp/py-echo.log'
    if wait_for_json_event node_a /tmp/py-echo.out listening 60; then
        out="$(client_step --timeout 240 dial --name nodepy --target pyecho --port 9104 --bytes 1048576)"
        status=$?
        if fail_if_timed_out "node-dial-python" "$status" 240; then
            :
        elif [ "$status" -eq 0 ] && [ "$(event_field "$out" 'done' match)" = "True" ]; then
            pass_step "node-dial-python"
        else
            fail_step "node-dial-python" "$(probe_detail "$out")"
        fi
    else
        fail_step "node-dial-python" "the Python echo node did not start"
    fi
    out="$(lab_compose_timeout 180 exec -T node_b sh -c 'LATCHET_PYTHON_WHEEL=/tmp/pysdk/latchet.whl python3 /tmp/pysdk/node_probe.py --mode dial --name pydial --target nodeserver --port 9102 --bytes 1048576' 2>&1)"
    status=$?
    if fail_if_timed_out "python-dial-node" "$status" 180; then
        :
    elif [ "$(event_field "$out" 'done' match)" = "True" ]; then
        pass_step "python-dial-node"
    else
        fail_step "python-dial-node" "$(printf '%s' "$out" | tail -1)"
    fi
else
    fail_step "python-interop" "the Python lab entrypoint or wheel is not built"
fi

# --- CLI to Node -------------------------------------------------------------

# The CLI daemon publishes a local echo service (socat) and the Node client
# dials it, so the Node SDK interoperates with a fourth implementation of the
# same protocol in the same network.
if [ -x "$ROOT/target/x86_64-unknown-linux-gnu/release/latchet" ]; then
    lab_compose exec -T node_c sh -c 'rm -rf /tmp/s13-cli /tmp/s13-cli.out /tmp/s13-cli.log /tmp/s13-socat.log' >/dev/null 2>&1 || true
    lab_compose exec -T node_c pkill -9 -f '[s]ocat TCP-LISTEN:7000' >/dev/null 2>&1 || true
    lab_compose exec -T -d node_c sh -c 'socat TCP-LISTEN:7000,fork,reuseaddr EXEC:/bin/cat >/tmp/s13-socat.log 2>&1'
    lab_exec_detached node_c sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) exec $BIN/latchet up --state-dir /tmp/s13-cli --name clinode --json >/tmp/s13-cli.out 2>/tmp/s13-cli.log"
    # The CLI prints its JSON structures pretty-printed, so they are parsed
    # instead of grepped: the spacing is not part of the contract.
    cli_ready=false
    status_out=""
    cli_name=""
    for _ in $(seq 1 80); do
        if lab_check node_c test -S /tmp/s13-cli/daemon.sock; then
            status_out="$(lab_compose_timeout 15 exec -T node_c "$BIN/latchet" status --json --state-dir /tmp/s13-cli 2>/dev/null)"
            cli_name="$(printf '%s' "$status_out" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("name",""))' 2>/dev/null)"
            cli_state="$(printf '%s' "$status_out" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("control",{}).get("state",""))' 2>/dev/null)"
            if [ "$cli_state" = "registered" ]; then
                cli_ready=true
                break
            fi
        fi
        sleep 0.5
    done
    if [ "$cli_ready" = true ]; then
        cli_name="${cli_name:-clinode}"
        expose_out="$(lab_compose_timeout 30 exec -T node_c "$BIN/latchet" expose add 9106 --target 127.0.0.1:7000 --json --state-dir /tmp/s13-cli 2>&1)"
        status=$?
        overlay_port="$(printf '%s' "$expose_out" | python3 -c '
import json, sys
text = sys.stdin.read()
start = text.find("{")
if start < 0:
    print("")
else:
    try:
        document, _ = json.JSONDecoder().raw_decode(text[start:])
        print(document.get("overlay_port", ""))
    except ValueError:
        print("")
' 2>/dev/null)"
        if [ "$overlay_port" = "9106" ]; then
            out="$(client_step --timeout 180 dial --name nodecli --target "$cli_name" --port 9106 --bytes 1048576)"
            status=$?
            if fail_if_timed_out "node-dial-cli" "$status" 180; then
                :
            elif [ "$status" -eq 0 ] && [ "$(event_field "$out" 'done' match)" = "True" ]; then
                pass_step "node-dial-cli"
            else
                fail_step "node-dial-cli" "$(probe_detail "$out")"
            fi
        else
            fail_step "cli-expose" "status=$status $(printf '%s' "$expose_out" | head -c 200 | tr '\n' ' ')"
        fi
    else
        fail_step "cli-daemon" "the CLI daemon did not register"
    fi
    lab_compose_timeout 20 exec -T node_c "$BIN/latchet" down --state-dir /tmp/s13-cli >/dev/null 2>&1 || true
    lab_compose exec -T node_c pkill -9 -f '[s]ocat TCP-LISTEN:7000' >/dev/null 2>&1 || true
else
    fail_step "cli-interop" "the latchet binary is not built"
fi

# --- events ------------------------------------------------------------------

# The destination node records an event for every access decision it makes, so
# its log must show the connections the client suite opened to it. The refused
# connection is checked on the dialer side, where the SDK reports the code.
events_ok=false
for _ in $(seq 1 20); do
    if docker logs "${PREFIX}server" 2>&1 | grep -q '"event":"node-event"' &&
        docker logs "${PREFIX}server" 2>&1 | grep -q '"type":"connection"'; then
        events_ok=true
        break
    fi
    sleep 0.5
done
if [ "$events_ok" = true ]; then
    pass_step "event-stream"
else
    fail_step "event-stream" "the server node logged no connection events"
fi

# --- fresh container quick start ---------------------------------------------

run_quickstart() {
    local image="$1" name="$2"
    local output status
    output="$(timeout 240 docker run -e LATCHET_DATA_PLANE_THREAD --rm --network ${LATCHET_LAB_PROJECT}_wan \
        -v "$NODE_DIST:/dist:ro" -v "$NODE_LAB:/lab:ro" -v "$SECRETS:/lab-secrets:ro" \
        -e LATCHET_NODE_PACKAGE=latchet "$image" sh -c \
        "set -e; mkdir -p /app; cd /app; npm install --no-audit --no-fund --offline /dist/${PACKAGE} >/dev/null; cp -r /lab /app/lab; exec node /app/lab/quickstart.mjs --name $name --dial --target rustecho --port 9100 --bytes 262144" 2>&1)"
    status=$?
    if fail_if_timed_out "quickstart-$image" "$status" 240; then
        return 0
    elif [ "$status" -eq 0 ] &&
        printf '%s' "$output" | grep -q '"event":"up"' &&
        [ "$(event_field "$output" dial match)" = "True" ]; then
        pass_step "quickstart-$image"
    else
        fail_step "quickstart-$image" "status=$status $(printf '%s' "$output" | tail -1)"
    fi
}

run_quickstart "$IMAGE_22" quick22
run_quickstart "$IMAGE_26" quick26

# --- clean process exit ------------------------------------------------------

docker stop -t 25 "${PREFIX}server" >/dev/null 2>&1
server_exit="$(docker inspect -f '{{.State.ExitCode}}' "${PREFIX}server" 2>/dev/null)"
if [ "$server_exit" = "0" ]; then
    pass_step "clean-exit"
else
    fail_step "clean-exit" "exit=${server_exit:-unknown}"
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
