#!/usr/bin/env bash
# python-sdk: the Python SDK against a real control plane and Rust/CLI nodes.
#
# Builds the abi3 wheel (or reuses one that is newer than the sources), runs the
# pytest suite inside containers on the lab network (Python nodes interoperate
# with the Rust harness nodes and the CLI daemon through the control plane), then
# installs the same wheel in fresh python:3.9-slim and python:3.13-slim
# containers and runs the quickstart against a Rust echo node.
#
# The control plane allows ten registrations per source address per minute and
# every node in one container shares its address, so the suite is split across
# containers with one source address each; each slice gets an equal share of the
# collected tests. Building the wheel and the test image happens before the lab is
# touched.
#
# Usage: lab/scenarios/python-sdk.sh
# Debugging: LATCHET_REBUILD_WHEEL=1 forces a wheel rebuild, PYTEST_GROUPS=n
# changes the number of slices.
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="python-sdk"
TEST_IMAGE="latchet-lab-python-test:local"
CONTAINER_PREFIX="${LATCHET_LAB_PROJECT}-s12"
NETWORK="${LATCHET_LAB_PROJECT}_wan"
PORT=9200
# Enough slices that each source address stays well under ten registrations per
# minute as the suite grows.
PYTEST_GROUPS="${PYTEST_GROUPS:-7}"
DIST="$ROOT_DIR/bindings/python/dist"
PYTEST_LOG="$LAB_WORK_DIR/s12-pytest.log"

detail=""
ok=true

progress() {
    echo "python-sdk: $*"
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
    local index
    for index in $(seq 0 $((PYTEST_GROUPS - 1))); do
        docker rm -f "${CONTAINER_PREFIX}-pytest-$index" >/dev/null 2>&1 || true
    done
    docker rm -f "${CONTAINER_PREFIX}-python39" >/dev/null 2>&1 || true
    docker rm -f "${CONTAINER_PREFIX}-python313" >/dev/null 2>&1 || true
    lab_stop_helpers node_wan
}
trap cleanup EXIT

# --- Artifacts, built outside the lab interaction ---------------------------

# A wheel is current when no source file is newer than it. The whole crates tree
# is included because the extension compiles the Rust SDK in.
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
    local log="$LAB_WORK_DIR/s12-wheel.log"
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
    fail_step "wheel" "$(tail -5 "$LAB_WORK_DIR/s12-wheel.log" 2>/dev/null | tr '\n' ' ')"
    finish
    exit 1
fi

progress "checking the test image"
if docker image inspect "$TEST_IMAGE" >/dev/null 2>&1 ||
    timeout 300 docker build -q -t "$TEST_IMAGE" "$ROOT_DIR/bindings/python/lab" >/dev/null 2>&1; then
    pass_step "test-image"
else
    fail_step "test-image" "the test image could not be built"
    finish
    exit 1
fi

# --- The lab -----------------------------------------------------------------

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
pass_step "control-plane"

# Collect the suite once. Partitioning by position keeps the split mechanical:
# every collected test runs exactly once, and the count check below catches a
# slice that did not run.
mounts=(-w /tests
    -v "$DIST:/wheels:ro"
    -v "$ROOT_DIR/bindings/python/tests:/tests:ro"
    -v "$ROOT_DIR/target:/latchet-target:ro"
    -v "$LAB_SECRETS_DIR:/lab-secrets:ro"
    -e PYTHONUNBUFFERED=1)
progress "collecting the Python test suite"
mapfile -t test_ids < <(timeout 240 docker run --rm "${mounts[@]}" "$TEST_IMAGE" sh -c \
    'pip install -q --no-index --no-deps /wheels/*.whl && python -m pytest --collect-only -q -p no:cacheprovider /tests' \
    2>/dev/null | grep '::')
if [ "${#test_ids[@]}" -eq 0 ]; then
    fail_step "pytest" "no tests were collected"
    finish
    exit 1
fi
progress "running ${#test_ids[@]} tests in $PYTEST_GROUPS containers"

pids=()
slice_logs=()
for index in $(seq 0 $((PYTEST_GROUPS - 1))); do
    slice=()
    for position in "${!test_ids[@]}"; do
        if [ $((position % PYTEST_GROUPS)) -eq "$index" ]; then
            slice+=("${test_ids[$position]}")
        fi
    done
    [ "${#slice[@]}" -eq 0 ] && continue
    log="${PYTEST_LOG%.log}-$index.log"
    docker rm -f "${CONTAINER_PREFIX}-pytest-$index" >/dev/null 2>&1 || true
    timeout -k 15 300 docker run -e LATCHET_DATA_PLANE_THREAD --rm --name "${CONTAINER_PREFIX}-pytest-$index" --network "$NETWORK" \
        "${mounts[@]}" "$TEST_IMAGE" sh -c \
        'pip install -q --no-index --no-deps /wheels/*.whl && exec python -m pytest -q -p no:cacheprovider "$@"' \
        -- "${slice[@]}" >"$log" 2>&1 &
    pids+=("$!")
    slice_logs+=("$log")
done

# Waits for a background docker client with a hard cap: the CLI can outlive the
# container after a test process hangs up on output, and an uncapped wait would
# block the whole suite.
wait_capped() {
    local pid="$1" deadline=$((SECONDS + $2))
    while kill -0 "$pid" 2>/dev/null; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            kill -KILL "$pid" 2>/dev/null || true
            return 1
        fi
        sleep 1
    done
    wait "$pid"
    return $?
}

pytest_ok=true
pytest_ran=0
for index in "${!pids[@]}"; do
    log="${slice_logs[$index]}"
    if wait_capped "${pids[$index]}" 360; then
        summary="$(grep -E '^[0-9]+ (passed|skipped)' "$log" | tail -1)"
        passed="$(printf '%s' "$summary" | sed -nE 's/^([0-9]+) passed.*/\1/p')"
        skipped="$(printf '%s' "$summary" | sed -nE 's/.*, ([0-9]+) skipped.*/\1/p')"
        pytest_ran=$((pytest_ran + ${passed:-0} + ${skipped:-0}))
    else
        pytest_ok=false
        fail_step "pytest-$index" "$(tail -6 "$log" 2>/dev/null | tr '\n' ' ')"
    fi
done
if [ "$pytest_ok" = true ] && [ "$pytest_ran" -ne "${#test_ids[@]}" ]; then
    fail_step "pytest-count" "ran $pytest_ran of ${#test_ids[@]} collected tests"
elif [ "$pytest_ok" = true ]; then
    pass_step "pytest-${pytest_ran}-${#test_ids[@]}"
fi

# --- Fresh interpreters ------------------------------------------------------

progress "starting the Rust echo node the quickstarts dial"
lab_node_start node_wan node-listen rustquick --port "$PORT" --count 2
if ! lab_wait_for_text node_wan /tmp/node-listen-node_wan.out '"event":"listening"' 60; then
    fail_step "rust-echo" "the Rust echo node did not start"
    finish
    exit 1
fi
pass_step "rust-echo"

# Install the wheel in a fresh interpreter and run the quickstart against the
# Rust node. Usage: run_quickstart IMAGE CONTAINER_NAME NODE_NAME
run_quickstart() {
    local image="$1" name="$2" node_name="$3"
    if ! docker image inspect "$image" >/dev/null 2>&1; then
        timeout 300 docker pull -q "$image" >/dev/null 2>&1 || {
            echo "could not pull $image" >&2
            return 1
        }
    fi
    docker rm -f "$name" >/dev/null 2>&1 || true
    timeout 180 docker run -e LATCHET_DATA_PLANE_THREAD --rm --name "$name" --network "$NETWORK" \
        -m 512m \
        -v "$DIST:/wheels:ro" \
        -v "$ROOT_DIR/bindings/python/lab:/lab:ro" \
        -v "$LAB_SECRETS_DIR:/lab-secrets:ro" \
        -e PYTHONUNBUFFERED=1 \
        -e QUICKSTART_NAME="$node_name" \
        -e QUICKSTART_PORT="$PORT" \
        -e QUICKSTART_TARGET="rustquick" \
        -e QUICKSTART_TARGET_PORT="$PORT" \
        "$image" sh -c 'pip install -q --no-index --no-deps /wheels/*.whl && LATCHET_JOIN="$(cat /lab-secrets/join.token)" python3 /lab/quickstart.py'
}

progress "running the quickstart on python:3.9-slim"
if output="$(run_quickstart "python:3.9-slim" "${CONTAINER_PREFIX}-python39" "quickstart39" 2>&1)"; then
    if printf '%s' "$output" | grep -Eq '"match": ?true'; then
        pass_step "quickstart-py39"
    else
        fail_step "quickstart-py39" "$(printf '%s' "$output" | tail -2 | tr '\n' ' ')"
    fi
else
    fail_step "quickstart-py39" "$(printf '%s' "$output" | tail -3 | tr '\n' ' ')"
fi

progress "running the quickstart on python:3.13-slim"
if output="$(run_quickstart "python:3.13-slim" "${CONTAINER_PREFIX}-python313" "quickstart313" 2>&1)"; then
    if printf '%s' "$output" | grep -Eq '"match": ?true'; then
        pass_step "quickstart-py313"
    else
        fail_step "quickstart-py313" "$(printf '%s' "$output" | tail -2 | tr '\n' ' ')"
    fi
else
    fail_step "quickstart-py313" "$(printf '%s' "$output" | tail -3 | tr '\n' ' ')"
fi

finish
