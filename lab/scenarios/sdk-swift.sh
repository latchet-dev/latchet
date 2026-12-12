#!/usr/bin/env bash
# sdk-swift: the Swift SDK against a real control plane, relay and Rust node.
#
# Builds the native static library for Linux inside the official Swift 6.0
# toolchain image, then:
#   - the stripped archive size and what it adds to a linked program;
#   - the unit tests of the package (the descriptor stream over a socket pair,
#     parsing, argument checks);
#   - the network suite on Linux with XCTest: join, TCP round trip checked byte
#     for byte against the Rust echo node, listener, UDP, forward, proxy, expose
#     and whois, cancellation and descriptor leak checks, power modes, a lost
#     network and a frozen process.
#
# Not covered: iOS and the XCFramework. They need macOS and Xcode, which this
# scenario does not have; bindings/swift/build-xcframework.sh builds it there.
#
# Usage: bash lab/lock.sh lab/scenarios/sdk-swift.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

ROOT="$ROOT_DIR"
SWIFT_DIR="$ROOT/bindings/swift"
SECRETS="$LAB_SECRETS_DIR"
IMAGE="${LATCHET_SWIFT_IMAGE:-latchet-lab-swift:local}"
NETWORK="${LATCHET_LAB_PROJECT}_wan"
SCENARIO="sdk-swift"
PREFIX="${LATCHET_LAB_PROJECT}-swift-"

ECHO_PORT=9100
HTTP_PORT=9411
EXPOSE_PORT=9412
FORWARD_PORT=9413
LISTENER_PORT=9414
UDP_PORT=9400

# Caches live in named volumes, never in the repository.
CARGO_REGISTRY_VOLUME="latchet-swift-cargo-registry"
CARGO_GIT_VOLUME="latchet-swift-cargo-git"
CARGO_TARGET_VOLUME="latchet-swift-cargo-target"
BUILD_VOLUME="latchet-swift-build"

LIB_FLAG="-Xlinker -L/work/bindings/swift/lib/linux-x86_64"

detail=""
ok=true

progress() {
    echo "sdk-swift: $*"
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
    lab_stop_helpers node_a
}
trap cleanup EXIT

# Runs one command in the Swift image with the repository and the caches mounted.
swift_run() { # [docker args...] -- COMMAND
    local args=()
    while [ "$1" != "--" ]; do
        args+=("$1")
        shift
    done
    shift
    docker run --rm -v "$ROOT":/work -w /work/bindings/swift \
        -v "$CARGO_REGISTRY_VOLUME":/usr/local/cargo/registry \
        -v "$CARGO_GIT_VOLUME":/usr/local/cargo/git \
        -v "$CARGO_TARGET_VOLUME":/target -e CARGO_TARGET_DIR=/target \
        -v "$BUILD_VOLUME":/swiftbuild -e CARGO_TERM_COLOR=never \
        "${args[@]}" "$IMAGE" bash -c "$1"
}

# The totals of an XCTest run: "executed failures skipped", from the log.
xctest_totals() { # LOG
    python3 - "$1" <<'PY'
import re, sys
text = open(sys.argv[1], errors="replace").read()
runs = re.findall(r"Executed (\d+) tests?, with (?:(\d+) tests? skipped and )?(\d+) failures?", text)
if not runs:
    print("0 1 0")
else:
    executed, skipped, failures = runs[-1]
    print(executed, failures, skipped or 0)
PY
}

# --- preconditions -----------------------------------------------------------

mkdir -p "$SECRETS"
if [ ! -x "$ROOT/target/x86_64-unknown-linux-gnu/release/latchet-server" ]; then
    lab_result "$SCENARIO" false "run lab/build-binaries.sh first"
    exit 1
fi

progress "checking the Swift build image"
if docker image inspect "$IMAGE" >/dev/null 2>&1; then
    pass_step "image-present"
else
    if timeout 2400 docker build -q -t "$IMAGE" "$SWIFT_DIR/lab" >/tmp/swift-image.log 2>&1; then
        pass_step "image-built"
    else
        fail_step "image" "$(tail -3 /tmp/swift-image.log | tr '\n' ' ')"
        finish
        exit 1
    fi
fi

# --- the native library, the size and the unit tests -------------------------

progress "building the native library for Linux and measuring it"
if swift_run -- 'bash build.sh --size' >/tmp/swift-native.log 2>&1; then
    stripped="$(grep -o 'stripped archive: [0-9]* bytes' /tmp/swift-native.log | grep -o '[0-9]* bytes' | tr ' ' '-')"
    increment="$(grep -o 'increment: [0-9]* bytes' /tmp/swift-native.log | grep -o '[0-9]* bytes' | tr ' ' '-')"
    pass_step "native-linux-stripped-${stripped}-increment-${increment}"
    grep -E 'stripped archive|linked and stripped|increment' /tmp/swift-native.log | sed 's/^/sdk-swift: /'
    echo "sdk-swift: the iOS arm64 size is not measured here (no macOS)"
else
    fail_step "native-linux" "$(tail -4 /tmp/swift-native.log | tr '\n' ' ')"
    finish
    exit 1
fi

progress "building the package and running the unit tests"
if swift_run -- "swift test --scratch-path /swiftbuild $LIB_FLAG" >/tmp/swift-unit.log 2>&1; then
    read -r tests failures skipped < <(xctest_totals /tmp/swift-unit.log)
    if [ "$failures" -eq 0 ] && [ "$tests" -gt 0 ]; then
        pass_step "unit-tests-$((tests - skipped))-lab-deferred-$skipped"
    else
        fail_step "unit-tests" "tests=$tests failures=$failures"
    fi
else
    fail_step "unit-tests" "$(grep -E 'error:|failed' /tmp/swift-unit.log | head -4 | tr '\n' ' ')"
    finish
    exit 1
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

# --- the network suite on Linux ---------------------------------------------

progress "running the network tests on Linux"
docker rm -f "${PREFIX}tests" >/dev/null 2>&1 || true
if timeout 1800 docker run --rm --name "${PREFIX}tests" --network "$NETWORK" --cap-add NET_ADMIN \
    -v "$ROOT":/work -w /work/bindings/swift \
    -v "$SECRETS":/lab-secrets:ro \
    -v "$BUILD_VOLUME":/swiftbuild \
    -e LATCHET_LAB=1 -e LATCHET_DATA_PLANE_THREAD \
    -e LATCHET_ECHO_TARGET=rustecho -e LATCHET_ECHO_PORT="$ECHO_PORT" \
    -e LATCHET_HTTP_PORT="$HTTP_PORT" -e LATCHET_EXPOSE_PORT="$EXPOSE_PORT" \
    -e LATCHET_FORWARD_TARGET_PORT="$FORWARD_PORT" -e LATCHET_LISTENER_PORT="$LISTENER_PORT" \
    -e LATCHET_UDP_PORT="$UDP_PORT" -e LATCHET_LEAK_CYCLES=1000 \
    -e LATCHET_NETLOSS_ADDR="$LATCHET_LAB_WAN_IP" \
    "$IMAGE" bash -c "export LATCHET_JOIN=\"\$(cat /lab-secrets/join.token)\"; swift test --scratch-path /swiftbuild $LIB_FLAG" \
    >/tmp/swift-lab-test.log 2>&1; then
    suite_status=0
else
    suite_status=$?
fi
read -r tests failures skipped < <(xctest_totals /tmp/swift-lab-test.log)
if [ "$suite_status" -eq 0 ] && [ "$failures" -eq 0 ] && [ "$skipped" -eq 0 ] && [ "$tests" -gt 0 ]; then
    pass_step "swift-lab-tests-$tests"
else
    fail_step "swift-lab-tests" "status=$suite_status tests=$tests failures=$failures skipped=$skipped $(grep -E 'error:' /tmp/swift-lab-test.log | head -4 | tr '\n' ' ')"
fi
for name in testTcpRoundTripThroughTheRustEchoNode testUdpRoundTrip testForwardReachesAMemberFromALocalPort \
    testProxyCarriesAnHttpRequestToAMember testNodeReconnectsAfterNetworkLossAndReportsIt \
    testNodeReportsAResumeAfterTheProcessWasFrozen; do
    if grep -E "Test Case .*$name.* passed" /tmp/swift-lab-test.log >/dev/null; then
        pass_step "$name"
    else
        fail_step "$name" "did not pass"
    fi
done
leak="$(grep -o '{"event":"leak-check"[^}]*}' /tmp/swift-lab-test.log | tail -1)"
if [ -n "$leak" ]; then
    echo "sdk-swift: $leak"
fi

finish
