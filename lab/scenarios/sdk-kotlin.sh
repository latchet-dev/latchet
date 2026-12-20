#!/usr/bin/env bash
# sdk-kotlin: the Kotlin SDK against a real control plane, relay and Rust node.
#
# Builds the native library for the desktop JVM and, when the Android SDK is
# installed in its volume, for arm64-v8a and x86_64, then:
#   - the unit tests of the binding;
#   - the desktop jar and, with the Android SDK, the AAR with both ABIs;
#   - the network suite on a desktop JVM: join, TCP round trip with a SHA-256
#     check against the Rust echo node, listener, UDP, forward, proxy, expose
#     and whois, cancellation and descriptor leak checks, a lost network and a
#     frozen process;
#   - when LATCHET_KOTLIN_EMULATOR=1 (or unset/auto with the Android SDK and
#     /dev/kvm present): an x86_64 Android emulator (KVM) running an
#     instrumented test that joins the lab network and does a TCP round trip.
#
# The Android SDK download is under the Android SDK license: set
# LATCHET_ACCEPT_ANDROID_LICENSES=yes to install it. Without it the Android steps
# are reported as skipped, not as passed.
#
# Usage: bash lab/lock.sh lab/scenarios/sdk-kotlin.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

ROOT="$ROOT_DIR"
KOTLIN_DIR="$ROOT/bindings/kotlin"
SECRETS="$LAB_SECRETS_DIR"
IMAGE="${LATCHET_KOTLIN_IMAGE:-latchet-lab-kotlin:local}"
NETWORK="${LATCHET_LAB_PROJECT}_wan"
SCENARIO="sdk-kotlin"
PREFIX="${LATCHET_LAB_PROJECT}-kotlin-"

ECHO_PORT=9100
HTTP_PORT=9411
EXPOSE_PORT=9412
FORWARD_PORT=9413
LISTENER_PORT=9414
UDP_PORT=9400

# Gradle shares downloaded dependencies read-only. Each worktree owns its journal.
SDK_VOLUME="latchet-kotlin-android-sdk"
CARGO_REGISTRY_VOLUME="latchet-cargo-registry"
CARGO_GIT_VOLUME="latchet-cargo-git"
TARGET_VOLUME="latchet-kotlin-cargo-target"

detail=""
ok=true

progress() {
    echo "sdk-kotlin: $*"
}

fail_step() {
    detail="${detail}$1:FAIL($2);"
    ok=false
}

pass_step() {
    detail="${detail}$1:ok;"
}

skip_step() {
    detail="${detail}$1:SKIPPED($2);"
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

# Runs one command in the Kotlin image with the repository, the caches and the
# Android SDK volume mounted. Extra docker arguments come before the command.
kotlin_run() { # [docker args...] -- COMMAND
    local args=()
    while [ "$1" != "--" ]; do
        args+=("$1")
        shift
    done
    shift
    docker run --rm -v "$ROOT":/work -w /work/bindings/kotlin \
        -v "$CARGO_REGISTRY_VOLUME":/usr/local/cargo/registry \
        -v "$CARGO_GIT_VOLUME":/usr/local/cargo/git \
        -v "$TARGET_VOLUME":/target -e CARGO_TARGET_DIR=/target \
        -v "$SDK_VOLUME":/opt/android-sdk \
        -v latchet-kotlin-gradle:/gradle-home:ro -e GRADLE_RO_DEP_CACHE=/gradle-home/caches \
        -e GRADLE_USER_HOME=/work/target/gradle-home \
        -e ANDROID_NDK_HOME="/opt/android-sdk/ndk/27.2.12479018" \
        "${args[@]}" "$IMAGE" bash -c "$1"
}

junit_totals() { # DIR -> "tests failures skipped"
    python3 - "$1" <<'PY'
import glob, sys
import xml.etree.ElementTree as ET
tests = failures = skipped = 0
for path in glob.glob(sys.argv[1] + "/*.xml"):
    root = ET.parse(path).getroot()
    tests += int(root.get("tests", 0))
    failures += int(root.get("failures", 0)) + int(root.get("errors", 0))
    skipped += int(root.get("skipped", 0))
print(tests, failures, skipped)
PY
}

# --- preconditions -----------------------------------------------------------

mkdir -p "$SECRETS"
if [ ! -x "$ROOT/target/x86_64-unknown-linux-gnu/release/latchet-server" ]; then
    lab_result "$SCENARIO" false "run lab/build-binaries.sh first"
    exit 1
fi

progress "checking the Kotlin build image"
if docker image inspect "$IMAGE" >/dev/null 2>&1; then
    pass_step "image-present"
else
    if timeout 1800 docker build -q -t "$IMAGE" "$KOTLIN_DIR/lab" >/tmp/kotlin-image.log 2>&1; then
        pass_step "image-built"
    else
        fail_step "image" "$(tail -3 /tmp/kotlin-image.log | tr '\n' ' ')"
        finish
        exit 1
    fi
fi

# --- the Android SDK (optional) ---------------------------------------------

android_ready=false
if kotlin_run -- 'test -x "$ANDROID_HOME/ndk/27.2.12479018/toolchains/llvm/prebuilt/linux-x86_64/bin/clang"' >/dev/null 2>&1; then
    android_ready=true
elif [ "${LATCHET_ACCEPT_ANDROID_LICENSES:-}" = yes ]; then
    progress "installing the Android SDK into the $SDK_VOLUME volume"
    if kotlin_run -e LATCHET_ACCEPT_ANDROID_LICENSES=yes -- 'bash lab/android-sdk.sh' >/tmp/kotlin-sdk.log 2>&1; then
        android_ready=true
    else
        fail_step "android-sdk" "$(tail -3 /tmp/kotlin-sdk.log | tr '\n' ' ')"
    fi
else
    skip_step "android" "the Android SDK is not installed; set LATCHET_ACCEPT_ANDROID_LICENSES=yes to install it"
fi

# --- native libraries, unit tests, jar and AAR -------------------------------

progress "building the native library for the desktop JVM"
if kotlin_run -- 'bash build.sh --jvm' >/tmp/kotlin-native.log 2>&1; then
    pass_step "native-jvm-$(grep -o 'built .*liblatchet_jni.so ([0-9]* bytes)' /tmp/kotlin-native.log | grep -o '[0-9]* bytes' | tr ' ' '-')"
else
    fail_step "native-jvm" "$(tail -4 /tmp/kotlin-native.log | tr '\n' ' ')"
    finish
    exit 1
fi

progress "running the unit tests and building the jar"
rm -rf "$KOTLIN_DIR/jvm/build/test-results"
if kotlin_run -- 'gradle --no-daemon --console=plain :jvm:test :jvm:jar' >/tmp/kotlin-unit.log 2>&1; then
    read -r tests failures skipped < <(junit_totals "$KOTLIN_DIR/jvm/build/test-results/test")
    if [ "$failures" -eq 0 ] && [ "$tests" -gt 0 ]; then
        pass_step "unit-tests-$((tests - skipped))-lab-deferred-$skipped"
    else
        fail_step "unit-tests" "tests=$tests failures=$failures"
    fi
else
    fail_step "unit-tests" "$(grep -E 'FAILED|error:|e: ' /tmp/kotlin-unit.log | head -4 | tr '\n' ' ')"
    finish
    exit 1
fi

if [ "$android_ready" = true ]; then
    progress "building the native libraries for arm64-v8a and x86_64 and the AAR"
    if kotlin_run -- 'bash build.sh --android && gradle --no-daemon --console=plain :android:assembleRelease' >/tmp/kotlin-aar.log 2>&1; then
        aar="$(ls "$KOTLIN_DIR"/android/build/outputs/aar/*release.aar 2>/dev/null | head -1)"
        arm64="$(grep -o 'built .*arm64-v8a/liblatchet_jni.so ([0-9]* bytes)' /tmp/kotlin-aar.log | grep -o '[0-9]* bytes' | cut -d' ' -f1)"
        x64="$(grep -o 'built .*x86_64/liblatchet_jni.so ([0-9]* bytes)' /tmp/kotlin-aar.log | grep -o '[0-9]* bytes' | cut -d' ' -f1)"
        if [ -n "$aar" ] && unzip -l "$aar" | grep -q 'jni/arm64-v8a/liblatchet_jni.so' \
            && unzip -l "$aar" | grep -q 'jni/x86_64/liblatchet_jni.so'; then
            pass_step "aar-arm64-${arm64}-x86_64-${x64}-bytes"
            echo "sdk-kotlin: native library sizes (stripped): arm64-v8a ${arm64} bytes, x86_64 ${x64} bytes"
            if [ "${arm64:-0}" -gt $((6 * 1024 * 1024)) ]; then
                echo "sdk-kotlin: note: the arm64 library is above the 6 MiB size target"
            fi
        else
            fail_step "aar" "the AAR is missing or lacks an ABI"
        fi
    else
        fail_step "aar" "$(tail -6 /tmp/kotlin-aar.log | tr '\n' ' ')"
    fi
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

# --- the network suite on a desktop JVM -------------------------------------

progress "running the network tests on a desktop JVM"
rm -rf "$KOTLIN_DIR/jvm/build/test-results"
docker rm -f "${PREFIX}tests" >/dev/null 2>&1 || true
if timeout 1800 docker run --rm --name "${PREFIX}tests" --network "$NETWORK" --cap-add NET_ADMIN \
    -v "$ROOT":/work -w /work/bindings/kotlin \
    -v "$SECRETS":/lab-secrets:ro \
    -v "$TARGET_VOLUME":/target \
    -v latchet-kotlin-gradle:/gradle-home:ro -e GRADLE_RO_DEP_CACHE=/gradle-home/caches \
    -e GRADLE_USER_HOME=/work/target/gradle-home \
    -e LATCHET_LAB=1 -e LATCHET_DATA_PLANE_THREAD \
    -e LATCHET_ECHO_TARGET=rustecho -e LATCHET_ECHO_PORT="$ECHO_PORT" \
    -e LATCHET_HTTP_PORT="$HTTP_PORT" -e LATCHET_EXPOSE_PORT="$EXPOSE_PORT" \
    -e LATCHET_FORWARD_TARGET_PORT="$FORWARD_PORT" -e LATCHET_LISTENER_PORT="$LISTENER_PORT" \
    -e LATCHET_UDP_PORT="$UDP_PORT" -e LATCHET_LEAK_CYCLES=1000 \
    -e LATCHET_NETLOSS_ADDR="$LATCHET_LAB_WAN_IP" \
    "$IMAGE" bash -c 'export LATCHET_JOIN="$(cat /lab-secrets/join.token)"; gradle --no-daemon --console=plain --offline :jvm:test --rerun-tasks' \
    >/tmp/kotlin-lab-test.log 2>&1; then
    suite_status=0
else
    suite_status=$?
fi
if [ -d "$KOTLIN_DIR/jvm/build/test-results/test" ]; then
    read -r tests failures skipped < <(junit_totals "$KOTLIN_DIR/jvm/build/test-results/test")
else
    tests=0 failures=1 skipped=0
fi
if [ "$suite_status" -eq 0 ] && [ "$failures" -eq 0 ] && [ "$skipped" -eq 0 ]; then
    pass_step "jvm-lab-tests-$tests"
else
    fail_step "jvm-lab-tests" "status=$suite_status tests=$tests failures=$failures skipped=$skipped $(grep -E 'FAILED' /tmp/kotlin-lab-test.log | head -4 | tr '\n' ' ')"
fi
for name in tcpRoundTripThroughTheRustEchoNode udpRoundTrip forwardReachesAMemberFromALocalPort \
    proxyCarriesAnHttpRequestToAMember nodeReconnectsAfterNetworkLossAndReportsIt \
    nodeReportsAResumeAfterTheProcessWasFrozen; do
    if grep -q "$name.*PASSED" /tmp/kotlin-lab-test.log; then
        pass_step "$name"
    else
        fail_step "$name" "did not pass"
    fi
done
leak="$(grep -o '{"event":"leak-check"[^}]*}' /tmp/kotlin-lab-test.log | tail -1)"
if [ -n "$leak" ]; then
    echo "sdk-kotlin: $leak"
fi

# --- the Android emulator (optional unless SDK and KVM are present) ---------

run_emulator="${LATCHET_KOTLIN_EMULATOR:-auto}"
if [ "$run_emulator" = auto ]; then
    if [ "$android_ready" = true ] && [ -e /dev/kvm ]; then
        run_emulator=1
    else
        run_emulator=0
    fi
fi

if [ "$run_emulator" = 1 ]; then
    if [ "$android_ready" != true ]; then
        skip_step "emulator" "the Android SDK is not installed"
    elif [ ! -e /dev/kvm ]; then
        skip_step "emulator" "this host has no /dev/kvm"
    else
        progress "running the instrumented test on an x86_64 emulator"
        if timeout 3000 bash "$KOTLIN_DIR/lab/emulator-test.sh" "$NETWORK" "$IMAGE" "$ECHO_PORT" >/tmp/kotlin-emulator.log 2>&1; then
            pass_step "android-emulator-tcp-round-trip"
        else
            fail_step "android-emulator" "$(tail -4 /tmp/kotlin-emulator.log | tr '\n' ' ')"
        fi
    fi
elif [ "$android_ready" != true ]; then
    skip_step "emulator" "the Android SDK is not installed"
elif [ ! -e /dev/kvm ]; then
    skip_step "emulator" "this host has no /dev/kvm"
else
    skip_step "emulator" "disabled by LATCHET_KOTLIN_EMULATOR=${LATCHET_KOTLIN_EMULATOR:-0}"
fi

finish
