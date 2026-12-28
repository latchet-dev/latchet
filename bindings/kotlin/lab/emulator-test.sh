#!/usr/bin/env bash
# Runs the instrumented test on an x86_64 Android emulator accelerated by KVM.
#
# Usage: bindings/kotlin/lab/emulator-test.sh DOCKER_NETWORK IMAGE ECHO_PORT [memory OUT]
#
# DOCKER_NETWORK is a network name or container:<name> to share a lab host's
# network namespace. With "memory OUT" it runs AndroidMemoryTest instead and
# writes its readings, one "memory=<moment> pss=<KiB> rss=<KiB> ..." line per
# moment, to OUT. EMULATOR_ECHO_TARGET names the echo node (rustecho).
#
# The emulator runs in a container attached to the lab's network, so the
# phone's traffic leaves through the container and reaches the control plane,
# the relay and the Rust echo node like any other member. The test joins with
# the token in target/lab-work/lab/join.token and does a TCP round trip with the
# echo node named rustecho.
#
# It needs /dev/kvm, the Android SDK volume filled by android-sdk.sh (and the
# native libraries built with build.sh --android), and the lab already up.
# The emulator container is removed on exit.
set -uo pipefail

NETWORK="${1:?docker network of the lab}"
IMAGE="${2:?Kotlin lab image}"
ECHO_PORT="${3:?port of the echo node}"
MODE="${4:-round-trip}"
OUT="${5:-}"
ECHO_TARGET="${EMULATOR_ECHO_TARGET:-rustecho}"
KOTLIN_DIR=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$KOTLIN_DIR/../.." && pwd)
SECRETS="${LAB_SECRETS_DIR:-$ROOT/target/lab-work/lab}"
SDK_VOLUME="latchet-kotlin-android-sdk"
NAME="${LATCHET_LAB_PROJECT:-latchet-lab}-kotlin-emulator"

trap 'docker rm -f "$NAME" >/dev/null 2>&1' EXIT

echo "emulator-test: building the instrumented test APK"
docker run --rm -v "$ROOT":/work -w /work/bindings/kotlin \
    -v "$SDK_VOLUME":/opt/android-sdk \
    -v latchet-kotlin-gradle:/gradle-home:ro -e GRADLE_RO_DEP_CACHE=/gradle-home/caches \
    -e GRADLE_USER_HOME=/work/target/gradle-home \
    "$IMAGE" gradle --no-daemon --console=plain :android:assembleDebugAndroidTest || exit 1
apk="$(ls "$KOTLIN_DIR"/android/build/outputs/apk/androidTest/debug/*.apk | head -1)"
[ -f "$apk" ] || { echo "emulator-test: no instrumented APK was built" >&2; exit 1; }

echo "emulator-test: starting the emulator"
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --network "$NETWORK" --device /dev/kvm \
    --tmpfs /tmp:exec,size=8g \
    -v "$SDK_VOLUME":/opt/android-sdk -v "$ROOT":/work:ro -v "$SECRETS":/lab-secrets:ro \
    "$IMAGE" bash -c '
        set -e
        export PATH=$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH
        export ANDROID_AVD_HOME=/tmp/avd ANDROID_EMULATOR_HOME=/tmp/emu
        mkdir -p "$ANDROID_AVD_HOME" "$ANDROID_EMULATOR_HOME"
        echo no | avdmanager create avd --force -n lab -k "system-images;android-34;default;x86_64" -d pixel_5
        exec emulator -avd lab -no-window -no-audio -no-boot-anim -no-snapshot -no-metrics \
            -gpu swiftshader_indirect -accel on -memory 2048 -cores 2 -netdelay none -netspeed full
    ' >/dev/null || exit 1

adb_in() { docker exec -e ANDROID_HOME=/opt/android-sdk "$NAME" /opt/android-sdk/platform-tools/adb "$@"; }

echo "emulator-test: waiting for the system to boot (up to 15 minutes)"
deadline=$((SECONDS + 900))
booted=false
while [ "$SECONDS" -lt "$deadline" ]; do
    if ! docker ps --format '{{.Names}}' | grep -qx "$NAME"; then
        echo "emulator-test: the emulator container stopped" >&2
        docker logs "$NAME" 2>&1 | tail -20 >&2
        exit 1
    fi
    if [ "$(adb_in shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; then
        booted=true
        break
    fi
    sleep 5
done
if [ "$booted" != true ]; then
    echo "emulator-test: the emulator did not finish booting" >&2
    docker logs "$NAME" 2>&1 | tail -20 >&2
    exit 1
fi
echo "emulator-test: booted after $((SECONDS - deadline + 900)) s of waiting"

# The system image can finish booting with no active network. The lab
# network has no public internet, so keep the emulator on its local route.
adb_in shell settings put global captive_portal_mode 0 || exit 1
# The services behind these commands can start after boot is reported.
until adb_in shell svc data enable && adb_in shell svc wifi enable; do
    [ "$SECONDS" -lt "$deadline" ] || exit 1
    sleep 2
done
if [ -n "${LATCHET_LAB_WAN_IP:-}" ]; then
    while ! adb_in shell ip -4 route get "$LATCHET_LAB_WAN_IP" >/dev/null 2>&1; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "emulator-test: Android has no route to the lab control plane" >&2
            adb_in shell ip -4 route show table all >&2
            exit 1
        fi
        sleep 2
    done
fi

adb_in install -r -t "/work/${apk#"$ROOT/"}" || exit 1
token="$(cat "$SECRETS/join.token")"
if [ "$MODE" = memory ]; then
    output="$(adb_in shell am instrument -w -r -e class dev.latchet.AndroidMemoryTest -e memory 1 \
        -e joinKey "$token" -e echoTarget "$ECHO_TARGET" -e echoPort "$ECHO_PORT" \
        dev.latchet.test/androidx.test.runner.AndroidJUnitRunner 2>&1)"
    printf '%s\n' "${output//$token/<token>}" | grep -v '^INSTRUMENTATION_STATUS: \(stream\|current\|id\|numtests\|class\|test\)='
    abi="$(adb_in shell getprop ro.product.cpu.abi | tr -d '\r')"
    { echo "abi=$abi"; printf '%s\n' "$output" | tr -d '\r' | sed -n 's/^INSTRUMENTATION_STATUS: memory=//p'; } >"$OUT"
    printf '%s' "$output" | grep -q '^OK (1 test)'
    exit
fi
control=()
if [ -n "${LATCHET_LAB_WAN_IP:-}" ]; then
    control=(-e controlHost "$LATCHET_LAB_WAN_IP")
fi
output="$(adb_in shell am instrument -w -e class dev.latchet.AndroidLabTest "${control[@]}" -e joinKey "$token" -e echoTarget "$ECHO_TARGET" -e echoPort "$ECHO_PORT" \
    dev.latchet.test/androidx.test.runner.AndroidJUnitRunner 2>&1)"
# The output must not carry the token, but be safe in the log.
printf '%s\n' "${output//$token/<token>}"
printf '%s' "$output" | grep -q '^OK (1 test)'
