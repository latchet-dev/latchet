#!/usr/bin/env bash
# lab: dedicated
# tun: TUN mode end to end, both termination modes.
#
# node_b runs a daemon that publishes an HTTP service and a UDP echo to the
# network. node_a runs a daemon with --tun twice: first with --tun-userspace (the
# optional userspace packet stack), then with the default system-stack rewrite
# mode; both resolve peer names through the managed hosts block, carry TCP and
# UDP and answer ICMP echo locally, and both are measured for memory and
# throughput. Stopping the TUN daemon must remove the managed
# hosts block, the overlay route and the device again. The same scenario starts
# a daemon without --tun as an unprivileged user and checks that it changes
# neither the hosts file nor the routing table.
#
# Usage: lab/scenarios/tun.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="tun"
LATCHET="$(lab_binary latchet)"
SUFFIX="$(sed -n "s/^pub const DOMAIN_SUFFIX: &str = \"\(.*\)\";/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"
STATE_A=/tmp/latchet-a
STATE_B=/tmp/latchet-b
STATE_PLAIN=/tmp/latchet-plain
STATE_SYSTEM=/tmp/latchet-system
detail=""
ok=true

record() {
    local name="$1" state="$2"
    detail="${detail}${name}:${state};"
    if [ "$state" != ok ]; then
        ok=false
    fi
}

cleanup() {
    lab_compose exec -T node_a "$LATCHET" down --state-dir "$STATE_A" >/dev/null 2>&1 || true
    lab_compose exec -T node_a "$LATCHET" down --state-dir "$STATE_SYSTEM" >/dev/null 2>&1 || true
    lab_compose exec -T node_a "$LATCHET" down --state-dir "$STATE_PLAIN" >/dev/null 2>&1 || true
    lab_compose exec -T node_b "$LATCHET" down --state-dir "$STATE_B" >/dev/null 2>&1 || true
    lab_compose exec -T node_a sh -c "pkill -9 -f '[u]dp_echo.py' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_compose exec -T node_b sh -c "pkill -9 -f '[u]dp_echo.py' >/dev/null 2>&1; pkill -9 -f '[h]ttp_probe.py' >/dev/null 2>&1; pkill -9 -f '[h]old_server.py' >/dev/null 2>&1; pkill -9 -f '[t]hroughput_sink.py' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_stop_helpers node_a
    lab_stop_helpers node_b
}
trap cleanup EXIT

# --- memory and throughput helpers -----------------------------------------
# The N5b gate has numbers per termination mode: resident memory while idle,
# resident memory with 200 connections open, and single-connection throughput.
# RSS comes from /proc/<pid>/status VmRSS (three samples, maximum taken).
daemon_pid() {
    # The daemon is started through sh -c, so a -f match on the command line can
    # return the wrapper shell (a few hundred kilobytes) instead of the process
    # that owns the stack. The executable name is unique on this node.
    lab_compose exec -T node_a pgrep -x latchet 2>/dev/null | head -1
}

sample_rss_kb() {
    local pid="$1" best=0 value
    for _ in 1 2 3; do
        value="$(lab_compose exec -T node_a sh -c "grep VmRSS /proc/$pid/status | tr -dc '0-9'" 2>/dev/null)"
        if [ -n "$value" ] && [ "$value" -gt "$best" ] 2>/dev/null; then
            best="$value"
        fi
        sleep 0.5
    done
    printf '%s' "$best"
}

measure_throughput() {
    local label="$1"
    local output mbps
    output="$(lab_compose exec -T node_a python3 /lab/throughput_source.py "b.$SUFFIX" 18081 32 2>/dev/null)"
    mbps="$(printf '%s' "$output" | cut -d= -f2 | cut -d' ' -f1)"
    if [ -n "$mbps" ]; then
        echo "THROUGHPUT $label mbps=$mbps"
        record "throughput-$label" ok
    else
        echo "THROUGHPUT $label failed"
        record "throughput-$label" FAIL
    fi
}

measure_mode_memory() {
    local label="$1" pattern="$2"
    local pid idle loaded per_conn held
    held=""
    pid="$(daemon_pid "$pattern")"
    if [ -z "$pid" ]; then
        echo "MEMORY $label pid-missing"
        return
    fi
    sleep 3
    idle="$(sample_rss_kb "$pid")"
    lab_compose exec -T node_a sh -c "rm -f /tmp/hold.ready" >/dev/null 2>&1 || true
    lab_exec_detached node_a python3 /lab/hold_connections.py "b.$SUFFIX" 18080 200 12
    for _ in $(seq 1 40); do
        held="$(lab_compose exec -T node_a sh -c "cat /tmp/hold.ready 2>/dev/null" | tr -dc '0-9')"
        [ "$held" = "200" ] && break
        sleep 0.5
    done
    loaded="$(sample_rss_kb "$pid")"
    lab_compose exec -T node_a sh -c "while [ -f /tmp/hold.ready ]; do sleep 0.2; done" >/dev/null 2>&1 || true
    per_conn=0
    if [ -n "$idle" ] && [ -n "$loaded" ]; then
        per_conn=$(( (loaded - idle) / 200 ))
    fi
    echo "MEMORY $label idle_kb=$idle open200_kb=$loaded per_conn_kb=$per_conn held=$held"
}


if [ -z "$SUFFIX" ]; then
    lab_result "$SCENARIO" false "naming.rs has no network suffix"
    exit 1
fi

bash "$LAB_DIR/down.sh" >/dev/null 2>&1 || true
bash "$LAB_DIR/up.sh" --no-check >/dev/null 2>&1

if ! lab_network_init "$@"; then
    lab_result "$SCENARIO" false "the control plane could not be initialised"
    exit 1
fi
record server-init ok
if ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
record server-run ok

# --- node_b: local services and a daemon that publishes them -----------------
lab_exec_detached node_b sh -c "python3 -u /lab/http_probe.py 8080 /tmp/http-b.log >/tmp/http-b.out 2>&1"
lab_exec_detached node_b sh -c "python3 -u /lab/udp_echo.py 9000 >/tmp/udp-echo-b.out 2>&1"
lab_exec_detached node_b sh -c "python3 -u /lab/hold_server.py 18080 >/tmp/hold-server-b.out 2>&1"
lab_exec_detached node_b sh -c "python3 -u /lab/throughput_sink.py 18081 >/tmp/throughput-b.out 2>&1"
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name b --state-dir $STATE_B --json >/tmp/daemon-b.out 2>/tmp/daemon-b.log"
if ! lab_wait_for_text node_b /tmp/daemon-b.out '"event":"started"' 60; then
    lab_result "$SCENARIO" false "the daemon on node_b did not start"
    exit 1
fi
record daemon-b ok

if lab_compose exec -T node_b "$LATCHET" expose add 8000 --target 127.0.0.1:8080 --state-dir "$STATE_B" >/tmp/expose-tcp-b.out 2>&1; then
    record expose-tcp ok
else
    record expose-tcp FAIL
fi
if lab_compose exec -T node_b "$LATCHET" expose add 18081 --target 127.0.0.1:18081 --state-dir "$STATE_B" >/tmp/expose-throughput-b.out 2>&1; then
    record expose-throughput ok
else
    record expose-throughput FAIL
fi
if lab_compose exec -T node_b "$LATCHET" expose add 18080 --target 127.0.0.1:18080 --state-dir "$STATE_B" >/tmp/expose-hold-b.out 2>&1; then
    record expose-hold ok
else
    record expose-hold FAIL
fi
if lab_compose exec -T node_b "$LATCHET" expose add 9000 --udp --target 127.0.0.1:9000 --state-dir "$STATE_B" >/tmp/expose-udp-b.out 2>&1; then
    record expose-udp ok
else
    record expose-udp FAIL
fi

# --- node_a: the TUN daemon --------------------------------------------------
hosts_before="$(lab_compose exec -T node_a md5sum /etc/hosts | tr -d "\r")"
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name a --tun --tun-userspace --state-dir $STATE_A --json >/tmp/daemon-a.out 2>/tmp/daemon-a.log"
if ! lab_wait_for_text node_a /tmp/daemon-a.out '"event":"started"' 60; then
    lab_compose exec -T node_a tail -20 /tmp/daemon-a.log >&2 || true
    lab_result "$SCENARIO" false "the daemon on node_a did not start with --tun"
    exit 1
fi
record daemon-a-tun ok

tun_ready=false
for _ in $(seq 1 40); do
    if lab_check node_a ip -o link show latchet0 \
        && lab_compose exec -T node_a sh -c "ip route show | grep -q 'dev latchet0'" \
        && lab_compose exec -T node_a sh -c "grep -q 'b.$SUFFIX' /etc/hosts"; then
        tun_ready=true
        break
    fi
    sleep 0.5
done
if [ "$tun_ready" = true ]; then record tun-device ok; else record tun-device FAIL; fi

curl_code=""
for _ in $(seq 1 30); do
    curl_code="$(lab_compose exec -T node_a curl -sS --max-time 5 -o /dev/null -w "%{http_code}" "http://b.$SUFFIX:8000/" 2>/dev/null | tr -d "\r")"
    [ "$curl_code" = "200" ] && break
    sleep 1
done
if [ "$curl_code" = "200" ]; then record curl ok; else record "curl-http-$curl_code" FAIL; fi

if lab_compose exec -T node_a ping -c 1 -W 3 -q "b.$SUFFIX" >/tmp/ping-a.out 2>&1; then
    record icmp-echo ok
else
    record icmp-echo FAIL
fi
if lab_compose exec -T node_a "$LATCHET" ping b --state-dir "$STATE_A" >/tmp/latchet-ping-a.out 2>&1; then
    record session-ping ok
else
    record session-ping FAIL
fi

udp_state=FAIL
for _ in $(seq 1 30); do
    if lab_compose exec -T node_a python3 /lab/udp_roundtrip.py "b.$SUFFIX" 9000 2 >/tmp/udp-a.out 2>&1; then
        udp_state=ok
        break
    fi
    sleep 1
done
record udp-echo "$udp_state"

measure_throughput userspace
measure_mode_memory userspace "--state-dir $STATE_A"

# --- stopping the TUN daemon leaves nothing behind --------------------------
if lab_compose exec -T node_a "$LATCHET" down --state-dir "$STATE_A" >/tmp/down-a.out 2>&1; then
    record down ok
else
    record down FAIL
fi
clean=false
for _ in $(seq 1 40); do
    hosts_after="$(lab_compose exec -T node_a md5sum /etc/hosts | tr -d "\r")"
    if [ "$hosts_after" = "$hosts_before" ] \
        && ! lab_check node_a ip -o link show latchet0 \
        && ! lab_compose exec -T node_a sh -c "ip route show | grep -q latchet0"; then
        clean=true
        break
    fi
    sleep 0.5
done
if [ "$clean" = true ]; then record cleanup ok; else record cleanup FAIL; fi

# --- system-stack termination: the kernel's own TCP stack terminates ---------
# The default termination mode: the daemon rewrites the captured packets and
# feeds them back to the TUN device, so the operating system's TCP stack owns
# every connection. Name resolution still comes from the managed hosts block;
# native UDP and ICMP are handled by the engine directly.
hosts_before_system="$(lab_compose exec -T node_a md5sum /etc/hosts)"
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name sys --tun --state-dir $STATE_SYSTEM --json >/tmp/daemon-system.out 2>/tmp/daemon-system.log"
if ! lab_wait_for_text node_a /tmp/daemon-system.out '"event":"started"' 60; then
    lab_compose exec -T node_a tail -20 /tmp/daemon-system.log >&2 || true
    record system-daemon FAIL
else
    record system-daemon ok
    tun_ready=false
    for _ in $(seq 1 40); do
        if lab_check node_a ip -o link show latchet0             && lab_compose exec -T node_a sh -c "ip route show | grep -q 'dev latchet0'"             && lab_compose exec -T node_a sh -c "grep -q 'b.$SUFFIX' /etc/hosts"; then
            tun_ready=true
            break
        fi
        sleep 0.5
    done
    if [ "$tun_ready" = true ]; then record system-tun-device ok; else record system-tun-device FAIL; fi

    curl_code=""
    for _ in $(seq 1 30); do
        curl_code="$(lab_compose exec -T node_a curl -sS --max-time 5 -o /dev/null -w "%{http_code}" "http://b.$SUFFIX:8000/" 2>/dev/null)"
        [ "$curl_code" = "200" ] && break
        sleep 1
    done
    if [ "$curl_code" = "200" ]; then record system-curl ok; else record "system-curl-http-$curl_code" FAIL; fi

    if lab_compose exec -T node_a ping -c 1 -W 3 -q "b.$SUFFIX" >/tmp/system-ping-a.out 2>&1; then
        record system-icmp-echo ok
    else
        record system-icmp-echo FAIL
    fi

    udp_state=FAIL
    for _ in $(seq 1 30); do
        if lab_compose exec -T node_a python3 /lab/udp_roundtrip.py "b.$SUFFIX" 9000 2 >/tmp/system-udp-a.out 2>&1; then
            udp_state=ok
            break
        fi
        sleep 1
    done
    record system-udp-echo "$udp_state"

    measure_throughput system-stack
    measure_mode_memory system-stack "--state-dir $STATE_SYSTEM"

    if lab_compose exec -T node_a "$LATCHET" down --state-dir "$STATE_SYSTEM" >/tmp/system-down-a.out 2>&1; then
        record system-down ok
    else
        record system-down FAIL
    fi
    clean=false
    for _ in $(seq 1 40); do
        hosts_after_system="$(lab_compose exec -T node_a md5sum /etc/hosts)"
        if [ "$hosts_after_system" = "$hosts_before_system" ]             && ! lab_check node_a ip -o link show latchet0             && ! lab_compose exec -T node_a sh -c "ip route show | grep -q latchet0"; then
            clean=true
            break
        fi
        sleep 0.5
    done
    if [ "$clean" = true ]; then record system-cleanup ok; else record system-cleanup FAIL; fi
fi

# --- a daemon without --tun runs as an unprivileged user ---------------------
if ! lab_check node_a setpriv --version; then
    record nonroot setpriv-missing
else
    lab_compose exec -T node_a sh -c "rm -rf $STATE_PLAIN /tmp/plain-secret; mkdir -p $STATE_PLAIN /tmp/plain-secret; chown 65534:65534 $STATE_PLAIN; install -m 600 -o 65534 -g 65534 /lab-secrets/join.token /tmp/plain-secret/join.token" >/dev/null 2>&1
    hosts_before_plain="$(lab_compose exec -T node_a md5sum /etc/hosts | tr -d "\r")"
    routes_before_plain="$(lab_compose exec -T node_a sh -c "ip route show" | tr -d "\r")"
    lab_exec_detached node_a setpriv --reuid=65534 --regid=65534 --clear-groups sh -c "LATCHET_JOIN=\$(cat /tmp/plain-secret/join.token) $LATCHET up --name plain --state-dir $STATE_PLAIN --json >/tmp/plain.out 2>/tmp/plain.log"
    if lab_wait_for_text node_a /tmp/plain.out '"event":"started"' 60; then
        record nonroot-daemon ok
        hosts_after_plain="$(lab_compose exec -T node_a md5sum /etc/hosts | tr -d "\r")"
        routes_after_plain="$(lab_compose exec -T node_a sh -c "ip route show" | tr -d "\r")"
        if [ "$hosts_after_plain" = "$hosts_before_plain" ] && [ "$routes_after_plain" = "$routes_before_plain" ]; then
            record nonroot-no-root-changes ok
        else
            record nonroot-no-root-changes FAIL
        fi
    else
        record nonroot-daemon FAIL
    fi
    lab_compose exec -T node_a setpriv --reuid=65534 --regid=65534 --clear-groups "$LATCHET" down --state-dir "$STATE_PLAIN" >/tmp/plain-down.out 2>&1 || true
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
