#!/usr/bin/env bash
# TUN connect failures must reach the application as ECONNREFUSED or a timeout, and a
# connection that breaks off must end with an error on the other side.
set -euo pipefail
source "$(dirname "$0")/../lib.sh"

scenario=tun-refused
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SUFFIX="$(sed -n "s/^pub const DOMAIN_SUFFIX: &str = \"\(.*\)\";/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"
SECRETS="$LAB_SECRETS_DIR"
detail=""
ok=true
result_emitted=0
emit_result() {
    local exit_status=$?
    if [ "$result_emitted" -eq 0 ]; then
        result_emitted=1
        if [ "$exit_status" -ne 0 ] && [ "$ok" = true ]; then
            detail="${detail}aborted-exit-$exit_status;"
            ok=false
        fi
        lab_result "$scenario" "$ok" "$detail"
    fi
}
cleanup() {
    local exit_status=$?
    if [ "$exit_status" -ne 0 ] && [ "$ok" = true ]; then
        detail="${detail}aborted-exit-$exit_status;"
        ok=false
    fi
    lab_compose exec -T node_a "$LATCHET" down --state-dir /tmp/t3-a-system >/dev/null 2>&1 || true
    lab_compose exec -T node_a "$LATCHET" down --state-dir /tmp/t3-a-userspace >/dev/null 2>&1 || true
    lab_compose exec -T node_b "$LATCHET" down --state-dir /tmp/t3-b >/dev/null 2>&1 || true
    lab_compose exec -T node_b sh -c "pkill -9 -f '[h]ttp_probe.py|[c]ut_off.py' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    emit_result
}
trap cleanup EXIT
record() { detail="${detail}$1:$2;"; [ "$2" = ok ] || ok=false; }
json_field() { python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null; }
wait_started() { lab_wait_for_text "$1" "$2" '"event":"started"' 60; }
restart_echo() {
    lab_compose exec -T node_b "$LATCHET" down --state-dir /tmp/t3-b >/dev/null 2>&1 || true
    lab_compose exec -T node_b sh -c "pkill -9 -f '[h]ttp_probe.py' >/dev/null 2>&1; rm -rf /tmp/t3-http.out /tmp/t3-http.log; true" >/dev/null 2>&1 || true
    lab_exec_detached node_b sh -c "python3 -u /lab/http_probe.py 8080 /tmp/t3-http.log >/tmp/t3-http.out 2>&1"
    local probe_ready=false
    for _ in $(seq 1 20); do
        if lab_check node_b sh -c "ss -ltn | grep -q ':8080 '"; then
            probe_ready=true
            break
        fi
        sleep 0.25
    done
    if [ "$probe_ready" != true ]; then
        echo "tun-refused: http_probe.py failed to listen on :8080:" >&2
        lab_compose exec -T node_b cat /tmp/t3-http.out >&2 2>/dev/null || true
        return 1
    fi
    lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/t3-echo.token) $LATCHET up --name b --state-dir /tmp/t3-b --json >/tmp/t3-b.out 2>/tmp/t3-b.log"
    wait_started node_b /tmp/t3-b.out || return 1
    lab_check node_b sh -c "ss -ltn | grep -q ':8083 '" \
        || lab_exec_detached node_b python3 -u /lab/cut_off.py serve 8083
    # The state directory keeps the published ports across a restart, and a
    # second `expose add` of the same port is refused.
    lab_compose exec -T node_b "$LATCHET" expose add 8000 --target 127.0.0.1:8080 --state-dir /tmp/t3-b >/dev/null 2>&1 || true
    lab_compose exec -T node_b "$LATCHET" expose add 8003 --target 127.0.0.1:8083 --state-dir /tmp/t3-b >/dev/null 2>&1 || true
    lab_compose exec -T node_b "$LATCHET" --json --state-dir /tmp/t3-b status 2>/dev/null | grep -Eq '"published": ?2,'
}

lab_reset
bash "$LAB_DIR/up.sh" --no-check >/dev/null 2>&1
if ! lab_network_init || ! lab_server_start; then
    detail="control-plane:FAIL;"; ok=false; exit 1
fi
lab_compose exec -T node_a sh -c "rm -rf /tmp/t3-a-system /tmp/t3-a-userspace /tmp/t3-a /tmp/t3-a-*.out /tmp/t3-a-*.log" >/dev/null 2>&1 || true
lab_compose exec -T node_b sh -c "rm -rf /tmp/t3-b /tmp/t3-b.out /tmp/t3-b.log /tmp/t3-http.out /tmp/t3-http.log" >/dev/null 2>&1 || true
echo_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags echo | json_field token)"
saas_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags saas --reusable | json_field token)"
for pair in "echo:$echo_token" "saas:$saas_token"; do
    name=${pair%%:*}; token=${pair#*:}
    printf '%s' "$token" | lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/t3-$name.token"
done
if ! restart_echo; then detail="echo-start:FAIL;"; ok=false; exit 1; fi

cat > "$SECRETS/t3-policy.json" <<'JSON'
{"rules": [{"src": ["tag:saas"], "dst": ["tag:echo"], "ports": ["tcp:8000", "tcp:8001", "tcp:8003"]}], "tests": [], "endpoints": [], "routes": []}
JSON
cp "$SECRETS/t3-policy.json" "$SECRETS/t3-policy-proposed.json"
proposal="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /lab-secrets/t3-policy-proposed.json 2>&1)"
proposal_id="$(printf '%s' "$proposal" | json_field id)"
if [ -z "$proposal_id" ] || ! lab_embedded_policy_apply "$SERVER" "$DATA" "$proposal_id" >/dev/null 2>&1; then
    detail="policy:FAIL;"; ok=false; exit 1
fi

run_mode() {
    local label=$1 mode_args=$2
    local state_a="/tmp/t3-a-$label"
    if ! restart_echo; then record "$label.echo" FAIL; return; fi
    lab_compose exec -T node_a "$LATCHET" down --state-dir "$state_a" >/dev/null 2>&1 || true
    lab_compose exec -T node_a sh -c "rm -rf '$state_a' '/tmp/t3-a-$label.out' '/tmp/t3-a-$label.log'" >/dev/null 2>&1 || true
    # shellcheck disable=SC2086
    lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/t3-saas.token) $LATCHET up --name t3-$label --tun $mode_args --state-dir $state_a --json >/tmp/t3-a-$label.out 2>/tmp/t3-a-$label.log"
    if ! wait_started node_a "/tmp/t3-a-$label.out"; then record "$label.daemon" FAIL; return; fi
    local peer_ip
    # The local address node_a's hosts block gives the peer.
    peer_ip="$(lab_compose exec -T node_a getent ahostsv4 "b.$SUFFIX" 2>/dev/null | tr -d '\r' | awk 'NR==1 {print $1}' || true)"
    if [ -z "$peer_ip" ]; then record "$label.peer-ip" FAIL; return; fi
    record "$label.peer-ip" ok
    local ready=false
    for _ in $(seq 1 30); do
        if lab_compose exec -T node_a "$LATCHET" ping b --state-dir "$state_a" >/dev/null 2>&1; then ready=true; break; fi
        sleep 1
    done
    [ "$ready" = true ] && record "$label.settle" ok || record "$label.settle" FAIL
    local code published_ok=false
    for _ in $(seq 1 20); do
        code="$(lab_compose exec -T node_a curl -sS --max-time 3 -o /dev/null -w '%{http_code}' "http://$peer_ip:8000" 2>/dev/null | tr -d '\r' || true)"
        if [ "$code" = "200" ]; then
            published_ok=true
            break
        fi
        sleep 0.5
    done
    [ "$published_ok" = true ] && record "$label.published-200" ok || record "$label.published-200" "${code:-none}"
    local ends name
    ends="$(lab_compose exec -T node_a timeout 90 python3 /lab/cut_off.py check "$peer_ip" 8003 2>/dev/null | tr -d '\r' || true)"
    for name in service-ends service-breaks client-ends client-breaks; do
        code="$(printf '%s\n' "$ends" | sed -n "s/^$name=//p")"
        record "$label.$name" "${code:-none}"
    done
    code="$(lab_compose exec -T node_a curl -sS --max-time 5 -o /dev/null -w '%{http_code}
' "http://$peer_ip:8001" 2>/dev/null; echo "rc=$?")"
    # curl exits 7 for ECONNREFUSED; the HTTP code line is empty on a refused connection.
    if [ "$(printf '%s' "$code" | tail -1)" = "rc=7" ]; then record "$label.unpublished-refused" ok; else record "$label.unpublished-refused" "$(printf '%s' "$code" | tr '
' ' ')"; fi
    code="$(lab_compose exec -T node_a curl -sS --max-time 5 -o /dev/null -w '%{http_code}
' "http://$peer_ip:8002" 2>/dev/null; echo "rc=$?")"
    if [ "$(printf '%s' "$code" | tail -1)" = "rc=7" ]; then record "$label.policy-refused" ok; else record "$label.policy-refused" "$(printf '%s' "$code" | tr '
' ' ')"; fi
    lab_compose exec -T node_b "$LATCHET" down --state-dir /tmp/t3-b >/dev/null 2>&1 || true
    sleep 2
    code="$(lab_compose exec -T node_a curl -sS --connect-timeout 2 --max-time 4 -o /dev/null -w '%{http_code}
' "http://$peer_ip:8000" 2>/dev/null; echo "rc=$?")"
    if [ "$(printf '%s' "$code" | tail -1)" = "rc=28" ]; then record "$label.offline-timeout" ok; else record "$label.offline-timeout" "$(printf '%s' "$code" | tr '
' ' ')"; fi
    lab_compose exec -T node_a "$LATCHET" down --state-dir "$state_a" >/dev/null 2>&1 || true
}

run_mode system ""
run_mode userspace "--tun-userspace"
emit_result
[ "$ok" = true ]
