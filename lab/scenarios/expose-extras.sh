#!/usr/bin/env bash
# expose-extras: the two expose/forward options that put a local service
# behind the network without changing the program behind it.
#
# Three daemons join a real control plane and relay. node_b publishes two local
# services: one that reads a PROXY protocol v2 header, and a plain HTTP service
# that does not. node_b2 (same LAN as node_b, direct path) and node_e (behind a
# different symmetric NAT, relay path) then reach them through a forward, once
# through a loopback port and once through a local Unix socket.
#
# Checks: the header carries the peer's ip6, node name and tags on
# both paths; a service that does not read the header fails on it; the Unix
# socket has mode 0600 and only its owner can create and use it; a Unix forward
# cannot be combined with a local port or --via; and a plain loopback forward
# and the relay path still work.
#
# Usage: lab/scenarios/expose-extras.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SCENARIO="expose-extras"

detail=""
ok=true
result_emitted=0

finish() {
    if [ "$result_emitted" -eq 0 ]; then
        result_emitted=1
        lab_result "$SCENARIO" false "the scenario stopped before the end (last step: ${detail:-none})"
    fi
}

fail_step() {
    detail="${detail}$1:FAIL($2);"
    ok=false
}

pass_step() {
    detail="${detail}$1:ok;"
}

cleanup() {
    local service
    for service in node_b node_b2 node_e; do
        lab_compose exec -T "$service" sh -c "
            pkill -9 -f '[l]atchet up' >/dev/null 2>&1
            pkill -9 -f '[p]roxy_protocol_sink.py' >/dev/null 2>&1
            pkill -9 -f '[h]ttp_probe.py' >/dev/null 2>&1
            true
        " >/dev/null 2>&1 || true
    done
}
trap 'finish; cleanup' EXIT

# The value of one Python expression applied to a JSON document at the start of
# TEXT, for example json_field "$answer" "['code']".
json_field() {
    printf '%s' "$1" | python3 -c "
import json, sys
text = sys.stdin.read()
start = text.find('{')
if start < 0:
    raise SystemExit
value = json.JSONDecoder().raw_decode(text[start:])[0]
print(value$2)
" 2>/dev/null
}

# Prints "ok" when the JSON document BODY has every KEY=VALUE given; a tags=
# value is compared as a sorted, comma separated list.
check_body() {
    local body="$1"
    shift
    printf '%s' "$body" | python3 -c '
import json, sys
row = json.load(sys.stdin)
problems = []
for spec in sys.argv[1:]:
    key, _, expected = spec.partition("=")
    value = row.get(key)
    if key == "tags":
        value = ",".join(sorted(value or []))
    if str(value) != expected:
        problems.append(key + "=" + repr(value) + " (want " + expected + ")")
print("ok" if not problems else "; ".join(problems))
' "$@" 2>/dev/null
}

wait_socket() {
    local service="$1" path="$2" deadline=$((SECONDS + 40))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_check "$service" test -S "$path"; then
            return 0
        fi
        sleep 0.2
    done
    return 1
}

# Run a command in node_b2 as the unprivileged user that owns the daemon.
as_nobody() {
    lab_compose exec -T node_b2 setpriv --reuid=65534 --regid=65534 --clear-groups sh -c "cd /tmp && $1"
}

lab_reset
for service in node_b node_b2 node_e; do
    lab_compose exec -T "$service" rm -rf /tmp/state-* /tmp/daemon-*.out /tmp/daemon-*.log /tmp/pp-sink.log /tmp/pp-sink.out /tmp/plain.log /tmp/plain.out /tmp/plain.body /tmp/*.sock >/dev/null 2>&1 || true
done

# 1. Control plane with the embedded relay; the relay path needs one.
if ! lab_network_init; then
    result_emitted=1
    lab_result "$SCENARIO" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    result_emitted=1
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
if ! lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 60; then
    result_emitted=1
    lab_result "$SCENARIO" false "the embedded relay did not start"
    exit 1
fi
pass_step "network"

# 2. A tagged join key admits the direct client, so the header has tags to carry.
key_out="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags web,prod --reusable --ttl 1h 2>&1)"
tagged_token="$(json_field "$key_out" "['token']")"
if [ -z "$tagged_token" ]; then
    result_emitted=1
    lab_result "$SCENARIO" false "the tagged join key was not created: ${key_out:0:200}"
    exit 1
fi
printf '%s' "$tagged_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/c.token'
pass_step "tagged-key"

# 3. The local services on node_b: the sink that reads the header, and a plain
# HTTP service that does not.
lab_exec_detached node_b sh -c "python3 /lab/proxy_protocol_sink.py 8080 /tmp/pp-sink.log >/tmp/pp-sink.out 2>&1"
lab_exec_detached node_b sh -c "python3 /lab/http_probe.py 8081 /tmp/plain.log >/tmp/plain.out 2>&1"
sleep 1
if lab_check node_b python3 -c "import socket; socket.create_connection((\"127.0.0.1\", 8080), 2).close()"; then
    pass_step "local-services"
else
    fail_step "local-services" "the local services did not start"
fi

# 4. The publisher daemon on node_b exposes tcp:8000 with the header and
# tcp:8001 without a service that understands it.
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) exec $LATCHET up --state-dir /tmp/state-api --name api >/tmp/daemon-api.out 2>/tmp/daemon-api.log"
if wait_socket node_b /tmp/state-api/daemon.sock; then
    pass_step "daemon-api"
else
    fail_step "daemon-api" "$(lab_compose exec -T node_b tail -5 /tmp/daemon-api.log 2>&1 | tr '\n' ' ')"
fi
pp_expose="$(lab_compose exec -T node_b "$LATCHET" expose add 8000 --target 127.0.0.1:8080 --proxy-protocol --json --state-dir /tmp/state-api 2>&1)"
plain_expose="$(lab_compose exec -T node_b "$LATCHET" expose add 8001 --target 127.0.0.1:8081 --proxy-protocol --json --state-dir /tmp/state-api 2>&1)"
if [ "$(json_field "$pp_expose" "['overlay_port']")" = "8000" ] && [ "$(json_field "$pp_expose" "['proxy_protocol']")" = "True" ]; then
    pass_step "expose-proxy-protocol"
else
    fail_step "expose-proxy-protocol" "$(printf '%s' "$pp_expose" | head -c 200 | tr '\n' ' ')"
fi
if [ "$(json_field "$plain_expose" "['overlay_port']")" = "8001" ]; then
    pass_step "expose-plain"
else
    fail_step "expose-plain" "$(printf '%s' "$plain_expose" | head -c 200 | tr '\n' ' ')"
fi

# 5. A UDP port cannot carry a connection header.
udp_conflict="$(lab_compose exec -T node_b "$LATCHET" expose add 9000 --udp --proxy-protocol --json --state-dir /tmp/state-api 2>&1)"
if [ "$(json_field "$udp_conflict" "['code']")" = "invalid_argument" ] && [ -n "$(json_field "$udp_conflict" "['hint']")" ]; then
    pass_step "udp-rejected"
else
    fail_step "udp-rejected" "$(printf '%s' "$udp_conflict" | head -c 200 | tr '\n' ' ')"
fi

# 6. The direct client daemon on node_b2, sharing node_b's LAN, runs unprivileged
# and owns the Unix socket it creates.
lab_compose exec -T node_b2 sh -c "install -d -o nobody -g nogroup -m 700 /tmp/state-c; install -o nobody -g nogroup -m 600 /lab-secrets/c.token /tmp/join-c.token" >/dev/null 2>&1
lab_exec_detached node_b2 setpriv --reuid=65534 --regid=65534 --clear-groups sh -c "LATCHET_JOIN=\$(cat /tmp/join-c.token) exec $LATCHET up --state-dir /tmp/state-c --name c >/tmp/daemon-c.out 2>/tmp/daemon-c.log"
if wait_socket node_b2 /tmp/state-c/daemon.sock; then
    pass_step "daemon-direct"
else
    fail_step "daemon-direct" "$(lab_compose exec -T node_b2 tail -5 /tmp/daemon-c.log 2>&1 | tr '\n' ' ')"
fi

# 7. The relay client daemon on node_e, behind a different symmetric NAT.
lab_exec_detached node_e sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) exec $LATCHET up --state-dir /tmp/state-e --name e >/tmp/daemon-e.out 2>/tmp/daemon-e.log"
if wait_socket node_e /tmp/state-e/daemon.sock; then
    pass_step "daemon-relay"
else
    fail_step "daemon-relay" "$(lab_compose exec -T node_e tail -5 /tmp/daemon-e.log 2>&1 | tr '\n' ' ')"
fi

# The daemons must see each other before a forward can resolve the target.
wait_peer() {
    local service="$1" state="$2" peer="$3" deadline=$((SECONDS + 40))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T "$service" "$LATCHET" peers --json --state-dir "$state" 2>/dev/null | grep -q "\"name\": \"$peer\""; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}
wait_as_nobody() {
    local state="$1" peer="$2" deadline=$((SECONDS + 40))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if as_nobody "'$LATCHET' peers --json --state-dir $state" 2>/dev/null | grep -q "\"name\": \"$peer\""; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}
if wait_as_nobody /tmp/state-c api; then
    pass_step "peers-direct"
else
    fail_step "peers-direct" "the direct daemon never saw the publisher"
fi
if wait_peer node_e /tmp/state-e api; then
    pass_step "peers-relay"
else
    fail_step "peers-relay" "the relay daemon never saw the publisher"
fi

api_ip6="$(json_field "$(lab_compose exec -T node_b "$LATCHET" status --json --state-dir /tmp/state-api 2>&1)" "['ip6']")"
c_ip6="$(json_field "$(as_nobody "'$LATCHET' status --json --state-dir /tmp/state-c")" "['ip6']")"
e_ip6="$(json_field "$(lab_compose exec -T node_e "$LATCHET" status --json --state-dir /tmp/state-e 2>&1)" "['ip6']")"
if [ -n "$api_ip6" ] && [ -n "$c_ip6" ] && [ -n "$e_ip6" ]; then
    pass_step "node-ip6"
else
    fail_step "node-ip6" "api=${api_ip6:-none} direct=${c_ip6:-none} relay=${e_ip6:-none}"
fi

# 8. The direct path: a loopback forward reaches the published port and the
# header names the peer with its tags.
direct_forward="$(as_nobody "'$LATCHET' forward add 18000 api:8000 --json --state-dir /tmp/state-c")"
if [ "$(json_field "$direct_forward" "['local']")" = "127.0.0.1:18000" ]; then
    pass_step "forward-direct"
else
    fail_step "forward-direct" "$(printf '%s' "$direct_forward" | head -c 200 | tr '\n' ' ')"
fi
direct_path=""
for _ in $(seq 1 24); do
    direct_path="$(json_field "$(as_nobody "'$LATCHET' ping api --json --state-dir /tmp/state-c")" "['path']")"
    case "$direct_path" in direct*) break ;; esac
    sleep 0.5
done
case "$direct_path" in
direct*) pass_step "path-direct" ;;
*) fail_step "path-direct" "${direct_path:-none}" ;;
esac
# --until-direct ends at the first direct answer, well before the ten pings are up.
answers="$(as_nobody "'$LATCHET' ping api --until-direct --timeout 5s --json --state-dir /tmp/state-c 2>&1; echo exit=\$?")"
case "$answers" in
*'"path":"direct"'*exit=0) [ "$(printf '%s\n' "$answers" | grep -c '"path"')" -lt 10 ] && pass_step "until-direct" ||
    fail_step "until-direct" "$(printf '%s' "$answers" | tail -2 | tr '\n' ' ')" ;;
*) fail_step "until-direct" "$(printf '%s' "$answers" | tail -2 | tr '\n' ' ')" ;;
esac
body="$(as_nobody "curl -s -m 20 http://127.0.0.1:18000/")"
result="$(check_body "$body" "name=c" "tags=prod,web" "src=$c_ip6" "dst=$api_ip6" "dport=8000" "sport=0" "header_bytes=69")"
if [ "$result" = "ok" ]; then
    pass_step "proxy-header-direct"
else
    fail_step "proxy-header-direct" "$result"
fi

# 9. A service that does not read the header fails on it; that is the documented
# price of the option, and it is off by default.
plain_forward="$(as_nobody "'$LATCHET' forward add 18001 api:8001 --json --state-dir /tmp/state-c")"
if [ -n "$(json_field "$plain_forward" "['local']")" ]; then
    code="$(as_nobody "curl -s -o /tmp/plain.body -w '%{http_code}' -m 20 http://127.0.0.1:18001/")"
    if [ "$code" != "200" ]; then
        pass_step "plain-service-fails"
    else
        fail_step "plain-service-fails" "the plain service answered 200 to the header"
    fi
else
    fail_step "plain-service-fails" "$(printf '%s' "$plain_forward" | head -c 200 | tr '\n' ' ')"
fi

# 10. The relay path: the same header fields arrive, with no tags on this key.
relay_forward="$(lab_compose exec -T node_e "$LATCHET" forward add 18000 api:8000 --json --state-dir /tmp/state-e 2>&1)"
if [ "$(json_field "$relay_forward" "['local']")" = "127.0.0.1:18000" ]; then
    pass_step "forward-relay"
else
    fail_step "forward-relay" "$(printf '%s' "$relay_forward" | head -c 200 | tr '\n' ' ')"
fi
relay_path=""
for _ in $(seq 1 60); do
    relay_path="$(json_field "$(lab_compose exec -T node_e "$LATCHET" ping api --json --state-dir /tmp/state-e 2>&1)" "['path']")"
    case "$relay_path" in relay*) break ;; esac
    sleep 0.5
done
case "$relay_path" in
relay*) pass_step "path-relay" ;;
*) fail_step "path-relay" "${relay_path:-none}" ;;
esac
# Without a direct path the same command says so and fails.
answers="$(lab_compose exec -T node_e "$LATCHET" ping api --until-direct -c 3 --state-dir /tmp/state-e 2>&1; echo "exit=$?")"
case "$answers" in
*"No direct path to api after 3 pings."*exit=1) pass_step "until-direct-relayed" ;;
*) fail_step "until-direct-relayed" "$(printf '%s' "$answers" | tail -3 | tr '\n' ' ')" ;;
esac
relay_body="$(lab_compose exec -T node_e curl -s -m 20 http://127.0.0.1:18000/ 2>/dev/null)"
result="$(check_body "$relay_body" "name=e" "tags=" "src=$e_ip6" "dst=$api_ip6" "dport=8000" "sport=0" "header_bytes=56")"
if [ "$result" = "ok" ]; then
    pass_step "proxy-header-relay"
else
    fail_step "proxy-header-relay" "$result"
fi

# 10b. A published port whose local service is down: the probe reports it, the
# map carries it, and a dial fails at once with the documented error instead of
# being connected and reset.
report_field() {
    local report="$1" name="$2" field="$3"
    printf '%s' "$report" | python3 -c "
import json, sys
text = sys.stdin.read()
start = text.find('{')
if start < 0:
    raise SystemExit
report = json.JSONDecoder().raw_decode(text[start:])[0]
for check in report.get('checks', []):
    if check.get('name') == '$name':
        print(check.get('$field', ''))
        break
" 2>/dev/null
}

dead_expose="$(lab_compose exec -T node_b "$LATCHET" expose add 8002 --target 127.0.0.1:9999 --json --state-dir /tmp/state-api 2>&1)"
report=""
code=""
deadline=$((SECONDS + 60))
while [ "$SECONDS" -lt "$deadline" ]; do
    report="$(as_nobody "'$LATCHET' doctor --json --connect api:8002 --state-dir /tmp/state-c")"
    code="$(report_field "$report" "connect:api:8002" code)"
    [ "$code" = "service_unavailable" ] && break
    sleep 1
done
verdict="$(report_field "$report" "connect:api:8002" verdict)"
hint="$(report_field "$report" "connect:api:8002" hint)"
if [ "$(json_field "$dead_expose" "['overlay_port']")" = "8002" ] && [ "$code" = "service_unavailable" ] && [ "$verdict" = "fail" ] && [ -n "$hint" ]; then
    pass_step "health-unavailable"
else
    fail_step "health-unavailable" "expose=$(printf '%s' "$dead_expose" | head -c 120 | tr '\n' ' ') code=${code:-none} verdict=${verdict:-none}"
fi

# 10c. Starting the local service clears it: the next probe makes the same dial
# succeed again, without any other change in the network.
lab_exec_detached node_b sh -c "python3 /lab/http_probe.py 9999 /tmp/health.log >/tmp/health.out 2>&1"
recovered=false
deadline=$((SECONDS + 90))
while [ "$SECONDS" -lt "$deadline" ]; do
    report="$(as_nobody "'$LATCHET' doctor --json --connect api:8002 --state-dir /tmp/state-c")"
    if [ "$(report_field "$report" "connect:api:8002" verdict)" = "ok" ]; then
        recovered=true
        break
    fi
    sleep 1
done
if [ "$recovered" = true ]; then
    pass_step "health-recovered"
else
    fail_step "health-recovered" "the dial never succeeded again: $(printf '%s' "$report" | head -c 200 | tr '\n' ' ')"
fi

# 11. The Unix socket forward on the direct path: owner-only file, direct
# traffic to the peer inside the network.
unix_forward="$(as_nobody "'$LATCHET' forward add --unix /tmp/state-c/db.sock api:8000 --json --state-dir /tmp/state-c")"
if [ "$(json_field "$unix_forward" "['local']")" = "/tmp/state-c/db.sock" ] && [ "$(json_field "$unix_forward" "['unix']")" = "True" ]; then
    pass_step "forward-unix"
else
    fail_step "forward-unix" "$(printf '%s' "$unix_forward" | head -c 200 | tr '\n' ' ')"
fi
mode="$(lab_compose exec -T node_b2 stat -c %a /tmp/state-c/db.sock 2>/dev/null | tr -d ' \r')"
owner="$(lab_compose exec -T node_b2 stat -c %U /tmp/state-c/db.sock 2>/dev/null | tr -d ' \r')"
if [ "$mode" = "600" ] && [ "$owner" = "nobody" ]; then
    pass_step "unix-owner-only"
else
    fail_step "unix-owner-only" "mode=${mode:-none} owner=${owner:-none}"
fi
unix_body="$(as_nobody "curl -s -m 20 --unix-socket /tmp/state-c/db.sock http://api:8000/")"
result="$(check_body "$unix_body" "name=c" "tags=prod,web" "dport=8000")"
if [ "$result" = "ok" ]; then
    pass_step "unix-traffic"
else
    fail_step "unix-traffic" "$result"
fi
services_c="$(as_nobody "'$LATCHET' services --json --state-dir /tmp/state-c")"
if printf '%s' "$services_c" | grep -q '/tmp/state-c/db.sock'; then
    pass_step "unix-in-services"
else
    fail_step "unix-in-services" "$(printf '%s' "$services_c" | head -c 200 | tr '\n' ' ')"
fi

# 12. The Unix socket forward over the relay path.
unix_relay="$(lab_compose exec -T node_e "$LATCHET" forward add --unix /tmp/state-e/db.sock api:8000 --json --state-dir /tmp/state-e 2>&1)"
unix_relay_body="$(lab_compose exec -T node_e curl -s -m 20 --unix-socket /tmp/state-e/db.sock http://api:8000/ 2>/dev/null)"
result="$(check_body "$unix_relay_body" "name=e" "dport=8000")"
if [ "$(json_field "$unix_relay" "['local']")" = "/tmp/state-e/db.sock" ] && [ "$result" = "ok" ]; then
    pass_step "unix-relay"
else
    fail_step "unix-relay" "$(printf '%s' "$unix_relay" | head -c 150 | tr '\n' ' '); $result"
fi

# 13. The combinations that cannot mean one forward are refused with a hint.
conflict_a="$(as_nobody "'$LATCHET' forward add 18002 api:8000 --unix /tmp/state-c/x.sock --json --state-dir /tmp/state-c")"
if [ "$(json_field "$conflict_a" "['code']")" = "invalid_argument" ] && [ -n "$(json_field "$conflict_a" "['hint']")" ]; then
    pass_step "unix-with-port-rejected"
else
    fail_step "unix-with-port-rejected" "$(printf '%s' "$conflict_a" | head -c 150 | tr '\n' ' ')"
fi
conflict_b="$(as_nobody "'$LATCHET' forward add --unix /tmp/state-c/x.sock --via api 10.20.0.5:80 --json --state-dir /tmp/state-c")"
if [ "$(json_field "$conflict_b" "['code']")" = "invalid_argument" ] && [ -n "$(json_field "$conflict_b" "['hint']")" ]; then
    pass_step "unix-with-via-rejected"
else
    fail_step "unix-with-via-rejected" "$(printf '%s' "$conflict_b" | head -c 150 | tr '\n' ' ')"
fi
missing="$(as_nobody "'$LATCHET' forward add api:8000 --json --state-dir /tmp/state-c")"
if [ "$(json_field "$missing" "['code']")" = "invalid_argument" ] && [ -n "$(json_field "$missing" "['hint']")" ]; then
    pass_step "target-missing-rejected"
else
    fail_step "target-missing-rejected" "$(printf '%s' "$missing" | head -c 150 | tr '\n' ' ')"
fi

# 14. An existing file at the socket path is not replaced: a daemon that was
# killed instead of stopped leaves a socket behind, and the operator removes it.
as_nobody "touch /tmp/state-c/taken.sock"
taken="$(as_nobody "'$LATCHET' forward add --unix /tmp/state-c/taken.sock api:8000 --json --state-dir /tmp/state-c")"
if [ "$(json_field "$taken" "['code']")" = "invalid_argument" ] && [ -n "$(json_field "$taken" "['hint']")" ]; then
    pass_step "existing-file-rejected"
else
    fail_step "existing-file-rejected" "$(printf '%s' "$taken" | head -c 200 | tr '\n' ' ')"
fi

result_emitted=1
lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
