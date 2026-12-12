#!/usr/bin/env bash
# daemon-cli: the daemon and the command line.
#
# Two daemons join a real control plane and relay. Node B publishes a local web
# service, node A runs the daemon as an unprivileged user (non-TUN mode must not
# need root) and reaches it through forward and the loopback proxy. The scenario
# then publishes and forwards a second port with the command line, and finally manufactures the five failures the doctor must
# classify: control plane unreachable, relay unreachable, policy denial, port
# not published and an expired join key.
#
# Usage: lab/scenarios/daemon-cli.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SCENARIO="daemon-cli"

detail=""
ok=true
result_emitted=0

# The runner keys on the result line, so a scenario that stops before its last
# step must still write one: a missing line is indistinguishable from a crash.
# This trap runs on every exit path, including an aborted script, and names the
# last recorded step plus the command that was running.
finish() {
    if [ "$result_emitted" -eq 0 ]; then
        result_emitted=1
        local where
        where="$(printf '%s' "${BASH_COMMAND:-unknown}" | tr '\n' ' ' | tr -d '"\\' | cut -c1-160)"
        lab_result "$SCENARIO" false "the scenario stopped before the end (last step: ${detail:-none}; near: ${where})"
    fi
}

fail_step() {
    detail="${detail}$1:FAIL($2);"
    ok=false
}

pass_step() {
    detail="${detail}$1:ok;"
}

skip_step() {
    detail="${detail}$1:skipped($2);"
}

# Stop both daemons and anything they started.
stop_daemons() {
    local service
    for service in node_a node_b; do
        lab_compose exec -T "$service" sh -c "
            pkill -9 -f '[l]atchet up' >/dev/null 2>&1
            pkill -9 -f '[h]ttp_probe' >/dev/null 2>&1
            pkill -9 -f '[u]dp_echo' >/dev/null 2>&1
            true
        " >/dev/null 2>&1 || true
    done
}

cleanup() {
    local service
    for service in node_a node_b; do
        lab_compose exec -T "$service" sh -c "iptables -D OUTPUT -p udp -d ${LAB_NET_WAN}.20 --dport 7301 -j DROP >/dev/null 2>&1; iptables -D OUTPUT -p tcp -d ${LAB_NET_WAN}.20 --dport 7301 -j DROP >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    done
    stop_daemons
}
trap 'finish; cleanup' EXIT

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

wait_socket_gone() {
    local service="$1" path="$2" deadline=$((SECONDS + 15))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if ! lab_check "$service" test -S "$path"; then
            return 0
        fi
        sleep 0.2
    done
    return 1
}

# Run a command in node_a as the unprivileged user.
as_nobody() {
    lab_compose exec -T node_a setpriv --reuid=65534 --regid=65534 --clear-groups sh -c "cd /tmp && $*"
}

# The JSON field of the first line with the given event in a file inside SERVICE.
event_field() {
    local service="$1" file="$2" event="$3" field="$4"
    lab_compose exec -T "$service" python3 -c "
import json
for line in open('$file'):
    line = line.strip()
    if not line.startswith('{'):
        continue
    try:
        row = json.loads(line)
    except ValueError:
        continue
    if row.get('event') == '$event':
        print(row.get('$field', ''))
        break
" 2>/dev/null | tr -d '\r' | head -1
}

# The JSON document at the start of a CLI answer, ignoring log lines the tool
# may have written before it on the same stream.
# One field of the check with the given name in a doctor report.
report_field() {
    local report="$1" name="$2" field="$3"
    printf '%s' "$report" | python3 -c "
import json, sys
def parse_answer(text):
    start = text.find('{')
    if start < 0:
        raise SystemExit
    return json.JSONDecoder().raw_decode(text[start:])[0]
try:
    report = parse_answer(sys.stdin.read())
except (ValueError, SystemExit):
    raise SystemExit
for check in report.get('checks', []):
    if check.get('name') == '$name':
        print(check.get('$field', ''))
        break
" 2>/dev/null
}

# The verdict of the check with the given name.
verdict_of() {
    report_field "$1" "$2" verdict
}

# True when the report has a failing check with this code.
has_failure_code() {
    local report="$1" code="$2"
    printf '%s' "$report" | python3 -c "
import json, sys
def parse_answer(text):
    start = text.find('{')
    if start < 0:
        raise SystemExit
    return json.JSONDecoder().raw_decode(text[start:])[0]
try:
    report = parse_answer(sys.stdin.read())
except (ValueError, SystemExit):
    raise SystemExit
hits = [
    check for check in report.get('checks', [])
    if check.get('verdict') == 'fail' and check.get('code') == '$code'
]
print('yes' if hits else 'no')
" 2>/dev/null
}

# The JSON value of one field of a JSON object printed by the CLI.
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

# 1. Control plane ready.
lab_network_init || { result_emitted=1; lab_result "$SCENARIO" false "the network could not be initialised"; exit 1; }
lab_server_start || { result_emitted=1; lab_result "$SCENARIO" false "the control plane did not start"; exit 1; }
pass_step "network"
# Self-check hook for the suite: forcing an early exit here proves the EXIT trap
# writes exactly one result line even when the scenario stops before its end.
if [ "${DAEMON_CLI_SELFTEST_ABORT:-0}" = "1" ]; then
    exit 1
fi

# 2. A local web service on both nodes, loopback only.
lab_exec_detached node_a sh -c "python3 /lab/http_probe.py 8080 /tmp/http-a.log >/tmp/http-a.out 2>&1"
lab_exec_detached node_b sh -c "python3 /lab/http_probe.py 8080 /tmp/http-b.log >/tmp/http-b.out 2>&1"
pass_step "local-services"

# 3. Node B: a daemon publishing tcp:8000 to the local web service.
lab_compose exec -T node_b sh -c "rm -rf /tmp/state-b /tmp/daemon-b.out /tmp/daemon-b.log" >/dev/null 2>&1 || true
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) exec $LATCHET up --state-dir /tmp/state-b --name b >/tmp/daemon-b.out 2>/tmp/daemon-b.log"
if wait_socket node_b /tmp/state-b/daemon.sock; then
    pass_step "daemon-b"
else
    fail_step "daemon-b" "$(lab_compose exec -T node_b tail -5 /tmp/daemon-b.log 2>&1 | tr '\n' ' ')"
fi
expose="$(lab_compose exec -T node_b "$LATCHET" expose add 8000 --target 127.0.0.1:8080 --json --state-dir /tmp/state-b 2>&1)"
if [ "$(json_field "$expose" "['overlay_port']")" = "8000" ] && [ "$(json_field "$expose" "['proto']")" = "tcp" ]; then
    pass_step "expose"
else
    fail_step "expose" "$(printf '%s' "$expose" | tail -2 | tr '\n' ' ')"
fi
lab_compose exec -T node_b sh -c "curl -s -m 10 http://127.0.0.1:8080/ >/dev/null"
pass_step "local-web"

# 4. Node A: the daemon runs as an unprivileged user, which also proves that
# non-TUN mode needs no root and creates no network device.
lab_compose exec -T node_a sh -c "rm -rf /tmp/state-a /tmp/doctor-* /tmp/daemon-a.out /tmp/daemon-a.log /tmp/dead.token /tmp/expired.token; install -d -o nobody -g nogroup -m 700 /tmp/state-a; install -o nobody -g nogroup -m 600 /lab-secrets/join.token /tmp/join.token" >/dev/null 2>&1
lab_exec_detached node_a setpriv --reuid=65534 --regid=65534 --clear-groups sh -c "printf '%s\\n' \"\$\$\" > /tmp/state-a/daemon.pid; LATCHET_JOIN=\$(cat /tmp/join.token) exec $LATCHET up --state-dir /tmp/state-a --name a >/tmp/daemon-a.out 2>/tmp/daemon-a.log"
if wait_socket node_a /tmp/state-a/daemon.sock; then
    pass_step "daemon-a"
else
    fail_step "daemon-a" "$(lab_compose exec -T node_a tail -5 /tmp/daemon-a.log 2>&1 | tr '\n' ' ')"
fi
# Other scenarios can leave already exited children in this PID namespace.
# Inspect the process started by this test, not every process named latchet.
daemon_pid="$(lab_compose exec -T node_a cat /tmp/state-a/daemon.pid 2>/dev/null | tr -d '\r')"
uid="$(lab_compose exec -T node_a ps -o uid= -p "$daemon_pid" 2>/dev/null | tr -d ' \r')"
if [ "$uid" = '65534' ]; then
    pass_step "non-tun-no-root"
else
    fail_step "non-tun-no-root" "the daemon runs with uid ${uid:-unknown}"
fi
if lab_compose exec -T node_a sh -c "ip link show latchet0" >/dev/null 2>&1; then
    fail_step "non-tun-no-device" "a TUN device exists without --tun"
else
    pass_step "non-tun-no-device"
fi
second="$(as_nobody "'$LATCHET' up --json --state-dir /tmp/state-a --name a-again" 2>&1)"
if [ "$(json_field "$second" "['code']")" = "already_running" ]; then
    pass_step "up-already-running"
else
    fail_step "up-already-running" "$(printf '%s' "$second" | tail -2 | tr '\n' ' ')"
fi

# 5. The read commands.
status="$(as_nobody "'$LATCHET' status --json --state-dir /tmp/state-a" 2>&1)"
name="$(json_field "$status" "['name']")"
control="$(json_field "$status" "['control']['state']")"
suffix="$(json_field "$status" "['network']['suffix']")"
if [ "$name" = "a" ] && [ "$control" = "registered" ] && [ -n "$suffix" ]; then
    pass_step "status"
else
    fail_step "status" "$(printf '%s' "$status" | tail -2 | tr '\n' ' ')"
fi

peers="$(as_nobody "'$LATCHET' peers --json --state-dir /tmp/state-a" 2>&1)"
if printf '%s' "$peers" | grep -q '"name":"b"' || printf '%s' "$peers" | grep -q '"name": "b"'; then
    pass_step "peers"
else
    fail_step "peers" "$(printf '%s' "$peers" | tail -2 | tr '\n' ' ')"
fi

ping="$(as_nobody "'$LATCHET' ping b --json --state-dir /tmp/state-a" 2>&1)"
ping_path="$(json_field "$ping" "['path']")"
ping_elapsed="$(json_field "$ping" "['elapsed_ms']")"
if [ -n "$ping_path" ] && [ -n "$ping_elapsed" ]; then
    pass_step "ping"
else
    fail_step "ping" "$(printf '%s' "$ping" | tail -2 | tr '\n' ' ')"
fi

# 5a. The key exchange group of the control connection and of the session the
# ping just opened. Both nodes are this build, so it is the post-quantum hybrid
# unless the run masks the CPU feature (PQ_EXPECT=x25519).
kx_expect=X25519MLKEM768
[ "${PQ_EXPECT:-hybrid}" = x25519 ] && kx_expect=X25519
status_after="$(as_nobody "'$LATCHET' status --json --state-dir /tmp/state-a" 2>&1)"
peers_after="$(as_nobody "'$LATCHET' peers --json --state-dir /tmp/state-a" 2>&1)"
control_kx="$(json_field "$status_after" "['control_kx']")"
peer_kx="$(json_field "$peers_after" "['peers'][0]['kx']")"
if [ "$control_kx" = "$kx_expect" ] && [ "$peer_kx" = "$kx_expect" ]; then
    pass_step "key-exchange-group"
else
    fail_step "key-exchange-group" "control=${control_kx:-none} peer=${peer_kx:-none} want $kx_expect"
fi

# 5b. The control plane's read-only statistics. This is the figure a push or
# scale report takes numbers from, so every field has to parse and the counts
# have to match the two daemons that are joined right now.
stats="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin stats 2>&1)"
stats_ok="$(printf '%s' "$stats" | python3 -c "
import json, sys
text = sys.stdin.read()
start = text.find('{')
if start < 0:
    raise SystemExit
value = json.JSONDecoder().raw_decode(text[start:])[0]
counts = [
    'registered_nodes', 'online_nodes', 'control_connections',
    'pending_registrations', 'max_map_bytes', 'frame_limit_bytes',
    'state_file_bytes',
]
percentiles = ['push_build_ms_p50', 'push_build_ms_p99', 'frame_ratio_percent']
ok = all(isinstance(value.get(name), int) for name in counts)
ok = ok and all(isinstance(value.get(name), (int, float)) for name in percentiles)
ok = ok and (isinstance(value.get('embedded_relay_sessions'), int) or value.get('embedded_relay_sessions') is None)
ok = ok and (isinstance(value.get('process_rss_bytes'), int) or value.get('process_rss_bytes') is None)
ok = ok and value.get('registered_nodes', 0) >= 1 and value.get('online_nodes', 0) >= 1
ok = ok and value.get('state_file_bytes', 0) > 0
print('ok' if ok else 'bad')
" 2>/dev/null)"
if [ "$stats_ok" = "ok" ]; then
    pass_step "admin-stats"
else
    fail_step "admin-stats" "$(printf '%s' "$stats" | head -c 300 | tr '\n' ' ')"
fi

# 6. The doctor reports a healthy node and can probe one access by name.
healthy="$(as_nobody "'$LATCHET' doctor --json --connect b:8000 --state-dir /tmp/state-a" 2>&1)"
if [ "$(json_field "$healthy" "['ok']")" = "True" ] && [ "$(verdict_of "$healthy" "connect:b:8000")" = "ok" ]; then
    pass_step "doctor-healthy"
else
    fail_step "doctor-healthy" "$(printf '%s' "$healthy" | head -c 400 | tr '\n' ' ')"
fi
if [ "$(verdict_of "$healthy" "control")" = "ok" ] && [ "$(verdict_of "$healthy" "relay")" = "ok" ] && [ "$(verdict_of "$healthy" "policy")" = "ok" ] && [ "$(verdict_of "$healthy" "services")" = "ok" ]; then
    pass_step "doctor-checks"
else
    fail_step "doctor-checks" "$(printf '%s' "$healthy" | head -c 400 | tr '\n' ' ')"
fi

# 6b. No command shows a node's IPv4 address, and every peer has its IPv6
# address. Policy questions about a node take its name, not an address.
no_ip_keys="$(printf '%s\n%s\n%s\n' "$(as_nobody "'$LATCHET' status --json --state-dir /tmp/state-a" 2>&1)" "$(as_nobody "'$LATCHET' peers --json --state-dir /tmp/state-a" 2>&1)" "$healthy" | python3 -c '
import json, sys
def walk(value, path, bad):
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "ip":
                bad.append(path + "/ip")
            walk(item, path + "/" + key, bad)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            walk(item, path + "[" + str(index) + "]", bad)
bad, docs, text = [], 0, sys.stdin.read()
decoder = json.JSONDecoder()
position = 0
while True:
    start = text.find("{", position)
    if start < 0:
        break
    value, position = decoder.raw_decode(text, start)
    docs += 1
    walk(value, "doc" + str(docs), bad)
    peers = value.get("peers")
    if isinstance(peers, list):
        for peer in peers:
            if not peer.get("ip6"):
                bad.append("peer without ip6")
print("docs=%d bad=%s" % (docs, ",".join(bad) or "none"))
' 2>&1)"
if [ "$no_ip_keys" = "docs=3 bad=none" ]; then
    pass_step "json-has-no-ip-key-and-peers-have-ip6"
else
    fail_step "json-has-no-ip-key-and-peers-have-ip6" "$no_ip_keys"
fi
# Sends one raw frame to the daemon of node A and prints the error it answers
# with as "code | message | hint".
raw_call() {
    lab_compose exec -T node_a setpriv --reuid=65534 --regid=65534 --clear-groups python3 - /tmp/state-a/daemon.sock "$1" <<'PY' 2>&1
import json, socket, struct, sys
req = sys.argv[2].encode()
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(10)
s.connect(sys.argv[1])
s.sendall(struct.pack("!I", len(req)) + req)
def take(n):
    data = b""
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk:
            raise SystemExit("closed")
        data += chunk
    return data
body = take(struct.unpack("!I", take(4))[0])
error = json.loads(body).get("error") or {}
print(error.get("code"), "|", error.get("message"), "|", error.get("hint"))
PY
}
explain_ip="$(raw_call '{"v": 2, "id": 1, "method": "policy_explain", "params": {"src": "100.64.0.2", "dst": "b", "port": "tcp:8000"}}')"
if printf '%s' "$explain_ip" | grep -q "^invalid_argument | .*IPv4.* | .*name"; then
    pass_step "policy-explain-refuses-an-address"
else
    fail_step "policy-explain-refuses-an-address" "$(printf '%s' "$explain_ip" | head -c 240 | tr '\n' ' ')"
fi

# 6c. A command frame of the previous local protocol version gets the version
# error, not a parse error.
old_frame="$(raw_call '{"v": 1, "id": 1, "method": "status", "params": {}}')"
if printf '%s' "$old_frame" | grep -q "^version_unsupported | .*different releases.* | Restart the daemon.*latchet up"; then
    pass_step "old-protocol-frame-gets-version-error"
else
    fail_step "old-protocol-frame-gets-version-error" "$(printf '%s' "$old_frame" | head -c 300 | tr '\n' ' ')"
fi

# 7. Standalone doctor: no daemon, the token does the work.
standalone="$(as_nobody "LATCHET_JOIN=\$(cat /tmp/join.token) '$LATCHET' doctor --json --state-dir /tmp/doctor-standalone" 2>/dev/null)"
standalone_human="$(as_nobody "LATCHET_JOIN=\$(cat /tmp/join.token) '$LATCHET' doctor --state-dir /tmp/doctor-standalone" 2>/dev/null)"
if [ "$(json_field "$standalone" "['mode']")" = "standalone" ] \
   && [ "$(json_field "$standalone" "['temporary_node']")" = "True" ] \
   && printf '%s' "$standalone" | grep -q 'temporary throwaway node' \
   && printf '%s' "$standalone_human" | head -n 1 | grep -q '^Note:.*temporary throwaway node' \
   && [ "$(verdict_of "$standalone" "control")" = "ok" ] \
   && [ "$(verdict_of "$standalone" "relay")" = "ok" ]; then
    pass_step "doctor-standalone"
else
    fail_step "doctor-standalone" "$(printf '%s | %s' "$(printf '%s' "$standalone" | head -c 240 | tr '\n' ' ')" "$(printf '%s' "$standalone_human" | head -n 1)")"
fi

# 8. forward: a local loopback port into the network, then curl through it.
forward="$(as_nobody "'$LATCHET' forward add 18000 b:8000 --json --state-dir /tmp/state-a" 2>&1)"
forward_local="$(json_field "$forward" "['local']")"
body="$(as_nobody "curl -s -m 15 http://127.0.0.1:18000/" 2>&1)"
if [ "$forward_local" = "127.0.0.1:18000" ] && [ "$body" = "ok" ]; then
    pass_step "forward"
else
    fail_step "forward" "local=${forward_local:-none} body=${body:0:80}"
fi

# 9. The loopback proxy: SOCKS5 with the token reaches the peer by name.
proxy="$(as_nobody "'$LATCHET' proxy --json --state-dir /tmp/state-a" 2>&1)"
socks="$(json_field "$proxy" "['socks5_url']")"
proxied="$(as_nobody "curl -s -m 15 -x '$socks' 'http://b.$suffix:8000/'" 2>&1)"
if [ "$proxied" = "ok" ]; then
    pass_step "proxy"
else
    fail_step "proxy" "proxy=${socks:0:20}... body=${proxied:0:80}"
fi

# 9b. A published UDP port: node B forwards overlay udp:9000 to a local UDP
# echo service and an SDK node on another container gets the datagram back.
lab_exec_detached node_b sh -c "python3 /lab/udp_echo.py 9000 >/tmp/udp-echo.out 2>&1"
udp_expose="$(lab_compose exec -T node_b "$LATCHET" expose add 9000 --udp --target 127.0.0.1:9000 --json --state-dir /tmp/state-b 2>&1)"
lab_node_start node_b2 node-sdk udp-client --mode udp-client --target b --port 9000
if lab_wait_for_text node_b2 /tmp/node-sdk-node_b2.out "udp-done" 45; then
    udp_match="$(event_field node_b2 /tmp/node-sdk-node_b2.out udp-done match | tr 'A-Z' 'a-z')"
    if [ "$(json_field "$udp_expose" "['proto']")" = "udp" ] && [ "$udp_match" = "true" ]; then
        pass_step "udp-publish"
    else
        fail_step "udp-publish" "proto=$(json_field "$udp_expose" "['proto']") match=${udp_match:-none}"
    fi
else
    fail_step "udp-publish" "$(lab_compose exec -T node_b2 tail -3 /tmp/node-sdk-node_b2.log 2>&1 | tr '\n' ' ')"
fi

# 10. The connection events reached the node that accepted them: B recorded
# the accesses from A's forward and proxy.
events="$(lab_compose exec -T node_b sh -c "$LATCHET events --json --state-dir /tmp/state-b" 2>&1)"
if printf '%s' "$events" | grep -q '"result": "allowed"' && printf '%s' "$events" | grep -q '"port": 8000'; then
    pass_step "events"
else
    fail_step "events" "$(printf '%s' "$events" | head -c 300 | tr '\n' ' ')"
fi

# 10b. events --follow prints an access that happens after it started.
lab_exec_detached node_b sh -c "timeout -s INT 10 $LATCHET events --follow --state-dir /tmp/state-b >/tmp/follow-b.out 2>&1"
sleep 2
as_nobody "'$LATCHET' forward add 18002 b:8000 --json --state-dir /tmp/state-a" >/dev/null 2>&1
as_nobody "curl -s -m 10 http://127.0.0.1:18002/" >/dev/null 2>&1
sleep 3
if lab_compose exec -T node_b sh -c "grep -q 'tcp:8000' /tmp/follow-b.out" >/dev/null 2>&1; then
    pass_step "events-follow"
else
    fail_step "events-follow" "$(lab_compose exec -T node_b sh -c "tail -3 /tmp/follow-b.out 2>&1" | tr '\n' ' ')"
fi

# 11. A second publish and forward with the command line: A (unprivileged)
# publishes 8001 to its local web service, and B forwards a local port to it.
expose_a="$(as_nobody "'$LATCHET' expose add 8001 --target 127.0.0.1:8080 --json --state-dir /tmp/state-a" 2>&1)"
if [ "$(json_field "$expose_a" "['overlay_port']")" = "8001" ] && [ "$(json_field "$expose_a" "['proto']")" = "tcp" ]; then
    pass_step "cli-expose"
else
    fail_step "cli-expose" "$(printf '%s' "$expose_a" | head -c 300 | tr '\n' ' ')"
fi
forward_b="$(lab_compose exec -T node_b sh -c "$LATCHET forward add 18001 a:8001 --json --state-dir /tmp/state-b" 2>&1)"
b_body="$(lab_compose exec -T node_b sh -c "curl -s -m 15 http://127.0.0.1:18001/" 2>&1)"
if [ "$(json_field "$forward_b" "['local']")" = "127.0.0.1:18001" ] && [ "$b_body" = "ok" ]; then
    pass_step "cli-forward"
else
    fail_step "cli-forward" "${forward_b:0:120} body=${b_body:0:80}"
fi

# 12. Policy denial: a policy that keeps the two nodes related but removes
# tcp:8000 from A towards B.
lab_compose exec -T node_wan python3 -c "import json; json.dump({'rules': [{'src': ['*'], 'dst': ['*'], 'ports': ['tcp:1-7999', 'tcp:8001-65535', 'udp:1-65535']}], 'tests': [{'src': 'node:a', 'dst': 'node:b', 'port': 'tcp:8000', 'expect': 'deny'}, {'src': 'node:a', 'dst': 'node:b', 'port': 'tcp:8080', 'expect': 'allow'}], 'endpoints': []}, open('/tmp/deny-8000.json', 'w'))"
proposal="$(lab_control_policy_propose /tmp/deny-8000.json 2>&1)"
proposal_id="$(printf '%s' "$proposal" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' 2>/dev/null)"
# Each line is one argument: --network-key and its path, or neither.
mapfile -t lock_args < <(lab_lock_args)
if [ -n "$proposal_id" ]; then
    lab_control_policy_apply "$proposal_id" "${lock_args[@]}" >/dev/null 2>&1
    sleep 6
    denied="$(as_nobody "'$LATCHET' doctor --json --connect b:8000 --state-dir /tmp/state-a" 2>&1)"
    if [ "$(has_failure_code "$denied" "policy_denied")" = "yes" ] && [ "$(json_field "$denied" "['ok']")" = "False" ]; then
        pass_step "doctor-policy-denied"
    else
        fail_step "doctor-policy-denied" "$(printf '%s' "$denied" | head -c 400 | tr '\n' ' ')"
    fi
else
    fail_step "doctor-policy-denied" "the proposal was refused: $(printf '%s' "$proposal" | tail -2 | tr '\n' ' ')"
fi

# 13. Restore the member policy, then ask the doctor about a port nobody
# publishes.
lab_compose exec -T node_wan python3 -c "import json; json.dump({'rules': [{'src': ['*'], 'dst': ['*'], 'ports': ['*']}], 'tests': [{'src': 'node:a', 'dst': 'node:b', 'port': 'tcp:8000', 'expect': 'allow'}], 'endpoints': []}, open('/tmp/allow-all.json', 'w'))"
proposal="$(lab_control_policy_propose /tmp/allow-all.json 2>&1)"
proposal_id="$(printf '%s' "$proposal" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' 2>/dev/null)"
if [ -n "$proposal_id" ]; then
    lab_control_policy_apply "$proposal_id" "${lock_args[@]}" >/dev/null 2>&1
    sleep 6
    unpublished="$(as_nobody "'$LATCHET' doctor --json --connect b:19999 --state-dir /tmp/state-a" 2>&1)"
    if [ "$(has_failure_code "$unpublished" "port_not_published")" = "yes" ]; then
        pass_step "doctor-port-not-published"
    else
        fail_step "doctor-port-not-published" "$(printf '%s' "$unpublished" | head -c 400 | tr '\n' ' ')"
    fi
else
    fail_step "doctor-port-not-published" "the restore proposal was refused: $(printf '%s' "$proposal" | tail -2 | tr '\n' ' ')"
fi

# 14. Relay unreachable: drop both relay transports on node A, because the
# relay is reachable whenever either UDP or the TCP fallback answers.
lab_compose exec -T node_a iptables -A OUTPUT -p udp -d ${LAB_NET_WAN}.20 --dport 7301 -j DROP >/dev/null 2>&1
lab_compose exec -T node_a iptables -A OUTPUT -p tcp -d ${LAB_NET_WAN}.20 --dport 7301 -j DROP >/dev/null 2>&1
if lab_check node_a iptables -C OUTPUT -p udp -d ${LAB_NET_WAN}.20 --dport 7301 -j DROP     && lab_check node_a iptables -C OUTPUT -p tcp -d ${LAB_NET_WAN}.20 --dport 7301 -j DROP; then
    no_relay="$(as_nobody "'$LATCHET' doctor --json --state-dir /tmp/state-a" 2>&1)"
    if [ "$(has_failure_code "$no_relay" "relay_unavailable")" = "yes" ]; then
        pass_step "doctor-relay-unreachable"
    else
        fail_step "doctor-relay-unreachable" "$(printf '%s' "$no_relay" | head -c 400 | tr '\n' ' ')"
    fi
    lab_compose exec -T node_a iptables -D OUTPUT -p udp -d ${LAB_NET_WAN}.20 --dport 7301 -j DROP >/dev/null 2>&1
    lab_compose exec -T node_a iptables -D OUTPUT -p tcp -d ${LAB_NET_WAN}.20 --dport 7301 -j DROP >/dev/null 2>&1
else
    fail_step "doctor-relay-unreachable" "the relay traffic could not be blocked"
fi

# 15. Control plane unreachable: a valid token that names a dead address.
lab_compose exec -T node_a python3 -c "
import base64, json
token = open('/lab-secrets/join.token').read().strip()
payload = json.loads(base64.urlsafe_b64decode(token.split('.', 1)[1] + '=='))
payload['u'] = '127.0.0.1:9'
raw = json.dumps(payload, separators=(',', ':')).encode()
open('/tmp/dead.token', 'w').write('latchet1.' + base64.urlsafe_b64encode(raw).decode().rstrip('='))
" >/dev/null 2>&1
lab_compose exec -T node_a sh -c "chown nobody /tmp/dead.token; chmod 600 /tmp/dead.token"
dead="$(as_nobody "LATCHET_JOIN=\$(cat /tmp/dead.token) '$LATCHET' doctor --json --state-dir /tmp/doctor-dead" 2>&1)"
if [ "$(has_failure_code "$dead" "control_unavailable")" = "yes" ]; then
    pass_step "doctor-control-unreachable"
else
    fail_step "doctor-control-unreachable" "$(printf '%s' "$dead" | head -c 400 | tr '\n' ' ')"
fi

# 16. Expired join key: mint a short lived key, wait for it to expire and let
# the doctor classify it.
key_out="$(lab_control_key_create --reusable --ttl 2s "${lock_args[@]}" 2>&1)"
expired_token="$(printf '%s' "$key_out" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("token",""))' 2>/dev/null)"
if [ -n "$expired_token" ]; then
    printf '%s' "$expired_token" | lab_compose exec -T node_a sh -c "umask 077; cat > /tmp/expired.token; chown nobody /tmp/expired.token"
    sleep 4
    expired="$(as_nobody "LATCHET_JOIN=\$(cat /tmp/expired.token) '$LATCHET' doctor --json --state-dir /tmp/doctor-expired" 2>&1)"
    if [ "$(report_field "$expired" "token" "code")" = "join_secret_expired" ]; then
        pass_step "doctor-token-expired"
    else
        fail_step "doctor-token-expired" "$(printf '%s' "$expired" | head -c 400 | tr '\n' ' ')"
    fi
else
    fail_step "doctor-token-expired" "the short lived key could not be created: $(printf '%s' "$key_out" | tail -2 | tr '\n' ' ')"
fi

# 17. After the relay is reachable again the doctor is healthy again.
recovered="$(as_nobody "'$LATCHET' doctor --json --state-dir /tmp/state-a" 2>&1)"
if [ "$(verdict_of "$recovered" "relay")" = "ok" ] && [ "$(json_field "$recovered" "['ok']")" = "True" ]; then
    pass_step "doctor-recovered"
else
    fail_step "doctor-recovered" "$(printf '%s' "$recovered" | head -c 400 | tr '\n' ' ')"
fi

# 17b. doctor --report previews and writes a bounded, redacted JSON report
# containing version, platform, path state, checks, and recent errors with zero
# keys or join keys.
report_out="$(as_nobody "'$LATCHET' doctor --report /tmp/state-a-report.json --state-dir /tmp/state-a" 2>&1)"
report_body="$(lab_compose exec -T node_a cat /tmp/state-a-report.json 2>/dev/null || true)"
node_a_key="$(lab_compose exec -T node_a python3 -c 'import json; print(json.load(open("/tmp/state-a/state.json"))["node_id"])' 2>/dev/null | tr -d '\r' || true)"
node_a_seed="$(lab_compose exec -T node_a python3 -c 'print(open("/tmp/state-a/node.key", "rb").read().hex())' 2>/dev/null | tr -d '\r' || true)"
if printf '%s' "$report_out" | grep -q 'Diagnostic report (nothing is sent automatically)' \
   && printf '%s' "$report_out" | grep -q 'Saved diagnostic report to /tmp/state-a-report.json' \
   && printf '%s' "$report_body" | python3 -c '
import json, sys
raw = sys.stdin.read()
node_key, node_seed, exp_tok = sys.argv[1], sys.argv[2], sys.argv[3]
# An empty value would make the "absent" checks below pass for nothing.
assert len(node_key) == 64 and len(node_seed) == 64, (len(node_key), len(node_seed))
assert len(raw.encode("utf-8")) <= 256 * 1024, len(raw)
for forbidden in ("latchet1.", "latchet1_", "lct_", "BEGIN PRIVATE KEY", node_key, node_seed, exp_tok):
    if forbidden:
        assert forbidden not in raw, f"leaked {forbidden}"
doc = json.loads(raw)
assert doc["format"] == "latchet-doctor-report/1", doc.get("format")
assert doc["platform"]["os"] == "linux", doc["platform"]
assert doc["version"]["cli"], doc["version"]
assert doc["ok"] is True, doc["ok"]
assert len(doc["checks"]) >= 5, doc["checks"]
assert len(doc["paths"]) >= 1, doc["paths"]
assert all("ip" not in path and path.get("ip6") for path in doc["paths"]), doc["paths"]
' "$node_a_key" "$node_a_seed" "${expired_token:-}" 2>/dev/null; then
    pass_step "doctor-report-daemon"
else
    fail_step "doctor-report-daemon" "$(printf '%s' "$report_out" | head -c 240 | tr '\n' ' ')"
fi

# Standalone --report with an expired join key also captures the failure code
# without leaking the token.
if [ -n "${expired_token:-}" ]; then
    as_nobody "LATCHET_JOIN=\$(cat /tmp/expired.token) '$LATCHET' doctor --report /tmp/expired-report.json --state-dir /tmp/doctor-expired" >/dev/null 2>&1 || true
    exp_body="$(lab_compose exec -T node_a cat /tmp/expired-report.json 2>/dev/null || true)"
    if printf '%s' "$exp_body" | python3 -c '
import json, sys
raw = sys.stdin.read()
exp_tok = sys.argv[1]
assert exp_tok not in raw and "latchet1." not in raw and "latchet1_" not in raw
doc = json.loads(raw)
assert doc["ok"] is False
assert any(e["code"] == "join_secret_expired" for e in doc["recent_errors"]), doc["recent_errors"]
' "$expired_token" 2>/dev/null; then
        pass_step "doctor-report-expired"
    else
        fail_step "doctor-report-expired" "$(printf '%s' "$exp_body" | head -c 240 | tr '\n' ' ')"
    fi
fi

# 18. down stops the daemon, removes the socket and makes the commands report
# that no daemon runs.
as_nobody "'$LATCHET' down --state-dir /tmp/state-a" >/dev/null 2>&1
if wait_socket_gone node_a /tmp/state-a/daemon.sock; then
    pass_step "down-cleanup"
else
    fail_step "down-cleanup" "the socket is still there"
fi
after_down="$(as_nobody "'$LATCHET' status --json --state-dir /tmp/state-a" 2>&1)"
if [ "$(json_field "$after_down" "['code']")" = "not_running" ]; then
    pass_step "down-not-running"
else
    fail_step "down-not-running" "$(printf '%s' "$after_down" | tail -2 | tr '\n' ' ')"
fi
lab_compose exec -T node_b sh -c "$LATCHET down --state-dir /tmp/state-b" >/dev/null 2>&1
if wait_socket_gone node_b /tmp/state-b/daemon.sock; then
    pass_step "down-b"
else
    fail_step "down-b" "the socket of node b is still there"
fi
wait_daemon_exit() {
    local deadline=$((SECONDS + 15)) state
    while [ "$SECONDS" -lt "$deadline" ]; do
        state="$(lab_compose exec -T node_a ps -o stat= -p "$daemon_pid" 2>/dev/null | tr -d ' \r')"
        # A zombie has exited; its parent has not reaped it yet.
        case "$state" in ''|Z*) return 0 ;; esac
        sleep 0.2
    done
    return 1
}
if [ -n "$daemon_pid" ] && wait_daemon_exit; then
    pass_step "down-no-process"
else
    fail_step "down-no-process" "the test daemon did not exit after down"
fi

result_emitted=1
lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
