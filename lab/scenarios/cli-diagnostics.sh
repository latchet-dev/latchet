#!/usr/bin/env bash
# cli-diagnostics: verify CLI diagnostics, error hints, JSON output stability,
# local-proxy short-name DNS, stale setting errors, and self-hosted login against
# a real control plane, relay, and nodes.
#
# Usage: lab/scenarios/cli-diagnostics.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="cli-diagnostics"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
PLACEHOLDER="$(sed -n 's/^pub const LOCAL_PROXY_PLACEHOLDER_ADDR: Ipv4Addr = Ipv4Addr::new(\(.*\));/\1/p' "$ROOT_DIR/crates/latchet-proto/src/naming.rs" | tr -d ' ' | tr ',' '.')"

detail=""
ok=true
result_emitted=0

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

cleanup() {
    local service
    for service in node_a node_b; do
        lab_compose exec -T "$service" sh -c "
            pkill -9 -f '[l]atchet up' >/dev/null 2>&1
            pkill -9 -f '[c]d-port-holder' >/dev/null 2>&1
            pkill -9 -f '[c]d-udp-echo' >/dev/null 2>&1
            pkill -9 -f '[c]d-http-ok' >/dev/null 2>&1
            rm -rf /tmp/cd-* /tmp/cd-report.json
            true
        " >/dev/null 2>&1 || true
    done
    lab_compose exec -T node_wan sh -c "rm -rf /tmp/cd-unreadable.json /tmp/cd-login; true" >/dev/null 2>&1 || true
}
trap 'finish; cleanup' EXIT

cli() { # SERVICE STATE ARGS...
    local service="$1" state="$2"
    shift 2
    lab_compose_timeout 45 exec -T "$service" "$LATCHET" --json --state-dir "$state" "$@"
}

wait_registered() { # SERVICE STATE
    local deadline=$((SECONDS + 40))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if cli "$1" "$2" status 2>/dev/null | python3 -c '
import json, sys
sys.exit(json.load(sys.stdin)["control"]["state"] != "registered")
' 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

wait_socket() { # SERVICE STATE
    local deadline=$((SECONDS + 20))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_check "$1" test -S "$2/daemon.sock"; then
            return 0
        fi
        sleep 0.25
    done
    return 1
}

wait_peer_service() { # SERVICE STATE PEER PROTO PORT
    local deadline=$((SECONDS + 30))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if cli "$1" "$2" peers 2>/dev/null | python3 -c '
import json, sys
peers = json.load(sys.stdin).get("peers", [])
for p in peers:
    if p.get("name") == sys.argv[1]:
        for s in p.get("services", []):
            if s.get("proto") == sys.argv[2] and s.get("port") == int(sys.argv[3]):
                sys.exit(0)
sys.exit(1)
' "$3" "$4" "$5" 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

start_node() { # SERVICE NAME STATE [EXTRA...]
    local service="$1" name="$2" state="$3"
    shift 3
    lab_exec_detached "$service" sh -c '
        export LATCHET_JOIN="$(cat /lab-secrets/join.token)"
        bin="$1"; name="$2"; state="$3"; shift 3
        exec "$bin" up --name "$name" --state-dir "$state" "$@" >"$state.log" 2>&1
    ' sh "$LATCHET" "$name" "$state" "$@"
    wait_registered "$service" "$state"
}

# --- 1. Fresh network with server + embedded relay -------------------------
lab_reset
lab_network_init
lab_server_start
lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 60

for service in node_a node_b; do
    lab_compose exec -T "$service" sh -c 'rm -rf /tmp/cd-* /tmp/cd-report.json; true' >/dev/null 2>&1
done

# --- 2. First node alone: doctor ok:true and policy warn (not fail) --------
if ! start_node node_a cd-a /tmp/cd-a; then
    fail_step "first-node-start" "node_a did not register"
else
    first_rc=0
    first_doc="$(cli node_a /tmp/cd-a doctor 2>&1)" || first_rc=$?
    if [ "$first_rc" -eq 0 ] && printf '%s' "$first_doc" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True, d
pol = [c for c in d["checks"] if c["name"] == "policy"][0]
assert pol["verdict"] == "warn", pol
assert "code" not in pol or pol["code"] is None, pol
' 2>/dev/null; then
        pass_step "first-node-doctor"
    else
        fail_step "first-node-doctor" "rc=$first_rc $(printf '%s' "$first_doc" | tr '\n' ' ' | head -c 260)"
    fi
fi

# --- 3. doctor --report writes 0600 file -----------------------------------
if cli node_a /tmp/cd-a doctor --report /tmp/cd-report.json >/dev/null 2>&1; then
    mode="$(lab_compose exec -T node_a stat -c '%a' /tmp/cd-report.json 2>/dev/null | tr -d '\r\n')"
    if [ "$mode" = "600" ]; then
        pass_step "doctor-report-0600"
    else
        fail_step "doctor-report-0600" "mode=$mode"
    fi
else
    fail_step "doctor-report-0600" "doctor --report failed"
fi

# --- 4. Join second node, test services service_unavailable, UDP connect,
#        self connect, expose/forward duplicate hints, events last_seq ------
if ! start_node node_b cd-b /tmp/cd-b; then
    fail_step "second-node-start" "node_b did not register"
else
    # Expose TCP 8099 on node_b with no backend listening.
    cli node_b /tmp/cd-b expose add 8099 --target 127.0.0.1:18099 >/dev/null 2>&1
    wait_peer_service node_a /tmp/cd-a cd-b tcp 8099 || true

    svc_doc="$(cli node_a /tmp/cd-a doctor 2>&1 || true)"
    if printf '%s' "$svc_doc" | python3 -c '
import json, sys
d = json.load(sys.stdin)
svc = [c for c in d["checks"] if c["name"] == "services"][0]
assert svc["verdict"] == "fail", svc
assert svc["code"] == "service_unavailable", svc
assert "local service" in svc["hint"], svc
' 2>/dev/null; then
        pass_step "doctor-services-unavailable"
    else
        fail_step "doctor-services-unavailable" "$(printf '%s' "$svc_doc" | tr '\n' ' ' | head -c 260)"
    fi

    # Remove unpublished-backend TCP 8099 and expose UDP 9090 with a real echo.
    cli node_b /tmp/cd-b expose del 8099 >/dev/null 2>&1
    lab_exec_detached node_b python3 -c '
import socket, sys
sys.argv[0] = "cd-udp-echo"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 19090))
while True:
    data, addr = s.recvfrom(2048)
    s.sendto(b"ECHO:" + data, addr)
'
    cli node_b /tmp/cd-b expose add 9090 --udp --target 127.0.0.1:19090 >/dev/null 2>&1
    wait_peer_service node_a /tmp/cd-a cd-b udp 9090 || true

    udp_doc="$(cli node_a /tmp/cd-a doctor --connect cd-b:9090 2>&1 || true)"
    if printf '%s' "$udp_doc" | python3 -c '
import json, sys
d = json.load(sys.stdin)
c = [c for c in d["checks"] if c["name"] == "connect:cd-b:9090"][0]
assert c["verdict"] == "ok", c
' 2>/dev/null; then
        pass_step "doctor-connect-udp"
    else
        fail_step "doctor-connect-udp" "$(printf '%s' "$udp_doc" | tr '\n' ' ' | head -c 260)"
    fi

    # Self-connect reports invalid_argument and names this node itself.
    self_doc="$(cli node_a /tmp/cd-a doctor --connect cd-a:9090 2>&1 || true)"
    if printf '%s' "$self_doc" | python3 -c '
import json, sys
d = json.load(sys.stdin)
c = [c for c in d["checks"] if c["name"] == "connect:cd-a:9090"][0]
assert c["verdict"] == "fail", c
assert c["code"] == "invalid_argument", c
assert "this node itself" in c["message"], c
assert "different node" in c["hint"], c
' 2>/dev/null; then
        pass_step "doctor-self-connect"
    else
        fail_step "doctor-self-connect" "$(printf '%s' "$self_doc" | tr '\n' ' ' | head -c 260)"
    fi

    # Duplicate expose add gives runnable del hint.
    dup_exp="$(cli node_b /tmp/cd-b expose add 9090 --udp --target 127.0.0.1:19091 2>&1 || true)"
    if printf '%s' "$dup_exp" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["code"] == "service_invalid", d
assert "latchet expose del 9090 --udp" in d["hint"], d
' 2>/dev/null; then
        pass_step "expose-duplicate-hint"
    else
        fail_step "expose-duplicate-hint" "$(printf '%s' "$dup_exp" | tr '\n' ' ' | head -c 260)"
    fi

    # Duplicate forward add on same local port gives runnable forward del hint.
    cli node_a /tmp/cd-a forward add 18090 cd-b:9090 >/dev/null 2>&1
    dup_fwd="$(cli node_a /tmp/cd-a forward add 18090 cd-b:9091 2>&1 || true)"
    if printf '%s' "$dup_fwd" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["code"] == "io_error", d
assert "already forwarded by this node" in d["message"], d
assert "latchet forward del 18090" in d["hint"], d
' 2>/dev/null; then
        pass_step "forward-duplicate-hint"
    else
        fail_step "forward-duplicate-hint" "$(printf '%s' "$dup_fwd" | tr '\n' ' ' | head -c 260)"
    fi
    cli node_a /tmp/cd-a forward del 18090 >/dev/null 2>&1 || true

    # events --json includes last_seq (both full list and --count 1).
    lab_exec_detached node_b python3 -c '
import http.server, socketserver, sys
sys.argv[0] = "cd-http-ok"
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok\n")
    def log_message(self, *a): pass
socketserver.TCPServer.allow_reuse_address = True
socketserver.TCPServer(("127.0.0.1", 18091), H).serve_forever()
'
    cli node_b /tmp/cd-b expose add 8091 --target 127.0.0.1:18091 >/dev/null 2>&1
    wait_peer_service node_a /tmp/cd-a cd-b tcp 8091 || true
    cli node_a /tmp/cd-a forward add 18091 cd-b:8091 >/dev/null 2>&1
    lab_compose exec -T node_a sh -c 'curl -s -m 10 http://127.0.0.1:18091/' >/dev/null 2>&1 || true
    sleep 0.5
    ev_out="$(cli node_b /tmp/cd-b events 2>&1 || true)"
    ev_one="$(cli node_b /tmp/cd-b events --count 1 2>&1 || true)"
    cli node_a /tmp/cd-a forward del 18091 >/dev/null 2>&1 || true
    cli node_b /tmp/cd-b expose del 8091 >/dev/null 2>&1 || true
    lab_compose exec -T node_b sh -c 'pkill -9 -f "[c]d-http-ok" || true' >/dev/null 2>&1
    if printf '%s' "$ev_out" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert isinstance(d.get("events"), list), d
assert isinstance(d.get("last_seq"), int), d
assert d["last_seq"] >= 1, d
assert len(d["events"]) >= 1, d
assert d["events"][-1]["seq"] == d["last_seq"], d
' 2>/dev/null && printf '%s' "$ev_one" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert isinstance(d.get("last_seq"), int) and d["last_seq"] >= 1, d
assert len(d["events"]) == 1, d
' 2>/dev/null; then
        pass_step "events-last-seq"
    else
        fail_step "events-last-seq" "full=$(printf '%s' "$ev_out" | tr '\n' ' ' | head -c 160) one=$(printf '%s' "$ev_one" | tr '\n' ' ' | head -c 160)"
    fi
fi

# --- 5. set local-proxy busy hint, stale error cleared, short-name DNS -----
lab_exec_detached node_a python3 -c '
import socket, time, sys
sys.argv[0] = "cd-port-holder"
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 7378))
s.listen(1)
time.sleep(120)
'
sleep 0.5
busy_out="$(cli node_a /tmp/cd-a set local-proxy on 2>&1 || true)"
lab_compose exec -T node_a sh -c 'pkill -9 -f "[c]d-port-holder" || true' >/dev/null 2>&1
if printf '%s' "$busy_out" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["code"] == "io_error", d
assert "latchet set local-proxy" in d["hint"], d
' 2>/dev/null; then
    pass_step "localproxy-busy-hint"
else
    fail_step "localproxy-busy-hint" "$(printf '%s' "$busy_out" | tr '\n' ' ' | head -c 260)"
fi

off_out="$(cli node_a /tmp/cd-a set local-proxy off 2>&1 || true)"
st_out="$(cli node_a /tmp/cd-a status 2>&1 || true)"
if printf '%s' "$off_out" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert "error" not in d or d["error"] is None, d
' 2>/dev/null && printf '%s' "$st_out" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert "error" not in d["settings"] or d["settings"]["error"] is None, d["settings"]
' 2>/dev/null; then
    pass_step "set-stale-error-cleared"
else
    fail_step "set-stale-error-cleared" "off=$(printf '%s' "$off_out" | head -c 140) status=$(printf '%s' "$st_out" | head -c 140)"
fi

if cli node_a /tmp/cd-a set local-proxy on >/dev/null 2>&1; then
    dns_ans="$(lab_compose exec -T node_a python3 -c '
import socket, struct, sys
q = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x04cd-b\x00" + struct.pack("!HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(q, ("127.0.0.1", 7378))
resp, _ = s.recvfrom(512)
rcode = resp[3] & 0x0f
ancount = struct.unpack("!H", resp[6:8])[0]
ip = ".".join(str(b) for b in resp[-4:]) if ancount >= 1 else ""
print(f"{rcode}:{ancount}:{ip}")
' 2>/dev/null | tr -d '\r\n')"
    if [ "$dns_ans" = "0:1:$PLACEHOLDER" ]; then
        pass_step "local-proxy-short-dns"
    else
        fail_step "local-proxy-short-dns" "got=$dns_ans want=0:1:$PLACEHOLDER"
    fi
else
    fail_step "local-proxy-short-dns" "set local-proxy on failed"
fi

# --- 6. Unreachable HTTPS_PROXY: up mentions proxy; doctor returns fast &
#        reports proxy failure even without HTTPS_PROXY in doctor shell -----
lab_exec_detached node_a sh -c '
    export HTTPS_PROXY=http://127.0.0.1:9
    export LATCHET_JOIN="$(cat /lab-secrets/join.token)"
    exec "$1" up --name cd-deadproxy --state-dir /tmp/cd-deadproxy >/tmp/cd-deadproxy.log 2>&1
' sh "$LATCHET"
wait_socket node_a /tmp/cd-deadproxy || true
sleep 3

start_s=$SECONDS
dead_doc="$(cli node_a /tmp/cd-deadproxy doctor 2>&1 || true)"
elapsed=$((SECONDS - start_s))
up_log="$(lab_compose exec -T node_a cat /tmp/cd-deadproxy.log 2>/dev/null || true)"
if [ "$elapsed" -lt 15 ] && printf '%s' "$up_log" | grep -q 'http://127.0.0.1:9' && printf '%s' "$dead_doc" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is False, d
ctrl = [c for c in d["checks"] if c["name"] == "control"][0]
assert ctrl["verdict"] == "fail", ctrl
prx = [c for c in d["checks"] if c["name"] == "proxy"]
assert prx and prx[0]["verdict"] == "fail", d["checks"]
assert "127.0.0.1:9" in prx[0]["message"], prx[0]
' 2>/dev/null; then
    pass_step "doctor-connecting-and-proxy"
else
    fail_step "doctor-connecting-and-proxy" "elapsed=${elapsed}s log=$(printf '%s' "$up_log" | tr '\n' ' ' | head -c 120) doc=$(printf '%s' "$dead_doc" | tr '\n' ' ' | head -c 200)"
fi
cli node_a /tmp/cd-deadproxy down >/dev/null 2>&1 || true

# --- 7. latchet login against self-hosted server returns unsupported -------
login_out="$(lab_compose exec -T node_wan "$LATCHET" login --server http://127.0.0.1:7300 --no-browser --json --state-dir /tmp/cd-login 2>&1 || true)"
if printf '%s' "$login_out" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["code"] == "unsupported", d
assert "LATCHET_JOIN" in d["hint"], d
' 2>/dev/null; then
    pass_step "login-selfhost-unsupported"
else
    fail_step "login-selfhost-unsupported" "$(printf '%s' "$login_out" | tr '\n' ' ' | head -c 260)"
fi

# --- 8. Self-hosted admin io_error names file path -------------------------
lab_compose exec -T node_wan sh -c 'printf "{}" > /tmp/cd-unreadable.json && chmod 000 /tmp/cd-unreadable.json' >/dev/null 2>&1
admin_err="$(lab_compose exec -T node_wan setpriv --reuid=65534 --regid=65534 --clear-groups "$SERVER" --data "$DATA" --json admin policy check /tmp/cd-unreadable.json 2>&1 || true)"
if printf '%s' "$admin_err" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["code"] == "io_error", d
assert "/tmp/cd-unreadable.json" in d["message"], d
assert "readable" in d["hint"], d
' 2>/dev/null; then
    pass_step "admin-io-error-path"
else
    fail_step "admin-io-error-path" "$(printf '%s' "$admin_err" | tr '\n' ' ' | head -c 260)"
fi

# --- 9. --json parse errors output valid JSON with exit 1 ------------------
parse_rc=0
parse_out="$(lab_compose exec -T node_a sh -c '"$1" --json bogus-subcmd 2>/tmp/cd-parse.err' sh "$LATCHET")" || parse_rc=$?
parse_err="$(lab_compose exec -T node_a cat /tmp/cd-parse.err 2>/dev/null || true)"
if [ "$parse_rc" -eq 1 ] && [ -z "$parse_err" ] && printf '%s' "$parse_out" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["code"] == "invalid_argument", d
assert d.get("hint"), d
assert d.get("docs_url"), d
' 2>/dev/null; then
    pass_step "json-parse-error"
else
    fail_step "json-parse-error" "rc=$parse_rc err=$parse_err out=$(printf '%s' "$parse_out" | head -c 160)"
fi

result_emitted=1
lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
