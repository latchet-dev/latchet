#!/usr/bin/env bash
# proxy-protocol: a published HTTP service behind HAProxy receives the
# caller's Latchet identity through a PROXY protocol version 2 header.
#
# The service node writes the header with `expose --proxy-protocol`; HAProxy
# reads the 0xE0/0xE1 TLVs and turns them into request headers. The scenario
# also sends a forged X-Latchet-Node header and asserts the proxy replaced it.
# The header is TCP over IPv6: the source HAProxy reports is the caller's
# overlay IPv6 address, which the scenario compares with the caller's status.
#
# Usage: lab/scenarios/proxy-protocol.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="proxy-protocol"
IMAGE="haproxy:3.0"
LATCHET="$(lab_binary latchet)"
SECRETS="$LAB_SECRETS_DIR"
detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

cleanup() {
    if [ "${PROXY_PROTOCOL_KEEP:-0}" = "1" ]; then
        docker logs ${LATCHET_LAB_PROJECT}-a1-haproxy > "$LAB_WORK_DIR/a1-haproxy.log" 2>&1 || true
        return
    fi
    docker rm -f ${LATCHET_LAB_PROJECT}-a1-haproxy >/dev/null 2>&1 || true
    for service in node_e node_a; do
        lab_compose exec -T "$service" sh -c 'pkill -9 -f "[l]atchet up" >/dev/null 2>&1; pkill -9 -f "[a]1-backend" >/dev/null 2>&1; true' >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

lab_reset
if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
pass_step "control-plane"

wait_registered() {
    local service="$1" state="$2" deadline=$((SECONDS + 60))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T "$service" "$LATCHET" --json --state-dir "$state" status 2>/dev/null | grep -q '"state": "registered"'; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# The service node and the local backend.
lab_compose exec -T node_e sh -c 'rm -rf /tmp/a1-publisher /tmp/a1-backend.py /tmp/a1-backend.log' >/dev/null 2>&1 || true
lab_compose exec -T node_e sh -c 'cat > /tmp/a1-backend.py' <<'PY'
import http.server, json
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({k.lower(): v for k, v in self.headers.items()}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
http.server.HTTPServer(('127.0.0.1', 18080), Handler).serve_forever()
PY
lab_exec_detached node_e sh -c 'python3 /tmp/a1-backend.py >/tmp/a1-backend.log 2>&1'
sleep 1
if lab_compose exec -T node_e python3 -c 'import socket; s=socket.create_connection(("127.0.0.1",18080),1); s.close()' >/dev/null 2>&1; then
    pass_step "backend"
else
    fail_step "backend" "the local HTTP backend did not start"
fi

lab_exec_detached node_e sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --state-dir /tmp/a1-publisher --name publisher >/tmp/a1-publisher.out 2>/tmp/a1-publisher.log"
if wait_registered node_e /tmp/a1-publisher; then pass_step "publisher"; else
    fail_step "publisher" "the publishing node did not register"
fi

# HAProxy in the publishing node's network namespace.
cat > "$SECRETS/a1-haproxy.cfg" <<'CFG'
global
    log stdout format raw local0

defaults
    mode http
    timeout connect 5s
    timeout client 30s
    timeout server 30s

frontend latchet
    bind :18081 accept-proxy
    http-request del-header X-Latchet-Node
    http-request del-header X-Latchet-Tags
    http-request set-header X-Latchet-Node %[fc_pp_tlv(0xE0)]
    http-request set-header X-Latchet-Tags %[fc_pp_tlv(0xE1)]
    http-request del-header X-Latchet-Src
    http-request set-header X-Latchet-Src %[src]
    default_backend app

backend app
    server app 127.0.0.1:18080
CFG
docker rm -f ${LATCHET_LAB_PROJECT}-a1-haproxy >/dev/null 2>&1 || true
if docker run -d --name ${LATCHET_LAB_PROJECT}-a1-haproxy --network container:${LATCHET_LAB_PROJECT}-node-e \
    -v "$SECRETS/a1-haproxy.cfg":/usr/local/etc/haproxy/haproxy.cfg:ro "$IMAGE" >/dev/null 2>&1; then
    pass_step "haproxy"
else
    fail_step "haproxy" "the proxy container did not start"
fi
sleep 1

expose_out="$(lab_compose exec -T node_e "$LATCHET" --state-dir /tmp/a1-publisher expose add 18081 --target 127.0.0.1:18081 --proxy-protocol --json 2>&1)"
if printf '%s' "$expose_out" | grep -q '"overlay_port"'; then pass_step "publish"; else
    fail_step "publish" "$(printf '%s' "$expose_out" | tail -1)"
fi

lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --state-dir /tmp/a1-client --name client >/tmp/a1-client.out 2>/tmp/a1-client.log"
if wait_registered node_a /tmp/a1-client; then pass_step "client"; else
    fail_step "client" "the calling node did not register"
fi
lab_exec_detached node_a sh -c "$LATCHET --state-dir /tmp/a1-client forward add 18443 publisher:18081 >/tmp/a1-forward.out 2>&1"
forward_up=false
deadline=$((SECONDS + 30))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_compose exec -T node_a python3 -c 'import socket; s=socket.create_connection(("127.0.0.1",18443),1); s.close()' >/dev/null 2>&1; then
        forward_up=true
        break
    fi
    sleep 0.5
done
if [ "$forward_up" = true ]; then pass_step "forward"; else
    fail_step "forward" "$(lab_compose exec -T node_a cat /tmp/a1-forward.out 2>/dev/null | tail -1)"
fi

reply=""
for _ in $(seq 1 20); do
    reply="$(lab_compose exec -T node_a curl -sS -H 'X-Latchet-Node: forged' -H 'X-Latchet-Tags: forged' http://127.0.0.1:18443/ 2>/dev/null | tail -1)"
    if printf '%s' "$reply" | grep -q 'x-latchet-node'; then
        break
    fi
    sleep 0.5
done
if printf '%s' "$reply" | grep -q '"x-latchet-node": "client"'; then
    pass_step "node-name"
else
    fail_step "node-name" "reply=$reply"
fi
client_ip6="$(lab_compose exec -T node_a "$LATCHET" --json --state-dir /tmp/a1-client status 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("ip6") or "")' 2>/dev/null | tail -1)"
seen_src="$(printf '%s' "$reply" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("x-latchet-src",""))' 2>/dev/null | tail -1)"
if [ -n "$client_ip6" ] && [ "$seen_src" = "$client_ip6" ]; then
    pass_step "source-ip6"
else
    fail_step "source-ip6" "the proxy saw source '$seen_src', the caller's ip6 is '$client_ip6'"
fi
if printf '%s' "$reply" | grep -q 'forged'; then
    fail_step "forged-header" "the client's forged header reached the backend: $reply"
else
    pass_step "forged-header"
fi

if [ "$ok" = true ]; then lab_result "$SCENARIO" true "$detail"; else lab_result "$SCENARIO" false "$detail"; fi
[ "$ok" = true ]
