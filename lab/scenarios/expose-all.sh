#!/usr/bin/env bash
# expose-all: `latchet expose add all` publishes every TCP port of a node.
#
# node_a (host) runs services that listen only on 127.0.0.1. node_b (client)
# runs this build, node_b2 (old) the published 0.2.5 CLI, and node_e (outsider)
# joins with a tag the policy does not allow. An SDK gateway on node_wan opens
# two public entries to the host: one to a port published on its own, one to a
# port only `all` covers.
#
# Steps:
#   off-by-default       nothing is reachable before the command runs
#   all-reaches          the client and the 0.2.5 node reach a loopback-only
#                        service, and one that started after the command
#   no-service           a port nothing listens on answers port_not_published
#   policy-denied        the outsider is refused by the policy
#   own-port-wins        a port published on its own keeps its own target
#   own-listeners        ports of the host's forwards and proxy are refused,
#                        also those opened after the command
#   shown                expose list, services, status and policy explain say so
#   ingress              a public entry reaches only the port published by name
#   restart              the setting survives a restart
#   del-all              new connections are refused, the named port stays
#
# Usage: lab/scenarios/expose-all.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

LATCHET="$(lab_binary latchet)"
SDK="$(lab_binary node-sdk)"
SCENARIO=expose-all
PUBLIC_IP="$LATCHET_LAB_WAN_IP"
OLD_RELEASE=0.2.5
OLD_CLI=/tmp/latchet-$OLD_RELEASE
SVC=18801
LATER=18802
NAMED=18803
NAMED_TARGET=18804
EMPTY=18805
FWD_BEFORE=18811
FWD_AFTER=18812
PUB_NAMED=8443
PUB_ALL=8444

detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }
check() { # STEP WHAT COMMAND... : records a failure, returns the outcome
    local step="$1" what="$2"
    shift 2
    if "$@"; then return 0; fi
    fail_step "$step" "$what"
    return 1
}

cli() { # SERVICE NAME ARGS...
    local service="$1" name="$2" binary="$LATCHET"
    shift 2
    [ "$name" = old ] && binary="$OLD_CLI"
    lab_compose_timeout 30 exec -T "$service" "$binary" --state-dir "/tmp/ea-$name" "$@"
}

stop_daemon() { # SERVICE NAME
    cli "$1" "$2" down >/dev/null 2>&1 || true
    lab_compose exec -T "$1" sh -c "pkill -9 -f '[l]atchet.* up --name $2 ' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
}

cleanup() {
    stop_daemon node_a host
    stop_daemon node_b client
    stop_daemon node_b2 old
    stop_daemon node_e outsider
    local service
    for service in node_wan node_a node_b node_b2 node_e; do
        lab_stop_helpers "$service"
    done
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}
trap cleanup EXIT

give_up() { fail_step "$1" "$2"; exit 1; }

start_daemon() { # SERVICE NAME TOKEN
    local binary="$LATCHET" deadline=$((SECONDS + 60))
    [ "$2" = old ] && binary="$OLD_CLI"
    lab_exec_detached "$1" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/$3.token) exec $binary up --name $2 --state-dir /tmp/ea-$2 >/tmp/ea-$2.log 2>&1"
    until cli "$1" "$2" status --json 2>/dev/null | python3 -c '
import json, sys
sys.exit(json.load(sys.stdin)["control"]["state"] != "registered")' 2>/dev/null; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            lab_compose exec -T "$1" tail -20 "/tmp/ea-$2.log" >&2 2>/dev/null || true
            return 1
        fi
        sleep 0.5
    done
}

serve() { # PORT : a service on 127.0.0.1 of node_a that answers with its port
    lab_exec_detached node_a python3 -c '
import socketserver, sys
class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        body = b"svc-" + sys.argv[1].encode()
        try:
            self.request.recv(4096)
        except OSError:
            pass
        head = b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body)
        self.wfile.write(head + body)
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
' "$1"
}

dial_code() { # SERVICE NAME PORT -> ok, or the error code of a connection to host:PORT
    cli "$1" "$2" doctor --connect "host:$3" --json 2>/dev/null | python3 -c '
import json, sys
want = "host:" + sys.argv[1]
def walk(value):
    if isinstance(value, dict):
        if want in str(value.get("name", "")):
            yield value
        for inner in value.values():
            yield from walk(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from walk(inner)
for found in walk(json.load(sys.stdin)):
    print(found.get("code") or found["verdict"])
    break
' "$3"
}

expect_code() { # SERVICE NAME PORT CODE
    local seen="" deadline=$((SECONDS + 20))
    while [ "$SECONDS" -lt "$deadline" ]; do
        seen="$(dial_code "$1" "$2" "$3")"
        [ "$seen" = "$4" ] && return 0
        sleep 0.5
    done
    echo "$SCENARIO: $2 to host:$3 gave '$seen', expected '$4'" >&2
    return 1
}

answers() { # SERVICE LOCAL_PORT TEXT : the body behind a local port
    local deadline=$((SECONDS + 20))
    while [ "$SECONDS" -lt "$deadline" ]; do
        [ "$(lab_compose exec -T "$1" curl -sS -m 5 "http://127.0.0.1:$2/" 2>/dev/null)" = "$3" ] && return 0
        sleep 0.5
    done
    return 1
}

explain() { # PORT : whether the host's own policy_explain calls the port published
    lab_compose exec -T node_a python3 - "$1" <<'PY' 2>/dev/null
import json, socket, struct, sys
request = json.dumps({"v": 2, "id": 1, "method": "policy_explain",
                      "params": {"src": "client", "dst": "host", "port": sys.argv[1]}}).encode()
with socket.socket(socket.AF_UNIX) as sock:
    sock.settimeout(10)
    sock.connect("/tmp/ea-host/daemon.sock")
    sock.sendall(struct.pack(">I", len(request)) + request)
    reader = sock.makefile("rb")
    size = struct.unpack(">I", reader.read(4))[0]
    print(json.loads(reader.read(size))["result"]["published"])
PY
}

public_body() { lab_compose exec -T node_wan curl -sS -m 5 "http://$PUBLIC_IP:$1/" 2>/dev/null; }

if lab_cloud_mode; then
    give_up setup "the public entry step needs LAB_SERVER=embedded"
fi
lab_reset
lab_network_init && lab_server_start || give_up setup "the control plane did not start"
mapfile -t lock_args < <(lab_lock_args)
for service in node_a node_b node_b2 node_e; do
    lab_compose exec -T "$service" sh -c 'rm -rf /tmp/ea-*; true'
done
for pair in host:ea-host user:ea-user other:ea-other gateway:ea-gw; do
    lab_control_key_create --tags "${pair%%:*}" --reusable "${lock_args[@]}" |
        python3 -c 'import json,sys; print(json.load(sys.stdin)["token"],end="")' |
        lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/${pair#*:}.token"
done

old_binary="$(lab_old_node_binary "$OLD_RELEASE")" \
    && docker cp "$old_binary" "${LATCHET_LAB_PROJECT}-node-b2:$OLD_CLI" >/dev/null \
    && lab_compose exec -T node_b2 chmod 0755 "$OLD_CLI" \
    || give_up setup "the $OLD_RELEASE CLI could not be fetched"
start_daemon node_a host ea-host || give_up setup "host did not register"
start_daemon node_b client ea-user || give_up setup "client did not register"
start_daemon node_b2 old ea-user || give_up setup "the $OLD_RELEASE node did not register"
start_daemon node_e outsider ea-other || give_up setup "outsider did not register"
lab_exec_detached node_wan sh -c "LATCHET_JOIN=\$(cat /lab-secrets/ea-gw.token) $SDK --name gw --mode gateway >/tmp/ea-gw.out 2>/tmp/ea-gw.log"
lab_wait_for_text node_wan /tmp/ea-gw.out "gateway-ready" 60 || give_up setup "the gateway did not start"

lab_compose exec -T node_wan sh -c 'cat > /tmp/ea-policy.json' <<EOF
{"rules": [{"src": ["tag:user"], "dst": ["tag:host"], "ports": ["tcp:1-65535"]},
           {"src": ["tag:host"], "dst": ["tag:user"], "ports": ["tcp:1-65535"]},
           {"src": ["tag:other"], "dst": ["tag:host"], "ports": ["tcp:9"]}],
 "tests": [],
 "endpoints": [
   {"name": "named", "gateway": "node:gw", "listen": "tcp:$PUB_NAMED", "target": "node:host",
    "port": "tcp:$NAMED", "allow_cidrs": ["$PUBLIC_IP/32"], "expires_at": null},
   {"name": "unnamed", "gateway": "node:gw", "listen": "tcp:$PUB_ALL", "target": "node:host",
    "port": "tcp:$SVC", "allow_cidrs": ["$PUBLIC_IP/32"], "expires_at": null}]}
EOF
proposal="$(lab_control_policy_propose /tmp/ea-policy.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
[ -n "$proposal" ] && lab_control_policy_apply "$proposal" "${lock_args[@]}" >/dev/null \
    || give_up setup "the policy was not applied"

for port in "$SVC" "$NAMED" "$NAMED_TARGET"; do serve "$port"; done
cli node_a host expose add "$NAMED" "127.0.0.1:$NAMED_TARGET" >/dev/null || give_up setup "expose add $NAMED failed"
cli node_a host forward add "$FWD_BEFORE" client:9 >/dev/null || give_up setup "forward add failed"
cli node_b client forward add 28801 "host:$SVC" >/dev/null
cli node_b2 old forward add 28801 "host:$SVC" >/dev/null
cli node_b client forward add 28803 "host:$NAMED" >/dev/null

if check off-by-default "a port was reachable" expect_code node_b client "$SVC" port_not_published \
    && check off-by-default "the named port failed" expect_code node_b client "$NAMED" ok; then
    pass_step off-by-default
fi

said="$(cli node_a host expose add all)" || give_up all-reaches "expose add all failed: $said"
grep -qF "127.0.0.1" <<<"$said" && grep -qF "latchet expose del all" <<<"$said" \
    || fail_step all-reaches "the output does not explain the effect: $said"
serve "$LATER"
if check all-reaches "client" answers node_b 28801 "svc-$SVC" \
    && check all-reaches "$OLD_RELEASE node" answers node_b2 28801 "svc-$SVC" \
    && check all-reaches "a service started later" expect_code node_b client "$LATER" ok; then
    pass_step all-reaches
fi
if check no-service "client" expect_code node_b client "$EMPTY" port_not_published \
    && check no-service "$OLD_RELEASE node" expect_code node_b2 old "$EMPTY" port_not_published; then
    pass_step no-service
fi
check policy-denied "outsider" expect_code node_e outsider "$SVC" policy_denied && pass_step policy-denied
check own-port-wins "the named port lost its target" answers node_b 28803 "svc-$NAMED_TARGET" && pass_step own-port-wins

cli node_a host forward add "$FWD_AFTER" client:9 >/dev/null || fail_step own-listeners "forward add failed"
proxy_port="$(cli node_a host proxy --json | python3 -c '
import json, sys
from urllib.parse import urlsplit
print(urlsplit(json.load(sys.stdin)["http_url"]).port)')"
listeners_ok=true
for port in "$FWD_BEFORE" "$FWD_AFTER" "$proxy_port"; do
    # The listener answers locally, so a refusal is not for want of a service.
    lab_compose exec -T node_a python3 -c 'import socket,sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 3)' "$port" 2>/dev/null \
        || { fail_step own-listeners "nothing listens on $port"; listeners_ok=false; }
    check own-listeners "port $port" expect_code node_b client "$port" port_not_published || listeners_ok=false
done
[ "$listeners_ok" = true ] && pass_step own-listeners

line="all TCP ports -> 127.0.0.1"
explained="$(explain "tcp:$SVC") $(explain "tcp:$FWD_AFTER")"
if cli node_a host expose list | grep -qF "$line" \
    && cli node_a host services | grep -qF "$line" \
    && cli node_a host status | grep -qF "$line" \
    && cli node_a host expose list --json | python3 -c 'import json,sys; sys.exit(not any(e.get("all") for e in json.load(sys.stdin)["expose"]))' \
    && [ "$explained" = "True False" ]; then
    pass_step shown
else
    fail_step shown "a list does not show it; explain said $explained"
fi

deadline=$((SECONDS + 20))
until [ "$(public_body "$PUB_NAMED")" = "svc-$NAMED_TARGET" ] || [ "$SECONDS" -ge "$deadline" ]; do sleep 0.5; done
if [ "$(public_body "$PUB_NAMED")" != "svc-$NAMED_TARGET" ]; then
    fail_step ingress "the port published on its own does not answer"
elif [ -n "$(public_body "$PUB_ALL")" ]; then
    fail_step ingress "a port only expose add all covers is public"
elif ! lab_compose exec -T node_wan grep -qF '"result":"not_published"' /tmp/ea-gw.out; then
    fail_step ingress "the refusal was not recorded"
else
    pass_step ingress
fi

stop_daemon node_a host
if ! start_daemon node_a host ea-host; then
    fail_step restart "host did not register again"
elif check restart "client" answers node_b 28801 "svc-$SVC"; then
    pass_step restart
fi

if cli node_a host expose del all >/dev/null \
    && check del-all "still reachable" expect_code node_b client "$SVC" port_not_published \
    && check del-all "the named port stopped" expect_code node_b client "$NAMED" ok \
    && ! cli node_a host status | grep -qF "$line"; then
    stop_daemon node_a host
    if start_daemon node_a host ea-host \
        && check del-all "back after a restart" expect_code node_b client "$SVC" port_not_published; then
        pass_step del-all
    fi
else
    fail_step del-all "expose del all did not take effect"
fi
