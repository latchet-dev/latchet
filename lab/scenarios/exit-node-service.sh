#!/usr/bin/env bash
# exit-node-service: `latchet set exit-node on` sends the traffic of a machine
# with the installed service through an exit router, with the service start
# command unchanged.
#
# The systemd container gets Latchet from get.sh with --tun. node_d (behind
# router_d) is the exit router. A throwaway container on the WAN is the systemd
# container's default gateway. It also owns the "public" address 203.0.113.9 (a
# documentation range, which an exit route does not refuse) and answers there
# with the source address it sees. The systemd container reaches the rest of the
# WAN, the control plane and relay included, only through its default route: a
# daemon whose own sockets followed the exit route would cut itself off.
#
# Steps:
#   install       get.sh installs the service, which runs the plain start command
#   off           an approved exit route alone changes nothing: the machine keeps
#                 its own source address, no socket is marked, and routes prints
#                 the command that turns the exit node on
#   on            the setting takes effect in the running process: the public
#                 address sees the exit router, a connection opened before stays
#                 open, and none of the daemon's own packets enter the device.
#                 Someone connected from the public side stays connected, and
#                 can connect again
#   address-change  a second address of the machine answers too, and loses its
#                 rule with the address
#   strict-reverse-path  the same with rp_filter=1 on the interface
#   killed        a killed daemon leaves no second set of rules behind
#   restart       the same after a service restart
#   route-lost    the machine uses its own connection while no exit route is
#                 approved, and the exit router again once it is
#   tun-off       set tun off removes the routing and status says what is missing
#   set-off       the rules and the table are gone and the machine has its own
#                 source address again
#   no-capability a daemon that may not mark its sockets refuses the setting and
#                 keeps the old one
#
# Usage: lab/scenarios/exit-node-service.sh
set -euo pipefail
# shellcheck source=/dev/null
source "$(dirname "$0")/../lib.sh"

SCENARIO=exit-node-service
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
SUFFIX=$(sed -n 's/^pub const DOMAIN_SUFFIX: &str = "\(.*\)";/\1/p' "$ROOT_DIR/crates/latchet-proto/src/naming.rs")
PUBLIC_IP=203.0.113.9
PUBLIC_HOST_IP="${LAB_NET_WAN}.60"
PUBLIC_HOST="${LATCHET_LAB_PROJECT}-exit-public-host"
EXIT_WAN="${LAB_NET_WAN}.13"
OWN_WAN="${LAB_NET_WAN}.40"
SECOND_WAN="${LAB_NET_WAN}.45"
TABLE=19540
EXIT_STATE=/tmp/ens-exit
UNIT=/etc/systemd/system/latchet.service.d/installer.conf
step=setup
work=
fixture=

# Unlike a leading "!", this stops the scenario under errexit.
not() { if "$@"; then return 1; fi; }
s() { lab_compose exec -T systemd "$@"; }

cleanup() {
    local result=$?
    if [ "$result" -ne 0 ]; then
        s /usr/local/bin/latchet status --state-dir /var/lib/latchet >&2 || true
        s sh -c "ip -4 rule show; ip -4 route show; ip -4 route show table $TABLE" >&2 || true
        s journalctl -u latchet --no-pager -n 40 >&2 || true
    fi
    s systemctl stop latchet.service >/dev/null 2>&1 || true
    lab_compose exec -T node_d "$LATCHET" --state-dir "$EXIT_STATE" down >/dev/null 2>&1 || true
    lab_compose exec -T router_d ip route del "$PUBLIC_IP/32" >/dev/null 2>&1 || true
    docker rm -f "$PUBLIC_HOST" >/dev/null 2>&1 || true
    if [ -n "$fixture" ]; then
        # shellcheck disable=SC2016
        lab_compose exec -T node_wan sh -c '
            if [ -r "$1/http.pid" ]; then kill "$(cat "$1/http.pid")"; fi
        ' sh "$fixture" >/dev/null 2>&1 || true
    fi
    if [ -n "$work" ]; then rm -r -- "$work"; fi
    if [ "$result" -eq 0 ]; then
        lab_result "$SCENARIO" true 'the installed service switches the exit node on and off live, keeps it across a restart and restores the machine'
    else
        lab_result "$SCENARIO" false "failed at $step"
    fi
}
trap cleanup EXIT

key() { lab_control_key_create "${lock_args[@]}" "$@" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])'; }

# Evaluate an expression over the status of the installed node as `d`.
status() {
    s /usr/local/bin/latchet status --json --state-dir /var/lib/latchet |
        python3 -c 'import json,sys; d = json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"
}

wait_for() { # EXPECTED COMMAND...: until COMMAND prints EXPECTED
    local expected=$1 actual=
    shift
    for _ in $(seq 1 60); do
        actual=$("$@" 2>/dev/null) || true
        if [ "$actual" = "$expected" ]; then return 0; fi
        sleep 1
    done
    echo "$*: expected [$expected], got [$actual]" >&2
    return 1
}

exit_state() { status 'd["exit_node"]["state"]'; }
control_state() { status 'd["control"]["state"]'; }
main_pid() { s systemctl show -p MainPID --value latchet | tr -d '\r'; }
# The source address the public host reports for this machine.
seen_as() { s curl -sS -m 10 "http://$PUBLIC_IP:8080/" | tr -d '\r\n'; }
exit_routing() { s sh -c "ip -4 rule show | grep -E '^327(00|05|10):'; ip -4 route show table $TABLE 2>/dev/null; true"; }
marked_sockets() { s ss -Htunape | grep latchet | grep -c 'fwmark:0x4c54' || true; }
plain_command() { s grep -Fxq 'ExecStart=/usr/local/bin/latchet up --state-dir /var/lib/latchet --json' "$UNIT"; }

apply_policy() { # ROUTES-JSON
    local id
    printf '{"rules": [{"src": ["tag:client"], "dst": ["tag:router"], "ports": ["tcp:7777"]}], "tests": [], "endpoints": [], "routes": %s}\n' "$1" \
        > "$LAB_SECRETS_DIR/ens-policy.json"
    id=$(lab_compose exec -T node_wan "$SERVER" --json --data "$LATCHET_LAB_DATA" admin policy propose /lab-secrets/ens-policy.json |
        python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
    lab_embedded_policy_apply "$SERVER" "$LATCHET_LAB_DATA" "$id" "${lock_args[@]}" >/dev/null
}
exit_route='[{"name": "exit", "via": "node:ens-exit", "targets": ["0.0.0.0/0"], "ports": ["tcp:8080"], "src": ["tag:client"]}]'

# Holds a connection to an echo server: TAG SOURCE HOST PORT. It creates
# /tmp/ens-TAG-open after the first answer. Once that file is removed, it asks
# again on the same connection and creates /tmp/ens-TAG-kept.
HOLD='
import os, socket, sys, time
tag, source, host, port = sys.argv[1:]
for _ in range(60):
    try:
        conn = socket.create_connection((host, int(port)), 5, (source, 0) if source != "0.0.0.0" else None)
        break
    except OSError:
        time.sleep(1)
conn.settimeout(20)
def ask(text):
    conn.sendall(text)
    assert conn.recv(64) == text
ask(b"before")
open(f"/tmp/ens-{tag}-open", "w").close()
while os.path.exists(f"/tmp/ens-{tag}-open"):
    time.sleep(0.2)
ask(b"after")
open(f"/tmp/ens-{tag}-kept", "w").close()
'
# The public side: a connection from 203.0.113.9 to the client, which has only
# its default route back.
held_by_public() { docker exec "$PUBLIC_HOST" sh -c "test -e /tmp/ens-$1-$2 && echo $2"; }
hold_inbound() { # TAG
    docker exec -d "$PUBLIC_HOST" python3 -c "$HOLD" "$1" "$PUBLIC_IP" "$OWN_WAN" 7070
    wait_for open held_by_public "$1" open
}
inbound() { # ADDRESS: prints ok when a new connection is answered
    docker exec "$PUBLIC_HOST" python3 -c '
import socket, sys
conn = socket.create_connection((sys.argv[2], 7070), 10, (sys.argv[1], 0))
conn.sendall(b"ok")
print(conn.recv(64).decode())
' "$PUBLIC_IP" "$1"
}
check_inbound() { # TAG
    docker exec "$PUBLIC_HOST" rm "/tmp/ens-$1-open"
    wait_for kept held_by_public "$1" kept
    [ "$(inbound "$OWN_WAN")" = ok ]
}

lab_reset
lab_systemd_boot
lab_systemd_resolved_up
lab_network_init
lab_server_start
mapfile -t lock_args < <(lab_lock_args)

step=release-fixture
wan_base="http://$LATCHET_LAB_WAN_IP:8088"
work=$(mktemp -d "$LAB_SECRETS_DIR/exit-node-service.XXXXXXXX")
chmod 0755 "$work"
fixture="/lab-secrets/${work##*/}"
mkdir -p "$work/http/real" "$work/image"
lab_compose exec -T node_wan cp "$LATCHET" "$fixture/image/latchet"
lab_compose exec -T node_wan chmod 0755 "$fixture/image/latchet"
docker run --rm --name "${LATCHET_LAB_PROJECT}-exit-node-stage" \
    -v "$ROOT_DIR:/src:ro" -v "$work:/fixture" -w /src \
    -e INSTALLER_DIST=/fixture/http/real "$LATCHET_LAB_IMAGE" bash -ec '
        scripts/build-release.sh --stage-installer x86_64-unknown-linux-gnu /fixture/image/latchet
        ssh-keygen -q -t ed25519 -N "" -f /fixture/lab.key
        printf "release@latchet.dev namespaces=\"latchet-release\" %s\n" "$(cut -d" " -f1,2 /fixture/lab.key.pub)" > /fixture/lab.signers
        SIGN_KEY=/fixture/lab.key SIGN_PUBLIC_KEY=/fixture/lab.signers \
            scripts/build-release.sh --finalize-installer
        chmod 0644 /fixture/http/real/*
    ' >/dev/null
# shellcheck disable=SC2016
lab_exec_detached node_wan sh -c '
    printf "%s\n" "$$" > "$1/http.pid"
    exec python3 -m http.server 8088 --bind "$2" --directory "$1/http"
' sh "$fixture" "$LATCHET_LAB_WAN_IP"
lab_compose exec -T node_wan curl --retry 10 --retry-connrefused --retry-delay 1 -fsS "$wan_base/real/get.sh" -o /dev/null

step=public-host
docker rm -f "$PUBLIC_HOST" >/dev/null 2>&1 || true
docker run -d --name "$PUBLIC_HOST" --network "${LATCHET_LAB_PROJECT}_wan" --ip "$PUBLIC_HOST_IP" \
    --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 "$LATCHET_LAB_IMAGE" sleep infinity >/dev/null
docker exec "$PUBLIC_HOST" ip addr add "$PUBLIC_IP/32" dev lo
docker exec -i "$PUBLIC_HOST" sh -c 'cat > /tmp/whoami.py' <<'PY'
import http.server, sys

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.client_address[0].encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

http.server.ThreadingHTTPServer((sys.argv[1], 8080), Handler).serve_forever()
PY
docker exec -d "$PUBLIC_HOST" python3 /tmp/whoami.py "$PUBLIC_IP"
lab_compose exec -T router_d ip route replace "$PUBLIC_IP/32" via "$PUBLIC_HOST_IP"
# Leave the systemd container only its default route. Redirects would teach it
# the direct path to its neighbours again.
device=$(lab_iface_for_addr systemd "$OWN_WAN")
# shellcheck disable=SC2016
s sh -euc 'for file in /proc/sys/net/ipv4/conf/*/accept_redirects; do echo 0 > "$file"; done'
s ip route replace "$PUBLIC_HOST_IP/32" dev "$device"
s ip route replace default via "$PUBLIC_HOST_IP" dev "$device"
s ip route del "${LAB_NET_WAN}.0/24" dev "$device"
wait_for "$OWN_WAN" seen_as
lab_exec_detached systemd python3 -c '
import socketserver
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(64):
            self.request.sendall(data)
socketserver.ThreadingTCPServer(("0.0.0.0", 7070), Echo).serve_forever()
'

step=exit-router
key --tags router | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/ens-exit.token'
lab_exec_detached node_d sh -c "LATCHET_JOIN=\$(cat /lab-secrets/ens-exit.token) exec $LATCHET up --name ens-exit --router --state-dir $EXIT_STATE >/tmp/ens-exit.log 2>&1"
lab_exec_detached node_d python3 -c '
import socket
server = socket.create_server(("127.0.0.1", 7777))
while True:
    conn, _ = server.accept()
    while data := conn.recv(64):
        conn.sendall(data)
'
expose_echo() {
    lab_compose exec -T node_d "$LATCHET" --state-dir "$EXIT_STATE" expose add 7777 --target 127.0.0.1:7777 >/dev/null 2>&1 && echo ok
}
wait_for ok expose_echo

step=install
# Read the key from stdin, then fetch the installer on its own stdin.
# shellcheck disable=SC2016
key --tags client | s sh -c '
    IFS= read -r LATCHET_JOIN
    export LATCHET_JOIN LATCHET_DOWNLOAD_BASE="$1"
    curl -fsSL "$1/get.sh" | sh -s -- --name ens-client --tun
' sh "$wan_base/real" >/dev/null
wait_for registered control_state
wait_for tun status 'd["access"]["mode"]'
plain_command

step=off
[ "$(status 'd["settings"]["exit_node"]')" = False ]
apply_policy "$exit_route"
offers() { s latchet routes | grep -Fo 'run latchet set exit-node on'; }
wait_for 'run latchet set exit-node on' offers
[ "$(exit_state)" = off ]
[ "$(seen_as)" = "$OWN_WAN" ]
[ -z "$(exit_routing)" ]
[ "$(marked_sockets)" = 0 ]

step=on
# A connection over Latchet that is open while the setting changes.
lab_exec_detached systemd python3 -c "$HOLD" overlay 0.0.0.0 "ens-exit.$SUFFIX" 7777
held_by_client() { s sh -c "test -e /tmp/ens-overlay-$1 && echo $1"; }
wait_for open held_by_client open
hold_inbound first
s iptables -I OUTPUT -o latchet0 -d "${LAB_NET_WAN}.0/24"
own_packets_in_tunnel() { s iptables -L OUTPUT -n -v -x | awk '/latchet0/ {print $1; exit}'; }
pid=$(main_pid)
s latchet set exit-node on
wait_for active exit_state
wait_for "$EXIT_WAN" seen_as
s latchet status | grep -Eq '^exit +.*ens-exit'
[ "$(main_pid)" = "$pid" ]
[ "$(marked_sockets)" -gt 0 ]
s rm /tmp/ens-overlay-open
wait_for kept held_by_client kept
check_inbound first
# A program that picks the machine's own address stays outside the exit.
[ "$(s curl -sS -m 10 --interface "$OWN_WAN" "http://$PUBLIC_IP:8080/" | tr -d '\r\n')" = "$OWN_WAN" ]
# Long enough for the daemon to notice a control connection that went silent.
sleep 45
[ "$(control_state)" = registered ]
[ "$(seen_as)" = "$EXIT_WAN" ]
[ "$(own_packets_in_tunnel)" = 0 ]

step=address-change
own_rules() { s sh -c "ip -4 rule show pref 32705 | awk '{print \$3}' | sort | xargs"; }
[ "$(own_rules)" = "$OWN_WAN" ]
s ip addr add "$SECOND_WAN/24" dev "$device" noprefixroute
wait_for "$OWN_WAN $SECOND_WAN" own_rules
[ "$(inbound "$SECOND_WAN")" = ok ]
s ip addr del "$SECOND_WAN/24" dev "$device"
wait_for "$OWN_WAN" own_rules

step=strict-reverse-path
s latchet set exit-node off
s sh -c "echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter; echo 1 > /proc/sys/net/ipv4/conf/$device/rp_filter"
hold_inbound strict
s latchet set exit-node on
wait_for active exit_state
wait_for "$EXIT_WAN" seen_as
check_inbound strict
sleep 45
[ "$(control_state)" = registered ]
[ "$(inbound "$OWN_WAN")" = ok ]

step=killed
s systemctl kill -s KILL latchet
new_process() { [ "$(main_pid)" != "$pid" ] && [ "$(main_pid)" != 0 ] && echo yes; }
wait_for yes new_process
wait_for active exit_state
wait_for "$EXIT_WAN" seen_as
[ "$(own_rules)" = "$OWN_WAN" ]
pid=$(main_pid)

step=restart
s systemctl restart latchet
wait_for active exit_state
wait_for "$EXIT_WAN" seen_as
[ "$(main_pid)" != "$pid" ]
[ "$(control_state)" = registered ]
plain_command

step=route-lost
apply_policy '[]'
wait_for no_route exit_state
wait_for "$OWN_WAN" seen_as
[ -z "$(exit_routing)" ]
apply_policy "$exit_route"
wait_for active exit_state
wait_for "$EXIT_WAN" seen_as

step=tun-off
s latchet set tun off
wait_for not_working exit_state
[ -z "$(exit_routing)" ]
[ "$(seen_as)" = "$OWN_WAN" ]
s latchet status | grep -Eq '^exit +.*latchet set tun on'
s latchet set tun on
wait_for active exit_state
wait_for "$EXIT_WAN" seen_as

step=set-off
s latchet set exit-node off
[ "$(exit_state)" = off ]
[ -z "$(exit_routing)" ]
[ "$(seen_as)" = "$OWN_WAN" ]
s systemctl restart latchet
wait_for registered control_state
[ "$(exit_state)" = off ]
[ "$(seen_as)" = "$OWN_WAN" ]

step=no-capability
# TUN mode is wanted, but the service may not administer the network.
s sh -c 'printf "[Service]\nAmbientCapabilities=\nCapabilityBoundingSet=\n" > /etc/systemd/system/latchet.service.d/zz-no-capability.conf; systemctl daemon-reload; systemctl restart latchet'
wait_for registered control_state
refused=$(s latchet set exit-node on 2>&1) && exit 1
grep -Fq 'could not mark its own connections' <<<"$refused"
grep -Fq 'CAP_NET_ADMIN' <<<"$refused"
[ "$(status 'd["settings"]["exit_node"]')" = False ]
[ "$(seen_as)" = "$OWN_WAN" ]
