#!/usr/bin/env bash
# release-upgrade: a device goes from release 0.2.7 to this build and back on
# the same state directory, without a join key.
#
# both1 (node_a, TUN mode) is set up with the published 0.2.7 command, with a
# published port and a forward. After every change of the binary it must be the
# same node, reach db by name, and still have its port and its forward.
#
# Steps:
#   release     the device works with 0.2.7
#   upgrade     this build takes the state over; status keeps every field, and
#               the routes and the resolver settings are the ones of 0.2.7
#   downgrade   0.2.7 takes it back
#   second      with this build again, the device joins a second network
#   downgrade-second  0.2.7 goes on with the first network only
#   return      this build is back in both networks, with the same identities
#
# Usage: lab/scenarios/release-upgrade.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="release-upgrade"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
OLD_BINARY="$(lab_old_node_binary 0.2.7)" || { echo "release 0.2.7 is not available" >&2; exit 1; }
OLD=/tmp/latchet-0.2.7
DATA="$LATCHET_LAB_DATA"
DATA2=/tmp/srv-second
STATE=/tmp/rup-state
SUFFIX1=one.rup.example
SUFFIX2=two.rup.example

detail=""
ok=true
check() { # STEP PROBLEMS
    if [ -z "$2" ]; then detail+="$1:ok;"; else
        detail+="$1:FAIL($(printf '%s' "$2" | tr '\n' ' ' | head -c 600));"; ok=false
    fi
}
run_on() { local service="$1"; shift; lab_compose exec -T "$service" "$@"; }
admin1() { run_on node_wan "$SERVER" --json --data "$DATA" admin "$@"; }
admin2() { run_on node_wan "$SERVER" --json --data "$DATA2" admin "$@"; }
json_field() { python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null; }

cleanup() {
    [ "$ok" = true ] || run_on node_a sh -c 'tail -60 /tmp/rup-both1.log' >&2 2>/dev/null || true
    for service in node_a node_a2 node_b; do
        run_on "$service" "$LATCHET" down --state-dir "$STATE" >/dev/null 2>&1 || true
        run_on "$service" sh -c 'pkill -f "[r]up-" >/dev/null 2>&1; true' >/dev/null 2>&1 || true
    done
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}
trap cleanup EXIT
die() { check "$1" "$2"; exit 1; }

wait_for() { # TEXT SECONDS COMMAND...
    local text="$1" deadline=$((SECONDS + $2)) out=""
    shift 2
    while [ "$SECONDS" -lt "$deadline" ]; do
        out="$("$@" 2>/dev/null)"
        [ "$out" = "$text" ] && return 0
        sleep 0.5
    done
    echo "$* gave [$out], not [$text]"
}
ask() { # SERVICE HOST PORT
    run_on "$1" python3 -c '
import socket, sys
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5) as sock:
    print(sock.recv(64).decode().strip())' "$2" "$3" 2>/dev/null | tr -d '\r\n'
}
answer_on() { # SERVICE ADDRESS PORT TEXT
    lab_exec_detached "$1" python3 -u -c '
import socket, sys
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind((sys.argv[1], int(sys.argv[2])))
server.listen(64)
while True:
    conn = server.accept()[0]
    conn.sendall(sys.argv[3].encode() + b"\n")
    conn.close()' "$2" "$3" "$4" rup-answer
}
save_key() { # FILE ADMIN [flags]
    local file="$1" admin="$2"; shift 2
    "$admin" key create "$@" | json_field token | run_on node_wan sh -c "umask 077; cat > /lab-secrets/$file"
}
start_node() { # SERVICE BINARY NAME KEY_FILE|- [flags]
    local service="$1" binary="$2" name="$3" key="$4" join=""
    shift 4
    [ "$key" = - ] || join="LATCHET_JOIN=\$(cat /lab-secrets/$key)"
    lab_exec_detached "$service" sh -c "$join $binary up --name $name --state-dir $STATE $* >/tmp/rup-$name.out 2>>/tmp/rup-$name.log"
}
status_of() { run_on "$1" "$2" --json --state-dir "$STATE" status 2>/dev/null; }
control_state() { status_of "$1" "$2" | python3 -c 'import json, sys; print(json.load(sys.stdin)["control"]["state"])' 2>/dev/null; }
node_id() { status_of node_a "$1" | json_field node; }
# Every path in the status, without the values.
# Without the notice that a newer version exists: only the old one shows it.
shape() {
    status_of node_a "$1" | python3 -c '
import json, sys
def walk(value, path):
    if isinstance(value, dict):
        for key, below in value.items():
            yield path + "." + key
            yield from walk(below, path + "." + key)
    elif isinstance(value, list):
        for below in value:
            yield from walk(below, path + "[]")
status = json.load(sys.stdin)
status.pop("update_available", None)
print("\n".join(sorted(set(walk(status, "")))))'
}
# Without the link-local address, which is new at every start, and the fixed
# address the device has had since it can be in several networks.
routes() {
    run_on node_a sh -c 'ip route show table all; ip -6 route show table all; ip rule; ip -6 rule' 2>/dev/null |
        grep -E 'latchet|lookup' | grep -vE 'fe80:|fd81:a0f3:8d5a:4::1 ' | sort -u
}
resolver() { run_on node_a cat /etc/resolv.conf 2>/dev/null; }

start_both() { start_node node_a "$1" both1 "${2:--}" --tun --dns=resolv-conf; }
stop_both() { # BINARY
    run_on node_a "$1" --state-dir "$STATE" down >/dev/null 2>&1
    local deadline=$((SECONDS + 20))
    while run_on node_a pgrep -f "up --name [b]oth1" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || { echo "it did not stop"; return; }
        sleep 0.3
    done
}
# What must hold with every binary.
works() { # BINARY
    wait_for registered 60 control_state node_a "$1"
    wait_for "$ID" 5 node_id "$1"
    wait_for first 30 ask node_a "db.$SUFFIX1" 8000
    wait_for first 10 ask node_a 127.0.0.1 28001
    wait_for device 20 ask node_b 127.0.0.1 29000
}

lab_reset
lab_network_init && lab_server_start || die server "the first control plane did not start"
mapfile -t lock_args < <(lab_lock_args)
run_on node_wan sh -c "rm -rf $DATA2; $SERVER --json --data $DATA2 init --listen 0.0.0.0:7400 --relay 0.0.0.0:7401 --advertise $LATCHET_LAB_WAN_IP" >/dev/null 2>&1
lab_exec_detached node_wan sh -c "$SERVER --data $DATA2 run >/tmp/server2.out 2>/tmp/server2.log"
deadline=$((SECONDS + 60))
until admin2 status >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$deadline" ] || die server "the second control plane did not start"
    sleep 0.5
done
admin1 suffix set "$SUFFIX1" >/dev/null && admin2 suffix set "$SUFFIX2" >/dev/null || die suffix "it was not set"
run_on node_wan sh -c 'cat > /lab-secrets/rup-policy.json' <<'P'
{"rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}], "tests": [], "endpoints": []}
P
apply_policy() { # ADMIN DATA [lock]
    local id admin="$1" data="$2"; shift 2
    id="$("$admin" policy propose /lab-secrets/rup-policy.json | json_field id)"
    lab_embedded_policy_apply "$SERVER" "$data" "$id" "$@" >/dev/null
}
save_key rup-both admin1 --tags client "${lock_args[@]}"
save_key rup-db admin1 --tags db "${lock_args[@]}"
save_key rup-two admin2 --tags client
save_key rup-two-db admin2 --tags db
docker cp "$OLD_BINARY" "${LATCHET_LAB_PROJECT}-node-a:$OLD" >/dev/null 2>&1 || die release "0.2.7 was not copied"
run_on node_a "$OLD" --version | grep -q '0\.2\.7' || die release "not 0.2.7"
answer_on node_b 0.0.0.0 8000 first
answer_on node_a2 0.0.0.0 8000 second
answer_on node_a 127.0.0.1 9000 device
start_node node_b "$LATCHET" db rup-db --expose 8000
start_node node_a2 "$LATCHET" db rup-two-db --expose 8000
start_both "$OLD" rup-both
problem="$(wait_for registered 60 control_state node_a "$OLD"
    wait_for registered 60 control_state node_b "$LATCHET"
    wait_for registered 60 control_state node_a2 "$LATCHET")"
[ -z "$problem" ] || die release "$problem"
apply_policy admin1 "$DATA" "${lock_args[@]}" || die policy "first"
apply_policy admin2 "$DATA2" || die policy "second"
run_on node_a "$OLD" --state-dir "$STATE" expose add 9000 >/dev/null 2>&1
run_on node_a "$OLD" --state-dir "$STATE" forward add 28001 "db.$SUFFIX1:8000" >/dev/null 2>&1
run_on node_b "$LATCHET" --state-dir "$STATE" forward add 29000 both1:9000 >/dev/null 2>&1

ID="$(node_id "$OLD")"
problem="$([ -n "$ID" ] || echo "no node id"; works "$OLD")"
check release "$problem"
[ -z "$problem" ] || exit 1
sleep 3
shape "$OLD" >/tmp/rup-shape.$$
old_routes="$(routes)"
old_resolver="$(resolver)"

problem="$(stop_both "$OLD")"
start_both "$LATCHET"
problem+="$(works "$LATCHET")"
sleep 3
missing="$(shape "$LATCHET" | comm -23 /tmp/rup-shape.$$ -)"
added="$(shape "$LATCHET" | comm -13 /tmp/rup-shape.$$ -)"
rm -f "/tmp/rup-shape.$$"
[ -z "$missing" ] || problem+=" fields gone from status: $missing"
[ -z "$added" ] || echo "new fields in status: $added" >&2
changes="$(diff <(printf '%s\n' "$old_routes") <(routes))" || problem+=" routes: $changes"
changes="$(diff <(printf '%s\n' "$old_resolver") <(resolver))" || problem+=" resolver: $changes"
check upgrade "$problem"

problem="$(stop_both "$LATCHET"; start_both "$OLD"; works "$OLD")"
check downgrade "$problem"

problem="$(stop_both "$OLD"; start_both "$LATCHET"; works "$LATCHET")"
joined="$(run_on node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/rup-two) $LATCHET --json --state-dir $STATE login --name both1 2>&1")"
[ "$(printf '%s' "$joined" | json_field login)" = joined ] || problem+=" login: $joined"
problem+="$(wait_for second 30 ask node_a "db.$SUFFIX2" 8000; works "$LATCHET")"
ids() { status_of node_a "$LATCHET" | python3 -c 'import json, sys; print(*[one["node"] for one in json.load(sys.stdin).get("networks", [])])'; }
both_ids="$(ids)"
[ "$(wc -w <<<"$both_ids")" = 2 ] || problem+=" identities: $both_ids"
check second "$problem"

problem="$(stop_both "$LATCHET"; start_both "$OLD"; works "$OLD")"
[ -z "$(ask node_a "db.$SUFFIX2" 8000)" ] || problem+=" 0.2.7 reached the second network"
check downgrade-second "$problem"

problem="$(stop_both "$OLD"; start_both "$LATCHET"; works "$LATCHET"
    wait_for second 30 ask node_a "db.$SUFFIX2" 8000
    wait_for "$both_ids" 5 ids)"
check return "$problem"
