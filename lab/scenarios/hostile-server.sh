#!/usr/bin/env bash
# hostile-server: a device is in an ordinary network and in one whose control
# server never stops pushing.
#
# both1 (node_a, TUN mode) is in the network of node_wan and reaches a service
# of db (node_b) there. Then it joins a second network. The server of that one is
# lab/evil-server with the attack "storm": all the time other relays, which
# accept connections and say nothing, other peers, routes and names, and between
# them errors with a long text and requests to punch holes.
#
# Steps:
#   join        the device gets into the second network
#   taken-in    the device goes on using what the second server sends: its
#               routes are there and change
#   ordinary    for a minute, new connections in the first network all work and
#               none takes longer than two seconds, and one that was open before
#               goes on
#   resources   meanwhile the memory, the open files and the log of the daemon
#               stay small, and it uses about one processor at most, with
#               the commands it runs for routes and rules
#   leave       the device can leave the second network, and the first one works
#
# Usage: lab/scenarios/hostile-server.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="hostile-server"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
EVIL="$(lab_binary latchet-evil-server)"
STATE=/tmp/hos-state
SUFFIX=one.hos.example
PORT=8000
SECONDS_OF_STORM=60

detail=""
ok=true
check() { # STEP PROBLEMS
    if [ -z "$2" ]; then detail+="$1:ok;"; else
        detail+="$1:FAIL($(printf '%s' "$2" | tr '\n' ' ' | head -c 400));"; ok=false
    fi
}
run_on() { local service="$1"; shift; lab_compose exec -T "$service" "$@"; }
admin() { run_on node_wan "$SERVER" --json --data "$LATCHET_LAB_DATA" admin "$@"; }
json_field() { python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null; }

cleanup() {
    [ "$ok" = true ] || run_on node_a sh -c 'tail -c 6000 /tmp/hos-both1.log' >&2 2>/dev/null || true
    run_on node_wan pkill -f '[l]atchet-evil-server' >/dev/null 2>&1 || true
    for service in node_a node_b; do
        run_on "$service" "$LATCHET" down --state-dir "$STATE" >/dev/null 2>&1 || true
        run_on "$service" pkill -f '[h]os-service' >/dev/null 2>&1 || true
    done
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}
trap cleanup EXIT
die() { check "$1" "$2"; exit 1; }

connected() { # SERVICE
    run_on "$1" "$LATCHET" --json --state-dir "$STATE" status 2>/dev/null |
        python3 -c 'import json, sys; print(json.load(sys.stdin)["control"]["state"])' 2>/dev/null
}
start_node() { # SERVICE NAME [flags]
    local service="$1" name="$2"
    shift 2
    admin key create --tags client | json_field token |
        run_on node_wan sh -c "umask 077; cat > /lab-secrets/hos-$name"
    lab_exec_detached "$service" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/hos-$name) $LATCHET up --name $name --state-dir $STATE $* >/tmp/hos-$name.out 2>/tmp/hos-$name.log"
    local deadline=$((SECONDS + 60))
    until [ "$(connected "$service")" = registered ]; do
        [ "$SECONDS" -lt "$deadline" ] || die registered "$name"
        sleep 0.5
    done
}
# Resident memory in KiB, open files, processor time in ticks (with that of the
# commands it ran), log size in bytes, and the time of the reading in seconds.
usage_of() {
    run_on node_a sh -c '
        pid=$(pgrep -f "[l]atchet up --name both1" | tail -1)
        rss=$(awk "/VmRSS/ {print \$2}" /proc/$pid/status)
        echo "$rss $(ls /proc/$pid/fd | wc -l) $(awk "{print \$14 + \$15 + \$16 + \$17}" /proc/$pid/stat) $(stat -c %s /tmp/hos-both1.log) $(cut -d. -f1 /proc/uptime)"'
}

lab_reset
lab_network_init && lab_server_start || die server "the control plane did not start"
admin suffix set "$SUFFIX" >/dev/null || die suffix "it was not set"
lab_exec_detached node_b python3 -u -c '
import socket, sys, threading, time
def serve(conn):
    try:
        while True:
            conn.sendall(b"here\n")
            time.sleep(0.2)
    except OSError:
        conn.close()
server = socket.create_server(("0.0.0.0", int(sys.argv[1])), backlog=64)
while True:
    threading.Thread(target=serve, args=(server.accept()[0],), daemon=True).start()' "$PORT" hos-service
start_node node_b db --expose "$PORT"
start_node node_a both1 --tun --dns=resolv-conf
run_on node_wan sh -c 'cat > /lab-secrets/hos-policy.json' <<'JSON'
{"rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}], "tests": [], "endpoints": [], "routes": []}
JSON
id="$(admin policy propose /lab-secrets/hos-policy.json | json_field id)"
lab_embedded_policy_apply "$SERVER" "$LATCHET_LAB_DATA" "$id" >/dev/null || die policy "it was not applied"
deadline=$((SECONDS + 30))
until run_on node_a python3 -c "import socket; socket.create_connection(('db.$SUFFIX', $PORT), 5).recv(4)" 2>/dev/null; do
    [ "$SECONDS" -lt "$deadline" ] || die first-network "db cannot be reached"
    sleep 0.5
done
idle="$(usage_of)"

# --- The second network -----------------------------------------------------------
run_on node_wan sh -c "head -c 32 /dev/urandom >/lab-secrets/hos-seed; echo '[]' >/tmp/hos-relays.json
    $EVIL token --seed /lab-secrets/hos-seed --endpoint $LATCHET_LAB_WAN_IP:7400 >/lab-secrets/hos-evil"
lab_exec_detached node_wan sh -c "STORM_AT=$LATCHET_LAB_WAN_IP:7402 $EVIL serve --listen 0.0.0.0:7400 --seed /lab-secrets/hos-seed --relay-map /tmp/hos-relays.json --attack storm >/tmp/hos-evil.out 2>&1"
sleep 1
lab_exec_detached node_a python3 -u -c '
import json, socket, sys, time
# Opens a connection four times a second, and keeps the first one for all the time.
host, port, stop, out = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
kept = socket.create_connection((host, port), 5)
kept.settimeout(5)
result = {"tries": 0, "failed": 0, "longest": 0.0, "kept": True}
import os
while not os.path.exists(stop):
    start = time.monotonic()
    result["tries"] += 1
    try:
        with socket.create_connection((host, port), 10) as conn:
            conn.settimeout(10)
            assert conn.recv(4)
    except (OSError, AssertionError):
        result["failed"] += 1
    result["longest"] = max(result["longest"], time.monotonic() - start)
    try:
        result["kept"] = result["kept"] and bool(kept.recv(65536))
    except OSError:
        result["kept"] = False
    time.sleep(0.25)
json.dump(result, open(out, "w"))' "db.$SUFFIX" "$PORT" /tmp/hos-stop /tmp/hos-result hos-service
joined="$(run_on node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/hos-evil) $LATCHET --json --state-dir $STATE login --name both1 2>&1")"
problems=""
[ "$(printf '%s' "$joined" | json_field login)" = joined ] || problems="$joined"
check join "$problems"

routes_now() { run_on node_a sh -c "ip route show dev latchet0 | grep '^10\.' | sort"; }
before="$(usage_of)"
most_memory=0 most_files=0
deadline=$((SECONDS + SECONDS_OF_STORM))
while [ "$SECONDS" -lt "$deadline" ]; do
    read -r memory files _ _ <<<"$(usage_of)"
    [ "${memory:-0}" -gt "$most_memory" ] && most_memory="$memory"
    [ "${files:-0}" -gt "$most_files" ] && most_files="$files"
    sleep 2
done
after="$(usage_of)"
one="$(routes_now)"
sleep 8
two="$(routes_now)"
problems=""
[ -n "$one" ] && [ -n "$two" ] || problems="the routes of the second network are missing"
[ "$one" != "$two" ] || problems+=" they do not change"
check taken-in "$problems"
run_on node_a touch /tmp/hos-stop
sleep 12
result="$(run_on node_a cat /tmp/hos-result 2>/dev/null)"
problems="$(printf '%s' "$result" | python3 -c '
import json, sys
result = json.load(sys.stdin)
good = result["tries"] > 60 and not result["failed"] and result["longest"] < 2 and result["kept"]
print("" if good else result)' 2>&1)"
check ordinary "$problems"

read -r idle_memory idle_files _ _ <<<"$idle"
read -r _ _ ticks_before log_before time_before <<<"$before"
read -r _ _ ticks_after log_after time_after <<<"$after"
used="$((most_memory / 1024)) MiB (idle $((idle_memory / 1024))), $most_files files (idle $idle_files), $((ticks_after - ticks_before)) ticks in $((time_after - time_before)) s, $((log_after - log_before)) bytes of log; $result"
echo "hostile-server: $used" >&2
problems=""
[ $((most_memory - idle_memory)) -lt 65536 ] || problems+=" memory"
[ $((most_files - idle_files)) -lt 256 ] || problems+=" files"
# The steps a map goes through are held to one processor together. The readings
# are further apart than the loop is long, more so on a busy machine.
[ $((ticks_after - ticks_before)) -lt $(((time_after - time_before) * 110)) ] || problems+=" processor"
[ $((log_after - log_before)) -lt 2000000 ] || problems+=" log"
check resources "${problems:+$problems: $used}"

problems=""
timeout 40 docker exec "$(lab_container node_a)" "$LATCHET" --state-dir "$STATE" logout --network latchet.internal --force >/tmp/hos-logout.$$ 2>&1 ||
    problems+=" logout: $(cat /tmp/hos-logout.$$)"
rm -f /tmp/hos-logout.$$
[ "$(connected node_a)" = registered ] || problems+=" the first network is not connected"
run_on node_a python3 -c "import socket; socket.create_connection(('db.$SUFFIX', $PORT), 5).recv(4)" 2>/dev/null ||
    problems+=" db cannot be reached"
check leave "$problems"
