#!/usr/bin/env bash
# lab: dedicated
# whole-device-online: a whole device goes online through an exit node, with as
# much going on at once as a phone has. A handful of connections never reaches a
# limit of the exit node or of the TUN engine; this is the gate for every change
# to the exit node.
#
# node_a (behind router_a) runs the client with --tun --exit-node. node_d
# (behind router_d) is the exit node. A throwaway container on the WAN owns
# 203.0.113.0/24 and is the "internet": router_d routes that range to it, and it
# answers each connection with the source address it sees.
#
# Steps:
#   bulk-alone        one HTTP download and one upload at once, 20 s, for reference
#   many-connections  400 connections started within 2 s to many addresses and
#                     ports, held 30 s with a little data each way: all work, none
#                     is reset, 99 % have their first byte within 2 s
#   black-holes       100 connections to a target that never answers, started at
#                     the same time: the good ones do not wait for them
#   bulk-under-load   the same download and upload again during the 400: at least
#                     70 % of the speed alone, no interruption over 2 s
#   udp               300 flows from different source ports in 30 s, 8 of them
#                     bursting 64 x 1200 bytes every 50 ms both ways (HTTP/3,
#                     calls): every flow is answered, none of them stops on
#                     the way (loss of each below 10 %), loss below 3 %. Eight
#                     runs of 15 s lost 0 to 2.4 %: when the lab host pauses
#                     for 0.2 s, more than a node queues (about 50 ms) arrives
#                     at once
#   lookups           1,500 source ports send one datagram each: nearly all are
#                     answered, and a new connection still works at once
#   network-change    node_a moves to another LAN during a download: new
#                     connections work within 5 s, the exit stays selected, and
#                     the download goes on
#   exit-restart      the exit node stops and starts again: a connection
#                     started before the server has reported it away waits out
#                     the 10 s dial deadline, later ones fail within 5 s, and new
#                     ones work within 15 s of the start, the device untouched
#
# Usage: lab/scenarios/whole-device-online.sh
set -uo pipefail
# shellcheck source=/dev/null
source "$(dirname "$0")/../lib.sh"

SCENARIO="whole-device-online"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
PUBLIC_HOST_IP="${LAB_NET_WAN}.64"
PUBLIC_HOST="${LATCHET_LAB_PROJECT}-wd-internet"
WAN_NETWORK="${LATCHET_LAB_PROJECT}_wan"
EXIT_WAN="${LAB_NET_WAN}.13"
CLIENT_STATE=/tmp/wd-client
EXIT_STATE=/tmp/wd-exit
BLACK_HOLE=203.0.113.250:8999

detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; echo "FAIL $1: $2" >&2; }
pass_step() { detail="${detail}$1:ok($2);"; echo "ok $1: $2" >&2; }

client() { lab_compose exec -T node_a "$@"; }
helper() { client python3 /lab/whole_device.py "$@" | tr -d '\r' | tail -1; }

# Evaluate a python expression over the JSON document d.
pick() { # JSON EXPRESSION
    printf '%s' "$1" | python3 -c 'import json,sys
try:
    d = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
print(eval(sys.argv[1]))' "$2" 2>/dev/null
}

check() { # STEP JSON EXPRESSION SUMMARY EXPECTATION
    local summary
    summary="$(pick "$2" "$4")" || summary="no result: ${2:0:200}"
    if [ "$(pick "$2" "$3")" = True ]; then
        pass_step "$1" "$summary"
    else
        fail_step "$1" "got $summary; expected $5"
    fi
}

cleanup() {
    client "$LATCHET" --state-dir "$CLIENT_STATE" down >/dev/null 2>&1 || true
    lab_compose exec -T node_d "$LATCHET" --state-dir "$EXIT_STATE" down >/dev/null 2>&1 || true
    docker rm -f "$PUBLIC_HOST" >/dev/null 2>&1 || true
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}
trap cleanup EXIT

abort() {
    trap - EXIT
    docker rm -f "$PUBLIC_HOST" >/dev/null 2>&1 || true
    lab_result "$SCENARIO" false "$1"
    exit 1
}

wait_registered() { # SERVICE STATE
    local deadline=$((SECONDS + 60))
    while [ "$SECONDS" -lt "$deadline" ]; do
        [ "$(pick "$(lab_compose exec -T "$1" "$LATCHET" --json --state-dir "$2" status 2>/dev/null)" \
            'd["control"]["state"]')" = registered ] && return 0
        sleep 0.5
    done
    return 1
}

start_exit() { # [join]
    local join=""
    [ -z "${1:-}" ] || join='LATCHET_JOIN=$(cat /lab-secrets/wd-exit.token)'
    lab_exec_detached node_d sh -c "$join RUST_LOG=${LAB_NODE_LOG:-} $LATCHET up --name exit --router --state-dir $EXIT_STATE >/tmp/wd-exit.out 2>>/tmp/wd-exit.log"
}

# --- Setup ------------------------------------------------------------------
lab_reset
lab_network_init && lab_server_start || abort "the control plane did not start"
mapfile -t lock_args < <(lab_lock_args)
for pair in router:wd-exit client:wd-client; do
    token="$(pick "$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags "${pair%:*}" "${lock_args[@]}")" 'd["token"]')"
    [ -n "$token" ] || abort "the join keys were not created"
    printf '%s' "$token" | lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/${pair#*:}.token"
done

docker rm -f "$PUBLIC_HOST" >/dev/null 2>&1 || true
docker run -d --name "$PUBLIC_HOST" --network "$WAN_NETWORK" --ip "$PUBLIC_HOST_IP" \
    --cap-add NET_ADMIN --ulimit nofile=65536:65536 "$LATCHET_LAB_IMAGE" sleep infinity >/dev/null
docker exec "$PUBLIC_HOST" sh -c "ip link set lo up
    ip route add local 203.0.113.0/24 dev lo
    for n in \$(seq 9 59); do ip addr add 203.0.113.\$n/32 dev lo; done
    iptables -A INPUT -d ${BLACK_HOLE%:*} -p tcp --dport ${BLACK_HOLE#*:} -j DROP" || abort "the internet host was not set up"
docker exec -i "$PUBLIC_HOST" sh -c 'cat > /tmp/whole_device.py' <"$LAB_DIR/helpers/whole_device.py"
for role in serve-tcp serve-bulk serve-udp; do
    docker exec -d "$PUBLIC_HOST" sh -c "exec python3 /tmp/whole_device.py $role >/tmp/$role.log 2>&1"
done
for router in router_a router_d router_e; do
    lab_compose exec -T "$router" ip route replace 203.0.113.0/24 via "$PUBLIC_HOST_IP" || abort "no route on $router"
done

start_exit join
wait_registered node_d "$EXIT_STATE" || abort "the exit node did not register"
lab_compose exec -T node_wan sh -c 'cat > /lab-secrets/wd-policy.json' <<'JSON'
{"rules": [], "tests": [], "endpoints": [],
 "routes": [{"name": "exit", "via": "node:exit", "targets": ["0.0.0.0/0"],
             "ports": ["tcp:8000-8999", "udp:9000-9099"], "src": ["tag:client"]}]}
JSON
proposal="$(pick "$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /lab-secrets/wd-policy.json)" 'd["id"]')"
lab_embedded_policy_apply "$SERVER" "$DATA" "$proposal" "${lock_args[@]}" >/dev/null 2>&1 || abort "the exit route was not applied"
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/wd-client.token) RUST_LOG=${LAB_NODE_LOG:-} $LATCHET up --name device --tun --exit-node=exit --state-dir $CLIENT_STATE >/tmp/wd-client.out 2>/tmp/wd-client.log"
wait_registered node_a "$CLIENT_STATE" || abort "the device did not register"

first=""
for _ in $(seq 20); do
    first="$(helper attempt 2)"
    [ "$(pick "$first" 'd["worked"]')" = True ] && break
    sleep 0.5
done
[ "$(pick "$first" 'd["worked"]')" = True ] || abort "nothing goes through the exit node: $first"
echo "path to the exit node: $(client "$LATCHET" --json --state-dir "$CLIENT_STATE" ping exit 2>/dev/null | tr -d '\r\n')" >&2
echo "device tun: $(client ip -o link show latchet0 | tr -d '\r')" >&2

tmp="$(mktemp -d)"
bulk() { # PREFIX
    helper down 20 >"$tmp/$1-down" &
    helper up 20 >"$tmp/$1-up" &
}

# --- bulk alone -------------------------------------------------------------
bulk alone
wait
alone_down="$(cat "$tmp/alone-down")"
alone_up="$(cat "$tmp/alone-up")"
check bulk-alone "{\"down\":$alone_down,\"up\":$alone_up}" \
    'd["down"]["mbit"] > 0 and d["up"]["mbit"] > 0' \
    '"down=%sMbit/s gap=%ss up=%sMbit/s gap=%ss" % (d["down"]["mbit"], d["down"]["gap_s"], d["up"]["mbit"], d["up"]["gap_s"])' \
    "both transfers to run"

# --- many connections, black holes, bulk under load ------------------------
helper burst 400 2 30 100 "$BLACK_HOLE" "$EXIT_WAN" >"$tmp/burst" &
bulk loaded
wait
burst="$(cat "$tmp/burst")"
echo "burst: $burst" >&2
check many-connections "$burst" \
    'd["survived"] == d["first_bytes"] == d["count"] and d["within_2s"] >= 0.99 * d["count"] and not d["wrong_source"]' \
    '"%s/%s first byte, %s held 30s, %s within 2s, p50=%sms p99=%sms max=%sms errors=%s between %s s, wrong_source=%s" % (d["first_bytes"], d["count"], d["survived"], d["within_2s"], d["first_byte_ms"]["p50"], d["first_byte_ms"]["p99"], d["first_byte_ms"]["max"], d["errors"], d["failed_between_s"], d["wrong_source"])' \
    "400/400 held, none reset, at least 396 first bytes within 2s"
check black-holes "$burst" \
    'd["black_holes"]["started"] == 100 and d["black_holes"]["answered"] == 0 and d["within_2s"] >= 0.99 * d["count"]' \
    '"%s started, %s ended (after min/max %s ms), good within 2s: %s/%s" % (d["black_holes"]["started"], d["black_holes"]["ended"], d["black_holes"]["ended_after_ms"], d["within_2s"], d["count"])' \
    "100 unanswered and at least 396 of the good ones within 2s"
for direction in down up; do
    reference="$(pick "$(cat "$tmp/alone-$direction")" 'd["mbit"]')"
    check "bulk-under-load-$direction" "$(cat "$tmp/loaded-$direction")" \
        "d['mbit'] >= 0.7 * ${reference:-0} > 0 and d['gap_s'] <= 2 and not d['error']" \
        "'%sMbit/s (%d%% of ${reference:-0}) gap=%ss error=%s' % (d['mbit'], 100 * d['mbit'] / max(${reference:-0}, 0.1), d['gap_s'], d['error'])" \
        "at least 70% of ${reference:-0}Mbit/s and no gap over 2s"
done

# --- UDP --------------------------------------------------------------------
udp="$(helper udp 300 8 30 1200)"
echo "udp: $udp" >&2
check udp "$udp" \
    'd["answered"] == 300 and d["all"]["loss_pct"] < 3 and d["heavy"]["loss_pct"] < 3 and d["worst_heavy_pct"] < 10' \
    '"answered %s/300 (first try %s/292), loss all=%s%% heavy=%s%% (worst flow %s%%) light=%s%%, sent=%s reached the internet=%s echoed=%s" % (d["answered"], d["answered_first_try"], d["all"]["loss_pct"], d["heavy"]["loss_pct"], d["worst_heavy_pct"], d["light"]["loss_pct"], d["all"]["sent"], d["server_received"], d["all"]["echoed"])' \
    "300 answered, loss below 3%, and below 10% for each heavy flow"

# --- finished UDP flows -------------------------------------------------------
lookups="$(helper lookups 1500 6)"
check lookups "$lookups" \
    'd["answered"] >= 1485 and d["worked"] and d["seconds"] < 2' \
    '"%s of %s answered, then a connection: %s in %ss" % (d["answered"], d["sent"], d["then"], d["seconds"])' \
    "99% answered, and a new connection within 2s"

# --- network change ----------------------------------------------------------
helper down 20 /tmp/wd-progress >"$tmp/roam-down" &
sleep 4
container="$(lab_container node_a)"
docker network disconnect "$(lab_network lan_a)" "$container" &&
    docker network connect --ip "${LAB_NET_LAN_E}.25" "$(lab_network lan_e)" "$container" &&
    docker exec "$container" ip route replace default via "${LAB_NET_LAN_E}.10" ||
    fail_step network-change "the device could not be moved"
before="$(client tail -1 /tmp/wd-progress | tr -d '\r' | cut -d' ' -f2)"
probe="$(helper probe 15)"
selected="$(pick "$(client "$LATCHET" --json --state-dir "$CLIENT_STATE" status 2>/dev/null)" \
    '"%s:%s:%s" % (d["exit_node"]["mode"], d["exit_node"]["router"], d["exit_node"]["state"])')"
wait
check network-new-connections "$probe" \
    "d['worked_after_s'] is not None and d['worked_after_s'] <= 5 and '$selected'.startswith('pinned:exit:')" \
    "'worked after %ss, exit node %s' % (d['worked_after_s'], '$selected')" \
    "a new connection within 5s and the exit node still selected"
check network-download "$(cat "$tmp/roam-down")" \
    "d['bytes'] > ${before:-0} + 1000000 and not d['error'] and d['gap_s'] < 10" \
    "'%s bytes at the move, %s at the end, longest gap %ss, error=%s' % (${before:-0}, d['bytes'], d['gap_s'], d['error'])" \
    "the download to go on after the move"

# --- exit node restart --------------------------------------------------------
helper hold 40 >"$tmp/hold" &
sleep 1
down_at="$(date +%s.%N)"
lab_compose exec -T node_d "$LATCHET" --state-dir "$EXIT_STATE" down >/dev/null 2>&1
attempts=""
for _ in 1 2 3; do
    attempts="$attempts$(helper attempt 20),"
done
check restart-fails-fast "[${attempts%,}]" \
    'all(not a["worked"] and a["seconds"] <= (13 if i == 0 else 5) for i, a in enumerate(d))' \
    '" ".join("%s after %ss" % (a["how"], a["seconds"]) for a in d)' \
    "the first attempt to fail within 13s and the others within 5s while the exit node is away"
start_exit
again="$(helper probe 30)"
check restart-recovers "$again" \
    "d['worked_after_s'] is not None and d['worked_after_s'] <= 15" \
    "'worked %ss after the start (%s attempts)' % (d['worked_after_s'], d['attempts'])" \
    "a new connection within 15s"
wait
echo "connection open across the exit restart: $(cat "$tmp/hold")" >&2
detail="${detail}held-over-restart:$(pick "$(cat "$tmp/hold")" "'%s after %.1fs' % (d['ended'], d['at'] - $down_at)");"

# --- names ---------------------------------------------------------------------
# DNS through the exit node is checked here; the checks come with the change
# that resolves names at the exit node.

[ "$ok" = true ]
