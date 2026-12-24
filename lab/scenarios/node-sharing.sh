#!/usr/bin/env bash
# node-sharing: a node of network X is shared into network Y, with real nodes
# behind NAT and a released 0.2.5 client as one of the receivers.
# Usage: lab/scenarios/node-sharing.sh
#
# The open-source server has one network, so lab/evil-server provides a fixture
# control plane with two (share-serve). Each network has its own relay.
#
#   node_a  (router_a)  s    X, the shared node
#   node_a2 (router_a)  n    X, never shared
#   node_d  (router_d)  r    Y, this build
#                       r25  Y, the published 0.2.5 client, unmodified
#                       q    Y, not allowed by Y's policy
set -euo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="node-sharing"
RELEASE=0.2.5
CLI="$(lab_binary latchet)"
FIXTURE="$(lab_binary latchet-evil-server)"
RELAY="$(lab_binary latchet-relay)"
OLD_CLI=/tmp/latchet-$RELEASE
DIR=/tmp/share
CONTROL=127.0.0.1:7390
NODE_SERVICES="node_a node_a2 node_d"

detail=""
step=topology

cleanup() {
    local status=$?
    if [ "$status" -eq 0 ]; then
        lab_result "$SCENARIO" true "$detail"
    else
        lab_result "$SCENARIO" false "${detail}$step:FAIL(exit $status);"
        lab_collect_fail_logs "$SCENARIO" node_wan $NODE_SERVICES || true
    fi
    local service
    for service in $NODE_SERVICES node_wan; do
        lab_exec "$service" sh -c "pkill -9 -f '[l]atchet.* up ' ; pkill -9 -f '[s]hare-serve'
            pkill -9 -f '[t]cp_hold.py'; pkill -9 -f '[t]cp_echo.py'; pkill -9 -f '[u]dp_echo.py'; true" >/dev/null 2>&1 || true
        lab_stop_helpers "$service"
    done
    lab_exec node_wan rm -f /lab-secrets/x.token /lab-secrets/y.token >/dev/null 2>&1 || true
}
trap cleanup EXIT
pass() { detail="${detail}$1:ok;"; }
fail() { echo "$step: $*" >&2; exit 1; }

service_of() {
    case "$1" in
        s) echo node_a ;;
        n) echo node_a2 ;;
        *) echo node_d ;;
    esac
}
on() { # NODE CMD...
    local node="$1"
    shift
    lab_exec "$(service_of "$node")" "$@"
}
background() { # NODE SHELL_COMMAND
    lab_exec_detached "$(service_of "$1")" sh -c "$2"
}
cli() { # NODE ARGS...
    local node="$1" binary="$CLI"
    shift
    [ "$node" != r25 ] || binary="$OLD_CLI"
    on "$node" "$binary" --json --state-dir "$DIR/$node" "$@"
}
ctl() { lab_exec node_wan "$FIXTURE" share-ctl "$CONTROL" "$@" >/dev/null; }
now() { python3 -c 'import time; print(time.time())'; }

# Retries a command until it succeeds.
within() { # SECONDS CMD...
    local deadline=$((SECONDS + $1))
    shift
    until "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.3
    done
}

# One member of NODE's entry for PEER, or "absent".
peer() { # NODE PEER MEMBER
    cli "$1" peers | python3 -c '
import json, sys
for entry in json.load(sys.stdin)["peers"]:
    if entry["name"] == sys.argv[1]:
        print(json.dumps(entry.get(sys.argv[2])).strip("\""))
        break
else:
    print("absent")
' "$2" "$3"
}
peer_is() { # NODE PEER MEMBER PATTERN
    local value
    value="$(peer "$1" "$2" "$3")" || return 1
    # shellcheck disable=SC2254 # the pattern is meant to match as a pattern
    case "$value" in $4) return 0 ;; *) return 1 ;; esac
}

tcp() { on "$1" python3 /lab/tcp_hold.py once 127.0.0.1 "$2" >/dev/null 2>&1; }
udp() { on "$1" python3 /lab/udp_roundtrip.py 127.0.0.1 "$2" 2 >/dev/null 2>&1; }
# Both payloads through the forwards on local port PORT (TCP and UDP).
both() { tcp "$1" "$2" && udp "$1" "$2"; }

hold() { # NODE LABEL PORT
    background "$1" "exec python3 /lab/tcp_hold.py hold 127.0.0.1 $3 >$DIR/hold-$2.out 2>&1"
    within 10 on "$1" grep -q '^ok ' "$DIR/hold-$2.out" || fail "the held connection $2 never started"
}
# The wall clock time at which a held connection ended with one of the words.
ended() { on "$1" awk -v words="^($3)\$" '$1 ~ words { print $2 }' "$DIR/hold-$2.out"; }
has_ended() { [ -n "$(ended "$1" "$2" "$3")" ]; }
alive() { # NODE LABEL: still answering, not merely not yet reported dead
    local count
    count="$(on "$1" grep -c '^ok ' "$DIR/hold-$2.out")"
    sleep 1.2
    [ "$(on "$1" grep -c '^ok ' "$DIR/hold-$2.out")" -gt "$count" ]
}
elapsed_below() { # FROM TO LIMIT
    python3 -c 'import sys; a, b, limit = map(float, sys.argv[1:]); sys.exit(not 0 <= b - a < limit)' "$1" "$2" "$3"
}

# Local forward ports. Each node gets its own range.
base() { case "$1" in r) echo 18100 ;; r25) echo 18200 ;; q) echo 18300 ;; s) echo 18400 ;; n) echo 18000 ;; esac; }

lab_reset
for service in $NODE_SERVICES node_wan; do
    lab_exec "$service" sh -c "rm -rf $DIR; mkdir -p $DIR"
done

step=released-client
old="$(lab_old_node_binary "$RELEASE" latchet-linux-amd64-musl.tar.gz)" || fail "could not fetch $RELEASE"
docker cp "$old" "$(lab_container node_d):$OLD_CLI" >/dev/null
on r25 "$OLD_CLI" --version | grep -q "$RELEASE" || fail "the downloaded client is not $RELEASE"
pass "$step"

step=control-plane
key="$(lab_exec node_wan "$FIXTURE" share-key)"
for spec in "x 7401" "y 7402"; do
    read -r net port <<<"$spec"
    lab_exec_detached node_wan sh -c "exec $RELAY run --server-key $key --listen 0.0.0.0:$port \
        --advertise $LATCHET_LAB_WAN_IP:$port --key-file $DIR/relay-$net.key >$DIR/relay-$net.out 2>$DIR/relay-$net.log"
    lab_wait_for_text node_wan "$DIR/relay-$net.out" "relay-key:" 20
done
relay_key() { lab_exec node_wan awk '/^relay-key: / { print $2; exit }' "$DIR/relay-$1.out"; }
lab_exec_detached node_wan sh -c "exec $FIXTURE share-serve --listen 0.0.0.0:7300 \
    --advertise $LATCHET_LAB_WAN_IP:7300 --control $CONTROL --tokens /lab-secrets --allow r,r25 \
    --relay-x relayx,$(relay_key x),$LATCHET_LAB_WAN_IP:7401 \
    --relay-y relayy,$(relay_key y),$LATCHET_LAB_WAN_IP:7402 >$DIR/fixture.out 2>$DIR/fixture.log"
lab_wait_for_text node_wan "$DIR/fixture.out" "serving on" 20
pass "$step"

step=nodes-joined
for node in s n r r25 q; do
    case "$node" in s | n) token=x ;; *) token=y ;; esac
    binary="$CLI"
    [ "$node" != r25 ] || binary="$OLD_CLI"
    background "$node" "LATCHET_JOIN=\$(cat /lab-secrets/$token.token) exec $binary up --name $node --state-dir $DIR/$node >$DIR/$node.out 2>$DIR/$node.log"
done
registered() {
    cli "$1" status | python3 -c 'import json,sys; sys.exit(json.load(sys.stdin)["control"]["state"] != "registered")'
}
for node in s n r r25 q; do
    within 30 registered "$node" || fail "$node did not register"
done
pass "$step"

step=services
echo_tcp() { background "$1" "exec python3 -u /lab/tcp_echo.py server $2 >$DIR/echo-tcp-$2.out 2>&1"; }
echo_udp() { background "$1" "exec python3 -u /lab/udp_echo.py $2 >$DIR/echo-udp-$2.out 2>&1"; }
# s: 9000 and 9002 are shared at first, 9001 is published but never shared.
for port in 9000 9001 9002; do
    echo_tcp s "$port"
    cli s expose add "$port" >/dev/null
done
for port in 9000 9001; do
    echo_udp s "$port"
    cli s expose add "$port" --udp >/dev/null
done
for spec in "n 9200" "r 9100"; do
    read -r node port <<<"$spec"
    echo_tcp "$node" "$port"
    cli "$node" expose add "$port" >/dev/null
done
pass "$step"

# n stays connected to s from here to the end: the shared node's own network
# must not notice anything that follows.
step=own-network
within 15 peer_is n s name s || fail "n does not see s"
cli n forward add 18000 s:9000 >/dev/null
cli n forward add 18000 s:9000 --udp >/dev/null
within 20 both n 18000 || fail "n cannot use s before the share"
hold n own 18000
pass "$step"

step=share
ctl share s tcp:9000 tcp:9002 udp:9000
within 15 peer_is s r-lab shared true || fail "s does not show r as shared"
within 15 peer_is s r25-lab shared true || fail "s does not show r25 as shared"
peer_is s n shared false || fail "s shows its own network's n as shared"
for node in r r25; do
    within 15 peer_is "$node" s-acme name s-acme || fail "$node does not see the shared node"
done
# Proof that r25 really is a client from before sharing.
lab_exec node_wan "$FIXTURE" share-ctl "$CONTROL" status | python3 -c '
import json, sys
declared = set(json.load(sys.stdin)["accepts_shared_peers"])
sys.exit(not ({"s", "r"} <= declared and "r25" not in declared))
' || fail "unexpected accept_shared_peers declarations"
pass "$step(peers-json-marks-shared)"

step=shared-port
for node in r r25; do
    port="$(base "$node")"
    cli "$node" forward add "$port" s-acme:9000 >/dev/null
    cli "$node" forward add "$port" s-acme:9000 --udp >/dev/null
    within 30 both "$node" "$port" || fail "$node cannot reach the shared port"
done
pass "$step(r,r25;tcp,udp)"

step=unshared-port
for node in r r25; do
    port=$(($(base "$node") + 1))
    # The forward itself may be refused; either way no payload may pass.
    cli "$node" forward add "$port" s-acme:9001 >/dev/null 2>&1 || true
    cli "$node" forward add "$port" s-acme:9001 --udp >/dev/null 2>&1 || true
    ! tcp "$node" "$port" || fail "$node reached an unshared TCP port"
    ! udp "$node" "$port" || fail "$node reached an unshared UDP port"
done
pass "$step"

step=receiver-isolated-from-X
for node in r r25; do
    peer_is "$node" n name absent || fail "$node sees n"
    port=$(($(base "$node") + 3))
    cli "$node" forward add "$port" n:9200 >/dev/null 2>&1 || true
    ! tcp "$node" "$port" || fail "$node reached n"
done
pass "$step"

step=shared-node-cannot-dial-receiver
# q proves that the service on r is up.
within 15 peer_is q r name r || fail "q does not see r"
cli q forward add 18300 r:9100 >/dev/null
within 20 tcp q 18300 || fail "r's service does not answer inside Y"
cli s forward add 18400 r-lab:9100 >/dev/null 2>&1 || true
! tcp s 18400 || fail "s opened a connection into Y"
pass "$step"

step="node-without-permission"
peer_is q s-acme name absent || fail "q sees the shared node"
peer_is s q-lab name absent || fail "s sees q"
cli q forward add 18301 s-acme:9000 >/dev/null 2>&1 || true
! tcp q 18301 || fail "q reached the shared node"
pass "$step"

step=direct
for node in r r25; do
    within 30 peer_is "$node" s-acme path direct || fail "$node has no direct path"
done
pass "$step"

step=relay-only
# Only UDP between the two sites; both can still reach the relays.
lab_exec router_a sh -c "nft add table inet share_block
    nft add chain inet share_block forward '{ type filter hook forward priority -10; }'
    nft add rule inet share_block forward ip daddr ${LAB_NET_WAN}.13 meta l4proto udp drop
    nft add rule inet share_block forward ip saddr ${LAB_NET_WAN}.13 meta l4proto udp drop"
# Payload first: a path is chosen by the traffic that needs it. The receiver
# knows one relay, its own network's.
relayed() { both "$1" "$(base "$1")" && peer_is "$1" s-acme path 'relay*:relayy'; }
for node in r r25; do
    within 45 relayed "$node" || fail "$node cannot reach the shared port through the relay"
done
lab_exec router_a nft delete table inet share_block
pass "$step"

step=narrow-resets
for node in r r25; do
    port=$(($(base "$node") + 2))
    cli "$node" forward add "$port" s-acme:9002 >/dev/null
    within 20 tcp "$node" "$port" || fail "$node cannot reach the second shared port"
    hold "$node" "$node-narrowed" "$port"
    hold "$node" "$node-kept" "$(base "$node")"
done
started="$(now)"
ctl share s tcp:9000 udp:9000
for node in r r25; do
    within 10 has_ended "$node" "$node-narrowed" closed || fail "$node's connection stayed open"
    elapsed_below "$started" "$(ended "$node" "$node-narrowed" closed)" 5 || fail "$node's reset took 5 s or more"
    alive "$node" "$node-kept" || fail "narrowing also cut $node's connection on the port still shared"
    ! tcp "$node" $(($(base "$node") + 2)) || fail "$node can still open the removed port"
done
pass "$step"

step=end-share
started="$(now)"
ctl end
for node in r r25; do
    within 10 has_ended "$node" "$node-kept" closed || fail "$node's connection stayed open after the end"
    elapsed_below "$started" "$(ended "$node" "$node-kept" closed)" 5 || fail "$node's connection took 5 s or more to close"
    within 5 peer_is "$node" s-acme name absent || fail "$node's map still has the shared node"
    ! tcp "$node" "$(base "$node")" || fail "$node can still reach the node"
done
within 5 peer_is s r-lab name absent || fail "s still has r"
pass "$step"

step=ticket-expiry
ctl share s tcp:9000 udp:9000
for node in r r25; do
    within 30 both "$node" "$(base "$node")" || fail "$node cannot reach the node shared again"
    hold "$node" "$node-expiry" "$(base "$node")"
done
issued="$(now)"
ctl shared-ticket 20
# Let the map with the short ticket arrive before the control plane goes away.
sleep 3
alive r r-expiry || fail "a new ticket alone cut the connection"
ctl stop
for node in r r25; do
    within 35 has_ended "$node" "$node-expiry" 'closed|stalled' || fail "$node kept its connection past the ticket"
    python3 -c 'import sys; a, b = map(float, sys.argv[1:]); sys.exit(not 15 <= b - a <= 35)' \
        "$issued" "$(ended "$node" "$node-expiry" 'closed|stalled')" || fail "$node was not dropped at the ticket's expiry"
done
within 5 peer_is s r-lab name absent || fail "s still has r after the ticket expired"
peer_is s n name n || fail "s lost its own network"
! tcp r "$(base r)" || fail "r reached the node with an expired ticket"
pass "$step(dropped)"

step=control-plane-back
ctl shared-ticket 0
ctl start
for node in r r25; do
    within 60 both "$node" "$(base "$node")" || fail "$node did not return"
done
peer_is s r-lab shared true || fail "s does not show r as shared again"
pass "$step"

step=own-network-uninterrupted
alive n own || fail "n's connection to s is gone"
on n awk '$1 != "ok" { bad = 1 } last && $2 - last > 4 { bad = 1 } { last = $2 } END { exit bad }' \
    "$DIR/hold-own.out" || fail "n's connection to s was interrupted"
both n 18000 || fail "n cannot use s"
pass "$step"
