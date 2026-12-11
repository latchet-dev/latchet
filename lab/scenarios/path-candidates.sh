#!/usr/bin/env bash
# path-candidates: a node never advertises the TUN adapter's own addresses as
# direct-path candidates, and its real addresses still work.
#
# The listener carries 100.127.1.1 and 198.19.1.1 (the adapter address of two
# candidate local blocks) on a dummy interface before it starts. The control
# plane's record of its endpoints, which is what every peer receives, must not
# list either address, must still list the container's real address, and a
# second node on the same LAN must still reach it directly and move data.
#
# Usage: lab/scenarios/path-candidates.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="path-candidates"
SERVER="$(lab_binary latchet-server)"
detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

cleanup() {
    local service
    for service in node_a node_a2 node_wan; do
        lab_stop_helpers "$service"
    done
    lab_compose exec -T node_a sh -c 'ip link del dummy-adapter >/dev/null 2>&1; ip addr del 100.127.1.1/32 dev lo >/dev/null 2>&1; ip addr del 198.19.1.1/32 dev lo >/dev/null 2>&1; true' >/dev/null 2>&1 || true
}
trap cleanup EXIT

lab_reset
if ! lab_network_init "$@" || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
pass_step "control-plane"

# A dummy interface carries the two addresses; the loopback interface is the
# fallback on a kernel without the dummy driver. Either is listed by the node's
# own interface scan.
if lab_compose exec -T node_a sh -c 'ip link add dummy-adapter type dummy && ip link set dummy-adapter up && ip addr add 100.127.1.1/32 dev dummy-adapter && ip addr add 198.19.1.1/32 dev dummy-adapter' >/dev/null 2>&1; then
    pass_step "adapter-addresses"
elif lab_compose exec -T node_a sh -c 'ip addr add 100.127.1.1/32 dev lo && ip addr add 198.19.1.1/32 dev lo' >/dev/null 2>&1; then
    pass_step "adapter-addresses-on-lo"
else
    fail_step "adapter-addresses" "the addresses could not be added"
fi
if lab_compose exec -T node_a ip -4 -o addr show | grep -q '100\.127\.1\.1' ; then
    pass_step "addresses-present"
else
    fail_step "addresses-present" "the node does not hold 100.127.1.1"
fi

lab_node_start node_a node-listen api --port 8000
if ! lab_wait_for_text node_a /tmp/node-listen-node_a.out '"listening"' 30; then
    lab_result "$SCENARIO" false "${detail}the listener did not start"
    exit 1
fi
lab_node_start node_a2 node-wait probe --ping api

# What the peer receives is the server's record of the listener's endpoints.
real_ip="$(lab_compose exec -T node_a sh -c "ip -4 -o addr show | awk '{print \$4}' | cut -d/ -f1 | grep -v '^127\.' | grep -v '^100\.127\.1\.1\$' | grep -v '^198\.19\.1\.1\$' | head -1" | tr -d '\r\n')"
deadline=$((SECONDS + 30))
verdict=""
while [ "$SECONDS" -lt "$deadline" ]; do
    verdict="$(lab_exec node_wan "$SERVER" --json --data "$LATCHET_LAB_DATA" admin node list 2>/dev/null | python3 -c '
import json, sys
real = sys.argv[1]
nodes = json.load(sys.stdin)["nodes"]
api = [n for n in nodes if n["name"] == "api"]
if not api or not api[0]["endpoints"]:
    print("waiting")
    raise SystemExit
text = json.dumps(api[0]["endpoints"])
bad = [a for a in ("100.127.1.1", "198.19.1.1") if a + ":" in text]
if bad:
    print("leaked " + ",".join(bad))
elif real and real + ":" not in text:
    print("missing " + real + " in " + text)
else:
    print("ok")
' "$real_ip" 2>/dev/null | tail -1)"
    [ "$verdict" != "waiting" ] && break
    sleep 1
done
if [ -z "$real_ip" ]; then
    fail_step "real-address" "the container's own address was not found"
elif [ "$verdict" = "ok" ]; then
    pass_step "endpoints-filtered"
else
    fail_step "endpoints-filtered" "$verdict"
fi

start=$SECONDS
path=""
while [ $((SECONDS - start)) -lt 20 ]; do
    path="$(lab_last_path node_a2 /tmp/node-wait-node_a2.out api)"
    case "$path" in *direct*) break ;; esac
    sleep 0.5
done
case "$path" in
*direct*) pass_step "direct" ;;
*) fail_step "direct" "path=$path" ;;
esac

lab_compose exec -T node_a2 sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-dial) --target api --port 8000 --bytes 1048576 --timeout 60 >/tmp/node-dial-node_a2.out 2>&1"
if lab_compose exec -T node_a2 grep -qF '"match":true' /tmp/node-dial-node_a2.out; then
    pass_step "transfer"
else
    fail_step "transfer" "the data did not arrive intact"
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
