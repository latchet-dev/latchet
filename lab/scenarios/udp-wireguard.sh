#!/usr/bin/env bash
# Exercise a userspace WireGuard tunnel through a Latchet UDP forward.
# Usage: bash lab/lock.sh bash lab/scenarios/udp-wireguard.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
SCENARIO=udp-wireguard
source "$LAB_DIR/lib/udp-scenarios.sh"

image="${LATCHET_WIREGUARD_IMAGE:-latchet-lab-wireguard:local}"
responder="$LATCHET_LAB_PROJECT-wireguard-responder"
initiator="$LATCHET_LAB_PROJECT-wireguard-initiator"
wg_port=51820
local_port=18510
step=topology
cleanup() {
    local status=$?
    if [ "$status" -ne 0 ]; then
        mkdir -p "$LAB_WORK_DIR/fail-logs/$SCENARIO" || true
        docker logs "$initiator" >"$LAB_WORK_DIR/fail-logs/$SCENARIO/initiator.log" 2>&1 || true
        docker logs "$responder" >"$LAB_WORK_DIR/fail-logs/$SCENARIO/responder.log" 2>&1 || true
        lab_collect_fail_logs "$SCENARIO" node_wan node_a node_a2 || true
        lab_result "$SCENARIO" false "$step failed"
    fi
    docker rm -f "$initiator" "$responder" >/dev/null 2>&1 || true
    udp_nodes_stop node_a node_a2 || true
}
trap cleanup EXIT

wireguard_start() {
    local sidecar="$1" service="$2" address="$3" ns
    ns="$(lab_compose ps -q "$service")"
    docker rm -f "$sidecar" >/dev/null 2>&1 || true
    docker run -d --rm --name "$sidecar" --network "container:$ns" \
        --cap-add NET_ADMIN --device /dev/net/tun "$image" >/dev/null
    docker exec "$sidecar" sh -ec '
        umask 077
        wg genkey >/tmp/wireguard.key
        wireguard-go wg-lab
        # Wait until the userspace UAPI socket is ready before wg queries or configures it.
        for _ in $(seq 1 50); do
            wg show wg-lab >/dev/null 2>&1 && break
            sleep 0.1
        done
        wg set wg-lab listen-port "$1" private-key /tmp/wireguard.key
        ip addr add "$2/30" dev wg-lab
        ip link set dev wg-lab mtu 1420 up
    ' sh "$wg_port" "$address" >&2
}

lab_reset
lab_network_init
lab_server_start

step=wireguard-image
docker build --build-arg "REGISTRY_PREFIX=$(lab_registry_prefix)" -t "$image" "$LAB_DIR/fixtures/wireguard" >&2

step=udp-forward
udp_node_start node_a wireguard-wg
udp_node_start node_a2 wireguard-client
udp_expose node_a "$wg_port" "$wg_port"
udp_forward node_a2 "$local_port" wireguard-wg "$wg_port"
udp_cli node_a2 ping wireguard-wg >/dev/null

step=wireguard-peers
wireguard_start "$responder" node_a 10.59.0.1
wireguard_start "$initiator" node_a2 10.59.0.2
responder_key="$(docker exec "$responder" wg show wg-lab public-key)"
initiator_key="$(docker exec "$initiator" wg show wg-lab public-key)"
# The responder learns the endpoint from the handshake received on the
# exposure socket, then returns all tunnel traffic through that socket.
docker exec "$responder" wg set wg-lab peer "$initiator_key" allowed-ips 10.59.0.2/32
docker exec "$initiator" wg set wg-lab peer "$responder_key" allowed-ips 10.59.0.1/32 \
    endpoint "127.0.0.1:$local_port"

step=wireguard-ping
docker exec "$initiator" ping -I wg-lab -s 1392 -M 'do' -c 3 -w 16 10.59.0.1
lab_result "$SCENARIO" true "wireguard-go tunnel with MTU 1420 carried 1392-byte pings with DF set"
