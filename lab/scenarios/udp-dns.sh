#!/usr/bin/env bash
# Verify a full authoritative EDNS response through a loopback UDP forward.
# Usage: bash lab/lock.sh bash lab/scenarios/udp-dns.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
SCENARIO=udp-dns
source "$LAB_DIR/lib/udp-scenarios.sh"

container="$LATCHET_LAB_PROJECT-authoritative-dns"
image=coredns/coredns:1.12.1
fixture="$LAB_DIR/fixtures/dns-authoritative"
port=18500
step=topology
cleanup() {
    local status=$?
    if [ "$status" -ne 0 ]; then
        lab_result "$SCENARIO" false "$step failed"
        docker logs "$container" >&2 || true
    fi
    docker rm -f "$container" >/dev/null 2>&1 || true
    udp_nodes_stop node_a node_a2
}
trap cleanup EXIT

dns_query() {
    lab_exec "$1" dig @127.0.0.1 -p "$port" large.lab.test. TXT \
        +notcp +ignore +norecurse +bufsize=4096 +tries=1 +time=2 \
        +noall +comments +answer +stats
}

lab_reset
lab_network_init
lab_server_start

step=authoritative-server
publisher_ns="$(lab_compose ps -q node_a)"
docker run -d --name "$container" --network "container:$publisher_ns" \
    -v "$fixture:/dns:ro" "$image" -conf /dns/Corefile >/dev/null
deadline=$((SECONDS + 15))
until dns_query node_a >/dev/null 2>&1; do
    if [ "$SECONDS" -ge "$deadline" ]; then
        dns_query node_a || true
        exit 1
    fi
    sleep 0.5
done

step=udp-forward
udp_node_start node_a dns-authoritative
udp_node_start node_a2 dns-client
udp_expose node_a "$port" "$port"
udp_forward node_a2 "$port" dns-authoritative "$port"
# Establish the peer session before measuring the UDP query.
udp_cli node_a2 ping dns-authoritative >/dev/null

step=verify-answer
answer="$(dns_query node_a2)"
printf '%s\n' "$answer" | python3 -c '
import re
import sys
response = sys.stdin.read()
assert "status: NOERROR" in response, response
flags = re.search(r"^;; flags: (.*?);", response, re.M).group(1).split()
assert "aa" in flags and "tc" not in flags, response
size = int(re.search(r"^;; MSG SIZE  rcvd: (\d+)", response, re.M).group(1))
assert size > 1232, response
answers = [line.split() for line in response.splitlines() if line.startswith("large.lab.test.")]
expected = [f"\"{index:0200d}\"" for index in range(1, 9)]
assert all(row[2:4] == ["IN", "TXT"] and len(row) == 5 for row in answers), response
assert sorted(row[4] for row in answers) == expected, response
print(size)
' | {
    read -r size
    lab_result "$SCENARIO" true "received all eight authoritative TXT records over UDP ($size bytes)"
}
