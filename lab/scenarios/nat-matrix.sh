#!/usr/bin/env bash
# lab: dedicated
# nat-matrix: every pair of NAT behaviours (full cone, restricted cone, port
# restricted cone, symmetric, carrier NAT, UDP blocked), plus two hosts behind
# one hairpinning NAT, connects through the relay and either upgrades to a
# direct path or stays on the relay, as the NAT types predict. Records the time
# to the first byte and the time to the direct path of every pair.
#
# The measurement is lab/helpers/path_probe.py: a steady datagram stream through
# a UDP forward, with the selected path read every 200 ms (definitions in
# lab/lib/path-stats.py). Results go to target/lab-work/nat-matrix.json.
#
# Usage: lab/scenarios/nat-matrix.sh [type-filter]
# The optional filter keeps the pairs whose label contains it (for example
# "nat3"), for a quick look at one NAT type. Takes about 20 minutes unfiltered.
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by lib/nat-lab.sh
SCENARIO=nat-matrix
source "$LAB_DIR/lib/nat-lab.sh"

FILTER="${1:-}"
WINDOW=30   # seconds the probe waits for a direct path before the pair counts as relayed
RESULTS="$NAT_WORK/nat-matrix.jsonl"
OUT="$NAT_WORK/nat-matrix.json"
WORK="$(mktemp -d)"
ok=true
detail=""

cleanup() {
    nat_clean_all
    rm -rf "$WORK"
}
trap cleanup EXIT

# One node per NAT type for the pairs of different types, a second one for the
# pair of the same type. Types (RFC 4787 terms, see the rule files in lab/nft):
#   nat1     full cone                   port-preserving.nft
#   nat2     restricted cone             restricted-cone.nft
#   nat3     port restricted cone        port-restricted-cone.nft
#   nat4     symmetric                   symmetric.nft
#   cgnat    carrier NAT: inner port restricted cone behind an outer symmetric
#            NAT (two routers in a row)  port-restricted-cone.nft + cgnat-outer.nft
#   blocked  every outgoing UDP packet dropped  udp-blocked.nft
TYPES="nat1 nat2 nat3 nat4 cgnat blocked"
declare -A NODE_FIRST=([nat1]=node_a [nat2]=node_j [nat3]=node_l [nat4]=node_b [cgnat]=node_n [blocked]=node_c)
declare -A NODE_SECOND=([nat1]=node_d [nat2]=node_k [nat3]=node_m [nat4]=node_e [cgnat]=node_o [blocked]=node_f)

# Expected path of a pair, "direct" or "relay". A pair behind a UDP block is
# carried by the relay over TCP; every other pair follows from what a hole
# punch needs. A node only sends a probe to the addresses it knows for the
# peer, and learns the peer's real source address from the probe it receives.
#   - A side that accepts packets from anyone (full cone) is reached by the
#     other side's probe whatever the other side's mapping is, and the reply
#     goes back through the mapping the probe opened. Direct, even against a
#     symmetric NAT (RFC 5128 section 3.5, Ford et al., "Peer-to-Peer
#     Communication Across Network Address Translators", section 5).
#   - A restricted cone side only needs to have sent something to the other
#     side's address, which its own probes to the peer's known ports do even
#     when they miss the peer's real port. Direct against every mapping.
#   - Two port restricted cone sides have predictable mappings: both probe the
#     address the relay saw, which is the address the mapping gives the peer
#     too. Direct (RFC 4787 section 4.1, endpoint independent mapping).
#   - A port restricted side against a symmetric or carrier NAT needs the
#     peer's per-destination port, which nothing reveals: relay. Two symmetric
#     or carrier sides: relay. The product does not guess ports.
expected_path() { # TYPE1 TYPE2
    case "$1:$2" in
    blocked:* | *:blocked) echo relay ;;
    nat1:* | *:nat1) echo direct ;;
    nat2:* | *:nat2) echo direct ;;
    nat3:nat3) echo direct ;;
    *) echo relay ;;
    esac
}

# Measure one pair. Arguments: label, dialer service, listener service,
# expected path, type of the dialer, type of the listener. Appends one JSON line.
measure() {
    local label="$1" dialer="$2" listener="$3" expected="$4" type1="$5" type2="$6"
    local error="" stats="" log="$WORK/probe.log"
    echo "pair $label: dialer $dialer, listener $listener, expecting $expected" >&2
    if ! nat_control_fresh; then
        error="control plane did not start"
    elif ! nat_node_up "$listener" listen; then
        error="listener did not register"
    elif ! nat_echo_up "$listener"; then
        error="echo service did not start"
    elif ! nat_node_up "$dialer" dial; then
        error="dialer did not register"
    elif ! nat_forward_up "$dialer" listen; then
        error="forward did not start"
    elif ! nat_probe "$dialer" listen /tmp/nat-probe.log "$((WINDOW + 10))" \
        --min-after 0 --max-after "$WINDOW" --hold 3 >/dev/null; then
        error="probe failed"
    elif ! nat_fetch "$dialer" /tmp/nat-probe.log "$log"; then
        error="could not read the probe log"
    else
        stats="$(python3 "$LAB_DIR/lib/path-stats.py" pair "$log")"
    fi
    nat_node_clean "$dialer"
    nat_node_clean "$listener"
    lab_stop_helpers node_wan
    python3 - "$label" "$type1" "$type2" "$dialer" "$listener" "$expected" "$error" "$stats" >>"$RESULTS" <<'PY'
import json, sys
label, type1, type2, dialer, listener, expected, error, stats = sys.argv[1:]
row = {"pair": label, "types": [type1, type2], "dialer": dialer, "listener": listener,
       "expected": expected, "error": error or None}
row.update(json.loads(stats) if stats else {"first_byte_s": None, "time_to_direct_s": None,
                                             "final_path": "none", "final_path_raw": None, "replies": 0})
actual = "direct" if row["final_path"] == "direct" else ("relay" if row["final_path"].startswith("relay") else "none")
row["actual"] = actual
row["match"] = actual == expected
print(json.dumps(row))
PY
    tail -1 "$RESULTS" >&2
}

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1
nat_clean_all
mkdir -p "$NAT_WORK"
: >"$RESULTS"

for first in $TYPES; do
    started=false
    for second in $TYPES; do
        if [ "$first" = "$second" ]; then started=true; fi
        $started || continue
        label="$first-$second"
        case "$label" in *"$FILTER"*) ;; *) continue ;; esac
        if [ "$first" = "$second" ]; then
            listener="${NODE_SECOND[$second]}"
        else
            listener="${NODE_FIRST[$second]}"
        fi
        measure "$label" "${NODE_FIRST[$first]}" "$listener" "$(expected_path "$first" "$second")" "$first" "$second"
    done
done

# Two hosts behind one NAT that loops traffic for its own external address back
# in (RFC 4787 REQ-9). The LAN addresses are made unusable so that the only way
# to a direct path is through the external address; the expectation is direct.
if [ -z "$FILTER" ] || [[ hairpin == *"$FILTER"* ]]; then
    nat_block_lan() { # SERVICE PEER_LAN_ADDRESS
        lab_compose exec -T "$1" sh -c "
            nft add table ip lab_hp &&
            nft add chain ip lab_hp out '{ type filter hook output priority 0; }' &&
            nft add rule ip lab_hp out ip daddr $2 meta l4proto udp drop"
    }
    nat_block_lan node_p ${LAB_NET_LAN_P}.21
    nat_block_lan node_p2 ${LAB_NET_LAN_P}.20
    measure hairpin node_p2 node_p direct nat1 nat1
    lab_compose exec -T node_p nft delete table ip lab_hp >/dev/null 2>&1 || true
    lab_compose exec -T node_p2 nft delete table ip lab_hp >/dev/null 2>&1 || true
fi

commit="$(git -C "$ROOT_DIR" rev-parse --short=8 HEAD 2>/dev/null || echo unknown)"
python3 - "$RESULTS" "$OUT" "$commit" "$WINDOW" <<'PY'
import json, sys
results, out, commit, window = sys.argv[1:]
rows = [json.loads(line) for line in open(results) if line.startswith("{")]
problems = [row["pair"] for row in rows if row["expected"] == "direct" and row["actual"] != "direct"]
mismatches = [row["pair"] for row in rows if not row["match"]]
doc = {"scenario": "nat-matrix", "commit": commit, "window_s": int(window),
       "pairs": rows, "expected_direct_but_not": problems, "mismatches": mismatches}
with open(out, "w") as handle:
    json.dump(doc, handle, indent=1)
print(json.dumps({"mismatches": mismatches, "problems": problems, "pairs": len(rows)}))
PY
summary="$(python3 -c "
import json, sys
doc = json.load(open('$OUT'))
print('%d pairs, %d mismatches (%s), expected direct but not: %s' % (
    len(doc['pairs']), len(doc['mismatches']), ' '.join(doc['mismatches']) or 'none',
    ' '.join(doc['expected_direct_but_not']) or 'none'))
")"
if python3 -c "import json,sys; sys.exit(1 if json.load(open('$OUT'))['mismatches'] else 0)"; then
    detail="$summary"
else
    ok=false
    detail="$summary"
fi
lab_result "nat-matrix" "$ok" "$detail"
[ "$ok" = true ]
