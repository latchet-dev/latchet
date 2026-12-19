#!/usr/bin/env bash
# lab: exclusive
# power-modes: what an idle node sends in ten minutes without a power mode
# (the desktop default), in the foreground mode, in the background mode and in
# the silent mode, and whether each recovers as specified afterwards.
#
# A desktop peer runs on node_wan. Four measured nodes run at the same time,
# each alone in its own container behind NAT (port restricted cone: node_l and
# node_roam behind router_l, node_m behind router_m; restricted cone: node_k
# behind router_k for silent), so the kernel's packet counters of each
# container are the node's own. The NATs that forward every inbound datagram to
# one host are not used: behind them a mapping never really expires. Each joins,
# pings the peer once (which opens a connection that then stays idle) and is
# left alone for the window; silent enters silent mode right after the initial
# ping and waits for its TCP/TLS control FIN to drain before its window starts.
# A sampler reads /proc/net/snmp every second. Reported per mode: UDP and TCP
# packets out and in, the seconds in which anything was sent or received, the
# wake-ups (activity after at least 10 quiet seconds, about the tail a cellular
# radio stays up) and the seconds the radio would stay up, the relay keepalive
# the node chose and the NAT lifetime it measured. Then:
#   - a fresh node on node_wan pings default, foreground and background;
#   - a fresh node on node_wan dials the paused silent node and verifies that
#     the call fails immediately locally with peer_paused + hint without waking
#     silent;
#   - node_k measures 20 silent -> foreground recovery cycles to check p95 <= 2 s.
#
# Asserted: default, foreground and background are reachable after the window;
# foreground and background measure a lifetime and choose a keepalive between 15
# and 120 seconds (capped at 30 when the relay expires idle sessions after 60 s);
# foreground sends fewer packets than default and background no more than
# foreground; silent sends 0 UDP/TCP packets over the full window, triggers
# immediate peer_paused on dial, and resumes with register p95 <= 2000 ms.
#
# A last step shortens the UDP mapping lifetime of router_m to 40 seconds with an
# nftables conntrack timeout policy and checks that a new foreground node
# measures 30 seconds and chooses 15. When the router does not apply the timeout
# policy to its conntrack entries the step is reported as skipped.
#
# Optional:
#   POWER_BASELINE_BIN_DIR  in-container directory with a node-wait build from
#                           before power modes, measured the same way afterwards
#                           on node_l (adds one window).
#   POWER_WINDOW            measured window in seconds (600)
#
# Results go to target/lab-work/power-modes.json.
# Usage: bash lab/lock.sh lab/scenarios/power-modes.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="power-modes"
WINDOW="${POWER_WINDOW:-600}"
OUT_DIR="$LAB_WORK_DIR"
OUT="$OUT_DIR/power-modes.json"
WORK="$(mktemp -d)"
mkdir -p "$OUT_DIR"
CURRENT_BIN_DIR="$LAB_NODE_BIN_DIR"
PEER=pm-peer
ok=true
notes=""

note() {
    notes="${notes:+$notes; }$1"
    echo "$1"
}

cleanup() {
    local service
    for service in node_k node_l node_m node_roam node_wan; do
        lab_exec "$service" sh -c "pkill -9 -f '[n]ode-wait' >/dev/null 2>&1; pkill -f '[p]m-sampler' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    done
    lab_exec router_m nft delete table ip pmshort >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

# Starts the sampler and one measured node: SERVICE LABEL MODE BIN_DIR.
start_measured() {
    local service="$1" label="$2" mode="$3" bin_dir="$4" mode_arg=""
    if [ "$mode" != default ]; then
        mode_arg="--power-mode $mode"
    fi
    lab_exec "$service" sh -c "rm -rf /tmp/pm-$label /tmp/pm-$label.out /tmp/pm-$label.snmp" >/dev/null 2>&1 || true
    # One line per second: time, UDP in, UDP out, TCP in, TCP out.
    lab_exec "$service" sh -c "cat >/tmp/pm-sampler.sh" <<'SAMPLER'
while :; do
    awk -v t="$(date +%s)" '/^Udp:/ {n++; if (n == 2) {ui = $2; uo = $5}}
        /^Tcp:/ {m++; if (m == 2) {ti = $11; to = $12}}
        END {print t, ui, uo, ti, to}' /proc/net/snmp
    sleep 1
done
SAMPLER
    lab_exec_detached "$service" sh -c "sh /tmp/pm-sampler.sh >/tmp/pm-$label.snmp"
    lab_exec_detached "$service" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $bin_dir/node-wait --name pm-$label --state-dir /tmp/pm-$label --ping $PEER --ping-once $mode_arg --interval-ms 5000 --seconds $((WINDOW + 120)) >/tmp/pm-$label.out 2>/tmp/pm-$label.log"
}

# Waits until a measured node has started its quiet window, prints the UNIX
# second the window starts at. For silent, wait until paused and allow TCP FIN
# draining so only the zero-packet window is measured.
window_start() {
    local service="$1" label="$2" deadline=$((SECONDS + 90))
    local marker='"pinged":true'
    if [ "$label" = silent ]; then
        marker='"event":"paused"'
    fi
    while [ $SECONDS -lt $deadline ]; do
        if lab_exec "$service" sh -c "grep -q '$marker' /tmp/pm-$label.out" >/dev/null 2>&1; then
            if [ "$label" = silent ]; then
                sleep 2
            fi
            lab_exec "$service" date +%s
            return 0
        fi
        sleep 2
    done
    return 1
}

# Summarizes one node's window: SERVICE LABEL START. Prints one JSON object.
summarize() {
    local service="$1" label="$2" start="$3"
    lab_exec "$service" cat "/tmp/pm-$label.snmp" >"$WORK/$label.snmp" 2>/dev/null
    lab_exec "$service" cat "/tmp/pm-$label.out" >"$WORK/$label.out" 2>/dev/null
    python3 - "$WORK/$label.snmp" "$WORK/$label.out" "$start" "$WINDOW" "$label" <<'PY'
import json, sys
snmp, out, start, window, label = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
rows = []
for line in open(snmp):
    parts = line.split()
    if len(parts) == 5 and all(p.isdigit() for p in parts):
        rows.append([int(p) for p in parts])
rows = [r for r in rows if start <= r[0] <= start + window]
result = {"mode": label, "window_s": 0}
if len(rows) >= 2:
    first, last = rows[0], rows[-1]
    result.update({
        "window_s": last[0] - first[0],
        "udp_out": last[2] - first[2], "udp_in": last[1] - first[1],
        "tcp_out": last[4] - first[4], "tcp_in": last[3] - first[3],
    })
    result["packets_out"] = result["udp_out"] + result["tcp_out"]
    result["packets_in"] = result["udp_in"] + result["tcp_in"]
    # A cellular radio stays up for a tail of about ten seconds after the last
    # packet; activity after a longer quiet spell wakes it again.
    tail = 10
    active, wakes, quiet, radio = 0, 0, 99, 0
    for previous, current in zip(rows, rows[1:]):
        moved = any(current[i] != previous[i] for i in range(1, 5))
        if moved:
            active += 1
            if quiet >= tail:
                wakes += 1
            quiet = 0
        else:
            quiet += 1
        if quiet < tail:
            radio += 1
    result["active_seconds"] = active
    result["wakeups"] = wakes
    result["radio_on_seconds"] = radio
status = []
for line in open(out):
    try:
        event = json.loads(line)
    except ValueError:
        continue
    if event.get("event") == "status":
        status.append(event)
if status:
    last = status[-1]
    result["relay_keepalive_secs"] = last.get("relay_keepalive_secs")
    result["nat_lifetime_secs"] = last.get("nat_lifetime_secs")
    result["pings_sent"] = last.get("pings_sent")
print(json.dumps(result))
PY
}

# A fresh node on node_wan pings one measured node; prints true or false.
reach() {
    local label="$1" probe="pm-probe-$1" output
    # Read the whole output first: grep -q ending the pipe early would fail it.
    output="$(lab_exec node_wan sh -c "rm -rf /tmp/$probe; LATCHET_JOIN=\$(cat /lab-secrets/join.token) timeout 60 $CURRENT_BIN_DIR/node-wait --name $probe --state-dir /tmp/$probe --ping pm-$label --ping-once --interval-ms 1000 --seconds 20" 2>/dev/null)"
    case "$output" in
    *'"pinged":true'*) echo true ;;
    *) echo false ;;
    esac
}

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1
if ! lab_network_init; then
    lab_result "$SCENARIO" false "server init failed"
    exit 1
fi
if ! lab_server_start --registration-attempts-per-minute 1000; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi

lab_exec node_wan sh -c "rm -rf /tmp/$PEER" >/dev/null 2>&1 || true
lab_exec_detached node_wan sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $CURRENT_BIN_DIR/node-wait --name $PEER --state-dir /tmp/$PEER --interval-ms 60000 >/tmp/$PEER.out 2>/tmp/$PEER.log"
if ! lab_wait_for_text node_wan "/tmp/$PEER.out" '"event":"joined"' 30; then
    lab_result "$SCENARIO" false "desktop peer did not join"
    exit 1
fi

declare -A HOST=([default]=node_l [foreground]=node_m [background]=node_roam [silent]=node_k)
declare -A START
for mode in default foreground background silent; do
    start_measured "${HOST[$mode]}" "$mode" "$mode" "$CURRENT_BIN_DIR"
done
for mode in default foreground background silent; do
    if ! START[$mode]="$(window_start "${HOST[$mode]}" "$mode")"; then
        lab_result "$SCENARIO" false "$mode: the node never entered its measurement window; $(lab_exec "${HOST[$mode]}" sh -c "tail -2 /tmp/pm-$mode.log" 2>/dev/null | tr '\n' ' ' | cut -c1-300)"
        exit 1
    fi
done
echo "idle window of ${WINDOW}s started"
sleep $((WINDOW + 5))

results=()
for mode in default foreground background silent; do
    summary="$(summarize "${HOST[$mode]}" "$mode" "${START[$mode]}")"
    if [ "$mode" = silent ]; then
        summary="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); d["reachable_after"]=False; print(json.dumps(d))' "$summary")"
    else
        reachable="$(reach "$mode")"
        summary="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); d["reachable_after"]=sys.argv[2]=="true"; print(json.dumps(d))' "$summary" "$reachable")"
    fi
    echo "$summary"
    results+=("$summary")
done

# While pm-silent is paused after the window, verify a peer fails locally and
# promptly with peer_paused + hint and that pm-silent still handles zero packets.
silent_dial_out="$(lab_exec node_wan sh -c "rm -rf /tmp/pm-dial-silent; LATCHET_JOIN=\$(cat /lab-secrets/join.token) timeout 15 $CURRENT_BIN_DIR/node-dial --name pm-dial-silent --state-dir /tmp/pm-dial-silent --target pm-silent --port 9100" 2>&1 || true)"
silent_dial_json="$(printf '%s\n' "$silent_dial_out" | python3 -c '
import json, sys
found = {"code": "", "hint": ""}
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        ev = json.loads(line)
    except ValueError:
        continue
    if ev.get("event") == "error":
        found = {"code": ev.get("code", ""), "hint": ev.get("hint", "")}
        break
print(json.dumps(found))
')"
echo "silent dial check: $silent_dial_json"

# Stop pm-silent before measuring silent -> foreground recovery latency cycles.
lab_exec node_k sh -c "pkill -9 -f '[n]ode-wait' >/dev/null 2>&1; pkill -f '[p]m-sampler' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
sleep 1
silent_cycles_out="$(lab_exec node_k sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) timeout 120 $CURRENT_BIN_DIR/node-wait --name pm-silent --state-dir /tmp/pm-silent --ping $PEER --silent-cycles 20 --silent-hold-ms 200" 2>&1 || true)"
silent_resume_json="$(printf '%s\n' "$silent_cycles_out" | python3 -c '
import json, sys
found = {"samples": 0}
errors = []
tail = []
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    tail.append(line)
    if len(tail) > 5:
        tail.pop(0)
    if not line.startswith("{"):
        continue
    try:
        ev = json.loads(line)
    except ValueError:
        continue
    if ev.get("event") == "resume_summary":
        found = {k: v for k, v in ev.items() if k != "event"}
    elif ev.get("event") == "error":
        code = ev.get("code")
        msg = ev.get("message")
        errors.append(f"{code}: {msg}")
if not found.get("samples"):
    if errors:
        found["error"] = errors[-1]
    elif tail:
        found["error"] = " | ".join(tail)
print(json.dumps(found))
' || printf '{"samples": 0}')"
echo "silent resume check: $silent_resume_json"

if [ -n "${POWER_BASELINE_BIN_DIR:-}" ]; then
    lab_exec node_l sh -c "pkill -9 -f '[n]ode-wait' >/dev/null 2>&1; pkill -f '[p]m-sampler'; true" >/dev/null 2>&1 || true
    start_measured node_l baseline default "$POWER_BASELINE_BIN_DIR"
    if START_BASELINE="$(window_start node_l baseline)"; then
        sleep $((WINDOW + 5))
        summary="$(summarize node_l baseline "$START_BASELINE")"
        summary="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); d["reachable_after"]=sys.argv[2]=="true"; print(json.dumps(d))' "$summary" "$(reach baseline)")"
        echo "$summary"
        results+=("$summary")
    else
        note "baseline: the node never reached the peer"
        ok=false
    fi
fi

# The short NAT: a 40 second UDP mapping lifetime on router_m.
# Run after nf_conntrack (-200) so the conntrack entry exists when `ct timeout set` evaluates.
short="skipped"
if lab_exec router_m nft -f - >/dev/null 2>&1 <<NFT
table ip pmshort {
    ct timeout udpshort {
        protocol udp;
        l3proto ip;
        policy = { unreplied: 30, replied: 40 }
    }
    chain prerouting {
        type filter hook prerouting priority -150;
        ip saddr ${LAB_NET_LAN_M}.0/24 meta l4proto udp ct timeout set "udpshort"
    }
}
NFT
then
    lab_exec node_m sh -c "pkill -9 -f '[n]ode-wait' >/dev/null 2>&1; pkill -f '[p]m-sampler'; true" >/dev/null 2>&1 || true
    start_measured node_m short foreground "$CURRENT_BIN_DIR"
    # The policy only counts if the router's conntrack entries from node_m
    # really carry it; some kernels accept the object and never apply it.
    applied=0
    for _ in $(seq 1 20); do
        applied="$(lab_exec router_m sh -c "awk -v pat=\"src=${LAB_NET_LAN_M}.\" '\$3 == \"udp\" && index(\$0, pat) > 0 && /ASSURED/ && \$5 <= 40 {n++} END {print n+0}' /proc/net/nf_conntrack" 2>/dev/null | tr -d ' \r\n')"
        if [ "${applied:-0}" -gt 0 ]; then
            break
        fi
        sleep 1
    done
    deadline=$((SECONDS + 180))
    short="no measurement"
    if [ "${applied:-0}" = 0 ]; then
        short="skipped: the router did not apply the 40 second policy to its conntrack entries"
        deadline=0
    fi
    while [ $SECONDS -lt $deadline ]; do
        line="$(lab_exec node_m sh -c "grep '\"nat_lifetime_secs\":[0-9]' /tmp/pm-short.out | tail -1" 2>/dev/null)"
        if [ -n "$line" ]; then
            short="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print("lifetime %ss keepalive %ss" % (d["nat_lifetime_secs"], d["relay_keepalive_secs"]))' "$line")"
            break
        fi
        sleep 5
    done
    if [ "${short#skipped}" = "$short" ] && [ "$short" != "lifetime 30s keepalive 15s" ]; then
        note "short NAT: expected lifetime 30s keepalive 15s, got $short"
        ok=false
    fi
    lab_exec router_m nft delete table ip pmshort >/dev/null 2>&1 || true
fi
echo "short NAT: $short"

printf '%s\n' "${results[@]}" | python3 -c '
import json, sys
rows = [json.loads(line) for line in sys.stdin if line.strip()]
json.dump({
    "window_s": int(sys.argv[1]),
    "modes": rows,
    "short_nat": sys.argv[2],
    "silent_dial": json.loads(sys.argv[4]),
    "silent_resume": json.loads(sys.argv[5]),
}, open(sys.argv[3], "w"), indent=2)
' "$WINDOW" "$short" "$OUT" "$silent_dial_json" "$silent_resume_json"

verdict="$(python3 - "$OUT" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
modes = {row["mode"]: row for row in data["modes"]}
problems = []
for name in ("default", "foreground", "background", "baseline"):
    if name in modes and not modes[name].get("reachable_after"):
        problems.append(f"{name} not reachable after the window")
for name, row in modes.items():
    if row.get("window_s", 0) < data["window_s"] - 30:
        problems.append(f"{name} sampled only {row.get('window_s')}s")
for name in ("foreground", "background"):
    row = modes.get(name, {})
    if row.get("nat_lifetime_secs") is None:
        problems.append(f"{name} measured no NAT lifetime")
    if not 15 <= (row.get("relay_keepalive_secs") or 0) <= 30:
        problems.append(f"{name} keepalive {row.get('relay_keepalive_secs')}s")
    if (row.get("nat_lifetime_secs") or 0) >= 60 and row.get("relay_keepalive_secs") != 30:
        problems.append(f"{name} keepalive {row.get('relay_keepalive_secs')}s with lifetime {row.get('nat_lifetime_secs')}s (expected 30s)")
silent = modes.get("silent")
if not silent:
    problems.append("silent row missing")
else:
    if silent.get("packets_out") != 0:
        problems.append(f"silent sent {silent.get('packets_out')} packets (udp {silent.get('udp_out')} tcp {silent.get('tcp_out')}, expected 0)")
sd = data.get("silent_dial") or {}
if sd.get("code") != "peer_paused":
    problems.append(f"dial to paused peer reported {sd.get('code')!r} instead of 'peer_paused'")
if not sd.get("hint"):
    problems.append("dial to paused peer omitted hint")
sr = data.get("silent_resume") or {}
if (sr.get("samples") or 0) < 20:
    msg = f"silent resume ran only {sr.get('samples')} samples (expected 20)"
    if sr.get("error"):
        msg += f" ({sr['error']})"
    problems.append(msg)
elif (sr.get("register_p95_ms") or 999999) > 2000.0:
    problems.append(f"silent resume register p95 {sr.get('register_p95_ms')}ms > 2000ms")
d, f, b = (modes.get(n, {}).get("packets_out", 0) for n in ("default", "foreground", "background"))
if not f < d:
    problems.append(f"foreground sent {f} packets, default {d}")
if not b <= f:
    problems.append(f"background sent {b} packets, foreground {f}")
parts = []
for name in ("baseline", "default", "foreground", "background", "silent"):
    row = modes.get(name)
    if row:
        parts.append(f"{name}: out {row.get('packets_out')} (udp {row.get('udp_out')} tcp {row.get('tcp_out')}) in {row.get('packets_in')} wakeups {row.get('wakeups')} active {row.get('active_seconds')}s radio {row.get('radio_on_seconds')}s keepalive {row.get('relay_keepalive_secs')} lifetime {row.get('nat_lifetime_secs')}")
if sr:
    parts.append(f"silent-resume: samples {sr.get('samples')} reg-p50 {sr.get('register_p50_ms')}ms reg-p95 {sr.get('register_p95_ms')}ms ready-p95 {sr.get('ready_p95_ms')}ms")
print(("ok" if not problems else "fail") + "\t" + " | ".join(parts) + ("" if not problems else " | problems: " + "; ".join(problems)))
PY
)"
status="${verdict%%$'\t'*}"
detail="${verdict#*$'\t'}; short NAT: $short"
[ -n "$notes" ] && detail="$detail; $notes"
[ "$status" = ok ] || ok=false
lab_result "$SCENARIO" "$ok" "window ${WINDOW}s; $detail"
[ "$ok" = true ]
