#!/usr/bin/env bash
# Compare the congestion controller of two node builds on policed, shaped,
# lossy and relayed upload paths, alternating the builds run by run.
#
# node_d uploads to (or, for echo conditions, exchanges data with) a transport
# probe listening on node_a for CCC_SECONDS. The
# upload direction is impaired on router_d's WAN egress, UDP only, with a
# lab/transport-tc.sh profile; relay conditions go through the control plane's
# embedded relay with its default per-session limits (a policer itself). Only
# the sender's controller matters for an upload, so the listener runs the
# first build throughout.
#
# Usage:
#   LAB_SLOT=N bash lab/cc-compare.sh [condition-filter]
#   bash lab/cc-compare.sh --summary RESULTS.jsonl
# Env:
#   CCC_BUILDS   "name=dir ..." in-container directories holding a
#                latchet-transport-probe (default "current=$LAB_TARGET_DIR")
#   CCC_REPS     runs per condition and build (default 5)
#   CCC_SECONDS  upload length (default 10)
# Results: $LAB_WORK_DIR/cc-compare/results.jsonl, one probe record per run
# with ccc_build, ccc_condition and ccc_rep added.
set -euo pipefail

summary() { # RESULTS
    python3 - "$1" <<'PY'
import collections, json, statistics, sys

rows = collections.defaultdict(list)
for line in open(sys.argv[1]):
    r = json.loads(line)
    rows[(r["ccc_condition"], r["ccc_build"])].append(r)

def med(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None

def fmt(v, f="{:.1f}"):
    return "-" if v is None else f.format(v)

print("| condition | build | ok/n | goodput Mbit/s | sender loss % | queue p50 ms | queue p95 ms | policed found | found after ms | policed rate Mbit/s |")
print("|---|---|---|---|---|---|---|---|---|---|")
for (cond, build), runs in sorted(rows.items()):
    ok = [r for r in runs if r.get("ok") and r.get("expected_path_matched")]
    qs = [r.get("quic_summary") or {} for r in ok]
    def queue(q, key):
        if q.get(key) is None or q.get("rtt_min_ms") is None:
            return None
        return q[key] - q["rtt_min_ms"]
    found = [q for q in qs if (q.get("policed_samples") or 0) > 0]
    print(f"| {cond} | {build} | {len(ok)}/{len(runs)} "
          f"| {fmt(med(r.get('app_goodput_mbps') for r in ok))} "
          f"| {fmt(med(None if q.get('loss_rate') is None else q['loss_rate'] * 100 for q in qs))} "
          f"| {fmt(med(queue(q, 'rtt_smoothed_p50_ms') for q in qs))} "
          f"| {fmt(med(queue(q, 'rtt_smoothed_p95_ms') for q in qs))} "
          f"| {len(found)}/{len(ok)} "
          f"| {fmt(med(q.get('policed_first_ms') for q in found), '{:.0f}')} "
          f"| {fmt(med(q.get('policed_last_mbps') for q in found))} |")
PY
}

if [ "${1:-}" = --summary ]; then
    summary "${2:?results file required}"
    exit
fi

source "$(dirname "$0")/lib.sh"

FILTER="${1:-}"
BUILDS="${CCC_BUILDS:-current=$LAB_TARGET_DIR}"
REPS="${CCC_REPS:-5}"
SECS="${CCC_SECONDS:-10}"
OUT="$LAB_WORK_DIR/cc-compare"
RESULTS="$OUT/results.jsonl"
ROUTER=router_d
DIALER=node_d
PORT=18000
mkdir -p "$OUT"

# name|transport|transport-tc profile[|direction (default upload)]
CONDITIONS="
relay-echo|relay-udp|clean|echo
relay-d1|relay-udp|congestion-good:1ms
relay-d20|relay-udp|congestion-good:20ms
relay-d100|relay-udp|congestion-good:100ms
police200-b4m-d20|direct-udp|udp-police:200mbit:4mb:20ms
police50-b256k-d100|direct-udp|udp-police:50mbit:256kb:100ms
police50-b2m-d100|direct-udp|udp-police:50mbit:2mb:100ms
police200-b1m-d100|direct-udp|udp-police:200mbit:1mb:100ms
loss1-d100|direct-udp|fixed-loss:1%:100ms
clean-d20|direct-udp|congestion-good:20ms
tbf50-q1250k-d100|direct-udp|udp-ratelimit:50mbit:32kb:1250kb:100ms
tbf50-q312k-d100|direct-udp|udp-ratelimit:50mbit:32kb:312kb:100ms
tbf200-q500k-d20|direct-udp|udp-ratelimit:200mbit:32kb:500kb:20ms
tbf10-q36k-d20|direct-udp|udp-ratelimit:10mbit:3kb:36kb:20ms
tbf10-q300k-d100|direct-udp|udp-ratelimit:10mbit:3kb:300kb:100ms
"

read -r -a builds <<<"$BUILDS"
first_dir="${builds[0]#*=}"

cleanup() {
    bash "$LAB_DIR/transport-tc.sh" clear "$ROUTER" wan >/dev/null 2>&1 || true
    for svc in node_wan node_a "$DIALER"; do
        lab_stop_helpers "$svc" || true
        lab_compose exec -T "$svc" sh -c "pkill -f '[l]atchet-transport-probe' >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1
lab_network_init >/dev/null
lab_server_start >/dev/null
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $first_dir/latchet-transport-probe --mode listen --port $PORT --name probe-dst >/tmp/probe-listen.log 2>&1"
lab_wait_for_text node_a /tmp/probe-listen.log '"listening"' 30

run_probe() { # COND TRANSPORT DIRECTION BUILD DIR REP
    local cond="$1" transport="$2" direction="$3" build="$4" dir="$5" rep="$6" raw line
    raw="$(lab_compose_timeout 240 exec -T "$DIALER" sh -c \
        "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $dir/latchet-transport-probe --mode probe --target probe-dst --port $PORT --name c$RANDOM$RANDOM --transport $transport --direction $direction --seconds $SECS --max-bytes 1073741824 --sample-ms 200 --ping-count 5 --post-ping-count 3 --network-label lab-$cond --host-label $DIALER --cycle-id ccc-$cond-$build-$rep" 2>&1 || true)"
    line="$(printf '%s\n' "$raw" | grep -F '"schema":"latchet-transport-probe/v1"' | tail -1 || true)"
    [ -n "$line" ] || line='{"schema":"latchet-transport-probe/v1","ok":false,"error":{"code":"no_output"}}'
    CCC_LINE="$line" python3 - "$build" "$cond" "$rep" >>"$RESULTS" <<'PY'
import json, os, sys
build, cond, rep = sys.argv[1], sys.argv[2], int(sys.argv[3])
r = json.loads(os.environ["CCC_LINE"])
r["ccc_build"], r["ccc_condition"], r["ccc_rep"] = build, cond, rep
q = r.get("quic_summary") or {}
print(json.dumps(r, separators=(",", ":")))
print(f"{cond} {build} rep={rep} ok={r.get('ok')} goodput={r.get('app_goodput_mbps') or 0:.1f} "
      f"loss={(q.get('loss_rate') or 0) * 100:.1f}% policed={q.get('policed_samples')}", file=sys.stderr)
PY
}

printf '%s\n' "$CONDITIONS" | while IFS='|' read -r cond transport profile direction; do
    [ -n "$cond" ] || continue
    if [ -n "$FILTER" ] && ! printf '%s' "$cond" | grep -q -- "$FILTER"; then
        continue
    fi
    bash "$LAB_DIR/transport-tc.sh" apply "$ROUTER" "$profile" wan </dev/null >/dev/null
    for rep in $(seq 1 "$REPS"); do
        # Alternate which build goes first.
        k=$(( (rep - 1) % ${#builds[@]} ))
        for spec in "${builds[@]:k}" "${builds[@]:0:k}"; do
            run_probe "$cond" "$transport" "${direction:-upload}" "${spec%%=*}" "${spec#*=}" "$rep" </dev/null
            sleep 1
        done
    done
    lab_compose exec -T "$ROUTER" tc -s qdisc show >"$OUT/tc-$cond.txt" 2>&1 </dev/null || true
    lab_compose exec -T "$ROUTER" tc -s filter show dev "$(lab_iface_for_addr "$ROUTER" "${LAB_NET_WAN}." </dev/null)" >>"$OUT/tc-$cond.txt" 2>&1 </dev/null || true
    bash "$LAB_DIR/transport-tc.sh" clear "$ROUTER" wan </dev/null >/dev/null 2>&1 || true
done
summary "$RESULTS"
