#!/usr/bin/env bash
# events-export: the read-only connection event export.
#
# A node reports connection events; the administrator command writes the
# aggregated summaries as JSON Lines with the fixed fields, filters by --since,
# and creates the file with mode 0600. A refused dial that both ends report is
# one summary from the dialer to the listener.
#
# Usage: lab/scenarios/events-export.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="events-export"
SERVER="$(lab_binary latchet-server)"
detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

cleanup() {
    lab_stop_helpers node_wan
}
trap cleanup EXIT

lab_reset
if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
pass_step "control-plane"

lab_node_start node_wan node-listen echo --port 9200 --count 5 >/dev/null 2>&1
if ! lab_wait_for_text node_wan /tmp/node-listen-node_wan.out '"event":"listening"' 30; then
    fail_step "service" "the echo service did not start"
else
    pass_step "service"
fi

# One allowed connection and one refusal produce two event shapes.
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-dial) --target echo --port 9200 --bytes 4 >/tmp/s42-dial.log 2>&1"
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-dial) --target echo --port 9999 --bytes 4 >/tmp/s42-deny.log 2>&1"
sleep 8

export_out="$(lab_compose exec -T node_wan "$SERVER" --json --data "$LATCHET_LAB_DATA" admin events export --since 0 --out /tmp/s42-events.jsonl 2>&1)"
if printf '%s' "$export_out" | grep -q '"events"'; then pass_step "export"; else
    fail_step "export" "$(printf '%s' "$export_out" | tail -1)"
fi
lab_compose exec -T node_wan sh -c 'stat -c %a /tmp/s42-events.jsonl' > /tmp/s42-mode.txt 2>&1 || true
mode="$(tr -d '\r\n' < /tmp/s42-mode.txt)"
if [ "$mode" = "600" ]; then pass_step "mode"; else fail_step "mode" "got=$mode"; fi

validation="$(lab_compose exec -T node_wan python3 -c '
import json
path = "/tmp/s42-events.jsonl"
lines = [line for line in open(path, encoding="utf-8") if line.strip()]
if not lines:
    print("empty")
    raise SystemExit(0)
required = {"source", "destination", "proto", "port", "result", "count", "last_ts"}
for line in lines:
    row = json.loads(line)
    if set(row) != required:
        print("fields", sorted(set(row)))
        break
else:
    print("ok", len(lines))
' 2>&1 | tail -1)"
case "$validation" in
ok\ *) pass_step "fields";;
*) fail_step "fields" "$validation";;
esac

# The refused dial is reported by both ends. The export must hold one summary,
# read from the dialer to the listener, and none from the listener to the dialer.
dialer_id="$(lab_compose exec -T node_b sh -c "sed -n 's/.*\"node_id\":\"\([0-9a-f]*\)\".*/\1/p' /tmp/s42-deny.log | head -1" 2>/dev/null | tr -d '\r\n')"
listener_id="$(lab_compose exec -T node_wan sh -c "sed -n 's/.*\"node_id\":\"\([0-9a-f]*\)\".*/\1/p' /tmp/node-listen-node_wan.out | head -1" 2>/dev/null | tr -d '\r\n')"
direction="$(lab_compose exec -T node_wan python3 -c '
import json, sys
dialer, listener = sys.argv[1], sys.argv[2]
if len(dialer) != 64 or len(listener) != 64:
    print("ids", len(dialer), len(listener))
    raise SystemExit(0)
rows = [json.loads(line) for line in open("/tmp/s42-events.jsonl", encoding="utf-8") if line.strip()]
refused = [r for r in rows if r["port"] == 9999]
if len(refused) != 1:
    print("rows", len(refused), refused)
elif (refused[0]["source"], refused[0]["destination"]) != (dialer, listener):
    print("direction", refused[0]["source"], refused[0]["destination"])
elif refused[0]["result"] != "not_published":
    print("result", refused[0]["result"])
elif any(r["source"] == listener and r["destination"] == dialer for r in rows):
    print("reverse row present")
else:
    print("ok")
' "$dialer_id" "$listener_id" 2>&1 | tail -1)"
if [ "$direction" = "ok" ]; then pass_step "direction"; else fail_step "direction" "$direction"; fi

future="$(lab_compose exec -T node_wan "$SERVER" --json --data "$LATCHET_LAB_DATA" admin events export --since 4102444800 --out /tmp/s42-future.jsonl 2>&1 | python3 -c 'import json,sys; print(json.load(sys.stdin).get("events",-1))' 2>/dev/null | tail -1)"
if [ "$future" = "0" ]; then pass_step "since-filter"; else fail_step "since-filter" "got=$future"; fi

if [ "$ok" = true ]; then lab_result "$SCENARIO" true "$detail"; else lab_result "$SCENARIO" false "$detail"; fi
[ "$ok" = true ]
