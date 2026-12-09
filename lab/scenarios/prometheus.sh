#!/usr/bin/env bash
# prometheus: the control plane statistics as Prometheus text.
#
# The admin command prints the same figures in the text exposition format; the
# fixed promtool in the lab image must accept them, including every documented
# metric name and type.
#
# Usage: lab/scenarios/prometheus.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="prometheus"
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

lab_compose exec -T node_wan "$SERVER" --data "$LATCHET_LAB_DATA" admin stats --prometheus > "$LAB_WORK_DIR"/s43-stats.prom 2>/dev/null
if grep -q '# TYPE latchet_registered_nodes gauge' "$LAB_WORK_DIR"/s43-stats.prom; then
    pass_step "format"
else
    fail_step "format" "the text exposition header is missing"
fi
missing=""
for metric in latchet_registered_nodes latchet_online_nodes latchet_control_connections latchet_pending_registrations latchet_frame_limit_bytes latchet_max_map_bytes latchet_frame_ratio_percent latchet_push_build_seconds_p50 latchet_push_build_seconds_p99 latchet_embedded_relay_sessions latchet_state_file_bytes latchet_process_rss_bytes latchet_pushes_full_total latchet_pushes_delta_total; do
    grep -q "^${metric} " "$LAB_WORK_DIR"/s43-stats.prom || missing="$missing $metric"
done
if [ -z "$missing" ]; then pass_step "metrics"; else fail_step "metrics" "missing:$missing"; fi

if lab_compose exec -T node_wan sh -c 'promtool check metrics' < "$LAB_WORK_DIR"/s43-stats.prom >/dev/null 2>"$LAB_WORK_DIR"/s43-promtool.err; then
    pass_step "promtool"
else
    fail_step "promtool" "$(tail -2 "$LAB_WORK_DIR"/s43-promtool.err | tr '\n' ' ')"
fi

if [ "$ok" = true ]; then lab_result "$SCENARIO" true "$detail"; else lab_result "$SCENARIO" false "$detail"; fi
[ "$ok" = true ]
