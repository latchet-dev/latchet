#!/usr/bin/env bash
# Run every lab scenario and write the summary to target/lab-work/lab.json.
# Usage: lab/run-all.sh [scenario-name-filter]
#
# Refresh example binaries required by the selected scenarios.
set -uo pipefail
source "$(dirname "$0")/lib.sh"

filter="${1:-}"
# Keep the topology reserved for the full scenario run.
if [ "${LAB_LOCK_HELD:-0}" != "1" ]; then
    exec "$LAB_DIR/lock.sh" "$0" "$@"
fi
mkdir -p "$LAB_WORK_DIR"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

if [ "${LATCHET_SKIP_PREFLIGHT:-0}" != "1" ]; then
    bash "$LAB_DIR/preflight.sh" || exit 1
fi

# The scenarios assume the topology is up and configured.
if ! lab_compose ps --services --status running 2>/dev/null | grep -q .; then
    bash "$LAB_DIR/build-binaries.sh" || exit 1
    bash "$LAB_DIR/up.sh" --no-check >/dev/null || exit 1
fi

# Ask Cargo to check freshness; old binaries can still be executable.
if [[ router == *"$filter"* ]]; then
    bash "$ROOT_DIR/examples/customer-connector/vendor/build.sh" || exit 1
fi
if [[ sandbox-delegation == *"$filter"* ]]; then
    bash "$ROOT_DIR/examples/agent-sandbox/build.sh" || exit 1
fi
if [[ cross-org == *"$filter"* || cross-org-adversarial == *"$filter"* || cross-org-audit == *"$filter"* ]]; then
    connector_build="$ROOT_DIR/examples/customer-connector/connector/build.sh"
    if command -v cargo >/dev/null 2>&1; then
        bash "$connector_build" --lab || exit 1
    else
        lab_dev_run /work bash examples/customer-connector/connector/build.sh --lab || exit 1
    fi
fi
if [[ systemd == *"$filter"* ]]; then
    bash "$LAB_DIR/build-binaries.sh" panic-test || exit 1
fi
if [[ subagent-delegation == *"$filter"* ]]; then
    bash "$ROOT_DIR/examples/agent-subagents/build.sh" || exit 1
fi

failures=0
for script in "$LAB_DIR"/scenarios/*.sh; do
    name="$(basename "$script" .sh)"
    case "$name" in
        *"$filter"*) ;;
        *) continue ;;
    esac
    # The two NAT measurements take hours and report numbers instead of a
    # verdict on one behaviour: they run only when asked for by name.
    case "$name" in
        nat-matrix | roam-matrix) [ "$filter" = "$name" ] || continue ;;
    esac
    rm -rf "$LAB_WORK_DIR/fail-logs/$name"
    start=$SECONDS
    output="$(bash "$script" 2>&1)"
    status=$?
    duration=$(( (SECONDS - start) * 1000 ))
    # A scenario must write exactly one result line: none means it died before
    # its last step, more than one would let a later line hide an earlier one.
    count="$(printf '%s\n' "$output" | grep -cE '^\{"scenario"')"
    if [ "$count" -eq 1 ]; then
        line="$(printf '%s\n' "$output" | grep -E '^\{"scenario"' | tail -1)"
    else
        line="$(printf '{"scenario":"%s","ok":false,"detail":"scenario wrote %s result lines"}' "$name" "$count")"
    fi
    scenario_skipped="$(python3 "$LAB_DIR/lib/summarize.py" --check-line "$line" 2>/dev/null || true)"
    scenario_ok=true
    if [ "$status" -ne 0 ] || printf '%s' "$line" | grep -q '"ok":false'; then
        scenario_ok=false
        fail_dir="$LAB_WORK_DIR/fail-logs/$name"
        mkdir -p "$fail_dir"
        printf '%s\n' "$output" > "$fail_dir/scenario.log"
        lab_collect_fail_logs "$name"
        echo "$name failed; logs saved under $fail_dir" >&2
    fi
    if [ -n "$scenario_skipped" ]; then
        echo "$name skipped steps (disallowed in zero-skip gate): $scenario_skipped" >&2
    fi
    printf '%s\t%s\t%s\t%s\n' "$name" "$status" "$duration" "$line" >> "$tmp"
    echo "$name exit=$status duration_ms=$duration${scenario_skipped:+ skipped=yes}"
    if [ "$status" -ne 0 ] || [ "$scenario_ok" != true ] || [ -n "$scenario_skipped" ]; then failures=$((failures + 1)); fi
done

python3 "$LAB_DIR/lib/summarize.py" "$tmp" "$LAB_WORK_DIR/lab.json"
result=$?
[ "$failures" -eq 0 ] && [ "$result" -eq 0 ]
