#!/usr/bin/env bash
# Run the lab and write lab.json. Usage: lab/run-all.sh [-j N] [filter | --exact NAME...]
set -uo pipefail
if [[ -z ${LAB_PHASE:-} && ${LAB_LOCK_HELD:-0} != 1 ]]; then
    exec python3 "$(dirname "$0")/lib/parallel.py" "$@"
fi
source "$(dirname "$0")/lib.sh"

if [ "${LAB_LOCK_HELD:-0}" != "1" ]; then
    exec "$LAB_DIR/lock.sh" "$0" "$@"
fi
mkdir -p "$LAB_WORK_DIR" || exit 1
if [[ ${1:-} == --exact ]]; then
    shift
    names=("$@")
    for name in "${names[@]}"; do
        if [[ ! $name =~ ^[a-z0-9-]+$ || ! -f $LAB_DIR/scenarios/$name.sh ]]; then
            echo "Unknown scenario: $name" >&2
            exit 2
        fi
    done
else
    filter="${1:-}"
    names=()
    for script in "$LAB_DIR"/scenarios/*.sh; do
        name="$(basename "$script" .sh)"
        [[ $name == *"$filter"* ]] || continue
        case "$name" in
            nat-matrix|roam-matrix) [[ $name == "$filter" ]] || continue ;;
        esac
        names+=("$name")
    done
fi

selected() {
    local candidate
    for candidate in "$@"; do
        [[ " ${names[*]} " == *" $candidate "* ]] && return 0
    done
    return 1
}

phase="${LAB_PHASE:-serial}"
if [[ $phase == serial && ${LATCHET_SKIP_PREFLIGHT:-0} != 1 ]]; then
    bash "$LAB_DIR/preflight.sh" || exit 1
fi
topology_running() {
    if [[ $phase == serial ]]; then
        lab_compose ps --services --status running 2>/dev/null | grep -q .
    else
        # relay-dnat removes just its five containers on exit.
        local running expected
        running="$(lab_compose ps --services --status running | sort)" || return 1
        expected="$(lab_compose config --services | sort)" || return 1
        [[ -n $running && $running == "$expected" ]]
    fi
}

# The last run may have left a daemon using an old inode. Publish whole
# files by rename, including when fewer slots participate in this run.
build_programs() (
    local variant="$1" destination="$2" staging
    staging="$(mktemp -d "$ROOT_DIR/target/lab-bin.XXXXXXXX")" || exit 1
    trap 'rm -rf "$staging"' EXIT
    RELEASE_COPY_DIR="${staging#"$ROOT_DIR"/}" bash "$LAB_DIR/build-binaries.sh" "$variant" || exit 1
    mkdir -p "$ROOT_DIR/target/$destination" || exit 1
    mv "$staging"/* "$ROOT_DIR/target/$destination/"
)

if [[ $phase == build ]]; then
    build_programs gnu x86_64-unknown-linux-gnu/release || exit 1
    if selected agent-kit node-sdk go-sdk shutdown-delivery sdk-regressions udp-languages python-sdk sandbox; then
        lab_dev_run /work bash bindings/python/build.sh || exit 1
    fi
    if selected agent-kit node-sdk go-sdk shutdown-delivery sdk-regressions udp-languages router; then
        lab_dev_run /work/bindings/node bash build.sh --pack || exit 1
    fi
    if selected go-sdk sdk-regressions udp-languages; then
        go_image="${LATCHET_GO_IMAGE:-latchet-lab-go:local}"
        if ! docker image inspect "$go_image" >/dev/null 2>&1; then
            docker build --build-arg GO_IMAGE="${LATCHET_GO_BASE_IMAGE:-$(lab_registry_prefix)golang:1.25-bookworm}" \
                -t "$go_image" "$ROOT_DIR/bindings/go/lab" || exit 1
        fi
        targets=linux/amd64
        if selected go-sdk; then targets+=" linux/arm64"; fi
        docker run --rm -v "$ROOT_DIR":/work -w /work \
            -v latchet-cargo-registry:/usr/local/cargo/registry \
            -v latchet-cargo-git:/usr/local/cargo/git \
            -v "$ROOT_DIR/target/lab-go":/target -e CARGO_TARGET_DIR=/target \
            "$go_image" bash bindings/go/build.sh --targets "$targets" || exit 1
    fi
    if selected profiles get-script get-upgrade; then
        build_programs musl x86_64-unknown-linux-musl/release || exit 1
    fi
elif [[ $phase == serial ]] && ! topology_running; then
    if [[ $phase == serial ]]; then
        bash "$LAB_DIR/build-binaries.sh" || exit 1
    fi
    bash "$LAB_DIR/up.sh" --no-check >/dev/null || exit 1
fi
if [[ $phase == scenario ]]; then
    case "${names[0]}" in
        access-requests|daemon-cli|node-sdk|topology) lab_reset || exit 1 ;;
    esac
fi

prepare_examples() {
    # Ask Cargo to check freshness; old binaries can still be executable.
    if selected router; then
        bash "$ROOT_DIR/examples/customer-connector/vendor/build.sh" || exit 1
    fi
    if selected sandbox-delegation; then
        bash "$ROOT_DIR/examples/agent-sandbox/build.sh" || exit 1
    fi
    if selected cross-org cross-org-adversarial cross-org-audit; then
        connector_build="$ROOT_DIR/examples/customer-connector/connector/build.sh"
        if command -v cargo >/dev/null 2>&1; then
            bash "$connector_build" --lab || exit 1
        else
            lab_dev_run /work bash examples/customer-connector/connector/build.sh --lab || exit 1
        fi
    fi
    if selected systemd; then
        if [[ $phase == build ]]; then
            build_programs panic-test panic-test/x86_64-unknown-linux-gnu/release || exit 1
        else
            bash "$LAB_DIR/build-binaries.sh" panic-test || exit 1
        fi
    fi
    if selected subagent-delegation; then
        bash "$ROOT_DIR/examples/agent-subagents/build.sh" || exit 1
    fi

}
if [[ $phase != scenario ]]; then prepare_examples; fi
if [[ $phase == build ]]; then exit 0; fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
failures=0
for name in "${names[@]}"; do
    script="$LAB_DIR/scenarios/$name.sh"
    rm -rf "$LAB_WORK_DIR/fail-logs/$name"
    start=$SECONDS
    output="$(bash "$script" 2>&1)"
    status=$?
    duration=$(( (SECONDS - start + ${LAB_ELAPSED:-0}) * 1000 ))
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

if [[ $phase == scenario ]]; then
    cat "$tmp" > "$LAB_ROW" || exit 2
else
    python3 "$LAB_DIR/lib/summarize.py" "$tmp" "$LAB_WORK_DIR/lab.json" || exit 1
fi
[ "$failures" -eq 0 ]
