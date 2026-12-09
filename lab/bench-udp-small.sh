#!/usr/bin/env bash
# Compare release small-datagram goodput across two builds on loopback.
# Usage from the candidate worktree, with the build image and Cargo cache present:
#   bench_dir=$(mktemp -d /dev/shm/latchet-udp-small.XXXXXXXX)
#   bash lab/bench-udp-small.sh build "$bench_dir"    # Compile only.
#   bash lab/bench-udp-small.sh run "$bench_dir"      # Run when the lab and host are idle.
# BENCH_BASELINE names the commit to compare against and BENCH_IMAGE a local
# image with the pinned Rust toolchain and a warm Cargo cache (the build runs
# offline). Optionally set BENCH_CPUSET (e.g. 2-4) for both variants in the run
# container.
# Raw samples and the comparison go to results.log. No Compose lab is started.
set -euo pipefail

if [[ $# != 2 || ! -d "$2" || ( "$1" != build && "$1" != run ) ]]; then
    echo "Usage: bash lab/bench-udp-small.sh {build|run} BENCH_DIR" >&2
    exit 2
fi
mode=$1
bench=$(realpath "$2")
root=$(cd "$(dirname "$0")/.." && pwd)
name=latchet-udp-small-$$

if [[ "$mode" == build ]]; then
    baseline=$(git -C "$root" rev-parse --verify "${BENCH_BASELINE:?set BENCH_BASELINE to the baseline commit}^{commit}")
    image=$(docker image inspect -f '{{.Id}}' "${BENCH_IMAGE:?set BENCH_IMAGE to the Rust build image}")
    tests=crates/latchet-core/tests
    mkdir "$bench/baseline-src"
    git -C "$root" archive "$baseline" | tar -x -C "$bench/baseline-src"
    # Overlay only the identical measurement on top of the baseline product code.
    mkdir -p "$bench/baseline-src/$tests/support"
    cp "$root/$tests/support/udp_small_bench.rs" "$bench/baseline-src/$tests/support/"
    printf '\n#[path = "support/udp_small_bench.rs"]\nmod udp_small_bench;\n' >> "$bench/baseline-src/$tests/session.rs"
    printf 'baseline=%s\ncandidate_head=%s (working tree)\nimage=%s\n' \
        "$baseline" "$(git -C "$root" rev-parse HEAD)" "$image" > "$bench/build-info"
    git -C "$root" status --short > "$bench/candidate-status"
    for variant in baseline candidate; do
        source_dir="$root"
        if [[ "$variant" == baseline ]]; then source_dir="$bench/baseline-src"; fi
        docker run --rm --pull never --name "$name-$variant" --network none \
            -v "$source_dir:/src:ro" -w /src -v "$bench:/bench" \
            -v latchet-cargo-registry:/usr/local/cargo/registry \
            -v latchet-cargo-git:/usr/local/cargo/git \
            --entrypoint bash "$image" -euc '
                target=/bench/$1-target
                triple=x86_64-unknown-linux-gnu
                nice -n 10 cargo test -j 2 --release --offline --locked --target "$triple" \
                    -p latchet-core --test session --target-dir "$target" --no-run
                for bin in "$target/$triple/release/deps"/session-*; do
                    if [[ -f "$bin" && -x "$bin" ]]; then
                        cp "$bin" "/bench/$1-bench"
                        exit 0
                    fi
                done
                echo "Release session test executable not found." >&2
                exit 1
            ' _ "$variant"
    done
    printf '%s\n' "$image" > "$bench/image-id"
    exit
fi

rounds=7
if [[ ! -f "$bench/image-id" || ! -x "$bench/baseline-bench" || ! -x "$bench/candidate-bench" ]]; then
    echo "Build both release executables before running the comparison." >&2
    exit 1
fi
cpuset=()
if [[ -n ${BENCH_CPUSET:-} ]]; then cpuset=(--cpuset-cpus "$BENCH_CPUSET"); fi
{
    printf 'kernel=%s\n' "$(uname -srmo)"
    awk -F ': ' '/^model name/ {print "cpu=" $2; exit}' /proc/cpuinfo
    printf 'host_load_before=%s\n' "$(< /proc/loadavg)"
    printf 'cpuset=%s\n' "${BENCH_CPUSET:-default}"
    while IFS= read -r info; do printf '%s\n' "$info"; done < "$bench/build-info"
    docker run --rm --pull never --name "$name-run" --network none \
        "${cpuset[@]}" -v "$bench:/bench:ro" --entrypoint bash "$(< "$bench/image-id")" -euc '
            for ((round=1; round<=$1; round++)); do
                variants=(baseline candidate)
                if ((round % 2 == 0)); then variants=(candidate baseline); fi
                for variant in "${variants[@]}"; do
                    log=$("/bench/$variant-bench" --ignored --exact --nocapture \
                        udp_small_bench::throughput 2>&1) || { printf "%s\n" "$log" >&2; exit 1; }
                    awk -v label="$variant" -v round="$round" \
                        '\''match($0, /udp-small (session_udp|bare_tcp) bytes=/) {
                            print "sample", label, round, substr($0, RSTART)
                        }'\'' <<< "$log"
                done
            done
        ' _ "$rounds"
    printf 'host_load_after=%s\n' "$(< /proc/loadavg)"
} 2>&1 | tee "$bench/results.log"

median_pps() {
    awk -v variant="$1" -v path="$2" -v bytes="bytes=$3" \
        '$1 == "sample" && $2 == variant && $5 == path && $6 == bytes {
            split($9, pps, "="); print pps[2]
        }' "$bench/results.log" | sort -n | awk -v rounds="$rounds" '
        NR == (rounds+1)/2 {median=$1}
        END {if (NR != rounds || median <= 0) exit 1; print median}'
}
for path in session_udp bare_tcp; do
    for bytes in 64 512; do
        before=$(median_pps baseline "$path" "$bytes")
        after=$(median_pps candidate "$path" "$bytes")
        awk -v path="$path" -v bytes="$bytes" -v before="$before" -v after="$after" 'BEGIN {
            printf "median %s bytes=%d baseline_pps=%d candidate_pps=%d delta=%+.2f%%\n",
                path, bytes, before, after, 100*(after/before-1)
        }' | tee -a "$bench/results.log"
    done
done
