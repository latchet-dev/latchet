#!/usr/bin/env bash
# Run the fuzz targets in the lab build container.
#
# Usage:
#   lab/fuzz-long.sh                      (all targets, 3600 s each, 4 workers)
#   FUZZ_SECONDS=600 lab/fuzz-long.sh     (shortened run of the same code)
#   FUZZ_SECONDS=3600 FUZZ_JOBS=8 lab/fuzz-long.sh
#   FUZZ_TARGETS='cross_org.*' lab/fuzz-long.sh
#   FUZZ_RESUME=1 lab/fuzz-long.sh        (skip targets already done)
#
# Environment:
#   FUZZ_SECONDS   per-target libFuzzer -max_total_time seconds (default 3600)
#   FUZZ_JOBS      parallel worker count (default 4)
#   FUZZ_TARGETS   optional ERE filter on target names (default: all)
#   FUZZ_PAUSE_FILE  path; while it exists no new target starts (running
#                    targets finish; resume the campaign with FUZZ_RESUME=1)
#   FUZZ_RESUME    1 = skip targets whose summary row is "completed";
#                  the summary is then appended to, keeping the old rows
#   FUZZ_TIMEOUT   libFuzzer -timeout per input in seconds (default 25)
#   FUZZ_DEV_IMAGE build container image (default latchet-lab-fuzz:local)
#
# Writes target/lab-work/fuzz-long/<target>.log per target and
# target/lab-work/fuzz-long/summary.json, one JSON row per target run:
#   {"target": "...", "seconds": N, "execs": "...", "coverage": "...",
#    "features": "...", "crash": false, "artifact": false, "status": "completed"}
# execs/coverage/features are strings taken from the libFuzzer output (empty
# when the log has no DONE line); only the log itself is authoritative.
# status is one of: completed, crash, artifact, run-failed (exit non-zero
# with no crash marker and no DONE line), no-output (empty log).
#
# Exits non-zero if any target crashed, timed out, hit an OOM/leak, left an
# artifact file, or produced no usable output. Artifacts are never deleted;
# interrupting the run leaves the rows collected so far in the summary.
# Parallel workers share each fuzz Cargo.lock; cargo-fuzz serializes the builds on
# it, so each worker waits for the others' build and the fuzz windows
# themselves run in parallel.

set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="$ROOT/target/lab-work/fuzz-long"
SUMMARY="$OUT_DIR/summary.json"
CONTAINER_WORKDIR="/work"

FUZZ_SECONDS="${FUZZ_SECONDS:-3600}"
FUZZ_JOBS="${FUZZ_JOBS:-4}"
FUZZ_TIMEOUT="${FUZZ_TIMEOUT:-25}"
FUZZ_RESUME="${FUZZ_RESUME:-0}"
FUZZ_TARGETS="${FUZZ_TARGETS:-}"
FUZZ_DEV_IMAGE="${FUZZ_DEV_IMAGE:-latchet-lab-fuzz:local}"

case "${1:-}" in
  "") ;;
  -h|--help) sed -n '2,32p' "$0" | grep -E '^#( |$)' | sed 's/^# \?//'; exit 0 ;;
  *) echo "fuzz-long: unknown argument '$1'; configure runs with FUZZ_SECONDS/FUZZ_JOBS/FUZZ_TARGETS/FUZZ_RESUME" >&2; exit 2 ;;
esac
for var in FUZZ_SECONDS FUZZ_JOBS FUZZ_TIMEOUT; do
  case "${!var}" in ''|*[!0-9]*) echo "fuzz-long: $var must be a positive integer (got '${!var}')" >&2; exit 2 ;; esac
done
case "$FUZZ_RESUME" in 0|1) ;; *) echo "fuzz-long: FUZZ_RESUME must be 0 or 1" >&2; exit 2 ;; esac
if [ -n "$FUZZ_TARGETS" ]; then
  # grep exits 2 on a bad pattern; 1 is just "no match" and fine here.
  printf 'x\n' | grep -E -- "$FUZZ_TARGETS" >/dev/null 2>&1
  probe_rc=$?
  if [ "$probe_rc" -gt 1 ]; then
    echo "fuzz-long: FUZZ_TARGETS is not a valid ERE: '$FUZZ_TARGETS'" >&2; exit 2
  fi
fi
command -v docker >/dev/null 2>&1 || { echo "fuzz-long: docker not found on the host" >&2; exit 1; }

docker_run_bash() {
  docker run --rm \
    -v "$ROOT":/work -w /work \
    -v latchet-cargo-registry:/usr/local/cargo/registry \
    -v latchet-cargo-git:/usr/local/cargo/git \
    -e CARGO_TERM_COLOR=never \
    -e CARGO_NET_RETRY=10 \
    "$FUZZ_DEV_IMAGE" bash -c "$1"
}

bash "$ROOT/lab/build-dev-image.sh" --fuzz || exit 1

if ! docker_run_bash "test -f $CONTAINER_WORKDIR/fuzz/Cargo.toml"; then
  echo "fuzz-long: cannot see fuzz/Cargo.toml at $CONTAINER_WORKDIR inside $FUZZ_DEV_IMAGE (image missing or repo not mounted)" >&2
  exit 1
fi

# Targets come from the fuzz manifests so a newly registered [[bin]] is picked
# up without editing this script. fuzz/ links only the Apache-2.0 crates; the
# server's own targets sit next to the AGPL-3.0 server.
FUZZ_DIRS=(fuzz crates/latchet-server/fuzz)
list_targets() {
  awk '
    /^\[\[bin\]\]$/ {f=1; next}
    f && /^[[:space:]]*name[[:space:]]*=/ {sub(/^.*=[[:space:]]*"/, ""); sub(/".*$/, ""); print; f=0}
  ' "$ROOT/$1/Cargo.toml"
}
# fuzz_dir <target> -> the directory whose manifest registers it
fuzz_dir() {
  local dir
  for dir in "${FUZZ_DIRS[@]}"; do
    if list_targets "$dir" | grep -qx -- "$1"; then echo "$dir"; return 0; fi
  done
  return 1
}
ALL_TARGETS=""
for dir in "${FUZZ_DIRS[@]}"; do
  [ -f "$ROOT/$dir/Cargo.toml" ] || { echo "fuzz-long: $dir/Cargo.toml not found" >&2; exit 1; }
  ALL_TARGETS+="$(list_targets "$dir")"$'\n'
done
ALL_TARGETS="$(sed '/^$/d' <<<"$ALL_TARGETS" | sort)"
[ -n "$ALL_TARGETS" ] || { echo "fuzz-long: no [[bin]] targets found in ${FUZZ_DIRS[*]}" >&2; exit 1; }
if ! SELECTED="$(grep -E -- "${FUZZ_TARGETS:-.*}" <<<"$ALL_TARGETS")" || [ -z "$SELECTED" ]; then
  echo "fuzz-long: no fuzz target matches FUZZ_TARGETS='$FUZZ_TARGETS'" >&2
  exit 1
fi
mapfile -t TARGETS <<<"$SELECTED"

mkdir -p "$OUT_DIR/artifacts" "$OUT_DIR/.rows"

# Each worker writes its own row file; summary.json is assembled once, after
# all workers have exited, so no two writers ever touch the same file.
if [ "$FUZZ_RESUME" -eq 0 ]; then
  rm -f "$OUT_DIR"/.rows/*.row "$OUT_DIR/.previous-summary.json"
elif [ -f "$SUMMARY" ]; then
  # Rows from earlier runs are kept; is_done reads this copy. Normalize to
  # one row per line so assembly does not depend on the file's formatting.
  if command -v python3 >/dev/null 2>&1 && python3 -c 'import json,sys; [print(json.dumps(r)) for r in json.load(open(sys.argv[1]))]' "$SUMMARY" >"$OUT_DIR/.previous-summary.json" 2>/dev/null; then
    :
  else
    cp "$SUMMARY" "$OUT_DIR/.previous-summary.json"
  fi
fi

emit_row() {
  # emit_row <target> <seconds> <execs> <coverage> <features> <crash> <artifact> <status>
  printf '{"target": "%s", "seconds": %s, "execs": "%s", "coverage": "%s", "features": "%s", "crash": %s, "artifact": %s, "status": "%s"}\n' \
    "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" >"$OUT_DIR/.rows/$1.row"
}

is_done() {
  grep -q "\"target\": \"$1\",.*\"status\": \"completed\"" "$OUT_DIR/.previous-summary.json" 2>/dev/null
}

run_one() {
  local target="$1"
  local log="$OUT_DIR/$target.log"

  local output rc=0 execs coverage features crash artifact status
  # libFuzzer prints its stats lines to stderr, so 2>&1 is what makes the
  # log hold them; rc comes from the marker because the pipeline's exit
  # status would otherwise be the redirect's.
  local dir
  dir="$(fuzz_dir "$target")" || dir=fuzz
  output=$(docker_run_bash "cd $CONTAINER_WORKDIR/$dir && \
    cargo +nightly fuzz run '$target' -- -max_total_time=$FUZZ_SECONDS -timeout=$FUZZ_TIMEOUT 2>&1; \
    rc=\$?; echo FULLSTOP_RC=\$rc") || rc=$?
  printf '%s\n' "$output" >"$log"
  # Drop our own end marker so the log holds exactly the tool output.
  rc="$(sed -n 's/^FULLSTOP_RC=\([0-9][0-9]*\)$/\1/p' "$log" | tail -n 1)"
  # A docker client killed outright leaves no marker; treat that as a failure.
  rc="${rc:-1}"
  sed -i '/^FULLSTOP_RC=[0-9][0-9]*$/d' "$log"

  # libFuzzer stats lines look like "#<execs>\tDONE  cov: <n> ft: <n> ...";
  # the maximum over all lines is the maximum observed coverage/features.
  execs="$(sed -n 's/^#\([0-9][0-9]*\)\tDONE.*/\1/p' "$log" | tail -n 1)"
  coverage="$(sed -n 's/^#[0-9][0-9]*\t.* cov: \([0-9][0-9]*\).*/\1/p' "$log" | sort -n | tail -n 1)"
  features="$(sed -n 's/^#[0-9][0-9]*\t.* ft: \([0-9][0-9]*\).*/\1/p' "$log" | sort -n | tail -n 1)"
  crash="$(grep -cE 'ERROR: libFuzzer: (fuzz target exited|deadly signal|out-of-memory)|==[0-9]+==ERROR:' "$log" || true)"
  artifact="$(find "$OUT_DIR/artifacts" -maxdepth 1 -type f -name "$target-*" 2>/dev/null | wc -l)"

  if [ ! -s "$log" ]; then
    status=no-output
  elif [ "$artifact" -gt 0 ]; then
    status=artifact
  elif [ "$crash" -gt 0 ] || [ "$rc" -ne 0 ]; then
    status=crash
  elif [ -z "$execs" ]; then
    status=run-failed
  else
    status=completed
  fi

  emit_row "$target" "$FUZZ_SECONDS" "$execs" "$coverage" "$features" \
    "$([ "$crash" -gt 0 ] && echo true || echo false)" \
    "$([ "$artifact" -gt 0 ] && echo true || echo false)" \
    "$status"

  if [ "$status" = completed ]; then
    echo "[done] $target: execs=$execs cov=$coverage ft=$features"
  else
    echo "[FAILED] $target: status=$status rc=$rc artifact=$artifact (log: $log)" >&2
  fi
}

finish_summary() {
  # Assemble the array: kept rows from earlier runs first, then this run's
  # rows, comma-joined, wrapped in [ ], written atomically.
  local rows_file="$OUT_DIR/.assembled-rows" tmp="$OUT_DIR/.summary.tmp"
  : >"$rows_file"
  if [ -f "$OUT_DIR/.previous-summary.json" ]; then
    grep '"target":' "$OUT_DIR/.previous-summary.json" >>"$rows_file" || true
  fi
  local f
  for f in "$OUT_DIR"/.rows/*.row; do
    [ -f "$f" ] && cat "$f" >>"$rows_file"
  done
  if [ -s "$rows_file" ]; then
    { printf '[\n'; paste -sd, "$rows_file"; printf '\n]\n'; } >"$tmp"
  else
    printf '[\n]\n' >"$tmp"
  fi
  mv "$tmp" "$SUMMARY"
  rm -rf "$OUT_DIR/.rows" "$OUT_DIR/.previous-summary.json" "$rows_file"
  if command -v python3 >/dev/null 2>&1; then
    if ! python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$SUMMARY" 2>/dev/null; then
      echo "fuzz-long: summary.json is not valid JSON" >&2
      exit 1
    fi
  else
    echo "fuzz-long: python3 not found on the host; summary.json not validated" >&2
  fi
}

count_status() {
  # count_status <status> -> number of summary rows with that status
  # (grep -o, because assembled rows share one line and grep -c counts lines)
  [ -f "$SUMMARY" ] || { echo 0; return 0; }
  { grep -o "\"status\": \"$1\"" "$SUMMARY" 2>/dev/null || true; } | wc -l
}

TOTAL="${#TARGETS[@]}"
echo "fuzz-long: $TOTAL target(s) selected, image=$FUZZ_DEV_IMAGE, ${FUZZ_SECONDS}s/target, timeout=${FUZZ_TIMEOUT}s, workers=$FUZZ_JOBS"
echo "fuzz-long: output directory $OUT_DIR"

SKIPPED=0
PIDS=()
for target in "${TARGETS[@]}"; do
  # A stop flag lets a long campaign yield the host to a timing-sensitive
  # measurement: no new target starts while the file exists. Workers that are
  # already running finish their current target (resume with FUZZ_RESUME=1).
  if [ -n "${FUZZ_PAUSE_FILE:-}" ]; then
    while [ -e "$FUZZ_PAUSE_FILE" ]; do
      echo "[paused] $FUZZ_PAUSE_FILE exists; not starting new targets"
      sleep 30
    done
  fi
  if [ "$FUZZ_RESUME" -eq 1 ] && is_done "$target"; then
    SKIPPED=$((SKIPPED + 1))
    echo "[skip] $target: already done in a previous run"
    continue
  fi
  while [ "$(jobs -rp | wc -l)" -ge "$FUZZ_JOBS" ]; do
    wait -n || true
  done
  echo "[start] $target (${FUZZ_SECONDS}s)"
  run_one "$target" &
  PIDS+=("$!")
done
for pid in "${PIDS[@]}"; do
  wait "$pid" || true
done

finish_summary

DONE_N="$(count_status completed)"
CRASH_N="$(count_status crash)"
ART_N="$(count_status artifact)"
RUNFAIL_N="$(count_status run-failed)"
NOOUT_N="$(count_status no-output)"
FAILED_N=$((CRASH_N + ART_N + RUNFAIL_N + NOOUT_N))

echo "==============================================================="
echo "fuzz-long: run=$TOTAL skipped=$SKIPPED done=$DONE_N failed=$FAILED_N"
if [ "$FAILED_N" -gt 0 ]; then
  echo "fuzz-long: failed targets:"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json,sys
for r in json.load(open(sys.argv[1])):
    if r["status"] != "completed":
        print("  " + json.dumps(r))' "$SUMMARY"
  else
    grep -oE '\{"target"[^}]*"status": "(crash|artifact|run-failed|no-output)"[^}]*\}' "$SUMMARY" | sed 's/^/  /'
  fi
fi
echo "fuzz-long: summary: $SUMMARY"
echo "fuzz-long: per-target logs: $OUT_DIR/<target>.log"
[ "$FAILED_N" -eq 0 ] || exit 1
exit 0
