#!/usr/bin/env bash
# Samples the RSS and CPU time of an idle node-wait process for a number of
# seconds and prints one JSON line. lab/bench.sh uses this when the SDK's own
# idle mode is unavailable; it measures the same process from outside.
#
# Usage: idle_sample.sh [SECONDS]
set -u

seconds="${1:-60}"
# Match the binary, not the "sh -c" wrapper whose command line also contains
# the pattern: the wrapper's RSS says nothing about the SDK node.
pid="$(pgrep -x node-wait | head -1)"
if [ -z "${pid:-}" ]; then
    echo '{"event":"idle","error":"no idle node process"}'
    exit 1
fi

rss1="$(awk '/VmRSS/ {print $2}' "/proc/$pid/status")"
cpu1="$(awk '{print $14 + $15}' "/proc/$pid/stat")"
sleep "$seconds"
rss2="$(awk '/VmRSS/ {print $2}' "/proc/$pid/status")"
cpu2="$(awk '{print $14 + $15}' "/proc/$pid/stat")"
python3 - "$rss1" "$rss2" "$cpu1" "$cpu2" "$seconds" <<'PY'
import json
import sys

rss1, rss2, cpu1, cpu2, seconds = (int(value) for value in sys.argv[1:6])
print(json.dumps({
    "event": "idle",
    "seconds": seconds,
    "rss_start_kb": rss1,
    "rss_kb": rss2,
    "rss_peak_kb": rss2,
    "cpu_percent": round((cpu2 - cpu1) / 100.0 / seconds * 100.0, 2),
}, separators=(",", ":")))
PY
