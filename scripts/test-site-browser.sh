#!/usr/bin/env bash
# Run the Playwright and axe-core browser checks against the built documentation site.
# Usage: [SITE_BROWSER_PORT=4412] [PLAYWRIGHT_CORE=...] [AXE_CORE=...] [BROWSER_CHANNEL=...] scripts/test-site-browser.sh
# Builds target/site/ with scripts/site.sh when missing, serves it on 127.0.0.1,
# runs site/tests/browser-checks.mjs, and stops the server on exit.
set -euo pipefail
cd "$(dirname "$0")/.."

port="${SITE_BROWSER_PORT:-4412}"
base_url="http://127.0.0.1:${port}"

if [[ ! -f target/site/index.html ]]; then
    bash scripts/site.sh
fi

server_pid=""
cleanup() {
    if [[ -n "$server_pid" ]]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
}
trap cleanup EXIT

python3 scripts/check-site-urls.py --serve "$port" >/dev/null &
server_pid=$!

ready=0
for ((i = 0; i < 100; i++)); do
    if ! kill -0 "$server_pid" 2>/dev/null; then
        echo "error: site preview server exited before becoming ready" >&2
        exit 1
    fi
    if python3 - "$port" <<'PY' >/dev/null 2>&1
import http.client
import sys

conn = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=1)
try:
    conn.request("GET", "/")
    resp = conn.getresponse()
    resp.read()
    sys.exit(0 if resp.status == 200 else 1)
finally:
    conn.close()
PY
    then
        ready=1
        break
    fi
    sleep 0.1
done

if [[ $ready -ne 1 ]]; then
    echo "error: timed out waiting for ${base_url}/" >&2
    exit 1
fi

node site/tests/browser-checks.mjs "$base_url"
