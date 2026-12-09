#!/usr/bin/env bash
# Build the documentation site into target/site/.
# Usage: scripts/site.sh [--cloud DIR] [--staging]
# Runs site-sync.py, astro build (npm ci first when site/node_modules is missing)
# check-site-licenses.py and site-postbuild.py. Needs Node 22 and python3; the build holds no secrets.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/site-sync.py "$@"
mkdir -p target
cd site
if [[ ! -d node_modules ]]; then
    npm ci --ignore-scripts
fi
npx --no-install astro build > ../target/site-build.log 2>&1 || { cat ../target/site-build.log >&2; exit 1; }
cd ..
python3 scripts/check-site-licenses.py
python3 scripts/site-postbuild.py
