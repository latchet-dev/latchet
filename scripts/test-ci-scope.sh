#!/usr/bin/env bash
# Tests of scripts/ci-scope.sh. Usage: bash scripts/test-ci-scope.sh
set -euo pipefail
cd "$(dirname "$0")"

expect() { # WANT ENV... -- FILE...
    local want="$1" env=() got
    shift
    while [ "$1" != -- ]; do env+=("$1"); shift; done
    shift
    got="$(printf '%s\n' "$@" | env "${env[@]}" bash ./ci-scope.sh | cut -d= -f2 | paste -sd ' ' -)"
    [ "$got" = "$want" ] || { echo "got '$got' instead of '$want' for: ${env[*]} $*" >&2; exit 1; }
}

pr=EVENT=pull_request
expect "true true true true" EVENT=push -- docs/quickstart.md
expect "true true true true" EVENT=workflow_dispatch -- docs/quickstart.md
expect "false false false false" "$pr" -- docs/quickstart.md README.md site/src/pages/index.astro
expect "true false false false" "$pr" -- docs/quickstart.md crates/latchet-k8s-operator/src/main.rs
expect "true false true false" "$pr" -- crates/latchet-server/src/main.rs
expect "true false true false" "$pr" -- crates/latchet-cli/src/cli.rs
expect "true false true false" "$pr" -- crates/latchet-sys/src/netwatch.rs
expect "true true false false" "$pr" -- bindings/go/latchet.go
expect "true true false false" "$pr" -- scripts/sync-mirrors.py
expect "true true false false" "$pr" -- scripts/mirrors/manifest.txt
expect "true true true false" "$pr" -- crates/latchet-proto/src/lib.rs
expect "true true true false" "$pr" -- Cargo.lock
expect "false false false true" "$pr" -- examples/mcu-device/latchet_mcu.c
expect "false false false true" "$pr" -- examples/mcu-device/latchet_mcu.c docs/quickstart.md
expect "false false false true" "$pr" -- docs/spec/mcu-gateway.md
expect "true false false true" "$pr" -- crates/latchet-mcu-gateway/src/lib.rs
expect "true false false true" "$pr" -- .github/workflows/ci.yml
expect "true true true true" "$pr" -- .github/workflows/scope.yml
expect "true true true true" "$pr" -- scripts/ci-scope.sh
expect "false false false false" "$pr" BOT=true LABELS= -- crates/latchet-core/src/lib.rs
expect "false false false false" "$pr" BOT=true LABELS=no-full-ci -- crates/latchet-core/src/lib.rs
expect "true false true false" "$pr" BOT=true LABELS=docs,full-ci -- crates/latchet-core/src/lib.rs
expect "false false false false" "$pr" BOT=true LABELS= -- examples/mcu-device/latchet_mcu.c
expect "false false false true" "$pr" BOT=true LABELS=docs,full-ci -- examples/mcu-device/latchet_mcu.c
[ "$(env "$pr" bash ./ci-scope.sh </dev/null | grep -c true)" = 4 ]

# Every crate the macOS programs are built from starts the macOS jobs.
crates=$(cargo metadata --no-deps --format-version 1 --manifest-path ../Cargo.toml | python3 -c '
import json, os, sys
meta = json.load(sys.stdin)
deps = {os.path.dirname(p["manifest_path"]): [d["path"] for d in p["dependencies"] if d.get("path") and d["kind"] != "dev"]
        for p in meta["packages"]}
todo, seen = [d for d in deps if os.path.basename(d) in ("latchet-cli", "latchet-server")], set()
assert len(todo) == 2, todo
while todo:
    crate = todo.pop()
    if crate not in seen:
        seen.add(crate)
        todo += deps.get(crate, [])
print("\n".join(sorted(os.path.relpath(c, meta["workspace_root"]) for c in seen)))')
for crate in $crates; do
    env "$pr" bash ./ci-scope.sh <<<"$crate/src/lib.rs" | grep -q '^mac=true$' ||
        { echo "ci-scope.sh does not start the macOS jobs for $crate" >&2; exit 1; }
done
echo "ci-scope: ok"
