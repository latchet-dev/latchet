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
expect "true true true" EVENT=push -- docs/quickstart.md
expect "true true true" EVENT=workflow_dispatch -- docs/quickstart.md
expect "false false false" "$pr" -- docs/quickstart.md README.md site/src/pages/index.astro
expect "true false false" "$pr" -- docs/quickstart.md crates/latchet-server/src/main.rs
expect "true false true" "$pr" -- crates/latchet-cli/src/cli.rs
expect "true false true" "$pr" -- crates/latchet-sys/src/netwatch.rs
expect "true true false" "$pr" -- bindings/go/latchet.go
expect "true true true" "$pr" -- crates/latchet-proto/src/lib.rs
expect "true true true" "$pr" -- .github/workflows/scope.yml
expect "false false false" "$pr" BOT=true LABELS= -- crates/latchet-core/src/lib.rs
expect "false false false" "$pr" BOT=true LABELS=no-full-ci -- crates/latchet-core/src/lib.rs
expect "true false true" "$pr" BOT=true LABELS=docs,full-ci -- crates/latchet-core/src/lib.rs
[ "$(env "$pr" bash ./ci-scope.sh </dev/null | grep -c true)" = 3 ]
echo "ci-scope: ok"
