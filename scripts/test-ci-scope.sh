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
expect "true false false false" "$pr" -- docs/quickstart.md crates/latchet-server/src/main.rs
expect "true false true false" "$pr" -- crates/latchet-cli/src/cli.rs
expect "true true false false" "$pr" -- bindings/go/latchet.go
expect "true true true false" "$pr" -- crates/latchet-proto/src/lib.rs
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
echo "ci-scope: ok"
