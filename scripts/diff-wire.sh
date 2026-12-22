#!/usr/bin/env bash
# Compare what the Go and the Rust parsers make of the same inputs.
#
# Usage: scripts/diff-wire.sh [COUNT] [SEED]
#   COUNT  generated inputs, 200000 by default
#   SEED   random seed, the current time by default
#
# Set UPDATE_VECTORS=1 to rewrite the vector file both test suites read.
# Needs cargo and Go.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -f "$work/inputs" "$work/outputs"; rmdir "$work"' EXIT

export LATCHET_WIRE_COUNT=${1:-200000}
export LATCHET_WIRE_SEED=${2:-$(date +%s)}
export LATCHET_WIRE_INPUTS=$work/inputs
echo "inputs: $LATCHET_WIRE_COUNT, seed: $LATCHET_WIRE_SEED"

go_test() {
    (cd "$root/bindings/go" && go test ./internal/wire -count=1 -run "$1" -v)
}

go_test '^TestWriteDifferentialInputs$' >/dev/null
export LATCHET_WIRE_OUTPUTS=$work/outputs
(cd "$root" && cargo test --locked -q -p latchet-proto --test wire_vectors answer_generated_inputs)
if [ "${UPDATE_VECTORS:-}" = 1 ]; then
    export LATCHET_WIRE_VECTORS=$root/bindings/go/internal/wire/testdata/vectors.txt
    mkdir -p "$(dirname "$LATCHET_WIRE_VECTORS")"
fi
go_test '^TestCompareDifferentialAnswers$'
