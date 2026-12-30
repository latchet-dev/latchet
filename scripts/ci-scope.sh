#!/usr/bin/env bash
# Decide which checks a change needs beyond `make check`, which always runs.
# Usage: EVENT=pull_request [BOT=true] [LABELS=a,b] scripts/ci-scope.sh < changed-files
# Prints full=, go=, mac= and mcu= with true or false:
#   full  Windows, the other bindings, sizes and the Docker image
#   go    every job of the Go SDK, also on macOS and with its prebuilt libraries
#   mac   macOS jobs of the CLI, the daemon and the server they are tested with
#   mcu   the MCU device C client unit, E2E and sanitizer tests
# Pushes to main and manual runs get everything. In a pull request, macOS
# machines are scarce, so they are used only for what can differ there. The
# pull request of a bot waits for the label full-ci, set once it was reviewed.
set -euo pipefail
full=false go=false mac=false mcu=false seen=false

if [ "${EVENT:-}" != pull_request ]; then
    full=true go=true mac=true mcu=true
else
    while IFS= read -r file; do
        seen=true
        case "$file" in
            examples/mcu-device/* | docs/spec/mcu-gateway.md) mcu=true; continue ;;
        esac
        case "$file" in
            docs/* | site/* | agent-kit/* | .github/ISSUE_TEMPLATE/* | *.md) continue ;;
        esac
        full=true
        case "$file" in
            bindings/go/* | crates/latchet-ffi/* | crates/latchet-proto/* | third_party/* \
                | Cargo.toml | Cargo.lock | rust-toolchain.toml | scripts/gen-ffi-header.sh | scripts/sync-mirrors.* \
                | scripts/mirrors/* | scripts/go-module-proxy.py | scripts/go-install-check.sh \
                | .github/workflows/go-sdk.yml) go=true ;;
        esac
        case "$file" in
            crates/latchet-cli/* | crates/latchet-core/* | crates/latchet-proto/* | crates/latchet-sys/* | crates/latchet-tun/* | crates/latchet/* \
                | crates/latchet-audit/* | crates/latchet-control/* | crates/latchet-policy/* | crates/latchet-relay/* \
                | crates/latchet-relay-core/* | crates/latchet-server/* | lab/helpers/open_connections.py \
                | third_party/* | Cargo.toml | Cargo.lock | rust-toolchain.toml | .github/workflows/platform-integration.yml) mac=true ;;
        esac
        case "$file" in
            crates/latchet-mcu-gateway/* | .github/workflows/ci.yml) mcu=true ;;
        esac
        # What picks the checks is checked with all of them.
        case "$file" in
            scripts/ci-scope.sh | .github/workflows/scope.yml | scripts/pick-mac-runner.sh | .github/workflows/pick-mac.yml) go=true mac=true mcu=true ;;
        esac
    done
    # An empty list means that it could not be read.
    [ "$seen" = true ] || full=true go=true mac=true mcu=true
    if [ "${BOT:-false}" = true ]; then
        case ",${LABELS:-}," in *,full-ci,*) ;; *) full=false go=false mac=false mcu=false ;; esac
    fi
fi
printf 'full=%s\ngo=%s\nmac=%s\nmcu=%s\n' "$full" "$go" "$mac" "$mcu"
