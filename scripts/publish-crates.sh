#!/usr/bin/env bash
# Publish the nine crates to crates.io in dependency order, one at a time.
#
# Usage: scripts/publish-crates.sh [--plan]
#
# crates.io lets new crate names in at a burst of five, then one every ten
# minutes; new versions of existing crates are limited far less. So the script
# waits ten minutes only before a new name past the burst, and 20 seconds
# otherwise. A crate whose version is already on crates.io is skipped, so a
# run that stopped can be started again. With --plan it prints the order and
# the waits and publishes nothing.
#
# Token: CARGO_REGISTRY_TOKEN when set. Otherwise, inside GitHub Actions with
# the id-token permission, each crate gets its own trusted-publishing token,
# revoked right after: those tokens last 30 minutes, shorter than the waits.
set -euo pipefail

CRATES="latchet-proto latchet-sys latchet-net latchet-audit latchet-policy latchet-core latchet-tun latchet latchet-control latchet-ffi"
BURST=5
SHORT_WAIT="${PUBLISH_SHORT_WAIT:-20}"
LONG_WAIT="${PUBLISH_LONG_WAIT:-600}"
REGISTRY=https://crates.io
AGENT="latchet-release (https://github.com/latchet-dev/latchet)"

plan=false
[ "${1:-}" = "--plan" ] && plan=true

oidc=false
if [ -z "${CARGO_REGISTRY_TOKEN:-}" ]; then
    if [ -n "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ]; then
        oidc=true
    elif [ "$plan" = false ]; then
        echo "publish-crates: set CARGO_REGISTRY_TOKEN or run in GitHub Actions with id-token: write" >&2
        exit 1
    fi
fi

is_new() {
    local code
    code=$(curl -sS -o /dev/null -w '%{http_code}' -H "User-Agent: $AGENT" "$REGISTRY/api/v1/crates/$1")
    case "$code" in
        404) return 0 ;;
        200) return 1 ;;
        *) echo "publish-crates: crates.io answered $code for $1" >&2; exit 1 ;;
    esac
}

mint_token() {
    local jwt token
    jwt=$(curl -fsS -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=crates.io" | jq -er .value)
    token=$(jq -n --arg jwt "$jwt" '{jwt: $jwt}' \
        | curl -fsS -X POST -H 'Content-Type: application/json' -H "User-Agent: $AGENT" \
            --data @- "$REGISTRY/api/v1/trusted_publishing/tokens" | jq -er .token)
    echo "::add-mask::$token" >&2
    printf '%s' "$token"
}

revoke_token() {
    curl -fsS -X DELETE -H "Authorization: Bearer $1" -H "User-Agent: $AGENT" \
        "$REGISTRY/api/v1/trusted_publishing/tokens" >/dev/null || true
}

new_published=0
for crate in $CRATES; do
    new=false
    if is_new "$crate"; then new=true; fi
    wait=0
    if [ "$new" = true ] && [ "$new_published" -ge "$BURST" ]; then wait="$LONG_WAIT"; fi
    if [ "$plan" = true ]; then
        echo "$crate (new name: $new; wait ${wait}s first)"
        [ "$new" = true ] && new_published=$((new_published + 1))
        continue
    fi
    [ "$wait" -eq 0 ] || { echo "waiting ${wait}s for the crates.io new-crate limit"; sleep "$wait"; }

    token="${CARGO_REGISTRY_TOKEN:-}"
    [ "$oidc" = false ] || token=$(mint_token)
    status=0
    out="$(CARGO_REGISTRY_TOKEN="$token" cargo publish -p "$crate" 2>&1)" || status=$?
    [ "$oidc" = false ] || revoke_token "$token"
    if [ "$status" -eq 0 ]; then
        echo "$out"
        [ "$new" = true ] && new_published=$((new_published + 1))
    elif printf '%s' "$out" | grep -q "already exists"; then
        echo "$crate: this version is already on crates.io, skipped"
        continue
    else
        echo "$out" >&2
        exit 1
    fi
    [ "$crate" = "latchet-ffi" ] || sleep "$SHORT_WAIT"
done
