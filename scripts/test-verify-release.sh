#!/bin/sh
# Regression tests for scripts/go-module-version.sh and scripts/verify-release.sh.
# Verifies valid semver handling (including the 0.2.0 -> 0.2.1 mapping and
# prerelease suffixes), rejection of malformed and shell-metacharacter inputs,
# positional argument passing to docker sh -c, literal dot matching, and
# crates.io crate list parity with scripts/publish-crates.sh.
# Usage: sh scripts/test-verify-release.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

pass() { printf 'PASS %s\n' "$1"; }
fail() { printf 'FAIL %s\n' "$1"; failures=$((failures + 1)); }

# 1. scripts/go-module-version.sh: valid inputs and mappings.
gmv_ok() {
    label=$1; input=$2; want=$3
    if got=$(sh "$here/go-module-version.sh" "$input" 2>&1) && [ "$got" = "$want" ]; then
        pass "go-module-version: $label"
    else
        fail "go-module-version: $label: got '${got:-}', expected '$want'"
    fi
}

gmv_ok 'plain semver' '0.2.6' '0.2.6'
gmv_ok 'leading v' 'v0.2.6' '0.2.6'
gmv_ok 'prerelease' '0.2.6-rc.1' '0.2.6-rc.1'
gmv_ok 'leading v prerelease' 'v0.2.6-rc.1' '0.2.6-rc.1'
gmv_ok 'mapped 0.2.0 -> 0.2.1' '0.2.0' '0.2.1'
gmv_ok 'mapped v0.2.0 -> 0.2.1' 'v0.2.0' '0.2.1'

# 2. scripts/go-module-version.sh: invalid inputs and metacharacter payloads.
pwn="$work/pwn"
gmv_bad() {
    label=$1; input=$2
    rm -f "$pwn"
    rc=0
    out=$(sh "$here/go-module-version.sh" "$input" 2>&1) || rc=$?
    if [ "$rc" -ne 0 ] && [ ! -e "$pwn" ]; then
        pass "go-module-version rejects: $label"
    else
        fail "go-module-version rejects: $label: rc=$rc pwn=$([ -e "$pwn" ] && echo yes || echo no) out=$out"
    fi
}

nl='
'
gmv_bad 'empty string' ''
gmv_bad 'double leading v' 'vv0.2.6'
gmv_bad 'missing patch' '0.2'
gmv_bad 'trailing dash' '0.2.6-'
gmv_bad 'semicolon injection' "0.2.6;touch $pwn"
gmv_bad 'command substitution' "0.2.6\$(touch $pwn)"
gmv_bad 'backtick injection' "0.2.6\`touch $pwn\`"
gmv_bad 'single-quote injection' "0.2.6' && touch $pwn #"
gmv_bad 'double-quote injection' "0.2.6\" && touch $pwn #"
gmv_bad 'newline second version' "0.2.6${nl}0.2.7"
gmv_bad 'newline injection' "0.2.6${nl}touch $pwn"

# 3. scripts/verify-release.sh: rejects invalid VERSION and GO_VERSION before
#    calling any external command.
mkdir -p "$work/tripwire"
for tool in curl docker gh; do
    cat > "$work/tripwire/$tool" <<'TRIP'
#!/bin/sh
: > "$TRIP_HIT"
exit 1
TRIP
    chmod +x "$work/tripwire/$tool"
done

vr_bad() {
    label=$1; ver=$2; gover=${3:-}
    rm -f "$pwn" "$work/trip-hit"
    rc=0
    if [ -n "$gover" ]; then
        out=$(env PATH="$work/tripwire:$PATH" TRIP_HIT="$work/trip-hit" bash "$here/verify-release.sh" "$ver" "$gover" 2>&1) || rc=$?
    else
        out=$(env PATH="$work/tripwire:$PATH" TRIP_HIT="$work/trip-hit" bash "$here/verify-release.sh" "$ver" 2>&1) || rc=$?
    fi
    if [ "$rc" -ne 0 ] && [ ! -e "$pwn" ] && [ ! -e "$work/trip-hit" ]; then
        pass "verify-release rejects: $label"
    else
        fail "verify-release rejects: $label: rc=$rc pwn=$([ -e "$pwn" ] && echo yes || echo no) trip=$([ -e "$work/trip-hit" ] && echo yes || echo no) out=$out"
    fi
}

vr_bad 'leading v in VERSION' 'v0.2.6'
vr_bad 'leading v in GO_VERSION' '0.2.6' 'v0.2.6'
vr_bad 'semicolon in VERSION' "0.2.6;touch $pwn"
vr_bad 'command substitution in VERSION' "0.2.6\$(touch $pwn)"
vr_bad 'single-quote in VERSION' "0.2.6' && touch $pwn #"
vr_bad 'double-quote in VERSION' "0.2.6\" && touch $pwn #"
vr_bad 'newline in VERSION' "0.2.6${nl}touch $pwn"
vr_bad 'semicolon in GO_VERSION' '0.2.6' "0.2.6;touch $pwn"
vr_bad 'double-quote in GO_VERSION' '0.2.6' "0.2.6\" && touch $pwn #"
vr_bad 'newline in GO_VERSION' '0.2.6' "0.2.6${nl}0.2.7"

# 4. scripts/verify-release.sh: valid inputs with stubbed curl, docker, and gh.
mkdir -p "$work/stub"
sbom_body='{"bomFormat":"CycloneDX"}'
sbom_sha=$(printf '%s' "$sbom_body" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')

cat > "$work/stub/curl" <<'CURL'
#!/bin/sh
out=
url=
while [ $# -gt 0 ]; do
    case $1 in
        -o) out=$2; shift ;;
        -A|--max-time) shift ;;
        http*) url=$1 ;;
    esac
    shift
done
body=
case $url in
    https://crates.io/api/v1/crates/*)
        crate=${url#https://crates.io/api/v1/crates/}
        if [ -n "${CRATES_LOG_FILE:-}" ]; then
            printf '%s\n' "$crate" >> "$CRATES_LOG_FILE"
        fi
        if [ -n "${FAKE_STALE_CRATE:-}" ] && [ "$crate" = "$FAKE_STALE_CRATE" ]; then
            if [ "${FAKE_STALE_VER+set}" = set ] && [ -z "$FAKE_STALE_VER" ]; then
                exit 22
            fi
            body="{\"crate\":{\"max_version\":\"${FAKE_STALE_VER:-0.0.0}\"}}"
        else
            body="{\"crate\":{\"max_version\":\"$FAKE_VER\"}}"
        fi ;;
    https://pypi.org/pypi/latchet/json)
        body="{\"info\":{\"version\":\"$FAKE_VER\"}}" ;;
    https://pypi.org/pypi/latchet/*/json)
        body='{"urls":[{"filename":"a-musllinux_1_2_x86_64.whl"},{"filename":"b-musllinux_1_2_aarch64.whl"},{"filename":"3"},{"filename":"4"},{"filename":"5"},{"filename":"6"},{"filename":"7"},{"filename":"8"},{"filename":"9"},{"filename":"10"}]}' ;;
    https://registry.npmjs.org/*)
        body='{}' ;;
    https://proxy.golang.org/latchet.dev/latchet/@latest)
        body="{\"Version\":\"v$FAKE_GOVER\"}" ;;
    http://get.test/latest)
        body="$FAKE_VER" ;;
    http://get.test/VERSION)
        body="${FAKE_VERSION_LINE:-version $FAKE_VER}" ;;
    http://get.test/provenance.json)
        body="{\"version\": \"$FAKE_VER\"}" ;;
    http://get.test/SHA256SUMS|http://get.test/*/SHA256SUMS)
        body="$FAKE_SBOM_SHA  latchet-$FAKE_VER.cdx.json
1111111111111111111111111111111111111111111111111111111111111111  latchet-darwin-arm64.tar.gz
2222222222222222222222222222222222222222222222222222222222222222  latchet-darwin-amd64.tar.gz
3333333333333333333333333333333333333333333333333333333333333333  latchet-windows-amd64.zip
4444444444444444444444444444444444444444444444444444444444444444  latchet-windows-arm64.zip" ;;
    http://brew.test/Formula/latchet.rb)
        arm_sha="${FAKE_BREW_ARM64_SHA:-1111111111111111111111111111111111111111111111111111111111111111}"
        body="class Latchet < Formula
  version \"$FAKE_VER\"
  on_macos do
    on_arm do
      url \"http://get.test/$FAKE_VER/latchet-darwin-arm64.tar.gz\"
      sha256 \"$arm_sha\"
    end
    on_intel do
      url \"http://get.test/$FAKE_VER/latchet-darwin-amd64.tar.gz\"
      sha256 \"2222222222222222222222222222222222222222222222222222222222222222\"
    end
  end
end" ;;
    http://winget.test/*/Latchet.Latchet.yaml)
        body="PackageIdentifier: Latchet.Latchet
PackageVersion: $FAKE_VER
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.6.0" ;;
    http://winget.test/*/Latchet.Latchet.installer.yaml)
        win_sha="${FAKE_WINGET_AMD64_SHA:-3333333333333333333333333333333333333333333333333333333333333333}"
        body="PackageIdentifier: Latchet.Latchet
PackageVersion: $FAKE_VER
InstallerType: zip
NestedInstallerType: portable
Installers:
- Architecture: x64
  InstallerUrl: http://get.test/$FAKE_VER/latchet-windows-amd64.zip
  InstallerSha256: $win_sha
- Architecture: arm64
  InstallerUrl: http://get.test/$FAKE_VER/latchet-windows-arm64.zip
  InstallerSha256: 4444444444444444444444444444444444444444444444444444444444444444
ManifestType: installer
ManifestVersion: 1.6.0" ;;
    http://get.test/*/latchet-*.cdx.json)
        body="$FAKE_SBOM_BODY" ;;
    http://get.test/get.sh)
        body='# SHA256SUMS' ;;
    http://get.test/*)
        body='ok' ;;
    http://docs.test/reference/install-sdk.md)
        body="go get latchet.dev/latchet@v$FAKE_VER" ;;
    http://app.test/api/v1/meta/release)
        body="{\"recommended_node_version\":\"$FAKE_VER\",\"docker_image\":\"ghcr.io/latchet-dev/latchet:$FAKE_VER\"}" ;;
    *)
        exit 22 ;;
esac
if [ -n "$out" ]; then
    printf '%s' "$body" > "$out"
else
    printf '%s' "$body"
fi
CURL

cat > "$work/stub/docker" <<'DOCKER'
#!/bin/sh
# Record the golang:1.24 invocation arguments one per line for inspection.
if [ "${1:-}" = run ] && [ "${3:-}" = golang:1.24 ]; then
    : > "$DOCKER_ARGS_FILE"
    for arg in "$@"; do
        printf '%s\n' "$arg" >> "$DOCKER_ARGS_FILE"
    done
fi
exit 0
DOCKER

cat > "$work/stub/gh" <<'GH'
#!/bin/sh
exit 0
GH

chmod +x "$work/stub/curl" "$work/stub/docker" "$work/stub/gh"

# Happy path with SKIP_SITES=0.
rm -f "$work/docker-args" "$work/crates-queried"
if out=$(env PATH="$work/stub:$PATH" \
    LATCHET_GET=http://get.test LATCHET_DOCS=http://docs.test LATCHET_APP=http://app.test \
    LATCHET_HOMEBREW_FORMULA_URL=http://brew.test/Formula/latchet.rb \
    LATCHET_WINGET_MANIFEST_BASE=http://winget.test \
    FAKE_VER=0.2.6 FAKE_GOVER=0.2.6 FAKE_SBOM_SHA="$sbom_sha" FAKE_SBOM_BODY="$sbom_body" \
    CRATES_LOG_FILE="$work/crates-queried" DOCKER_ARGS_FILE="$work/docker-args" SKIP_SITES=0 \
    bash "$here/verify-release.sh" 0.2.6 0.2.6 2>&1); then
    pass 'verify-release accepts valid 0.2.6 with SKIP_SITES=0'
else
    fail "verify-release accepts valid 0.2.6 with SKIP_SITES=0: $out"
fi

# Package manager drift checks: Homebrew and WinGet checksum mismatches must fail.
rc=0
out=$(env PATH="$work/stub:$PATH" \
    LATCHET_GET=http://get.test LATCHET_DOCS=http://docs.test LATCHET_APP=http://app.test \
    LATCHET_HOMEBREW_FORMULA_URL=http://brew.test/Formula/latchet.rb \
    LATCHET_WINGET_MANIFEST_BASE=http://winget.test \
    FAKE_VER=0.2.6 FAKE_GOVER=0.2.6 FAKE_SBOM_SHA="$sbom_sha" FAKE_SBOM_BODY="$sbom_body" \
    FAKE_BREW_ARM64_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
    DOCKER_ARGS_FILE="$work/docker-args" SKIP_SITES=0 \
    bash "$here/verify-release.sh" 0.2.6 0.2.6 2>&1) || rc=$?
if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -Fq 'FAIL  Homebrew tap formula matches 0.2.6 SHA256SUMS'; then
    pass 'verify-release fails when Homebrew formula checksum drifts'
else
    fail "verify-release did not fail on Homebrew drift: rc=$rc out=$out"
fi

rc=0
out=$(env PATH="$work/stub:$PATH" \
    LATCHET_GET=http://get.test LATCHET_DOCS=http://docs.test LATCHET_APP=http://app.test \
    LATCHET_HOMEBREW_FORMULA_URL=http://brew.test/Formula/latchet.rb \
    LATCHET_WINGET_MANIFEST_BASE=http://winget.test \
    FAKE_VER=0.2.6 FAKE_GOVER=0.2.6 FAKE_SBOM_SHA="$sbom_sha" FAKE_SBOM_BODY="$sbom_body" \
    FAKE_WINGET_AMD64_SHA=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \
    DOCKER_ARGS_FILE="$work/docker-args" SKIP_SITES=0 \
    bash "$here/verify-release.sh" 0.2.6 0.2.6 2>&1) || rc=$?
if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -Fq 'FAIL  WinGet manifest matches 0.2.6 SHA256SUMS'; then
    pass 'verify-release fails when WinGet manifest checksum drifts'
else
    fail "verify-release did not fail on WinGet drift: rc=$rc out=$out"
fi

# Confirm crates.io checks cover every crate in scripts/publish-crates.sh in order.
expected_crates=$(sed -n 's/^CRATES="\([^"]*\)"$/\1/p' "$here/publish-crates.sh" | tr ' ' '\n')
got_crates=$(cat "$work/crates-queried" 2>/dev/null || true)
if [ -n "$expected_crates" ] && [ "$got_crates" = "$expected_crates" ]; then
    pass 'verify-release checks all crates in publish-crates.sh order'
else
    fail "verify-release crates mismatch: got [$(printf '%s' "$got_crates" | tr '\n' ' ')], expected [$(printf '%s' "$expected_crates" | tr '\n' ' ')]"
fi

# A version mismatch on a late-published crate such as latchet-ffi must fail.
rc=0
out=$(env PATH="$work/stub:$PATH" \
    FAKE_VER=0.2.6 FAKE_GOVER=0.2.6 \
    FAKE_STALE_CRATE=latchet-ffi FAKE_STALE_VER=0.2.5 \
    DOCKER_ARGS_FILE="$work/docker-args" SKIP_SITES=1 \
    bash "$here/verify-release.sh" 0.2.6 0.2.6 2>&1) || rc=$?
if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -Fq 'FAIL  crates.io latchet-ffi is 0.2.6'; then
    pass 'verify-release fails when latchet-ffi version mismatches'
else
    fail "verify-release did not fail on stale latchet-ffi: rc=$rc out=$out"
fi

# Confirm docker sh -c passes GO_VERSION as a positional argument after _ and
# does not interpolate 0.2.6 into the script body.
if [ -f "$work/docker-args" ] &&
    grep -Fqx '0.2.6' "$work/docker-args" &&
    grep -Fqx '_' "$work/docker-args" &&
    grep -Fq 'latchet.dev/latchet@v$1' "$work/docker-args" &&
    ! grep -Fq 'latchet.dev/latchet@v0.2.6' "$work/docker-args"; then
    pass 'verify-release passes GO_VERSION positionally to docker sh -c'
else
    fail "verify-release docker sh -c args unexpected: $(cat "$work/docker-args" 2>/dev/null || true)"
fi

# Literal period check: 0X2X6 must NOT match 0.2.6 in $GET/VERSION.
if env PATH="$work/stub:$PATH" \
    LATCHET_GET=http://get.test LATCHET_DOCS=http://docs.test LATCHET_APP=http://app.test \
    LATCHET_HOMEBREW_FORMULA_URL=http://brew.test/Formula/latchet.rb \
    LATCHET_WINGET_MANIFEST_BASE=http://winget.test \
    FAKE_VER=0.2.6 FAKE_GOVER=0.2.6 FAKE_SBOM_SHA="$sbom_sha" FAKE_SBOM_BODY="$sbom_body" \
    FAKE_VERSION_LINE='version 0X2X6' DOCKER_ARGS_FILE="$work/docker-args" SKIP_SITES=0 \
    bash "$here/verify-release.sh" 0.2.6 0.2.6 >/dev/null 2>&1; then
    fail 'verify-release matched regex wildcard 0X2X6 against 0.2.6'
else
    pass 'verify-release uses literal dot matching for VERSION'
fi

# Mapped version 0.2.0 / 0.2.1 and prerelease 0.2.6-rc.1 with SKIP_SITES=1.
if env PATH="$work/stub:$PATH" \
    FAKE_VER=0.2.0 FAKE_GOVER=0.2.1 DOCKER_ARGS_FILE="$work/docker-args" SKIP_SITES=1 \
    bash "$here/verify-release.sh" 0.2.0 0.2.1 >/dev/null 2>&1; then
    pass 'verify-release accepts mapped 0.2.0 / 0.2.1 with SKIP_SITES=1'
else
    fail 'verify-release failed for mapped 0.2.0 / 0.2.1 with SKIP_SITES=1'
fi

if env PATH="$work/stub:$PATH" \
    FAKE_VER=0.2.6-rc.1 FAKE_GOVER=0.2.6-rc.1 DOCKER_ARGS_FILE="$work/docker-args" SKIP_SITES=1 \
    bash "$here/verify-release.sh" 0.2.6-rc.1 0.2.6-rc.1 >/dev/null 2>&1; then
    pass 'verify-release accepts prerelease 0.2.6-rc.1 with SKIP_SITES=1'
else
    fail 'verify-release failed for prerelease 0.2.6-rc.1 with SKIP_SITES=1'
fi

[ "$failures" -eq 0 ] && echo 'verify-release tests passed'
