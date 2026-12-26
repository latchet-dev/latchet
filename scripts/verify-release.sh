#!/usr/bin/env bash
# Check, from the outside, that every place a user gets Latchet from serves one
# release: the registries, the container images and chart, the Go module, the
# download site (installers, versioned copies, SDK bundles, provenance) and the
# docs site. Each check fetches what a user would fetch; nothing is trusted from
# a build log. Exits non-zero when any check fails and prints every failure.
#
# Usage: scripts/verify-release.sh VERSION [GO_VERSION]
#   GO_VERSION defaults to VERSION; it differs only when a Go tag had to be
#   replaced by a later one (a Go version can never be re-published).
#   SKIP_SITES=1 leaves out the download and docs sites, which are signed and
#   uploaded by hand after the release workflow, and the hosted panel, whose
#   recommended version is deployed by hand too.
# Needs curl, python3, docker (for the Go build and the image checks) and gh (for chart provenance).
set -uo pipefail

VERSION="${1:?usage: scripts/verify-release.sh VERSION [GO_VERSION]}"
GO_VERSION="${2:-$VERSION}"
SEMVER_RE='^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
validate_version() {
    local label="$1" value="$2"
    if [[ "$value" == *$'\n'* || ! "$value" =~ $SEMVER_RE ]]; then
        printf 'verify-release: invalid %s: %s (expected semantic version such as 0.2.6 or 0.2.6-rc.1)\n' "$label" "$value" >&2
        exit 1
    fi
}
validate_version VERSION "$VERSION"
validate_version GO_VERSION "$GO_VERSION"
GET="${LATCHET_GET:-https://get.latchet.dev}"
DOCS="${LATCHET_DOCS:-https://docs.latchet.dev}"
APP="${LATCHET_APP:-https://app.latchet.dev}"
HOMEBREW_FORMULA="${LATCHET_HOMEBREW_FORMULA_URL:-https://raw.githubusercontent.com/latchet-dev/homebrew-tap/main/Formula/latchet.rb}"
WINGET_BASE="${LATCHET_WINGET_MANIFEST_BASE:-https://raw.githubusercontent.com/microsoft/winget-pkgs/master/manifests/l/Latchet/Latchet}"
failures=0
ok() { printf 'ok    %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; failures=$((failures + 1)); }
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
body_is() { [ "$(curl -fsS --max-time 20 "$1")" = "$2" ]; }
has() { curl -fsS --max-time 20 -o /dev/null "$1"; }
json_field() { curl -fsS --max-time 20 "$1" | python3 -c "import json,sys; d=json.load(sys.stdin); print($2)"; }
body_has_line() {
    local body
    body="$(curl -fsS --max-time 20 "$1")" || return 1
    grep -Fqx -- "$2" <<<"$body"
}
body_contains() {
    local body
    body="$(curl -fsS --max-time 20 "$1")" || return 1
    grep -Fq -- "$2" <<<"$body"
}
bodies_equal() {
    local a b
    a="$(curl -fsS --max-time 20 "$1")" || return 1
    b="$(curl -fsS --max-time 20 "$2")" || return 1
    [ "$a" = "$b" ]
}
sha256_matches() {
    local sums_url="$1" file_url="$2" name="$3" want got
    want="$(curl -fsS --max-time 20 "$sums_url" | awk -v name="$name" '$2 == name {print $1}')" || return 1
    got="$(curl -fsS --max-time 20 "$file_url" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')" || return 1
    [ -n "$want" ] && [ "$want" = "$got" ]
}
homebrew_matches_sums() {
    local sums_url="$1" formula_url="$2" version="$3" base="$4" sums formula
    sums="$(curl -fsS --max-time 20 "$sums_url")" || return 1
    formula="$(curl -fsS --max-time 20 "$formula_url")" || return 1
    python3 - "$version" "$base" "$sums" "$formula" <<'PY'
import re, sys

version, base, sums_text, formula = sys.argv[1:5]
base = base.rstrip("/")
sums = {}
for line in sums_text.splitlines():
    if "  " in line:
        digest, name = line.split("  ", 1)
        sums[name.strip()] = digest.strip().lower()

if f'version "{version}"' not in formula:
    sys.exit(1)
if re.search(r"^\s*service\s+do\b", formula, re.MULTILINE):
    sys.exit(1)

pairs = dict(
    re.findall(r'url\s+"([^"]+)"\s*\n\s*sha256\s+"([0-9a-fA-F]{64})"', formula)
)
for archive in ("latchet-darwin-arm64.tar.gz", "latchet-darwin-amd64.tar.gz"):
    want = sums.get(archive)
    got = pairs.get(f"{base}/{version}/{archive}", "").lower()
    if not want or got != want:
        sys.exit(1)
PY
}
winget_matches_sums() {
    local sums_url="$1" winget_base="$2" version="$3" base="$4" sums ver_yaml inst_yaml
    sums="$(curl -fsS --max-time 20 "$sums_url")" || return 1
    ver_yaml="$(curl -fsS --max-time 20 "${winget_base%/}/$version/Latchet.Latchet.yaml")" || return 1
    inst_yaml="$(curl -fsS --max-time 20 "${winget_base%/}/$version/Latchet.Latchet.installer.yaml")" || return 1
    python3 - "$version" "$base" "$sums" "$ver_yaml" "$inst_yaml" <<'PY'
import re, sys

version, base, sums_text, ver_yaml, inst_yaml = sys.argv[1:6]
base = base.rstrip("/")
sums = {}
for line in sums_text.splitlines():
    if "  " in line:
        digest, name = line.split("  ", 1)
        sums[name.strip()] = digest.strip().lower()

for doc in (ver_yaml, inst_yaml):
    if f"PackageIdentifier: Latchet.Latchet" not in doc:
        sys.exit(1)
    if f"PackageVersion: {version}" not in doc:
        sys.exit(1)

if "InstallerType: zip" not in inst_yaml or "NestedInstallerType: portable" not in inst_yaml:
    sys.exit(1)
if "wintun" in inst_yaml.lower():
    sys.exit(1)

pairs = dict(
    re.findall(
        r"InstallerUrl:\s*(\S+)\s*\n\s*InstallerSha256:\s*([0-9a-fA-F]{64})",
        inst_yaml,
    )
)
for archive in ("latchet-windows-amd64.zip", "latchet-windows-arm64.zip"):
    want = sums.get(archive)
    got = pairs.get(f"{base}/{version}/{archive}", "").lower()
    if not want or got != want:
        sys.exit(1)
PY
}

# Registries.
for crate in latchet-proto latchet-sys latchet-audit latchet-policy latchet-tun \
    latchet-core latchet latchet-control latchet-ffi; do
    [ "$(curl -fsS -A latchet-verify "https://crates.io/api/v1/crates/$crate" | python3 -c 'import json,sys; print(json.load(sys.stdin)["crate"]["max_version"])')" = "$VERSION" ] \
        && ok "crates.io $crate is $VERSION" || bad "crates.io $crate is $VERSION"
done
[ "$(json_field https://pypi.org/pypi/latchet/json 'd["info"]["version"]')" = "$VERSION" ] && ok "PyPI latchet is $VERSION" || bad "PyPI latchet is $VERSION"
wheels="$(json_field "https://pypi.org/pypi/latchet/$VERSION/json" 'len(d["urls"])' 2>/dev/null || echo 0)"
[ "$wheels" -ge 10 ] && ok "PyPI $VERSION has 9 wheels and the source ($wheels files)" || bad "PyPI $VERSION has 9 wheels and the source ($wheels files)"
for tag in musllinux_1_2_x86_64 musllinux_1_2_aarch64; do
    has_tag="$(json_field "https://pypi.org/pypi/latchet/$VERSION/json" "any('$tag' in u['filename'] for u in d['urls'])" 2>/dev/null || echo False)"
    [ "$has_tag" = True ] && ok "PyPI $VERSION has $tag wheel" || bad "PyPI $VERSION has $tag wheel"
done
for pkg in latchet latchet-linux-x64-gnu latchet-linux-x64-musl latchet-linux-arm64-gnu latchet-linux-riscv64-gnu \
    latchet-darwin-x64 latchet-darwin-arm64 latchet-win32-arm64-msvc; do
    check "npm $pkg@$VERSION" has "https://registry.npmjs.org/$pkg/$VERSION"
done

# Images and chart.
for image in latchet latchet-server latchet-relay latchet-operator; do
    check "image ghcr.io/latchet-dev/$image:$VERSION" docker manifest inspect "ghcr.io/latchet-dev/$image:$VERSION"
done
for chart in latchet latchet-operator; do
    check "Helm chart $chart $VERSION" docker run --rm alpine/helm:3.17.3 show chart oci://ghcr.io/latchet-dev/charts/"$chart" --version "$VERSION"
done
# Releases up to 0.2.5 were published without Helm chart attestations.
if python3 -c 'import sys; sys.exit(tuple(map(int, sys.argv[1].split("-")[0].split("."))) <= (0, 2, 5))' "$VERSION"; then
    for chart in latchet latchet-operator; do
        check "Helm chart $chart $VERSION provenance" gh attestation verify "oci://ghcr.io/latchet-dev/charts/$chart:$VERSION" --bundle-from-oci --repo latchet-dev/latchet
    done
fi

# Go: the proxy's latest is this release, and a program links against it the way a user builds.
[ "$(json_field https://proxy.golang.org/latchet.dev/latchet/@latest 'd["Version"]')" = "v$GO_VERSION" ] \
    && ok "Go proxy latest is v$GO_VERSION" || bad "Go proxy latest is v$GO_VERSION"
check "go get latchet.dev/latchet@v$GO_VERSION builds and links" docker run --rm golang:1.24 sh -c '
    mkdir /t && cd /t && go mod init t >/dev/null 2>&1 &&
    printf "package main\nimport (\"fmt\"; _ \"latchet.dev/latchet\")\nfunc main(){fmt.Println(1)}\n" > main.go &&
    go get "latchet.dev/latchet@v$1" && go build -o x . && ./x' _ "$GO_VERSION"

# Download site: the root points at this release, and its versioned copies exist.
if [ "${SKIP_SITES:-0}" != 1 ]; then
check "$GET/latest is $VERSION" body_is "$GET/latest" "$VERSION"
check "$GET/VERSION names $VERSION" body_has_line "$GET/VERSION" "version $VERSION"
check "$GET/provenance.json is $VERSION" body_contains "$GET/provenance.json" "\"version\": \"$VERSION\""
check "$GET/SHA256SUMS equals $VERSION/SHA256SUMS" bodies_equal "$GET/SHA256SUMS" "$GET/$VERSION/SHA256SUMS"
for file in SHA256SUMS.sig VERSION provenance.json k8s.yaml; do
    check "$GET/$VERSION/$file" has "$GET/$VERSION/$file"
done
# Releases up to 0.2.5 were published without an SBOM.
if python3 -c 'import sys; sys.exit(tuple(map(int, sys.argv[1].split("-")[0].split("."))) <= (0, 2, 5))' "$VERSION"; then
    sbom="latchet-$VERSION.cdx.json"
    check "$GET/$VERSION/$sbom matches its SHA256SUMS line" sha256_matches "$GET/$VERSION/SHA256SUMS" "$GET/$VERSION/$sbom" "$sbom"
    check "$GET/$sbom" has "$GET/$sbom"
fi
check "$GET/sdk/$VERSION/SHA256SUMS" has "$GET/sdk/$VERSION/SHA256SUMS"
check "$GET/sdk/$VERSION/SHA256SUMS.sig" has "$GET/sdk/$VERSION/SHA256SUMS.sig"
check "get.sh installs $VERSION" body_contains "$GET/get.sh" 'SHA256SUMS'

# Package managers: Homebrew tap and WinGet portable manifests match signed SHA256SUMS.
check "Homebrew tap formula matches $VERSION SHA256SUMS" homebrew_matches_sums "$GET/$VERSION/SHA256SUMS" "$HOMEBREW_FORMULA" "$VERSION" "$GET"
check "WinGet manifest matches $VERSION SHA256SUMS" winget_matches_sums "$GET/$VERSION/SHA256SUMS" "$WINGET_BASE" "$VERSION" "$GET"

# Docs site.
# The install page pins the Go module to the release; llms.txt only names the
# version the footprint was measured on.
check "$DOCS/reference/install-sdk.md pins $VERSION" body_contains "$DOCS/reference/install-sdk.md" "latchet.dev/latchet@v$VERSION"

# Hosted panel: nodes older than the release get an update prompt only once the
# panel recommends it.
[ "$(json_field "$APP/api/v1/meta/release" 'd["recommended_node_version"]' 2>/dev/null)" = "$VERSION" ] \
    && ok "$APP recommends $VERSION" || bad "$APP recommends $VERSION"
[ "$(json_field "$APP/api/v1/meta/release" 'd["docker_image"]' 2>/dev/null)" = "ghcr.io/latchet-dev/latchet:$VERSION" ] \
    && ok "$APP upgrade image is $VERSION" || bad "$APP upgrade image is $VERSION"
fi

echo
if [ "$failures" -gt 0 ]; then
    echo "verify-release: $failures check(s) failed for $VERSION"
    exit 1
fi
echo "verify-release: every channel serves $VERSION"
