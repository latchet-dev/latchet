#!/usr/bin/env bash
# Exercise the published release verification commands with real ssh-keygen signatures.
# Usage: lab/scenarios/release-signature.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"

if [[ ${LAB_LOCK_HELD:-0} != 1 ]]; then
    exec "$LAB_DIR/lock.sh" "$0" "$@"
fi
lab_build_image >&2
if docker run --rm -i --network none \
        -v "$ROOT_DIR/docs/verify.md:/guide.md:ro" \
        "$LATCHET_LAB_IMAGE" bash -euo pipefail -s <<'SH'
work="$(mktemp -d)"
cd "$work"
run_section() {
    awk -v heading="$1" '
        $0 == "## " heading { inside = 1; next }
        inside && /^## / { exit }
        inside && /^\x60\x60\x60sh$/ { block = 1; seen = 1; next }
        inside && /^\x60\x60\x60$/ { block = 0; next }
        block { print }
        END { if (!seen) exit 1 }
    ' /guide.md | bash -euo pipefail
}

mkdir OUT
printf 'release signature test payload\n' > latchet.txt
tar -czf OUT/latchet.tar.gz latchet.txt
(cd OUT; sha256sum latchet.tar.gz > SHA256SUMS)
sign_with() { # key namespace file
    rm -f "$3.sig"
    ssh-keygen -Y sign -q -f "$1" -n "$2" "$3"
}
ssh-keygen -q -t ed25519 -N '' -f release.key
printf 'release@latchet.dev namespaces="latchet-release" %s\n' "$(cut -d' ' -f1,2 release.key.pub)" > allowed_signers
sign_with release.key latchet-release OUT/SHA256SUMS
cp OUT/SHA256SUMS OUT/SHA256SUMS.sig OUT/latchet.tar.gz .
run_section 'Check the signature'
run_section 'Check the archive integrity'

printf 'tamper\n' >> SHA256SUMS
if run_section 'Check the signature' >/dev/null 2>&1; then
    echo 'signature verification accepted a modified checksum list' >&2
    exit 1
fi
cp OUT/SHA256SUMS .
printf 'tamper\n' >> latchet.tar.gz
if run_section 'Check the archive integrity' >/dev/null 2>&1; then
    echo 'checksum verification accepted a modified archive' >&2
    exit 1
fi
ssh-keygen -q -t ed25519 -N '' -f other.key
cp OUT/SHA256SUMS .
sign_with other.key latchet-release SHA256SUMS
if run_section 'Check the signature' >/dev/null 2>&1; then
    echo 'signature verification accepted a signature from a key that is not listed' >&2
    exit 1
fi
sign_with release.key some-other-namespace SHA256SUMS
if run_section 'Check the signature' >/dev/null 2>&1; then
    echo 'signature verification accepted the wrong namespace' >&2
    exit 1
fi
SH
then
    lab_result release-signature true 'published commands accepted a signed archive and rejected tampering, unlisted keys and the wrong namespace'
else
    lab_result release-signature false 'published signing or verification command failed'
    exit 1
fi
