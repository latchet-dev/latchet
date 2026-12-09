#!/bin/sh
# Check the release signature step of get.sh against a stand-in ssh-keygen: a
# match passes, a mismatch fails, and a key type the tool does not know (OpenSSH
# before 8.2 with the ED25519-SK release key) falls back to the checksum alone.
# Usage: sh scripts/test-get-sh.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin" "$work/dl"
printf 'sums' > "$work/dl/SHA256SUMS"
cp "$work/dl/SHA256SUMS" "$work/SHA256SUMS"
printf 'sig' > "$work/dl/SHA256SUMS.sig"
# curl stand-in: copy the file the URL names from the fake download folder.
cat > "$work/bin/curl" <<'CURL'
#!/bin/sh
url=; out=
while [ $# -gt 0 ]; do case $1 in -o) out=$2; shift ;; http*) url=$1 ;; esac; shift; done
cp "$FAKE_DL/${url##*/}" "$out"
CURL
cat > "$work/bin/ssh-keygen" <<'KEYGEN'
#!/bin/sh
case $FAKE_MODE in
    ok) exit 0 ;;
    mismatch) echo 'Signature verification failed: incorrect signature' >&2; echo 'Could not verify signature.' >&2; exit 255 ;;
    unknown-key) echo "Couldn't parse signature blob: unknown or unsupported key type" >&2; echo 'Could not verify signature.' >&2; exit 255 ;;
esac
KEYGEN
chmod +x "$work/bin/curl" "$work/bin/ssh-keygen"
# Cut the function out of get.sh so the test follows the script.
start=$(grep -n '^verify_release_signature()' "$here/get.sh" | cut -d: -f1)
end=$(awk -v s="$start" 'NR > s && /^}/ {print NR; exit}' "$here/get.sh")
[ -n "$start" ] && [ -n "$end" ]
sed -n "${start},${end}p" "$here/get.sh" | sed 's/@LATCHET_ALLOWED_SIGNERS@/id namespaces="latchet-release" ssh-ed25519 AAAA/' > "$work/fn.sh"
failures=0
check() {
    expected=$1
    mode=$2
    got=0
    env PATH="$work/bin:$PATH" FAKE_DL="$work/dl" FAKE_MODE="$mode" download_base=http://x work="$work" sh -c '. "$work/fn.sh"; verify_release_signature' || got=$?
    if [ "$got" = "$expected" ]; then echo "PASS $mode -> $expected"; else echo "FAIL $mode -> $got, expected $expected"; failures=$((failures + 1)); fi
}
check 0 ok
check 1 mismatch
check 2 unknown-key
[ "$failures" -eq 0 ] && echo 'get.sh signature tests passed'
