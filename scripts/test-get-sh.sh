#!/bin/sh
# Check the release signature step of get.sh. With a stand-in ssh-keygen: a
# match passes, a mismatch fails, and release keys the tool cannot read (OpenSSH
# before 8.2 with the ED25519-SK release key) fall back to the checksum alone.
# With the real ssh-keygen: a signature forged to name an unknown key type
# (ssh-bogus) must fail the install, not skip the check.
# Usage: sh scripts/test-get-sh.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin" "$work/fake" "$work/dl"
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
cat > "$work/fake/ssh-keygen" <<'KEYGEN'
#!/bin/sh
# -l is the key probe: only a tool that predates the key type fails it.
case $1 in -l) [ "$FAKE_MODE" = old-openssh ] && { echo "$3 is not a public key file." >&2; exit 255; }; exit 0 ;; esac
case $FAKE_MODE in
    old-openssh) exit 0 ;;
    ok) exit 0 ;;
    mismatch) echo 'Signature verification failed: incorrect signature' >&2; echo 'Could not verify signature.' >&2; exit 255 ;;
    # What a forged signature naming an unknown key type makes any OpenSSH say.
    forged-type) echo "Couldn't parse signature blob: unknown or unsupported key type" >&2; echo 'Could not verify signature.' >&2; exit 255 ;;
esac
KEYGEN
chmod +x "$work/bin/curl" "$work/fake/ssh-keygen"
# Cut the function out of get.sh so the test follows the script.
start=$(grep -n '^verify_release_signature()' "$here/get.sh" | cut -d: -f1)
end=$(awk -v s="$start" 'NR > s && /^}/ {print NR; exit}' "$here/get.sh")
[ -n "$start" ] && [ -n "$end" ]
signers='id namespaces="latchet-release" ssh-ed25519 AAAA'
sed -n "${start},${end}p" "$here/get.sh" | sed "s~@LATCHET_ALLOWED_SIGNERS@~$signers~" > "$work/fn.sh"
failures=0
check() {
    expected=$1
    mode=$2
    got=0
    env PATH="$work/fake:$work/bin:$PATH" FAKE_DL="$work/dl" FAKE_MODE="$mode" download_base=http://x work="$work" sh -c '. "$work/fn.sh"; verify_release_signature' || got=$?
    if [ "$got" = "$expected" ]; then echo "PASS $mode -> $expected"; else echo "FAIL $mode -> $got, expected $expected"; failures=$((failures + 1)); fi
}
check 0 ok
check 1 mismatch
check 2 old-openssh
check 1 forged-type
# The real tool: a key it can read, a signature forged to name another key type.
command -v ssh-keygen >/dev/null
ssh-keygen -q -t ed25519 -N '' -f "$work/key"
signers="id namespaces=\"latchet-release\" $(cut -d' ' -f1,2 "$work/key.pub")"
python3 - "$work/dl/SHA256SUMS.sig" <<'PY'
import base64, struct, sys
def s(b): return struct.pack('>I', len(b)) + b
blob = s(b'ssh-bogus') + s(b'\0' * 32)
body = b'SSHSIG' + struct.pack('>I', 1) + s(blob) + s(b'latchet-release') + s(b'') + s(b'sha512') + s(s(b'ssh-bogus') + s(b'\0' * 64))
b64 = base64.encodebytes(body).decode()
open(sys.argv[1], 'w').write('-----BEGIN SSH SIGNATURE-----\n' + b64 + '-----END SSH SIGNATURE-----\n')
PY
sed -n "${start},${end}p" "$here/get.sh" | sed "s~@LATCHET_ALLOWED_SIGNERS@~$signers~" > "$work/fn.sh"
got=0
env PATH="$work/bin:$PATH" FAKE_DL="$work/dl" download_base=http://x work="$work" sh -c '. "$work/fn.sh"; verify_release_signature' || got=$?
if [ "$got" = 1 ]; then echo 'PASS real ssh-keygen, forged ssh-bogus signature -> 1'; else echo "FAIL real ssh-keygen, forged signature -> $got, expected 1"; failures=$((failures + 1)); fi
# Same attack with the actual release keys, which this tool reads when it is 8.2 or newer.
sk=$(grep -m1 -o 'sk-ssh-ed25519@openssh.com [A-Za-z0-9+/=]*' "$here/../docs/verify.md")
if printf '%s\n' "$sk" > "$work/sk.pub" && ssh-keygen -l -f "$work/sk.pub" >/dev/null 2>&1; then
    signers="release@latchet.dev namespaces=\"latchet-release\" $sk"
    sed -n "${start},${end}p" "$here/get.sh" | sed "s~@LATCHET_ALLOWED_SIGNERS@~$signers~" > "$work/fn.sh"
    got=0
    env PATH="$work/bin:$PATH" FAKE_DL="$work/dl" download_base=http://x work="$work" sh -c '. "$work/fn.sh"; verify_release_signature' || got=$?
    if [ "$got" = 1 ]; then echo 'PASS real ssh-keygen, release key, forged signature -> 1'; else echo "FAIL release key, forged signature -> $got, expected 1"; failures=$((failures + 1)); fi
else
    echo 'SKIP release key is not readable by this ssh-keygen'
fi
[ "$failures" -eq 0 ] && echo 'get.sh signature tests passed'
