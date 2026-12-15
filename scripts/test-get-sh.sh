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
# The closing hints: a system install runs them through sudo, an ephemeral node
# names its state directory, a user install or root needs neither.
hs=$(grep -n '^cmd_prefix=$' "$here/get.sh" | cut -d: -f1)
he=$(grep -n '^sudo_prefix=$' "$here/get.sh" | cut -d: -f1)
[ -n "$hs" ] && [ -n "$he" ]
{
    sed -n '/^gap() {/,/^indented() /p' "$here/get.sh"
    sed -n "${hs},$((he - 1))p" "$here/get.sh"
} > "$work/hints.sh"
hint_check() {
    label=$1; want=$2; shift 2
    got=$(env "$@" printed=false sh -c '. "$work/hints.sh"' 2>&1 | tr -s '\n ' ' ') || true
    case $got in
        *"$want"*) echo "PASS hints: $label" ;;
        *) echo "FAIL hints: $label: got: $got"; failures=$((failures + 1)) ;;
    esac
}
hint_check 'system install, local proxy' 'Check browser proxy status and addresses: sudo latchet local-proxy' work="$work" user_mode=false root=false ephemeral=false tun=false local_proxy=true latchet_cmd=latchet state_dir=/var/lib/latchet
hint_check 'local proxy ready note' 'Browsers on this machine can now open private DNS names through the local proxy.' work="$work" user_mode=true root=false ephemeral=false tun=false local_proxy=true proxy_note='Browsers on this machine can now open private DNS names through the local proxy.' latchet_cmd=latchet state_dir=/h/.latchet
hint_check 'local proxy conflict note' 'Your system already uses a proxy (http 127.0.0.1:7890), so Latchet left it unchanged.' work="$work" user_mode=true root=false ephemeral=false tun=false local_proxy=true proxy_note='Your system already uses a proxy (http 127.0.0.1:7890), so Latchet left it unchanged.' latchet_cmd=latchet state_dir=/h/.latchet
hint_check 'system install, expose' 'sudo latchet expose add PORT' work="$work" user_mode=false root=false ephemeral=false tun=true local_proxy=false latchet_cmd=latchet state_dir=/var/lib/latchet
hint_check 'system install, forward' 'sudo latchet forward add 8080 NODE:8080' work="$work" user_mode=false root=false ephemeral=false tun=false local_proxy=false latchet_cmd=latchet state_dir=/var/lib/latchet
hint_check 'root install, no sudo' ' latchet forward add 8080 NODE:8080 ' work="$work" user_mode=false root=true ephemeral=false tun=false local_proxy=false latchet_cmd=latchet state_dir=/var/lib/latchet
hint_check 'user install, no sudo' ' /h/.local/bin/latchet expose add PORT ' work="$work" user_mode=true root=false ephemeral=false tun=true local_proxy=false latchet_cmd=/h/.local/bin/latchet state_dir=/h/.latchet
hint_check 'server without TUN, system install' 'Publish a port so others can reach it: sudo latchet expose add PORT' work="$work" user_mode=false root=false ephemeral=false tun=false local_proxy=false node_kind=server latchet_cmd=latchet state_dir=/var/lib/latchet
hint_check 'server without TUN, root' 'Publish a port so others can reach it: latchet expose add PORT' work="$work" user_mode=false root=true ephemeral=false tun=false local_proxy=false node_kind=server latchet_cmd=latchet state_dir=/var/lib/latchet
hint_check 'ephemeral, state directory' 'latchet forward add 8080 NODE:8080 --state-dir /tmp/latchet-node.abc' work="$work" user_mode=false root=false ephemeral=true tun=false local_proxy=false latchet_cmd=latchet state_dir=/tmp/latchet-node.abc
hint_check 'ephemeral, local proxy' 'latchet peers --state-dir /tmp/latchet-node.abc' work="$work" user_mode=false root=false ephemeral=true tun=false local_proxy=true latchet_cmd=latchet state_dir=/tmp/latchet-node.abc
# Finding the daemons of a state directory in the process list: the program
# path or the state directory may hold spaces, and global options may come
# before the up subcommand.
{
    sed -n '/^daemon_pids() {/,/^}/p' "$here/get.sh"
} > "$work/pids.sh"
cat > "$work/bin/ps" <<'PS'
#!/bin/sh
printf '%s\n' "$FAKE_PS"
PS
chmod +x "$work/bin/ps"
pid_check() {
    label=$1; want=$2; dir=$3; list=$4
    got=$(env PATH="$work/bin:$PATH" FAKE_PS="$list" state_dir="$dir" work="$work" sh -c '. "$work/pids.sh"; daemon_pids' | tr '\n' ' ')
    if [ "$got" = "$want" ]; then echo "PASS pids: $label"; else echo "FAIL pids: $label: got '$got', expected '$want'"; failures=$((failures + 1)); fi
}
pid_check 'plain' '11 ' /h/.latchet '  11 /h/.local/bin/latchet up --name n --state-dir /h/.latchet --json'
pid_check 'state directory before the subcommand' '12 ' /h/.latchet ' 12 latchet --state-dir /h/.latchet up'
pid_check 'state directory with an equals sign' '13 ' /h/.latchet ' 13 /usr/bin/latchet --state-dir=/h/.latchet up --tun'
pid_check 'spaces in the program path and the directory' '14 ' '/home/a b/.latchet' ' 14 /home/a b/.local/bin/latchet --json up --state-dir /home/a b/.latchet'
pid_check 'another state directory' '' /h/.latchet ' 15 /h/.local/bin/latchet up --state-dir /h/.latchet2'
pid_check 'a command that is not up' '' /h/.latchet ' 16 /h/.local/bin/latchet status --state-dir /h/.latchet'
pid_check 'another program' '' /h/.latchet ' 17 /usr/bin/vim up --state-dir /h/.latchet'
# --network: only a plain ID may reach the sign-in command, and it is passed on.
sed -n '/^network_id_ok() {/,/^}/p' "$here/get.sh" > "$work/network.sh"
network_check() {
    want=$1; id=$2
    if work="$work" sh -c '. "$work/network.sh"; network_id_ok "$1"' sh "$id"; then got=ok; else got=bad; fi
    if [ "$got" = "$want" ]; then echo "PASS network id: $want"; else echo "FAIL network id '$id': got $got, expected $want"; failures=$((failures + 1)); fi
}
network_check ok '3f2b8c1e-9d4a-4c6e-8f10-2a7b5d9e0c11'
network_check bad ''
network_check bad 'a b'
network_check bad 'a;rm'
network_check bad '-abc'
network_check bad '--env-file'
network_check bad "$(printf 'a%.0s' $(seq 1 65))"
grep -q 'set -- "\$@" --network "\$network_id"' "$here/get.sh" && echo 'PASS network id is passed to login' || { echo 'FAIL network id is not passed to login'; failures=$((failures + 1)); }
if sh "$here/get.sh" --network 'a;b' 2>&1 | grep -q 'network ID is invalid'; then echo 'PASS get.sh refuses a bad network id'; else echo 'FAIL get.sh accepts a bad network id'; failures=$((failures + 1)); fi
[ "$failures" -eq 0 ] && echo 'get.sh signature tests passed'
