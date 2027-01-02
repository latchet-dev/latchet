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
hint_check 'ephemeral, state directory' 'latchet forward add 8080 NODE:8080 --state-dir /tmp/latchet-node.abc' work="$work" user_mode=false root=false ephemeral=true tun=false local_proxy=false latchet_cmd=latchet state_dir=/tmp/latchet-node.abc
hint_check 'ephemeral, local proxy' 'latchet peers --state-dir /tmp/latchet-node.abc' work="$work" user_mode=false root=false ephemeral=true tun=false local_proxy=true latchet_cmd=latchet state_dir=/tmp/latchet-node.abc
# Finding the daemons of a state directory in the process list: the program
# path or the state directory may hold spaces, and global options may come
# before the up subcommand.
{
    sed -n '/^list_processes() {/,/^}/p; /^daemon_pids() {/,/^}/p' "$here/get.sh"
} > "$work/pids.sh"
cat > "$work/bin/ps" <<'PS'
#!/bin/sh
printf '%s\n' "$FAKE_PS"
PS
chmod +x "$work/bin/ps"
pid_check() {
    label=$1; want=$2; dir=$3; list=$4
    got=$(env PATH="$work/bin:$PATH" FAKE_PS="$list" state_dir="$dir" work="$work" sh -c 'state_run() { "$@"; }; . "$work/pids.sh"; daemon_pids' | tr '\n' ' ')
    if [ "$got" = "$want" ]; then echo "PASS pids: $label"; else echo "FAIL pids: $label: got '$got', expected '$want'"; failures=$((failures + 1)); fi
}
pid_check 'plain' '11 ' /h/.latchet '  11 /h/.local/bin/latchet up --name n --state-dir /h/.latchet --json'
pid_check 'state directory before the subcommand' '12 ' /h/.latchet ' 12 latchet --state-dir /h/.latchet up'
pid_check 'state directory with an equals sign' '13 ' /h/.latchet ' 13 /usr/bin/latchet --state-dir=/h/.latchet up --tun'
pid_check 'spaces in the program path and the directory' '14 ' '/home/a b/.latchet' ' 14 /home/a b/.local/bin/latchet --json up --state-dir /home/a b/.latchet'
pid_check 'backslash in the directory' '18 ' '/home/a\nb/.latchet' ' 18 /home/a\nb/.local/bin/latchet up --state-dir /home/a\nb/.latchet'
pid_check 'another state directory' '' /h/.latchet ' 15 /h/.local/bin/latchet up --state-dir /h/.latchet2'
pid_check 'a command that is not up' '' /h/.latchet ' 16 /h/.local/bin/latchet status --state-dir /h/.latchet'
pid_check 'another program' '' /h/.latchet ' 17 /usr/bin/vim up --state-dir /h/.latchet'
# Without a usable ps the list comes from /proc: here a copy with one node, one
# kernel thread without a command line, and one process that is already gone.
mkdir -p "$work/no-ps" "$work/proc/21" "$work/proc/22" "$work/proc/23" "$work/proc/self"
printf '#!/bin/sh\necho "ps: unrecognized option: a" >&2\nexit 1\n' > "$work/no-ps/ps"
chmod +x "$work/no-ps/ps"
printf '/usr/local/bin/latchet\0up\0--state-dir\0/h/a b\0--json\0' > "$work/proc/21/cmdline"
: > "$work/proc/22/cmdline"
sed "s#/proc/#$work/proc/#" "$work/pids.sh" > "$work/pids-proc.sh"
got=$(env PATH="$work/no-ps:$PATH" state_dir='/h/a b' work="$work" sh -c 'set -eu; state_run() { "$@"; }; . "$work/pids-proc.sh"; daemon_pids' 2>&1) || got="exit $?"
if [ "$got" = 21 ]; then echo 'PASS pids: no usable ps'; else echo "FAIL pids: no usable ps: got '$got'"; failures=$((failures + 1)); fi
# A host also lists the nodes of its containers: those are left alone.
cat > "$work/bin/readlink" <<'READLINK'
#!/bin/sh
case $1 in /proc/31/ns/pid) echo 'pid:[2]' ;; /proc/32/ns/pid) exit 1 ;; *) echo 'pid:[1]' ;; esac
READLINK
chmod +x "$work/bin/readlink"
pid_check 'a node in a container is left alone' '30 32 ' /var/lib/latchet ' 30 /usr/local/bin/latchet up --state-dir /var/lib/latchet
 31 /usr/local/bin/latchet up --state-dir /var/lib/latchet
 32 /usr/local/bin/latchet up --state-dir /var/lib/latchet'
rm "$work/bin/readlink"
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
# A system install retires an earlier per-user install made by the script, and
# nothing else; the state directory stays. The functions are cut out of get.sh
# and run with a stand-in service manager.
rs=$(grep -n '^same_path() {' "$here/get.sh" | cut -d: -f1)
re=$(awk -v s="$rs" 'NR > s && /^start_service\(\) \{/ {print NR; exit}' "$here/get.sh")
[ -n "$rs" ] && [ -n "$re" ]
{
    sed -n '/^unit_word() /,/^xml_text() /p' "$here/get.sh"
    sed -n '/^gap() {/,/^indented() /p' "$here/get.sh"
    sed -n '/^list_processes() {/,/^}/p; /^daemon_pids() {/,/^}/p' "$here/get.sh"
    sed -n "${rs},$((re - 1))p" "$here/get.sh"
} > "$work/retire.sh"
mkdir "$work/svc"
cat > "$work/svc/systemctl" <<'SYSTEMCTL'
#!/bin/sh
echo "systemctl $*" >> "$CALLS"
SYSTEMCTL
cat > "$work/svc/launchctl" <<'LAUNCHCTL'
#!/bin/sh
echo "launchctl $*" >> "$CALLS"
LAUNCHCTL
cat > "$work/svc/ps" <<'PS'
#!/bin/sh
exit 0
PS
chmod +x "$work/svc/systemctl" "$work/svc/launchctl" "$work/svc/ps"
# One fake home per case: the command, a unit or plist, and a state directory.
# BIN is what ~/.local/bin/latchet prints for --version; UNIT and PLIST say
# whether the service file is the script's own ("ours"), someone else's
# ("other") or missing.
make_home() { # NAME BINKIND SERVICEKIND PLATFORM
    h="$work/home-$1"
    rm -rf "$h"
    mkdir -p "$h/.local/bin" "$h/.latchet"
    echo secret-state > "$h/.latchet/state.json"
    case $2 in
        ours) printf '#!/bin/sh\necho "latchet 0.1.0-rc.1 (abc)"\n' > "$h/.local/bin/latchet"; chmod +x "$h/.local/bin/latchet" ;;
        other) printf '#!/bin/sh\necho "vim 9.1"\n' > "$h/.local/bin/latchet"; chmod +x "$h/.local/bin/latchet" ;;
        link) printf '#!/bin/sh\necho "latchet 0.1.0-rc.1 (abc)"\n' > "$work/dev-latchet"; chmod +x "$work/dev-latchet"; ln -s "$work/dev-latchet" "$h/.local/bin/latchet" ;;
    esac
    if [ "$4" = darwin ]; then
        mkdir -p "$h/Library/LaunchAgents"
        f=$h/Library/LaunchAgents/com.latchet.agent.plist
        case $3 in
            ours) printf '<key>Label</key>\n    <string>com.latchet.agent</string>\n<string>set -a; if [ -r "%s/.latchet/join.env" ]; then . "%s/.latchet/join.env"; fi; exec "%s/.local/bin/latchet" up --state-dir "%s/.latchet" --json</string>\n' "$h" "$h" "$h" "$h" > "$f" ;;
            other) printf '<key>Label</key>\n    <string>com.latchet.agent</string>\n<string>exec /opt/mine/latchet up</string>\n' > "$f" ;;
        esac
    else
        mkdir -p "$h/.config/systemd/user/default.target.wants"
        f=$h/.config/systemd/user/latchet.service
        case $3 in
            ours)
                printf '[Unit]\nDescription=Latchet node\n\n[Service]\nType=simple\nExecStart="%s/.local/bin/latchet" up --state-dir "%s/.latchet" --json\n' "$h" "$h" > "$f"
                ln -s ../latchet.service "$h/.config/systemd/user/default.target.wants/latchet.service" ;;
            other) printf '[Unit]\nDescription=my own\n\n[Service]\nExecStart=/opt/mine/latchet up\n' > "$f" ;;
        esac
    fi
}
retire_check() { # LABEL NAME PLATFORM WANT-BIN(gone|kept) WANT-SERVICE(gone|kept) WANT-TEXT
    label=$1; name=$2; plat=$3
    h="$work/home-$name"
    : > "$work/calls"
    out=$(env PATH="$work/svc:$PATH" CALLS="$work/calls" HOME="$h" SUDO_USER= DOAS_USER= work="$work" platform="$plat" agent_label=com.latchet.agent root=false binary=/usr/local/bin/latchet bin_dir=/usr/local/bin \
        sh -c 'set -eu; printed=false; . "$work/retire.sh"; prepare_user_install; retire_user_install' 2>&1) || true
    ok=true
    if [ "$4" = gone ]; then [ ! -e "$h/.local/bin/latchet" ] || ok=false; else [ -e "$h/.local/bin/latchet" ] || [ -L "$h/.local/bin/latchet" ] || ok=false; fi
    if [ "$plat" = darwin ]; then svc=$h/Library/LaunchAgents/com.latchet.agent.plist; else svc=$h/.config/systemd/user/latchet.service; fi
    if [ "$5" = gone ]; then [ ! -e "$svc" ] || ok=false; else [ -e "$svc" ] || ok=false; fi
    [ -f "$h/.latchet/state.json" ] || ok=false
    case $out in *"$6"*) ;; *) ok=false ;; esac
    if [ "$ok" = true ]; then echo "PASS retire: $label"; else echo "FAIL retire: $label: $out"; failures=$((failures + 1)); fi
}
make_home linux-ours ours ours linux
retire_check 'systemd user install is removed, state kept' linux-ours linux gone gone 'Removed the earlier per-user install of Latchet (the latchet command in'
grep -q 'systemctl --user disable --now latchet.service' "$work/calls" && echo 'PASS retire: the user service is stopped' || { echo 'FAIL retire: the user service is not stopped'; failures=$((failures + 1)); }
[ ! -L "$work/home-linux-ours/.config/systemd/user/default.target.wants/latchet.service" ] && echo 'PASS retire: wants symlink is removed' || { echo 'FAIL retire: wants symlink stayed'; failures=$((failures + 1)); }
make_home mac-ours ours ours darwin
retire_check 'LaunchAgent install is removed, state kept' mac-ours darwin gone gone 'Removed the earlier per-user install of Latchet'
grep -q "launchctl bootout gui/$(id -u)/com.latchet.agent" "$work/calls" && echo 'PASS retire: the LaunchAgent is booted out' || { echo 'FAIL retire: the LaunchAgent is not booted out'; failures=$((failures + 1)); }
make_home foreign-bin other ours linux
retire_check 'a file that is not latchet stays with hint, the service goes' foreign-bin linux kept gone 'was not installed by this script, so it was left alone'
make_home foreign-service ours other linux
retire_check 'a service file that is not the script'"'"'s stays' foreign-service linux gone kept 'was not made by this installer'
make_home linked link none linux
retire_check 'a symlinked command stays with hint' linked linux kept gone 'was not installed by this script, so it was left alone'
make_home nothing none none linux
retire_check 'nothing to retire prints nothing' nothing linux gone gone ''
# macOS user_home_of uses dscl and never globs the returned path.
mkdir -p "$work/dscl-bin"
cat > "$work/dscl-bin/dscl" <<'DSCL'
#!/bin/sh
case "$3" in
    /Users/alice) printf 'NFSHomeDirectory: /Users/alice\n' ;;
    /Users/globuser) printf 'NFSHomeDirectory: /tmp/*\n' ;;
    /Users/multiline) printf 'NFSHomeDirectory:\n /Users/a b\n' ;;
    *) exit 56 ;;
esac
DSCL
chmod +x "$work/dscl-bin/dscl"
uh_check() { # LABEL USER WANT-RC WANT-OUT
    got_rc=0
    got_out=$(env PATH="$work/dscl-bin:$PATH" work="$work" platform=darwin sh -c '. "$work/retire.sh"; user_home_of "$1"' sh "$2" 2>/dev/null) || got_rc=$?
    if [ "$got_rc" = "$3" ] && [ "$got_out" = "$4" ]; then
        echo "PASS user_home_of: $1"
    else
        echo "FAIL user_home_of: $1: rc=$got_rc out='$got_out', expected rc=$3 out='$4'"
        failures=$((failures + 1))
    fi
}
uh_check 'darwin dscl normal home' alice 0 '/Users/alice'
uh_check 'darwin dscl does not glob *' globuser 0 '/tmp/*'
uh_check 'darwin dscl multiline home with spaces' multiline 0 '/Users/a b'
uh_check 'darwin dscl missing user fails' nobody 1 ''
uh_check 'rejects dot-dot username' '..' 1 ''
uh_check 'rejects slash in username' 'a/b' 1 ''
# Parent directory symlinks must never be traversed for deletion.
mkdir -p "$work/ext-bin" "$work/ext-svc" "$work/ext-wants" "$work/ext-la"
printf '#!/bin/sh\necho "latchet 0.1.0-rc.1 (abc)"\n' > "$work/ext-bin/latchet"
chmod +x "$work/ext-bin/latchet"
h_symbin="$work/home-symbin"
mkdir -p "$h_symbin/.local" "$h_symbin/.latchet"
echo secret-state > "$h_symbin/.latchet/state.json"
ln -s "$work/ext-bin" "$h_symbin/.local/bin"
out=$(env PATH="$work/svc:$PATH" CALLS="$work/calls" HOME="$h_symbin" SUDO_USER= DOAS_USER= work="$work" platform=linux agent_label=com.latchet.agent root=false binary=/usr/local/bin/latchet bin_dir=/usr/local/bin \
    sh -c 'set -eu; printed=false; . "$work/retire.sh"; prepare_user_install; retire_user_install' 2>&1) || true
if [ -f "$work/ext-bin/latchet" ] && case $out in *'was not installed by this script'*) true ;; *) false ;; esac; then
    echo 'PASS retire: symlinked ~/.local/bin is not traversed'
else
    echo "FAIL retire: symlinked ~/.local/bin: $out"; failures=$((failures + 1))
fi
h_symsvc="$work/home-symsvc"
mkdir -p "$h_symsvc/.config/systemd" "$h_symsvc/.latchet"
echo secret-state > "$h_symsvc/.latchet/state.json"
printf '[Unit]\nDescription=Latchet node\n\n[Service]\nType=simple\nExecStart="%s/.local/bin/latchet" up --state-dir "%s/.latchet" --json\n' "$h_symsvc" "$h_symsvc" > "$work/ext-svc/latchet.service"
ln -s "$work/ext-svc" "$h_symsvc/.config/systemd/user"
out=$(env PATH="$work/svc:$PATH" CALLS="$work/calls" HOME="$h_symsvc" SUDO_USER= DOAS_USER= work="$work" platform=linux agent_label=com.latchet.agent root=false binary=/usr/local/bin/latchet bin_dir=/usr/local/bin \
    sh -c 'set -eu; printed=false; . "$work/retire.sh"; prepare_user_install; retire_user_install' 2>&1) || true
if [ -f "$work/ext-svc/latchet.service" ] && case $out in *'was not made by this installer'*) true ;; *) false ;; esac; then
    echo 'PASS retire: symlinked ~/.config/systemd/user is not traversed'
else
    echo "FAIL retire: symlinked ~/.config/systemd/user: $out"; failures=$((failures + 1))
fi
h_symla="$work/home-symla"
mkdir -p "$h_symla/Library" "$h_symla/.latchet"
echo secret-state > "$h_symla/.latchet/state.json"
printf '<key>Label</key>\n<string>com.latchet.agent</string>\n<string>exec "%s/.local/bin/latchet" up --state-dir "%s/.latchet" --json</string>\n' "$h_symla" "$h_symla" > "$work/ext-la/com.latchet.agent.plist"
ln -s "$work/ext-la" "$h_symla/Library/LaunchAgents"
out=$(env PATH="$work/svc:$PATH" CALLS="$work/calls" HOME="$h_symla" SUDO_USER= DOAS_USER= work="$work" platform=darwin agent_label=com.latchet.agent root=false binary=/usr/local/bin/latchet bin_dir=/usr/local/bin \
    sh -c 'set -eu; printed=false; . "$work/retire.sh"; prepare_user_install; retire_user_install' 2>&1) || true
if [ -f "$work/ext-la/com.latchet.agent.plist" ] && case $out in *'was not made by this installer'*) true ;; *) false ;; esac; then
    echo 'PASS retire: symlinked Library/LaunchAgents is not traversed'
else
    echo "FAIL retire: symlinked Library/LaunchAgents: $out"; failures=$((failures + 1))
fi
# default.target.wants: symlinked dir or wants link pointing elsewhere is left alone; absolute link to our service is removed.
make_home wants-foreign ours ours linux
rm -f "$work/home-wants-foreign/.config/systemd/user/default.target.wants/latchet.service"
ln -s /etc/systemd/system/other.service "$work/home-wants-foreign/.config/systemd/user/default.target.wants/latchet.service"
retire_check 'wants link pointing elsewhere is kept while our service goes' wants-foreign linux gone gone 'Removed the earlier per-user install of Latchet'
[ -L "$work/home-wants-foreign/.config/systemd/user/default.target.wants/latchet.service" ] && echo 'PASS retire: foreign wants symlink kept' || { echo 'FAIL retire: foreign wants symlink was removed'; failures=$((failures + 1)); }
make_home wants-abs ours ours linux
rm -f "$work/home-wants-abs/.config/systemd/user/default.target.wants/latchet.service"
ln -s "$work/home-wants-abs/.config/systemd/user/latchet.service" "$work/home-wants-abs/.config/systemd/user/default.target.wants/latchet.service"
retire_check 'wants link with absolute path to our service is removed' wants-abs linux gone gone 'Removed the earlier per-user install of Latchet'
[ ! -L "$work/home-wants-abs/.config/systemd/user/default.target.wants/latchet.service" ] && echo 'PASS retire: absolute wants symlink removed' || { echo 'FAIL retire: absolute wants symlink stayed'; failures=$((failures + 1)); }
make_home wants-symdir ours ours linux
rm -rf "$work/home-wants-symdir/.config/systemd/user/default.target.wants"
ln -s ../latchet.service "$work/ext-wants/latchet.service"
ln -s "$work/ext-wants" "$work/home-wants-symdir/.config/systemd/user/default.target.wants"
retire_check 'symlinked default.target.wants dir is not traversed' wants-symdir linux gone gone 'Removed the earlier per-user install of Latchet'
[ -L "$work/ext-wants/latchet.service" ] && echo 'PASS retire: symlinked wants dir left untouched' || { echo 'FAIL retire: symlinked wants dir was traversed'; failures=$((failures + 1)); }
# Directory owned by another user is left alone.
make_home wrong-owner ours ours linux
mkdir -p "$work/owner-bin"
cat > "$work/owner-bin/id" <<'FAKEID'
#!/bin/sh
if [ "${1:-}" = -u ]; then echo 999999; else exec /usr/bin/id "$@"; fi
FAKEID
chmod +x "$work/owner-bin/id"
out=$(env PATH="$work/owner-bin:$work/svc:$PATH" CALLS="$work/calls" HOME="$work/home-wrong-owner" SUDO_USER= DOAS_USER= work="$work" platform=linux agent_label=com.latchet.agent root=false binary=/usr/local/bin/latchet bin_dir=/usr/local/bin \
    sh -c 'set -eu; printed=false; . "$work/retire.sh"; prepare_user_install; retire_user_install' 2>&1) || true
if [ -f "$work/home-wrong-owner/.local/bin/latchet" ] && [ -f "$work/home-wrong-owner/.config/systemd/user/latchet.service" ]; then
    echo 'PASS retire: home owned by another uid is left alone'
else
    echo "FAIL retire: wrong-owner files were removed: $out"; failures=$((failures + 1))
fi
# Under root=true with SUDO_USER, deletions drop privileges via as_prev_user (runuser ... rm -f --).
make_home root-drop ours ours linux
mkdir -p "$work/drop-bin"
cat > "$work/drop-bin/runuser" <<'RUNUSER'
#!/bin/sh
echo "runuser $*" >> "$CALLS"
# runuser -u USER -- CMD...
shift; shift; shift
exec "$@"
RUNUSER
cat > "$work/drop-bin/getent" <<'GETENT'
#!/bin/sh
printf '%s:x:%s:%s::%s:/bin/sh\n' "$2" "$FAKE_UID" "$FAKE_GID" "$FAKE_HOME"
GETENT
cat > "$work/drop-bin/id" <<'DROPID'
#!/bin/sh
if [ "${1:-}" = -u ] && [ "${2:-}" = alice ]; then printf '%s\n' "$FAKE_UID"; else exec /usr/bin/id "$@"; fi
DROPID
chmod +x "$work/drop-bin/runuser" "$work/drop-bin/getent" "$work/drop-bin/id"
: > "$work/calls"
my_uid=$(id -u)
my_gid=$(id -g)
out=$(env PATH="$work/drop-bin:$work/svc:$PATH" CALLS="$work/calls" FAKE_UID="$my_uid" FAKE_GID="$my_gid" FAKE_HOME="$work/home-root-drop" HOME=/root SUDO_USER=alice DOAS_USER= work="$work" platform=linux agent_label=com.latchet.agent root=true binary=/usr/local/bin/latchet bin_dir=/usr/local/bin \
    sh -c 'set -eu; printed=false; . "$work/retire.sh"; prepare_user_install; retire_user_install' 2>&1) || true
if [ ! -e "$work/home-root-drop/.local/bin/latchet" ] &&
    [ ! -e "$work/home-root-drop/.config/systemd/user/latchet.service" ] &&
    [ ! -L "$work/home-root-drop/.config/systemd/user/default.target.wants/latchet.service" ] &&
    [ -f "$work/home-root-drop/.latchet/state.json" ] &&
    grep -Fq "runuser -u alice -- rm -f -- $work/home-root-drop/.config/systemd/user/default.target.wants/latchet.service" "$work/calls" &&
    grep -Fq "runuser -u alice -- rm -f -- $work/home-root-drop/.config/systemd/user/latchet.service" "$work/calls" &&
    grep -Fq "runuser -u alice -- rm -f -- $work/home-root-drop/.local/bin/latchet" "$work/calls"; then
    echo 'PASS retire: deletions drop privileges via as_prev_user rm -f --'
else
    echo "FAIL retire: root privilege drop: out=$out calls=$(cat "$work/calls")"; failures=$((failures + 1))
fi
# Invalid HOME values (/, relative, missing) do nothing cleanly.
for bad_home in '/' 'relative/home' "$work/does-not-exist"; do
    out=$(env PATH="$work/svc:$PATH" CALLS="$work/calls" HOME="$bad_home" SUDO_USER= DOAS_USER= work="$work" platform=linux agent_label=com.latchet.agent root=false binary=/usr/local/bin/latchet bin_dir=/usr/local/bin \
        sh -c 'set -eu; printed=false; . "$work/retire.sh"; prepare_user_install; retire_user_install' 2>&1) || { echo "FAIL retire: bad HOME '$bad_home' errored"; failures=$((failures + 1)); continue; }
    [ -z "$out" ] && echo "PASS retire: ignores bad HOME '$bad_home'" || { echo "FAIL retire: bad HOME '$bad_home' printed: $out"; failures=$((failures + 1)); }
done
# Odd home characters in a systemd user unit are also recognized and removed.
odd_h="$work/home-odd \"q\"\$x%y"
mkdir -p "$odd_h/.local/bin" "$odd_h/.latchet" "$odd_h/.config/systemd/user"
printf '#!/bin/sh\necho "latchet 0.1.0-rc.1 (abc)"\n' > "$odd_h/.local/bin/latchet"
chmod +x "$odd_h/.local/bin/latchet"
odd_unit_bin=$(sh -c '. "$1"; unit_word "$2"' sh "$work/retire.sh" "$odd_h/.local/bin/latchet")
odd_unit_state=$(sh -c '. "$1"; unit_word "$2"' sh "$work/retire.sh" "$odd_h/.latchet")
printf '[Unit]\nDescription=Latchet node\n\n[Service]\nType=simple\nExecStart=/bin/sh -c '\''exec "$$0" "$$@"'\'' "%s" up --state-dir "%s" --json\n' "$odd_unit_bin" "$odd_unit_state" > "$odd_h/.config/systemd/user/latchet.service"
out=$(env PATH="$work/svc:$PATH" CALLS="$work/calls" HOME="$odd_h" SUDO_USER= DOAS_USER= work="$work" platform=linux agent_label=com.latchet.agent root=false binary=/usr/local/bin/latchet bin_dir=/usr/local/bin \
    sh -c 'set -eu; printed=false; . "$work/retire.sh"; prepare_user_install; retire_user_install' 2>&1) || true
if [ ! -e "$odd_h/.local/bin/latchet" ] && [ ! -e "$odd_h/.config/systemd/user/latchet.service" ] && [ -d "$odd_h/.latchet" ] && case $out in *'its login service'*) true ;; *) false ;; esac; then
    echo 'PASS retire: odd-home systemd user install is removed, state kept'
else
    echo "FAIL retire: odd-home: $out"; failures=$((failures + 1))
fi
# Which latchet a bare "latchet" runs after the install.
mkdir -p "$work/p1" "$work/p2" "$work/sys"
printf '#!/bin/sh\necho "latchet 0.1.0-rc.1"\n' > "$work/p1/latchet"
printf '#!/bin/sh\necho "latchet 0.2.0"\n' > "$work/p2/latchet"
cp "$work/p2/latchet" "$work/sys/latchet"
chmod +x "$work/p1/latchet" "$work/p2/latchet" "$work/sys/latchet"
path_check() { # LABEL WANT user_mode PATH [SYS_BIN]
    label=$1; want=$2; um=$3; pth=$4; sb=${5:-$work/no-sys/latchet}
    got=$(env PATH="$pth:/usr/bin:/bin" work="$work" user_mode="$um" ephemeral=false binary="$work/p2/latchet" bin_dir="$work/p2" system_bin="$sb" system_unit="$work/no-unit" system_plist="$work/no-plist" printed=false sh -c 'set -eu; . "$work/retire.sh"; check_command_path' 2>&1 | tr -s '\n ' ' ') || true
    case $got in
        *"$want"*) echo "PASS path: $label" ;;
        *) echo "FAIL path: $label: got: $got"; failures=$((failures + 1)) ;;
    esac
}
path_check 'an earlier copy hides the new one' "Typing latchet runs $work/p1/latchet, not the one just installed at $work/p2/latchet." false "$work/p1:$work/p2"
path_check 'an earlier identical copy still reports shadowing' "Typing latchet runs $work/sys/latchet, not the one just installed at $work/p2/latchet." false "$work/sys:$work/p2"
path_check 'the new copy is first' '' false "$work/p2:$work/p1"
got=$(env PATH="$work/p2:/usr/bin:/bin" work="$work" user_mode=false ephemeral=false binary="$work/p2/latchet" bin_dir="$work/p2" system_bin="$work/no-sys/latchet" system_unit="$work/no-unit" system_plist="$work/no-plist" printed=false sh -c 'set -eu; . "$work/retire.sh"; check_command_path' 2>&1)
[ -z "$got" ] && echo 'PASS path: silent when the new copy is found first' || { echo "FAIL path: not silent: $got"; failures=$((failures + 1)); }
path_check 'user install with system copy, user first on PATH' "A system-wide Latchet is also installed in $work/sys and was left as it is; typing latchet finds $work/p2/latchet first on PATH." true "$work/p2:$work/sys" "$work/sys/latchet"
path_check 'user install with identical system copy first on PATH' "A system-wide Latchet is also installed in $work/sys and was left as it is; typing latchet finds $work/sys/latchet first on PATH instead of $work/p2/latchet." true "$work/sys:$work/p2" "$work/sys/latchet"
path_check 'user install with system copy, neither on PATH' "A system-wide Latchet is also installed in $work/sys and was left as it is; neither copy is on PATH." true "$work/empty" "$work/sys/latchet"

# Fresh install default TUN rule (extracted directly from get.sh).
ds=$(grep -n '^# On a fresh system install, default to TUN' "$here/get.sh" | cut -d: -f1)
de=$(grep -n '^# The settings in force after this run' "$here/get.sh" | cut -d: -f1)
[ -n "$ds" ] && [ -n "$de" ]
sed -n "${ds},$((de - 1))p" "$here/get.sh" > "$work/default_tun.sh"
tun_default_check() { # LABEL WANT [ENV...]
    label=$1; want=$2; shift 2
    got=$(env "$@" work="$work" sh -c 'set -eu; state_run() { "$@"; }; state_dir=$work/state; system_bin=$work/system-bin; system_unit=$work/no-unit; set_tun=$tun; . "$work/default_tun.sh"; printf "%s %s" "$tun" "$set_tun"' 2>&1) || true
    if [ "$got" = "$want" ]; then
        echo "PASS default_tun: $label -> $want"
    else
        echo "FAIL default_tun: $label: got '$got', expected '$want'"
        failures=$((failures + 1))
    fi
}
mkdir -p "$work/state"
printf '%s\n' '{"local_proxy":"127.0.0.1:7378"}' > "$work/state/node-config.json"
tun_default_check 'removed node keeps proxy only' 'false false' registered=false ephemeral=false user_mode=false tun=false no_tun=false local_proxy=false
rm "$work/state/node-config.json"
touch "$work/system-bin"
tun_default_check 'rejoining without saved preferences keeps basic access' 'false false' registered=false ephemeral=false user_mode=false tun=false no_tun=false local_proxy=false
rm "$work/system-bin"
tun_default_check 'fresh system install defaults to TUN' 'true true' registered=false ephemeral=false user_mode=false tun=false no_tun=false local_proxy=false
tun_default_check 'fresh with --no-tun stays basic' 'false false' registered=false ephemeral=false user_mode=false tun=false no_tun=true local_proxy=false
tun_default_check 'fresh with --local-proxy stays proxy only' 'false false' registered=false ephemeral=false user_mode=false tun=false no_tun=false local_proxy=true
tun_default_check 'fresh with --user stays non-TUN' 'false false' registered=false ephemeral=false user_mode=true tun=false no_tun=false local_proxy=false
tun_default_check 'fresh with --ephemeral stays non-TUN' 'false false' registered=false ephemeral=true user_mode=false tun=false no_tun=false local_proxy=false
tun_default_check 'upgrade keeps existing non-TUN setting' 'false false' registered=true ephemeral=false user_mode=false tun=false no_tun=false local_proxy=false

# Unknown --kind fails early with a hint mentioning computer and server.
bad_kind_out=$(sh "$here/get.sh" --kind tablet 2>&1) && bad_kind_rc=0 || bad_kind_rc=$?
if [ "$bad_kind_rc" -ne 0 ] && case $bad_kind_out in *'computer'*'server'*) true ;; *) false ;; esac; then
    echo 'PASS --kind: unknown value rejected with hint'
else
    echo "FAIL --kind unknown: rc=$bad_kind_rc out=$bad_kind_out"; failures=$((failures + 1))
fi
# A device in several networks: a node_removed in the status is not taken for
# the first network's, and no identity is deleted.
rs=$(grep -n '^# In several networks the daemon handles a removal' "$here/get.sh" | cut -d: -f1)
re=$(grep -n '^\[ -s "\$work/status" \] || report_connect_failure' "$here/get.sh" | cut -d: -f1)
[ -n "$rs" ] && [ -n "$re" ]
sed -n "${rs},$((re - 1))p" "$here/get.sh" > "$work/rejoin.sh"
rejoin_check() { # LABEL WANT
    printf '{"code":"node_removed"}' > "$work/failed"; : > "$work/status"; : > "$work/rejoined"
    env work="$work" sh -c 'set -eu; state_run() { "$@"; }; state_dir=$work/state; registered=true; had_initial_join_key=false; ephemeral=false; binary=x; para() { :; }; is_joined() { true; }; stop_service_for_login() { :; }; start_service() { :; }; run_wait_for_status() { :; }; run_device_login() { echo yes > "$work/rejoined"; }; . "$work/rejoin.sh"'
    got=kept
    [ ! -s "$work/rejoined" ] && [ -f "$work/state/node.key" ] || got=rejoined
    if [ "$got" = "$2" ]; then echo "PASS rejoin: $1"; else echo "FAIL rejoin: $1: $got"; failures=$((failures + 1)); fi
}
: > "$work/state/node.key"
: > "$work/state/networks.json"
rejoin_check 'several networks keep the first identity' kept
rm "$work/state/networks.json"
rejoin_check 'one removed network signs in again' rejoined

# What a machine that is a node already is told when given a key.
hs=$(grep -n '^latchet_word() {' "$here/get.sh" | cut -d: -f1)
he=$(grep -n '^# On a fresh system install, default to TUN' "$here/get.sh" | cut -d: -f1)
[ -n "$hs" ] && [ -n "$he" ]
sed -n "${hs},$((he - 1))p" "$here/get.sh" > "$work/already.sh"
already() {
    env work="$work" sh -c 'set -eu; state_run() { "$@"; }; quoted() { printf "%s" "$1"; }; fail() { printf "%s\n" "$@"; exit 1; }; state_dir=$work/state; join_key=SECRET; ephemeral=false; user_mode=true; root=false; bin_dir=$work/b; system_bin=/usr/local/bin/latchet; tun=false local_proxy=false router=false gateway=false; . "$work/already.sh"' 2>&1 || true
}
mkdir -p "$work/b"
: > "$work/state/state.json"
out=$(already)
case $out in
    *'/b/latchet'*) echo "FAIL already a node: a removed program is named: $out"; failures=$((failures + 1)) ;;
    *"rm -r $work/state"*) echo 'PASS already a node: after an uninstall the next step can be run' ;;
    *) echo "FAIL already a node: no next step after an uninstall: $out"; failures=$((failures + 1)) ;;
esac
printf '#!/bin/sh\n' > "$work/b/latchet"
chmod +x "$work/b/latchet"
out=$(already)
case $out in *'/b/latchet login --join -'*) ;; *) out=bad ;; esac
case $out in bad|*SECRET*|*LATCHET_JOIN=*|*--all*) echo "FAIL already a node: $out"; failures=$((failures + 1)) ;; *) echo 'PASS already a node: the key is not put on a command line' ;; esac
: > "$work/state/networks.json"
case $(already) in *"logout --state-dir $work/state --all"*) echo 'PASS already a node: several networks use logout --all' ;; *) echo 'FAIL already a node: logout without --all'; failures=$((failures + 1)) ;; esac
rm -f "$work/state/state.json" "$work/state/networks.json" "$work/state/node.key"

# launchd keeps the label for a moment after bootout and refuses a bootstrap in
# that window; a system install waits for it.
{
    sed -n '/^launchd_wait_gone() {/,/^}/p; /^launchd_bootstrap() {/,/^}/p; /^start_service() {/,/^}/p' "$here/get.sh"
} > "$work/start.sh"
mkdir "$work/ld"
cat > "$work/ld/launchctl" <<'LAUNCHCTL'
#!/bin/sh
left=$(cat "$LABEL")
case $1 in
    bootout) echo 3 > "$LABEL" ;;
    print) [ "$left" -gt 0 ] || exit 113; echo $((left - 1)) > "$LABEL" ;;
    bootstrap) [ "$left" -eq 0 ] || { echo 'Bootstrap failed: 5: Input/output error' >&2; exit 5; }; echo started >> "$LABEL.started" ;;
esac
LAUNCHCTL
printf '#!/bin/sh\n' > "$work/ld/sleep"
chmod +x "$work/ld/launchctl" "$work/ld/sleep"
echo 3 > "$work/label"
got=$(env PATH="$work/ld:$PATH" LABEL="$work/label" work="$work" sh -c 'set -eu
    as_root() { case $1 in launchctl) "$@" ;; esac; }; write_bootstrap() { :; }; apply_settings() { :; }; fail() { echo "$@"; exit 1; }
    mode=launchd configured=true; . "$work/start.sh"; start_service' 2>&1) || true
if [ -z "$got" ] && [ -s "$work/label.started" ]; then echo 'PASS launchd: a system install waits for the old service to go'; else echo "FAIL launchd: system bootstrap: $got"; failures=$((failures + 1)); fi

# A system folder the installer has to create is open to every user, although
# the installer's own files are private.
sed -n '/^# Everyone must be able to reach a shared folder/,/^new_binary=/{/^new_binary=/!p;}' "$here/get.sh" > "$work/bindir.sh"
env work="$work" sh -c 'set -eu; umask 077; as_root() { "$@"; }; user_mode=false; bin_dir=$work/fresh/local/bin; . "$work/bindir.sh"'
modes=$(ls -ld "$work/fresh" "$work/fresh/local" "$work/fresh/local/bin" | cut -c1-10 | tr '\n' ' ')
if [ "$modes" = 'drwxr-xr-x drwxr-xr-x drwxr-xr-x ' ]; then echo 'PASS a created bin folder is readable by everyone'; else echo "FAIL bin folder modes: $modes"; failures=$((failures + 1)); fi

# The whole installer, upgrading a node of this user from a fake release, with a
# step made to fail: a node that was running is running again afterwards.
e2e=$work/e2e
mkdir -p "$e2e/bin" "$e2e/dl" "$e2e/pkg"
fake_latchet() { # FILE VERSION
    cat > "$1" <<FAKE
#!/bin/sh
case " \$* " in
    *' --version '*) echo 'latchet $2' ;;
    *' up '*) trap 'exit 0' TERM; while :; do sleep 1; done ;;
    *) exit 1 ;;
esac
FAKE
    chmod +x "$1"
}
fake_latchet "$e2e/pkg/latchet" 2.0.0
tar -czf "$e2e/dl/latchet-linux-amd64.tar.gz" -C "$e2e/pkg" latchet
(cd "$e2e/dl" && { sha256sum latchet-linux-amd64.tar.gz 2>/dev/null || shasum -a 256 latchet-linux-amd64.tar.gz; }) > "$e2e/dl/SHA256SUMS"
list=$( { sha256sum "$e2e/dl/SHA256SUMS" 2>/dev/null || shasum -a 256 "$e2e/dl/SHA256SUMS"; } | cut -d' ' -f1)
sed 's/@LATCHET_MIN_GLIBC[^@]*@/2.17/g' "$here/get.sh" > "$e2e/get.sh"
cp "$work/bin/curl" "$e2e/bin/curl"
printf '#!/bin/sh\ncase $1 in -s) echo Linux ;; -m) echo x86_64 ;; esac\n' > "$e2e/bin/uname"
printf '#!/bin/sh\necho "glibc 2.36"\n' > "$e2e/bin/getconf"
cat > "$e2e/bin/systemctl" <<'SYSTEMCTL'
#!/bin/sh
echo "$*" >> "$CALLS"
case "$*" in
    *show-environment*) [ "$SYSTEMD" = yes ] ;;
    *is-active*) [ "$(cat "$CALLS.active")" = yes ] ;;
    *stop*) echo no > "$CALLS.active" ;;
    *start*) echo yes > "$CALLS.active" ;;
    *daemon-reload*) exit 1 ;;
esac
SYSTEMCTL
cat > "$e2e/bin/mv" <<'MV'
#!/bin/sh
case "$FAIL_MV $*" in yes\ *.latchet.*) echo 'mv: Read-only file system' >&2; exit 1 ;; esac
exec /bin/mv "$@"
MV
cat > "$e2e/bin/mktemp" <<'MKTEMP'
#!/bin/sh
case "$FAIL_STAGE $*" in yes\ */.latchet.*) echo 'mktemp: No space left on device' >&2; exit 1 ;; esac
exec /usr/bin/mktemp "$@"
MKTEMP
chmod +x "$e2e/bin/"*
upgrade() { # [ENV...]; a fresh home with release 1.0.0 installed and joined
    rm -rf "${e2e:?}/home"
    mkdir -p "$e2e/home/.local/bin" "$e2e/home/.latchet"
    : > "$e2e/home/.latchet/state.json"
    fake_latchet "$e2e/home/.local/bin/latchet" 1.0.0
    : > "$e2e/calls"
    echo yes > "$e2e/calls.active"
    env PATH="$e2e/bin:$PATH" HOME="$e2e/home" FAKE_DL="$e2e/dl" CALLS="$e2e/calls" LATCHET_DOWNLOAD_BASE=http://x \
        LATCHET_VERIFIED_LIST="$list" LATCHET_JOIN= LATCHET_VERSION= "$@" sh "$e2e/get.sh" --user > "$e2e/out" 2>&1
}
if upgrade SYSTEMD=yes FAIL_STAGE=yes; then staged=passed; else staged=failed; fi
if [ "$staged" = failed ] && grep -q 'No space left' "$e2e/out" && ! grep -q 'stop' "$e2e/calls"; then
    echo 'PASS upgrade: a full disk leaves the service running'
else echo "FAIL upgrade: full disk: $staged $(cat "$e2e/out" "$e2e/calls")"; failures=$((failures + 1)); fi
for step in FAIL_MV=yes FAIL_MV=no; do # the second run fails at daemon-reload
    upgrade SYSTEMD=yes "$step" || true
    if [ "$(cat "$e2e/calls.active")" = yes ]; then echo "PASS upgrade: the service runs again after a failure ($step)"; else
        echo "FAIL upgrade: service left stopped ($step): $(cat "$e2e/out" "$e2e/calls")"; failures=$((failures + 1)); fi
done
# Without a service manager the node is a plain process.
running() { pgrep -f "$e2e/home/.local/bin/latchet up" >/dev/null 2>&1; }
rm -rf "${e2e:?}/home"
mkdir -p "$e2e/home/.local/bin" "$e2e/home/.latchet"
cat > "$e2e/bin/start-node" <<'NODE'
#!/bin/sh
nohup "$1" up --state-dir "$2" >/dev/null 2>&1 &
NODE
chmod +x "$e2e/bin/start-node"
upgrade_process() {
    : > "$e2e/home/.latchet/state.json"
    fake_latchet "$e2e/home/.local/bin/latchet" 1.0.0
    sh "$e2e/bin/start-node" "$e2e/home/.local/bin/latchet" "$e2e/home/.latchet"
    : > "$e2e/calls"
    env PATH="$e2e/bin:$PATH" HOME="$e2e/home" FAKE_DL="$e2e/dl" CALLS="$e2e/calls" LATCHET_DOWNLOAD_BASE=http://x \
        LATCHET_VERIFIED_LIST="$list" LATCHET_JOIN= LATCHET_VERSION= SYSTEMD=no FAIL_MV=yes sh "$e2e/get.sh" --user > "$e2e/out" 2>&1 || true
    sleep 1
}
upgrade_process
if running; then echo 'PASS upgrade: a node without a service runs again after a failure'; else echo "FAIL upgrade: node left stopped: $(cat "$e2e/out")"; failures=$((failures + 1)); fi
pkill -f "$e2e/home/.local/bin/latchet up" 2>/dev/null || true

# A first join that failed leaves no macOS service file to load at the next boot.
sed -n '/^stop_unjoined_node() {/,/^}/p' "$here/get.sh" > "$work/unjoined.sh"
for mode in launchd useragent; do
    : > "$work/plist"
    env work="$work" mode="$mode" sh -c 'set -eu; registered=false; ephemeral=true; system_plist=$work/plist; agent_plist=$work/plist; is_joined() { false; }; stop_service_for_login() { :; }; as_root() { "$@"; }; . "$work/unjoined.sh"; stop_unjoined_node'
    if [ ! -e "$work/plist" ]; then echo "PASS failed join: $mode does not start again"; else echo "FAIL failed join: $mode keeps its service file"; failures=$((failures + 1)); fi
done

[ "$failures" -eq 0 ] && echo 'get.sh signature tests passed'
