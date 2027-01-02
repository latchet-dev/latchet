#!/bin/sh
# Download, verify and install the Latchet node for Linux or macOS.
# Usage: curl -fsSL @LATCHET_DOWNLOAD_BASE@ | sh -s -- [KEY] [--name NAME] [--version VERSION] [--ephemeral] [--user] [--tun] [--no-tun] [--local-proxy] [--router] [--gateway] [--network ID]
# --version takes a release number with or without a leading v. --help lists the options.
# Running it again on a machine that already has Latchet keeps the previous --router and, when
# none of --tun, --local-proxy and --gateway is given, those three as well.
# For unattended installs, pass the join key in LATCHET_JOIN instead of KEY.
# Without a key the installer runs "latchet login": it prints a link and a code,
# waits until you confirm this machine in the browser, then installs as usual.
# --network ID makes the confirmation page preselect that network; a join key already names one.
set +x
set -eu
umask 077

# Every argument is one line. A command goes on a line of its own, indented
# four spaces, with blank lines around it and nothing after it, so a click or a
# triple click copies only the command.
printed=false
fail() {
    if [ "$printed" = true ]; then printf '\n' >&2; fi
    printf '%s\n' "$@" >&2
    exit 1
}
# A blank line between one paragraph and the next, but not before the first.
gap() {
    if [ "$printed" = true ]; then printf '\n'; fi
    printed=true
}
para() { gap; printf '%s\n' "$@"; }
note() { gap; printf '%s\n' "$@" >&2; }
# A path as it is typed in a command: quoted only when it needs it.
quoted() {
    case "$1" in
        *[!A-Za-z0-9._/@:+=,-]*) printf '"%s"' "$1" ;;
        *) printf '%s' "$1" ;;
    esac
}
# A value inside a double-quoted systemd word: backslash and quote are escaped,
# and so are the specifier and variable characters systemd expands.
unit_word() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/%/%%/g' -e 's/\$/$$/g'; }
# A value inside a double-quoted shell word.
shell_word() { printf '%s' "$1" | sed -e 's/[\\"$`]/\\&/g'; }
# A value inside an XML text node.
xml_text() { printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'; }
# A command or a link on its own line; the paragraph that follows adds the blank line after it.
indented() { printf '\n    %s\n' "$1"; }

# A network ID as the panel shows it: starts with a letter or digit, then
# letters, digits, dashes and underscores, up to 64 characters.
network_id_ok() {
    case "$1" in
        ''|-*|_*|*[!A-Za-z0-9_-]*) return 1 ;;
    esac
    [ "${#1}" -le 64 ]
}

usage() {
    printf '%s\n' 'Usage: sh -s -- [KEY] [options]' '' \
        '    --name NAME        name this node' \
        '    --version VERSION  install this release instead of the latest' \
        '    --user             install for this user only, without sudo' \
        '    --tun              reach other nodes through a network device' \
        '    --no-tun           do not create a network device' \
        '    --local-proxy      serve a local proxy for applications' \
        '    --ephemeral        join as a temporary node that saves nothing' \
        '    --router           forward traffic for routes' \
        '    --gateway          serve public ingress' \
        '    --network ID       preselect a network when signing in' \
        '    -h, --help         show this help' '' \
        'Pass the join key as KEY or in LATCHET_JOIN. Without one, you sign in with a browser.'
}

# Whether the first version is an earlier release than the second. A
# pre-release comes before the release with the same number.
version_before() {
    awk -v a="$1" -v b="$2" 'BEGIN {
        pre_a = index(a, "-") ? substr(a, index(a, "-") + 1) : ""
        pre_b = index(b, "-") ? substr(b, index(b, "-") + 1) : ""
        sub(/-.*/, "", a); sub(/-.*/, "", b)
        split(a, x, "."); split(b, y, ".")
        for (i = 1; i <= 3; i++) {
            if (x[i] + 0 < y[i] + 0) exit 0
            if (x[i] + 0 > y[i] + 0) exit 1
        }
        if (pre_a != "" && pre_b == "") exit 0
        if (pre_a == "" || pre_b == "") exit 1
        exit !(pre_a < pre_b)
    }'
}

# The whole script is read before any of it runs, so that an early exit does not
# leave the download pipe broken ("curl: (23)") and a cut-off download runs nothing.
main() {
join_key=
user_mode=false
tun=false
no_tun=false
local_proxy=false
ephemeral=false
router=false
gateway=false
node_name=
node_kind=
network_id=
version=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --) shift ;;
        -h|--help) usage; exit 0 ;;
        --user) user_mode=true; shift ;;
        --tun) tun=true; shift ;;
        --no-tun) no_tun=true; shift ;;
        --local-proxy) local_proxy=true; shift ;;
        --ephemeral) ephemeral=true; shift ;;
        --router) router=true; shift ;;
        --gateway) gateway=true; shift ;;
        --name)
            [ "$#" -ge 2 ] || fail 'Pass a node name after --name.'
            node_name=$2
            shift 2 ;;
        --kind)
            [ "$#" -ge 2 ] || fail 'Pass computer or server after --kind. Use --kind computer or --kind server.'
            case "$2" in
                computer|server) node_kind=$2 ;;
                *) fail "Unknown --kind '$2'. Use --kind computer or --kind server." ;;
            esac
            shift 2 ;;
        --network)
            [ "$#" -ge 2 ] || fail 'Pass a network ID after --network.'
            network_id_ok "$2" || fail 'The network ID is invalid. Copy the command again from the network page.'
            network_id=$2
            shift 2 ;;
        --version)
            [ "$#" -ge 2 ] || fail 'Pass a version after --version.'
            version=$2
            shift 2 ;;
        -*) fail "Unknown option '$1'. Run the installer with --help to list the options." ;;
        *)
            [ -z "$join_key" ] || fail 'Pass only one join key.'
            join_key=$1
            shift ;;
    esac
done
if [ "$tun" = true ] && [ "$no_tun" = true ]; then
    fail 'Cannot combine --tun and --no-tun. Drop one of them.'
fi
if [ "$tun" = true ] && [ "$user_mode" = true ]; then
    fail 'TUN needs root. Drop --user to install system-wide.'
fi
if [ "$tun" = true ] && [ "$ephemeral" = true ]; then
    fail 'An ephemeral node does not support --tun. Drop --ephemeral or --tun.'
fi
join_key=${join_key:-${LATCHET_JOIN:-}}
had_initial_join_key=false
if [ -n "$join_key" ]; then had_initial_join_key=true; fi
version=${version:-${LATCHET_VERSION:-}}
version=${version#v}
unset LATCHET_JOIN
case "$join_key" in
    ''|latchet1.*|latchet1_*) ;;
    *) fail 'The join key is invalid. Copy a new key and try again.' ;;
esac
case "$join_key" in *[!A-Za-z0-9._-]*) fail 'The join key contains invalid characters.' ;; esac
case "$version" in
    '') ;;
    .*|*[!A-Za-z0-9._-]*|*..*) fail 'The version contains invalid characters.' ;;
esac
case "$node_name" in
    -*|*-|*[!a-z0-9-]*) fail 'Use lowercase letters, digits and internal hyphens for --name.' ;;
esac
[ "${#node_name}" -le 63 ] || fail 'The node name cannot exceed 63 characters.'

case "$(uname -s)" in
    Linux) platform=linux ;;
    Darwin) platform=darwin ;;
    *) fail 'This installer supports Linux and macOS.' ;;
esac

case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    riscv64) arch=riscv64 ;;
    *) fail 'This installer supports x86-64, ARM64 and RISC-V (riscv64).' ;;
esac

# Linux has two builds: glibc, which is faster, and a static musl one for
# systems the glibc build cannot run on. The glibc floor is the C library the
# release was built against, filled in when the installer is published.
libc_suffix=
if [ "$platform" = linux ]; then
    if [ "$arch" = riscv64 ]; then
        min_glibc='@LATCHET_MIN_GLIBC_RISCV64@'
        [ "$min_glibc" != '@'LATCHET_MIN_GLIBC_RISCV64@ ] || fail 'This installer has no glibc version. Download it from the release site.'
    else
        min_glibc='@LATCHET_MIN_GLIBC@'
        [ "$min_glibc" != '@'LATCHET_MIN_GLIBC@ ] || fail 'This installer has no glibc version. Download it from the release site.'
    fi
    glibc_version=$(getconf GNU_LIBC_VERSION 2>/dev/null || true)
    glibc_version=${glibc_version#glibc }
    glibc_major=${glibc_version%%.*}
    glibc_minor=${glibc_version#*.}
    glibc_minor=${glibc_minor%%.*}
    glibc_ok=false
    case "$glibc_major$glibc_minor" in
        ''|*[!0-9]*) ;;
        *)
            if [ "$glibc_major" -gt "${min_glibc%%.*}" ] ||
                { [ "$glibc_major" -eq "${min_glibc%%.*}" ] && [ "$glibc_minor" -ge "${min_glibc#*.}" ]; }; then
                glibc_ok=true
            fi ;;
    esac
    # Where the glibc build cannot run, the static musl build does; nothing to tell the user.
    if [ "$glibc_ok" = false ]; then
        if [ "$arch" = riscv64 ]; then
            fail "Latchet for RISC-V requires glibc $min_glibc or newer."
        fi
        libc_suffix=-musl
    fi
fi

as_root() {
    if [ "$root" = true ]; then "$@"; else sudo -- "$@"; fi
}
run_install() {
    if [ "$user_mode" = true ]; then "$@"; else as_root "$@"; fi
}
root=false
[ "$(id -u)" -ne 0 ] || root=true
if [ "$user_mode" = false ] && [ "$root" = false ]; then
    # Say why before sudo asks, and how to avoid it.
    if [ "$tun" = true ]; then
        command -v sudo >/dev/null 2>&1 || fail 'TUN needs root. Run the installer as root.'
        note 'Installing to /usr/local/bin and running as a system service with TUN needs root, so sudo may ask for your password.'
    elif [ "$ephemeral" = false ] && [ "$local_proxy" = false ] && [ "$no_tun" = false ]; then
        command -v sudo >/dev/null 2>&1 || fail 'Use --user or run the installer with root privileges.'
        note 'Installing to /usr/local/bin and running as a system service with TUN needs root, so sudo may ask for your password.' \
            'To install for this user only, without sudo, run the installer again with --user. It installs to ~/.local/bin, starts when you log in, and has no TUN.'
    else
        command -v sudo >/dev/null 2>&1 || fail 'Use --user or run the installer with root privileges.'
        note 'Installing to /usr/local/bin and running as a system service needs root, so sudo may ask for your password.' \
            'To install for this user only, without sudo, run the installer again with --user. It installs to ~/.local/bin, starts when you log in, and has no TUN.'
    fi
    sudo -v
fi

if [ "$user_mode" = true ]; then
    case "${HOME:-}" in
        ''|*'
'*) fail 'HOME is not set to a usable directory. Set it and run the installer again.' ;;
    esac
    bin_dir=$HOME/.local/bin
    state_dir=$HOME/.latchet
else
    bin_dir=/usr/local/bin
    state_dir=/var/lib/latchet
fi
mode=background
if [ "$ephemeral" = true ]; then
    [ -n "$join_key" ] || fail 'Pass a join key for an ephemeral node.'
elif [ "$user_mode" = false ]; then
    if [ "$platform" = darwin ]; then
        mode=launchd
    elif [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        mode=systemd
    fi
elif [ "$platform" = darwin ]; then
    mode=useragent
elif command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
    mode=usersystemd
fi
user_unit_dir=${HOME:-/root}/.config/systemd/user
agent_label=com.latchet.agent
agent_plist=${HOME:-/root}/Library/LaunchAgents/$agent_label.plist
system_bin=/usr/local/bin/latchet
system_unit=/etc/systemd/system/latchet.service
system_plist=/Library/LaunchDaemons/com.latchet.daemon.plist
uid=$(id -u)

state_run() {
    if [ "$user_mode" = true ] || [ "$ephemeral" = true ]; then "$@"; else as_root "$@"; fi
}
# The word that runs latchet in a printed command: the full path when sudo
# would not find it, because its search path leaves out /usr/local/bin.
latchet_word() {
    if [ "$user_mode" = false ] && [ "$root" = false ] && [ "$ephemeral" = false ] &&
        ! sudo -n sh -c 'command -v latchet' >/dev/null 2>&1; then
        printf '%s' "$system_bin"
    else
        printf 'latchet'
    fi
}
# networks.json: the node left its first network and is in others.
is_joined() {
    state_run test -f "$state_dir/state.json" || state_run test -f "$state_dir/networks.json"
}
registered=false
network_name=
# What the options turn on is a setting of the node, saved in its state
# directory by latchet set; a re-run only upgrades and changes none of it.
set_tun=$tun
set_local_proxy=$local_proxy
set_router=$router
set_gateway=$gateway
if [ "$ephemeral" = false ] && is_joined; then
    registered=true
    if [ -n "$join_key" ]; then
        # state.json stores the assigned identity even when the daemon is stopped.
        name=$(state_run sed -nE 's/^  "name": "([^"]*)",?$/\1/p' "$state_dir/state.json" 2>/dev/null) || name=
        logout="sudo $(latchet_word) logout --state-dir /var/lib/latchet"
        login="sudo $(latchet_word) login --join -"
        if [ "$user_mode" = true ]; then
            logout="$(quoted "$bin_dir/latchet") logout --state-dir $(quoted "$state_dir")"
            login="$(quoted "$bin_dir/latchet") login --join -"
        fi
        rejoin='To rejoin with a new key, run this first:'
        # In several networks a plain logout is refused.
        if state_run test -f "$state_dir/networks.json"; then
            logout="$logout --all"
            rejoin='To leave every network and rejoin with a new key, run this first:'
        fi
        who='a node'
        if [ -n "$name" ]; then who="the node $name"; fi
        # An uninstall that kept the settings also removed the program the
        # commands below would run.
        if ! state_run test -x "$bin_dir/latchet"; then
            forget="rm -r $(quoted "$state_dir")"
            if [ "$user_mode" = false ]; then forget="sudo $forget"; fi
            fail "This machine still has the settings of $who from an earlier install." '' \
                'To bring that node back, run the installer again without a key.' '' \
                'To delete those settings and join with the new key, run this, then the installer again:' '' "    $forget"
        fi
        fail "This machine is already $who." '' \
            "$rejoin" '' "    $logout" '' \
            'To join another network and stay in this one, run:' '' "    $login"
    fi
fi
# On a fresh system install, default to TUN. Re-runs keep existing settings.
if [ "$registered" = false ] && [ "$ephemeral" = false ] && [ "$user_mode" = false ] &&
    [ ! -f "$system_bin" ] && ! state_run test -f "$state_dir/node-config.json" &&
    [ "$tun" = false ] && [ "$no_tun" = false ] && [ "$local_proxy" = false ]; then
    tun=true
    set_tun=true
fi
# A logout forgets the saved settings, but the service file still shows that
# this node used TUN.
if [ "$registered" = false ] && [ "$ephemeral" = false ] && [ "$user_mode" = false ] &&
    [ "$tun" = false ] && [ "$no_tun" = false ] && [ "$local_proxy" = false ] &&
    ! state_run test -f "$state_dir/node-config.json" &&
    grep -q '^DeviceAllow=/dev/net/tun' "$system_unit.d/installer.conf" 2>/dev/null; then
    tun=true
    set_tun=true
fi
# The settings in force after this run decide the permissions of the service
# and the hints at the end.
saved_setting() {
    state_run grep -q "\"$1\":$2" "$state_dir/node-config.json" 2>/dev/null
}
if [ "$ephemeral" = false ]; then
    if saved_setting tun true; then tun=true; fi
    if saved_setting gateway true; then gateway=true; fi
    if saved_setting local_proxy '"'; then local_proxy=true; fi
fi

# The release build fills in the site this copy was published on.
default_base='@LATCHET_DOWNLOAD_BASE@'
base=${LATCHET_DOWNLOAD_BASE:-}
if [ -z "$base" ]; then
    [ "$default_base" != '@'LATCHET_DOWNLOAD_BASE@ ] ||
        fail 'This installer has no download address. Download it from the release site, or set LATCHET_DOWNLOAD_BASE.'
    base=$default_base
fi
base=${base%/}
# The installer is verified against a signature fetched from the same address,
# but a scheme curl would treat as a local file, an option or another protocol
# has no reason to be here.
case "$base" in
    https://?*|http://?*) ;;
    *) fail 'LATCHET_DOWNLOAD_BASE must be an http:// or https:// address.' ;;
esac
case "$base" in
    *[[:space:]]*|*\"*|*\'*|*\\*|*\`*|*\$*) fail 'LATCHET_DOWNLOAD_BASE contains characters that cannot be part of an address.' ;;
esac
download_base=$base
if [ -n "$version" ]; then
    download_base="$base/$version"
fi
archive="latchet-$platform-$arch$libc_suffix.tar.gz"
work=$(mktemp -d "${TMPDIR:-/tmp}/latchet-install.XXXXXXXX")
bootstrap=false
bootstrap_file=/etc/latchet/join.env
if [ "$user_mode" = true ]; then bootstrap_file=$state_dir/join.env; fi
new_binary=
resume_user=
new_autostart=false
# restore: what ran this node when the installer began, service or process.
# stopped: this run has stopped it and not started it again yet.
restore=
stopped=false
cleanup() {
    # Every step runs, whatever the one before it did.
    set +e
    if [ -n "$resume_user" ]; then
        stop_service_for_login
        stopped=true
        if [ "$new_autostart" = true ]; then
            case "$mode" in
                systemd) as_root systemctl disable latchet.service ;;
                launchd) as_root rm -f "$system_plist" ;;
            esac
        fi
    fi
    case "$resume_user" in
        systemd) prev_systemctl start latchet.service ;;
        launchd)
            launchd_wait_gone env "gui/$prev_uid/$agent_label"
            launchd_bootstrap env "gui/$prev_uid" "$prev_service" ;;
        background)
            as_prev_user sh -c 'umask 022; exec nohup "$1" up --state-dir "$2" --json >>"$2/latchet.log" 2>&1' sh "$prev_bin" "$prev_state" </dev/null >/dev/null 2>&1 & ;;
    esac
    if [ "$stopped" = true ] && [ -n "$restore" ]; then
        if restart_node; then
            note 'Started the node again, because it was running before.'
        else
            note 'The node was running before and is stopped now. Fix the problem above, then run the installer again.'
        fi
    fi
    if [ "$bootstrap" = true ]; then state_run rm -f "$bootstrap_file"; fi
    if [ -n "$new_binary" ]; then run_install rm -f "$new_binary"; fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
download() {
    status=0
    curl -fsSL "$download_base/$1" -o "$work/$1" 2>"$work/curl.err" || status=$?
    [ "$status" -ne 0 ] || return 0
    # Over HTTP/2 some curl versions exit with 56 instead of 22 on a 404, so the
    # message decides. The sentence below says it better than curl's own line.
    if [ -n "$version" ] && grep -q 'error: 404' "$work/curl.err"; then
        fail "There is no Latchet $version to download." \
            'Check the version number, or leave --version out to install the latest release.'
    fi
    cat "$work/curl.err" >&2
    fail "Could not download $download_base/$1." 'Check the network connection, then run the installer again.'
}
para 'Downloading Latchet...'
# The list comes first, so an unknown version is reported before the bar starts.
download SHA256SUMS
if [ -t 2 ]; then
    curl -fL --progress-bar "$download_base/$archive" -o "$work/$archive" ||
        fail "Could not download $download_base/$archive." 'Check the network connection, then run the installer again.'
else
    download "$archive"
fi
# ssh-keygen 8.2 or newer can check the release signature; older ones do not
# know `-Y verify` and answer with an option error.
can_verify_signature() {
    command -v ssh-keygen >/dev/null 2>&1 || return 1
    probe=$(ssh-keygen -Y verify -f /dev/null -I probe -n probe -s /dev/null </dev/null 2>&1) || true
    case $probe in *'unknown option'*|*'invalid option'*|*'illegal option'*) return 1 ;; esac
    return 0
}
# Checks SHA256SUMS against its signature. Returns 0 when it verifies, 1 when
# it does not, 2 when this ssh-keygen cannot read the release keys. OpenSSH
# older than 8.2 (Windows 10 and older distributions ship 8.1 and earlier) does
# not know ED25519-SK keys. Whether it can is decided only from the keys this
# installer carries and the local tool, never from the downloaded signature,
# which an attacker controls: a forged one could otherwise name an unknown key
# type and ask for the check to be skipped.
verify_release_signature() {
    release_signers='@LATCHET_ALLOWED_SIGNERS@'
    [ "$release_signers" != '@'LATCHET_ALLOWED_SIGNERS@ ] ||
        fail 'The installer is missing the release signing keys. Download a signed installer.'
    printf '%s\n' "$release_signers" | tr '~' '\n' > "$work/allowed_signers"
    # Each line ends with the key type and the key; no comment follows.
    awk '{print $(NF - 1), $NF}' "$work/allowed_signers" | while read -r key_line; do
        printf '%s\n' "$key_line" > "$work/release_key.pub"
        ssh-keygen -l -f "$work/release_key.pub" >/dev/null 2>&1 || exit 1
    done || return 2
    curl -fsSL "$download_base/SHA256SUMS.sig" -o "$work/SHA256SUMS.sig"
    ssh-keygen -Y verify -f "$work/allowed_signers" -I "${release_signers%% *}" -n latchet-release \
        -s "$work/SHA256SUMS.sig" < "$work/SHA256SUMS" >/dev/null 2>&1 || return 1
}
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sum=$(sha256sum "$1")
    else
        sum=$(shasum -a 256 "$1")
    fi
    printf '%s\n' "${sum%% *}"
}
signature_checked=false
if [ -n "${LATCHET_VERIFIED_LIST:-}" ]; then
    # latchet update checked the signature of the list with this checksum.
    [ "$(sha256_of "$work/SHA256SUMS")" = "$LATCHET_VERIFIED_LIST" ] ||
        fail 'The release changed during the update. Run latchet update again.'
    signature_checked=true
elif can_verify_signature; then
    sig_status=0
    verify_release_signature || sig_status=$?
    case $sig_status in
        0) signature_checked=true ;;
        2) ;;
        *) fail 'The release signature did not match. Download the installer again.' ;;
    esac
fi
expected=$(awk -v archive="$archive" '$2 == archive || $2 == "*" archive {print $1}' "$work/SHA256SUMS")
case "$expected" in *[!0-9a-fA-F]*) fail 'The release checksum is invalid.' ;; esac
[ "${#expected}" -eq 64 ] || fail 'The release checksum is missing or invalid.'
[ "$(sha256_of "$work/$archive")" = "$expected" ] || fail 'The archive checksum did not match. Download the installer again.'
if [ "$signature_checked" = false ]; then
    para 'Verified SHA-256 only. Install ssh-keygen (OpenSSH 8.2 or newer) to verify release signatures.'
fi
tar -xzf "$work/$archive" -C "$work"

# bootout returns before launchd lets go of the label, and a bootstrap in that
# window fails: wait for the label to go, then retry a few times. The first
# argument runs launchctl: as_root for the system domain, env for a user's.
launchd_wait_gone() {
    waited=0
    while [ "$waited" -lt 30 ] && "$1" launchctl print "$2" >/dev/null 2>&1; do
        sleep 1
        waited=$((waited + 1))
    done
}
launchd_bootstrap() {
    tries=0
    until bootstrap_error=$("$1" launchctl bootstrap "$2" "$3" 2>&1); do
        "$1" launchctl print "$2" >/dev/null 2>&1 || return 1
        tries=$((tries + 1))
        [ "$tries" -lt 5 ] || return 1
        sleep 2
    done
}

stop_service_for_login() {
    # A service an earlier install left behind has no identity to run, so
    # nothing may keep restarting it while the person signs in, or after the
    # sign-in fails.
    case "$mode" in
        systemd) as_root systemctl stop latchet.service >/dev/null 2>&1 || true ;;
        launchd) as_root launchctl bootout system/com.latchet.daemon >/dev/null 2>&1 || true ;;
        usersystemd) systemctl --user stop latchet.service >/dev/null 2>&1 || true ;;
        useragent) launchctl bootout "gui/$uid/$agent_label" >/dev/null 2>&1 || true ;;
        background) state_run "$bin_dir/latchet" --state-dir "$state_dir" down >/dev/null 2>&1 || true ;;
    esac
}

run_device_login() {
    login_bin=$1
    login_context=${2:-install}
    # The release build fills in the sign-in site that goes with the download
    # site; an address the caller already chose wins.
    default_login='@LATCHET_LOGIN_SERVER@'
    case "$default_login" in
        ''|'@'LATCHET_LOGIN_SERVER@) ;;
        *) : "${LATCHET_LOGIN_SERVER:=$default_login}"; export LATCHET_LOGIN_SERVER ;;
    esac
    stop_service_for_login
    # Sign in as the person running the installer, before anything is installed.
    # The key goes to a private file in the work directory, never to the output.
    rm -f "$work/login.env"
    login_state=$state_dir
    # The installer checked the system identity through sudo. The browser
    # login only writes the grant and runs as the desktop user.
    if [ "$user_mode" = false ] && [ "$root" = false ]; then login_state=$work; fi
    set -- "$login_bin" login --state-dir "$login_state" --env-file "$work/login.env"
    if [ -n "$node_name" ]; then set -- "$@" --name "$node_name"; fi
    if [ -n "$node_kind" ]; then set -- "$@" --kind "$node_kind"; fi
    if [ -n "$network_id" ]; then set -- "$@" --network "$network_id"; fi
    # The sign-in prints its own paragraph: the link, the code, the wait.
    gap
    if [ "$login_context" = rejoin ]; then
        "$@" || fail 'Sign-in did not finish. Run the installer again to retry.'
    else
        if ! "$@"; then
            if [ -x "$bin_dir/latchet" ]; then
                fail 'Sign-in did not finish, so nothing was changed. Run the installer again to retry.'
            fi
            fail 'Sign-in did not finish, so nothing was installed. Run the installer again to retry.'
        fi
    fi
    join_key=$(sed -n 's/^LATCHET_JOIN=//p' "$work/login.env")
    node_name=$(sed -n 's/^LATCHET_NAME=//p' "$work/login.env")
    network_name=$(sed -n 's/^LATCHET_NETWORK=//p' "$work/login.env")
    rm -f "$work/login.env"
    case "$join_key" in latchet1.*|latchet1_*) ;; *) fail 'The sign-in did not return a usable key. Run the installer again.' ;; esac
    case "$join_key" in *[!A-Za-z0-9._-]*) fail 'The sign-in returned a key with invalid characters. Run the installer again.' ;; esac
    case "$node_name" in
        ''|-*|*-|*[!a-z0-9-]*) fail 'The sign-in returned an invalid node name. Run the installer again.' ;;
    esac
    # The confirmation can take minutes; renew the sudo password window.
    if [ "$user_mode" = false ] && [ "$root" = false ]; then sudo -v; fi
}

if [ -z "$join_key" ] && [ "$registered" = false ] && [ "$ephemeral" = false ]; then
    run_device_login "$work/latchet"
fi

if [ "$ephemeral" = true ]; then
    # The daemon still needs a private runtime socket for status and down.
    state_dir=$(mktemp -d "${TMPDIR:-/tmp}/latchet-node.XXXXXXXX")
fi

configured=true
if [ -z "$join_key" ] && [ "$registered" = false ]; then
    configured=false
fi

# Every process as its id and command line. Small images have no ps and the one
# in BusyBox refuses these options, so /proc answers there.
list_processes() {
    ps -axo pid=,args= 2>/dev/null && return 0
    for proc in /proc/[0-9]*; do
        args=$(tr '\0' ' ' 2>/dev/null <"$proc/cmdline") || continue
        [ -z "$args" ] || printf '%s %s\n' "${proc##*/}" "$args"
    done
}
# The process ids of the node daemons that run in this state directory,
# whoever started them: found by their command line, because an older release
# may speak another version of the local protocol and cannot be asked to stop.
# A process in another PID namespace is a container's node, not this machine's:
# a host lists it too, and its root is the host's root.
daemon_pids() {
    own_ns=$(state_run readlink /proc/self/ns/pid 2>/dev/null </dev/null) || own_ns=
    list_processes | LATCHET_STATE_DIR="${1:-$state_dir}" awk '
        BEGIN { dir = ENVIRON["LATCHET_STATE_DIR"] }
        {
            pid = $1
            line = $0
            sub(/^[ \t]*[0-9]+[ \t]+/, "", line)
            # The program is the first "latchet" path component; directories
            # before it may hold spaces.
            if (substr(line, 1, 8) == "latchet ") {
                rest = substr(line, 9)
            } else {
                at = index(line, "/latchet ")
                if (at == 0) next
                rest = substr(line, at + 9)
            }
            rest = " " rest " "
            # The state directory may come before or after the subcommand, so it
            # is cut out first and what is left is searched for the up subcommand.
            found = 0
            for (form = 0; form < 2 && !found; form++) {
                target = (form == 0 ? "--state-dir " : "--state-dir=") dir
                at = index(rest, target)
                if (at == 0 || substr(rest, at + length(target), 1) != " ") continue
                rest = substr(rest, 1, at - 1) " " substr(rest, at + length(target))
                found = 1
            }
            if (found && index(rest, " up ") > 0) print pid
        }' |
        while read -r pid; do
            ns=
            if [ -n "$own_ns" ]; then ns=$(state_run readlink "/proc/$pid/ns/pid" 2>/dev/null </dev/null) || ns=; fi
            if [ -z "$ns" ] || [ "$ns" = "$own_ns" ]; then printf '%s\n' "$pid"; fi
        done
}
# Stops what runs in the state directory, so the binary can be replaced and a
# daemon of this release started. A node of another release is asked to
# terminate, which it handles by undoing its network changes first.
stop_old_daemon() {
    pids=$(daemon_pids)
    [ -n "$pids" ] || return 0
    # shellcheck disable=SC2086
    state_run kill -TERM $pids 2>/dev/null || true
    waited=0
    while [ "$waited" -lt 30 ] && [ -n "$(daemon_pids)" ]; do
        sleep 1
        waited=$((waited + 1))
    done
    [ -z "$(daemon_pids)" ] ||
        fail 'The node that is already running did not stop. Stop it, then run the installer again.' \
            '' 'To find it:' '' "    ps -ax | grep 'latchet up'"
}

# Starts what ran the node before this run stopped it.
restart_node() {
    if [ "$restore" = process ]; then
        [ -z "$(daemon_pids)" ] || return 0
        state_run sh -c 'umask 022; exec nohup "$1" up --state-dir "$2" --json >>"$2/latchet.log" 2>&1' \
            sh "$bin_dir/latchet" "$state_dir" </dev/null >/dev/null 2>&1 &
        return 0
    fi
    case "$mode" in
        systemd) as_root systemctl start latchet.service ;;
        usersystemd) systemctl --user start latchet.service ;;
        launchd)
            launchd_wait_gone as_root system/com.latchet.daemon
            launchd_bootstrap as_root system "$system_plist" ;;
        useragent)
            launchd_wait_gone env "gui/$uid/$agent_label"
            launchd_bootstrap env "gui/$uid" "$agent_plist" ;;
    esac
}

# The version being replaced, and the one being installed, for the result.
version_of() { "$1" --version 2>/dev/null | sed -n '1s/^[^ ]* \([^ ]*\).*/\1/p' || true; }
old_version=
if [ -x "$bin_dir/latchet" ]; then old_version=$(version_of "$bin_dir/latchet"); fi
new_version=$(version_of "$work/latchet")

# Everyone must be able to reach a shared folder this creates, which the
# installer's private umask, kept by sudo, would prevent.
if [ "$user_mode" = true ]; then
    mkdir -p "$bin_dir"
else
    as_root sh -c 'umask 022; mkdir -p "$1"' sh "$bin_dir"
fi
# Staged before anything stops: a full or read-only disk then leaves the node
# running.
new_binary=$(run_install mktemp "$bin_dir/.latchet.XXXXXXXX")
run_install install -m 0755 "$work/latchet" "$new_binary"
# A node of another release cannot be stopped by this release's commands, so
# stop it before its binary is replaced: first through its service manager,
# then by signal for one started by hand or by an older installer in the
# background. A node of the same release keeps running through the upgrade.
# This session may run through that node and end with it; the node has to come
# back all the same.
trap '' HUP
if [ "$registered" = true ]; then
    case "$mode" in
        systemd) if systemctl is-active --quiet latchet.service; then restore=service; fi ;;
        launchd) if as_root launchctl print system/com.latchet.daemon >/dev/null 2>&1; then restore=service; fi ;;
        usersystemd) if systemctl --user is-active --quiet latchet.service; then restore=service; fi ;;
        useragent) if launchctl print "gui/$uid/$agent_label" >/dev/null 2>&1; then restore=service; fi ;;
    esac
    if [ -z "$restore" ] && [ -n "$(daemon_pids)" ]; then restore=process; fi
fi
if [ "$configured" = true ] && [ -n "$old_version" ] && [ "$old_version" != "$new_version" ]; then
    stopped=true
    case "$mode" in
        systemd) as_root systemctl stop latchet.service >/dev/null 2>&1 || true ;;
        launchd) as_root launchctl bootout system/com.latchet.daemon >/dev/null 2>&1 || true ;;
        usersystemd) systemctl --user stop latchet.service >/dev/null 2>&1 || true ;;
        useragent) launchctl bootout "gui/$uid/$agent_label" >/dev/null 2>&1 || true ;;
    esac
    stop_old_daemon
fi

binary=$bin_dir/latchet
run_install mv -f "$new_binary" "$binary"
new_binary=

write_bootstrap() {
    [ -n "$join_key" ] || return 0
    if [ "$user_mode" = true ]; then
        # The user service reads the key from a private file that is deleted
        # once the node has connected.
        install -d -m 0700 "$state_dir"
        {
            printf 'LATCHET_JOIN=%s\n' "$join_key"
            if [ -n "$node_name" ]; then printf 'LATCHET_NAME=%s\n' "$node_name"; fi
        } > "$state_dir/join.env.new"
        mv -f "$state_dir/join.env.new" "$bootstrap_file"
        bootstrap=true
        return 0
    fi
    as_root install -d -m 0755 /etc/latchet
    # Both values are validated above and go through stdin, never sudo's argv.
    # shellcheck disable=SC2016
    {
        printf 'LATCHET_JOIN=%s\n' "$join_key"
        if [ -n "$node_name" ]; then printf 'LATCHET_NAME=%s\n' "$node_name"; fi
    } | as_root sh -c 'umask 077; file=$(mktemp /etc/latchet/.join.XXXXXXXX); cat > "$file" && mv -f "$file" /etc/latchet/join.env'
    bootstrap=true
}

start_background() {
    state_run install -d -m 0700 "$state_dir"
    # Let an existing foreground node keep running across a binary upgrade,
    # unless this run turns on a setting or the node is no longer registered.
    existing_status=$(state_run "$binary" --state-dir "$state_dir" status --json 2>/dev/null) || existing_status=
    if [ -n "$existing_status" ]; then
        case "$existing_status" in
            *'"state":"registered"'*|*'"state": "registered"'*)
                if [ "$set_router$set_tun$set_gateway$set_local_proxy" = falsefalsefalsefalse ]; then
                    return 0
                fi ;;
        esac
        stopped=true
        state_run "$binary" --state-dir "$state_dir" down >/dev/null 2>&1 || true
        waited=0
        while [ "$waited" -lt 30 ] && state_run "$binary" --state-dir "$state_dir" status >/dev/null 2>&1; do
            sleep 1
            waited=$((waited + 1))
        done
    fi
    # A node this binary cannot talk to still holds the state directory.
    stopped=true
    stop_old_daemon
    apply_settings
    set -- "$binary" up --state-dir "$state_dir" --json
    # An ephemeral node saves nothing, so it takes its settings as options.
    if [ "$ephemeral" = true ]; then
        set -- "$@" --ephemeral
        if [ "$router" = true ]; then set -- "$@" --router; fi
        if [ "$gateway" = true ]; then set -- "$@" --gateway; fi
        if [ "$local_proxy" = true ]; then set -- "$@" --local-proxy; fi
    fi
    if [ "$user_mode" = false ] && [ "$root" = false ] && [ "$ephemeral" = false ]; then
        # shellcheck disable=SC2016
        as_root sh -c '
            set -a
            if [ -r /etc/latchet/join.env ]; then . /etc/latchet/join.env; fi
            set +a
            umask 022
            nohup "$@" </dev/null >>"/var/lib/latchet/latchet.log" 2>&1 &
            printf "%s\n" "$!"
        ' sh "$@" > "$work/daemon.pid"
    else
        (
            if [ -n "$join_key" ]; then export LATCHET_JOIN="$join_key"; fi
            if [ -n "$node_name" ]; then export LATCHET_NAME="$node_name"; fi
            # The installer's private umask is for its own files. The daemon
            # creates files other programs must read, such as the resolver
            # file macOS reads as another user; its state directory is 0700,
            # and its key files set their own mode.
            umask 022
            exec nohup "$@"
        ) </dev/null >>"$state_dir/latchet.log" 2>&1 &
        printf '%s\n' "$!" > "$work/daemon.pid"
    fi
}

# Saves what the options turn on, with latchet set, while the node is stopped
# or through the node that runs; either way it lasts across restarts.
apply_settings() {
    [ "$ephemeral" = false ] || return 0
    for setting in router tun gateway local-proxy; do
        case "$setting" in
            router) given=$set_router ;;
            tun) given=$set_tun ;;
            gateway) given=$set_gateway ;;
            local-proxy) given=$set_local_proxy ;;
        esac
        [ "$given" = true ] || continue
        state_run install -d -m 0700 "$state_dir"
        set_output=$(state_run "$binary" set "$setting" on --state-dir "$state_dir" 2>&1) ||
            fail "Latchet could not turn on $setting:" "$set_output"
    done
}

# A system install replaces an earlier per-user install made by this script: left
# in place, its login service would keep a second node running and its command
# would hide the new one. Only what the script itself wrote is removed: a
# regular file that runs as latchet, and a service file with the script's name,
# label and command line. The state directory is kept. Under sudo the user is
# the one who ran sudo, not root.
same_path() {
    [ "$1" = "$2" ] && return 0
    _d1=$(cd "$(dirname "$1")" 2>/dev/null && pwd -P) || return 1
    _d2=$(cd "$(dirname "$2")" 2>/dev/null && pwd -P) || return 1
    [ "$_d1/$(basename "$1")" = "$_d2/$(basename "$2")" ]
}
user_home_of() {
    case "$1" in ''|.|..|*[!A-Za-z0-9._-]*) return 1 ;; esac
    if [ "$platform" = darwin ]; then
        _dscl=$(dscl . -read "/Users/$1" NFSHomeDirectory 2>/dev/null) || return 1
        printf '%s\n' "$_dscl" | awk '
            /^NFSHomeDirectory:[ \t]+/ { sub(/^NFSHomeDirectory:[ \t]+/, ""); print; exit }
            /^NFSHomeDirectory:[ \t]*$/ { if (getline > 0) { sub(/^[ \t]+/, ""); print }; exit }
        '
    elif command -v getent >/dev/null 2>&1; then
        getent passwd "$1" | cut -d: -f6
    else
        awk -F: -v u="$1" '$1 == u {print $6; exit}' /etc/passwd
    fi
}
path_uid() {
    # POSIX ls -ldn prints the numeric owner UID in column 3 without following
    # symlinks, and works identically on Linux (GNU/BusyBox) and macOS.
    # shellcheck disable=SC2012
    ls -ldn -- "$1" 2>/dev/null | awk 'NR == 1 && $3 ~ /^[0-9]+$/ { print $3 }'
}
owned_dir_chain() {
    _dir=$1
    shift
    [ -d "$_dir" ] && [ ! -L "$_dir" ] && [ "$(path_uid "$_dir")" = "$prev_uid" ] || return 1
    for _part in "$@"; do
        _dir=$_dir/$_part
        [ -d "$_dir" ] && [ ! -L "$_dir" ] && [ "$(path_uid "$_dir")" = "$prev_uid" ] || return 1
    done
}
as_prev_user() {
    if [ "$root" = true ] && [ "$prev_user" != root ]; then
        if command -v runuser >/dev/null 2>&1; then
            runuser -u "$prev_user" -- "$@"
        elif command -v sudo >/dev/null 2>&1; then
            sudo -n -u "$prev_user" -- "$@"
        elif command -v doas >/dev/null 2>&1; then
            doas -n -u "$prev_user" -- "$@"
        else
            return 1
        fi
    else
        "$@"
    fi
}
prev_systemctl() {
    if [ "$root" = true ] && [ "$prev_user" != root ]; then
        as_prev_user env "XDG_RUNTIME_DIR=/run/user/$prev_uid" "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$prev_uid/bus" systemctl --user "$@"
    else
        systemctl --user "$@"
    fi
}
prepare_user_install() {
    bin_ours=false
    service_ours=false
    prev_user=$(id -un)
    prev_home=${HOME:-}
    caller_user=${SUDO_USER:-${DOAS_USER:-}}
    if [ "$root" = true ] && [ -n "$caller_user" ] && [ "$caller_user" != root ]; then
        prev_user=$caller_user
        prev_home=$(user_home_of "$prev_user" || true)
    elif [ -z "$prev_home" ]; then
        prev_home=$(user_home_of "$prev_user" || true)
    fi
    case "$prev_home" in
        /*) ;;
        *) return 0 ;;
    esac
    case "$prev_home" in
        /|*'
'*) return 0 ;;
    esac
    prev_uid=$(id -u "$prev_user" 2>/dev/null) || return 0
    case "$prev_uid" in ''|*[!0-9]*) return 0 ;; esac
    owned_dir_chain "$prev_home" || return 0
    prev_bin=$prev_home/.local/bin/latchet
    prev_state=$prev_home/.latchet
    if [ "$platform" = darwin ]; then
        prev_service=$prev_home/Library/LaunchAgents/$agent_label.plist
    else
        prev_service=$prev_home/.config/systemd/user/latchet.service
    fi
    if { [ -e "$prev_bin" ] || [ -L "$prev_bin" ]; } && ! same_path "$prev_bin" "$binary"; then
        if owned_dir_chain "$prev_home" .local bin &&
            [ -f "$prev_bin" ] && [ ! -L "$prev_bin" ] && [ "$(path_uid "$prev_bin")" = "$prev_uid" ]; then
            prev_name=$(as_prev_user "$prev_bin" --version 2>/dev/null | sed -n '1s/^\(latchet\) [0-9].*/\1/p' || true)
            if [ "$prev_name" = latchet ]; then bin_ours=true; fi
        fi
        if [ "$bin_ours" = false ]; then
            note "$prev_bin was not installed by this script, so it was left alone. If typing latchet runs it instead of $binary, remove it or put $bin_dir first on PATH."
        fi
    fi
    if [ -e "$prev_service" ] || [ -L "$prev_service" ]; then
        if [ "$platform" = darwin ]; then
            if owned_dir_chain "$prev_home" Library LaunchAgents &&
                [ -f "$prev_service" ] && [ ! -L "$prev_service" ] && [ "$(path_uid "$prev_service")" = "$prev_uid" ] &&
                grep -Fq "<string>$agent_label</string>" "$prev_service" &&
                grep -Fq "exec \"$(xml_text "$(shell_word "$prev_bin")")\" up --state-dir \"$(xml_text "$(shell_word "$prev_state")")\" --json" "$prev_service"; then
                service_ours=true
            fi
        else
            case "$prev_bin" in
                *[\$\\\"\']*)
                    expected_exec="ExecStart=/bin/sh -c 'exec \"\$\$0\" \"\$\$@\"' \"$(unit_word "$prev_bin")\" up --state-dir \"$(unit_word "$prev_state")\" --json" ;;
                *)
                    expected_exec="ExecStart=\"$(unit_word "$prev_bin")\" up --state-dir \"$(unit_word "$prev_state")\" --json" ;;
            esac
            if owned_dir_chain "$prev_home" .config systemd user &&
                [ -f "$prev_service" ] && [ ! -L "$prev_service" ] && [ "$(path_uid "$prev_service")" = "$prev_uid" ] &&
                grep -Fxq 'Description=Latchet node' "$prev_service" &&
                grep -Fxq "$expected_exec" "$prev_service"; then
                service_ours=true
            fi
        fi
        if [ "$service_ours" = false ]; then
            note "The login service in $prev_service was not made by this installer, so it was left alone. If it starts a second Latchet, remove it."
        fi
    fi
    [ "$bin_ours" = true ] || [ "$service_ours" = true ] || return 0
    # A stopped user install still needs the new service rolled back on failure.
    resume_user=stopped
    # An online node loses its saved identity when replaced under the same name.
    if [ "$service_ours" = true ]; then
        if [ "$platform" = darwin ]; then
            if launchctl bootout "gui/$prev_uid/$agent_label" 2>/dev/null; then resume_user=launchd; fi
        elif prev_systemctl is-active --quiet latchet.service 2>/dev/null; then
            prev_systemctl stop latchet.service
            resume_user=systemd
        fi
    fi
    prev_pids=$(daemon_pids "$prev_state")
    if [ -n "$prev_pids" ]; then
        if [ "$resume_user" = stopped ] && [ "$bin_ours" = true ]; then resume_user=background; fi
        # shellcheck disable=SC2086
        as_prev_user kill -TERM $prev_pids 2>/dev/null || true
        waited=0
        while [ "$waited" -lt 30 ] && [ -n "$(daemon_pids "$prev_state")" ]; do
            sleep 1
            waited=$((waited + 1))
        done
    fi
}

retire_user_install() {
    resume_user=
    service_removed=false
    if [ "$service_ours" = true ]; then
        if [ "$platform" = darwin ]; then
            if owned_dir_chain "$prev_home" Library LaunchAgents &&
                [ -f "$prev_service" ] && [ ! -L "$prev_service" ] && [ "$(path_uid "$prev_service")" = "$prev_uid" ] &&
                as_prev_user rm -f -- "$prev_service"; then
                service_removed=true
            else
                note "Could not remove $prev_service. Remove it yourself if it starts a second Latchet."
            fi
        else
            prev_systemctl disable --now latchet.service >/dev/null 2>&1 || true
            prev_wants_link=$prev_home/.config/systemd/user/default.target.wants/latchet.service
            if owned_dir_chain "$prev_home" .config systemd user default.target.wants &&
                [ -L "$prev_wants_link" ] && [ "$(path_uid "$prev_wants_link")" = "$prev_uid" ]; then
                wants_target=$(readlink "$prev_wants_link" 2>/dev/null || true)
                wants_ours=false
                case "$wants_target" in
                    ../latchet.service) wants_ours=true ;;
                    /*) if same_path "$wants_target" "$prev_service"; then wants_ours=true; fi ;;
                esac
                if [ "$wants_ours" = true ]; then
                    as_prev_user rm -f -- "$prev_wants_link" || true
                fi
            fi
            if owned_dir_chain "$prev_home" .config systemd user &&
                [ -f "$prev_service" ] && [ ! -L "$prev_service" ] && [ "$(path_uid "$prev_service")" = "$prev_uid" ] &&
                as_prev_user rm -f -- "$prev_service"; then
                service_removed=true
            else
                note "Could not remove $prev_service. Remove it yourself if it starts a second Latchet."
            fi
            prev_systemctl daemon-reload >/dev/null 2>&1 || true
        fi
    fi
    removed=
    if [ "$bin_ours" = true ]; then
        if owned_dir_chain "$prev_home" .local bin &&
            [ -f "$prev_bin" ] && [ ! -L "$prev_bin" ] && [ "$(path_uid "$prev_bin")" = "$prev_uid" ] &&
            as_prev_user rm -f -- "$prev_bin"; then
            removed="the latchet command in $prev_home/.local/bin"
        else
            note "Could not remove $prev_bin. Remove it yourself if typing latchet runs it instead of $binary."
        fi
    fi
    if [ "$service_removed" = true ]; then
        removed="${removed:+$removed and }its login service"
    fi
    [ -n "$removed" ] || return 0
    if [ -d "$prev_state" ]; then
        para "Removed the earlier per-user install of Latchet ($removed), so this machine runs one node. Its settings are still in $prev_state."
    else
        para "Removed the earlier per-user install of Latchet ($removed), so this machine runs one node."
    fi
}
# Says so when typing latchet would not run the copy just installed, and, for a
# per-user install, that a system-wide one is also there.
check_command_path() {
    found=$(command -v latchet 2>/dev/null || true)
    case "$found" in /*) ;; *) found= ;; esac
    same=false
    if [ -n "$found" ] && same_path "$found" "$binary"; then same=true; fi
    system_copy=false
    sys_where='A system-wide Latchet is also installed'
    if [ "$user_mode" = true ] && [ "$ephemeral" = false ]; then
        if [ -e "$system_bin" ] || [ -e "$system_unit" ] || [ -e "$system_plist" ]; then
            system_copy=true
            if [ -e "$system_bin" ]; then
                sys_where="A system-wide Latchet is also installed in $(dirname "$system_bin")"
            fi
        fi
    fi
    if [ "$system_copy" = true ]; then
        if [ "$same" = true ]; then
            para "$sys_where and was left as it is; typing latchet finds $binary first on PATH. To keep only the system install, run the installer again without --user."
        elif [ -n "$found" ]; then
            para "$sys_where and was left as it is; typing latchet finds $found first on PATH instead of $binary. Use $binary directly, put $bin_dir first on PATH, or run the installer again without --user to keep only the system install."
        else
            para "$sys_where and was left as it is; neither copy is on PATH. To keep only the system install, run the installer again without --user."
        fi
    elif [ -n "$found" ] && [ "$same" = false ]; then
        para "Typing latchet runs $found, not the one just installed at $binary. Remove $found, or put $bin_dir first on PATH and open a new terminal."
    fi
}

# Warns when a daemon started outside the system service (for example bare
# `latchet up` in ~/.local/state/latchet or /root/.local/state/latchet) is
# still running alongside this install, so two daemons do not silently fight
# over the same name or hide the system service from `latchet status`.
check_other_daemon_dir() {
    _alt=$1
    _prefix=${2:-}
    [ -n "$_alt" ] || return 0
    [ "$_alt" != "$state_dir" ] || return 0
    if state_run test -S "$_alt/daemon.sock" 2>/dev/null &&
        state_run "$binary" --state-dir "$_alt" status --json >/dev/null 2>&1; then
        para "Another Latchet daemon is running in $_alt. Stop it so this machine runs only one node:"
        _word=latchet
        if [ -n "$_prefix" ]; then _word=$(latchet_word); fi
        indented "$_prefix$_word --state-dir $(quoted "$_alt") down"
    fi
}
warn_other_running_daemon() {
    [ "$ephemeral" = false ] || return 0
    _root_prefix=
    if [ "$root" = false ]; then _root_prefix='sudo '; fi
    if [ "$user_mode" = false ]; then
        if [ "$platform" = darwin ]; then
            if [ -n "${HOME:-}" ]; then
                check_other_daemon_dir "$HOME/Library/Application Support/latchet"
            fi
        else
            _xdg_alt="${XDG_STATE_HOME:-${HOME:-/root}/.local/state}/latchet"
            _xdg_prefix=
            if [ "$_xdg_alt" = /root/.local/state/latchet ]; then _xdg_prefix=$_root_prefix; fi
            check_other_daemon_dir "$_xdg_alt" "$_xdg_prefix"
            if [ "$_xdg_alt" != /root/.local/state/latchet ]; then
                check_other_daemon_dir /root/.local/state/latchet "$_root_prefix"
            fi
            _caller_user=${SUDO_USER:-${DOAS_USER:-}}
            if [ "$root" = true ] && [ -n "$_caller_user" ] && [ "$_caller_user" != root ]; then
                _caller_home=$(user_home_of "$_caller_user" || true)
                if [ -n "$_caller_home" ] && [ "$_caller_home/.local/state/latchet" != "$_xdg_alt" ]; then
                    check_other_daemon_dir "$_caller_home/.local/state/latchet"
                fi
            fi
        fi
    else
        if [ "$platform" = darwin ]; then
            if [ -n "${HOME:-}" ]; then
                check_other_daemon_dir "$HOME/Library/Application Support/latchet"
            fi
        elif [ -n "${XDG_STATE_HOME:-${HOME:-}}" ]; then
            check_other_daemon_dir "${XDG_STATE_HOME:-$HOME/.local/state}/latchet"
        fi
        check_other_daemon_dir /var/lib/latchet "$_root_prefix"
    fi
}

start_service() {
case "$mode" in
    systemd)
        as_root install -m 0644 "$work/systemd/latchet.service" /etc/systemd/system/latchet.service
        # Zero capabilities unless a setting needs one: TUN needs CAP_NET_ADMIN
        # (create the device, set routes) and the gateway CAP_NET_BIND_SERVICE
        # (public ingress on ports below 1024, such as 80/443).
        systemd_caps=
        if [ "$tun" = true ]; then
            systemd_caps=CAP_NET_ADMIN
        fi
        if [ "$gateway" = true ]; then
            systemd_caps="${systemd_caps:+$systemd_caps }CAP_NET_BIND_SERVICE"
        fi
        as_root install -d -m 0755 /etc/systemd/system/latchet.service.d
        # Written to a file first and installed readable by everyone, like the
        # unit it amends, so `systemctl cat` works without root; the umask
        # above would otherwise make it private.
        {
            # The daemon reads this line to tell its own unit from a hand-written
            # or packaged one before it suggests running this script again.
            printf '# Written by the Latchet install script; it replaces this file.\n'
            printf '[Service]\n'
            printf 'ExecStart=\n'
            printf 'ExecStart=/usr/local/bin/latchet up --state-dir /var/lib/latchet --json\n'
            printf 'AmbientCapabilities=\n'
            printf 'CapabilityBoundingSet=\n'
            if [ -n "$systemd_caps" ]; then
                printf 'AmbientCapabilities=%s\n' "$systemd_caps"
                printf 'CapabilityBoundingSet=%s\n' "$systemd_caps"
            fi
            printf 'DeviceAllow=\n'
            # The unit's own list names the hosts file for TUN; only what this
            # install turns on stays writable.
            printf 'ReadWritePaths=\n'
            printf 'ReadWritePaths=/var/lib/latchet\n'
            if [ "$tun" = true ]; then
                printf 'DeviceAllow=/dev/net/tun rw\n'
                # The daemon keeps node names in a marked block of /etc/hosts,
                # whether or not systemd-resolved runs. Only that file is
                # opened, and the daemon rewrites it in place.
                printf 'ReadWritePaths=-/etc/hosts\n'
            fi
        } >"$work/installer.conf"
        as_root install -m 0644 "$work/installer.conf" /etc/systemd/system/latchet.service.d/installer.conf
        as_root systemctl daemon-reload
        if [ "$configured" = true ]; then
            write_bootstrap
            as_root systemctl enable latchet.service >/dev/null 2>&1 ||
                fail 'The Latchet service could not be enabled. To see why:' '' '    systemctl status latchet.service'
            stopped=true
            as_root systemctl stop latchet.service >/dev/null 2>&1 || true
            apply_settings
            as_root systemctl start latchet.service
        fi ;;
    launchd)
        plist=/Library/LaunchDaemons/com.latchet.daemon.plist
        # On Intel Macs Homebrew gives /usr/local/bin to a user account, and
        # root must not run a file that account can replace. The service runs
        # its own copy from a folder only root can write.
        as_root install -d -o root -g wheel -m 0755 /Library/Latchet
        as_root install -o root -g wheel -m 0755 "$work/latchet" /Library/Latchet/.latchet.new
        as_root mv -f /Library/Latchet/.latchet.new /Library/Latchet/latchet
        as_root install -m 0644 "$work/launchd/com.latchet.daemon.plist" "$plist"
        if [ "$configured" = true ]; then
            write_bootstrap
            stopped=true
            as_root launchctl bootout system/com.latchet.daemon 2>/dev/null || true
            launchd_wait_gone as_root system/com.latchet.daemon
            apply_settings
            launchd_bootstrap as_root system "$plist" ||
                fail "launchd did not start the node: $bootstrap_error" "Run the installer again."
        fi ;;
    usersystemd)
        mkdir -p "$user_unit_dir"
        {
            printf '[Unit]\nDescription=Latchet node\n\n[Service]\nType=simple\n'
            case "$binary" in
                *[\$\\\"\']*)
                    # systemd refuses these characters in the path of the
                    # program, but takes any of them in an argument, so a shell
                    # starts the node from the path it is given.
                    printf 'ExecStart=/bin/sh -c '\''exec "$$0" "$$@"'\'' "%s" up --state-dir "%s" --json\n' "$(unit_word "$binary")" "$(unit_word "$state_dir")" ;;
                *)
                    printf 'ExecStart="%s" up --state-dir "%s" --json\n' "$(unit_word "$binary")" "$(unit_word "$state_dir")" ;;
            esac
            printf 'EnvironmentFile=-%s\n' "$(printf '%s' "$bootstrap_file" | sed 's/%/%%/g')"
            printf 'KillMode=mixed\nTimeoutStopSec=30\nRestart=on-failure\nRestartSec=2\nRestartPreventExitStatus=78\nNoNewPrivileges=true\n\n'
            printf '[Install]\nWantedBy=default.target\n'
        } > "$user_unit_dir/latchet.service"
        systemctl --user daemon-reload
        if [ "$configured" = true ]; then
            write_bootstrap
            # A node an older installer left running in the background would
            # hold the state directory; stop it without logging out.
            stopped=true
            if ! systemctl --user is-active --quiet latchet.service; then
                "$binary" --state-dir "$state_dir" down >/dev/null 2>&1 || true
                stop_old_daemon
            fi
            systemctl --user enable latchet.service >/dev/null 2>&1
            systemctl --user stop latchet.service >/dev/null 2>&1 || true
            apply_settings
            systemctl --user start latchet.service
        fi ;;
    useragent)
        mkdir -p "$HOME/Library/LaunchAgents"
        {
            printf '<?xml version="1.0" encoding="UTF-8"?>\n'
            printf '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            printf '<plist version="1.0">\n<dict>\n'
            printf '    <key>Label</key>\n    <string>%s</string>\n' "$agent_label"
            printf '    <key>ProgramArguments</key>\n    <array>\n        <string>/bin/sh</string>\n        <string>-c</string>\n'
            printf '        <string>set -a; if [ -r "%s" ]; then . "%s"; fi; exec "%s" up --state-dir "%s" --json</string>\n    </array>\n' \
                "$(xml_text "$(shell_word "$bootstrap_file")")" "$(xml_text "$(shell_word "$bootstrap_file")")" \
                "$(xml_text "$(shell_word "$binary")")" "$(xml_text "$(shell_word "$state_dir")")"
            printf '    <key>RunAtLoad</key>\n    <true/>\n'
            printf '    <key>KeepAlive</key>\n    <dict>\n        <key>SuccessfulExit</key>\n        <false/>\n    </dict>\n'
            printf '    <key>ExitTimeout</key>\n    <integer>30</integer>\n'
            printf '    <key>ThrottleInterval</key>\n    <integer>60</integer>\n'
            printf '    <key>StandardOutPath</key>\n    <string>%s/latchet.log</string>\n' "$(xml_text "$state_dir")"
            printf '    <key>StandardErrorPath</key>\n    <string>%s/latchet.log</string>\n' "$(xml_text "$state_dir")"
            printf '</dict>\n</plist>\n'
        } > "$work/latchet-agent.plist"
        install -d -m 0700 "$state_dir"
        install -m 0644 "$work/latchet-agent.plist" "$agent_plist"
        if [ "$configured" = true ]; then
            write_bootstrap
            stopped=true
            if ! launchctl print "gui/$uid/$agent_label" >/dev/null 2>&1; then
                "$binary" --state-dir "$state_dir" down >/dev/null 2>&1 || true
                stop_old_daemon
            fi
            launchctl bootout "gui/$uid/$agent_label" 2>/dev/null || true
            launchd_wait_gone env "gui/$uid/$agent_label"
            apply_settings
            if ! launchd_bootstrap env "gui/$uid" "$agent_plist"; then
                launchctl print "gui/$uid" >/dev/null 2>&1 &&
                    fail "launchd did not start the node: $bootstrap_error" \
                        "Run the installer again. If this keeps happening, log out of macOS and back in."
                # Nobody is logged in to attach to, for example over ssh.
                rm -f "$agent_plist"
                mode=background
                start_background
            fi
        fi ;;
    background)
        if [ "$configured" = true ]; then
            if [ "$user_mode" = false ] && [ "$root" = false ] && [ "$ephemeral" = false ]; then
                write_bootstrap
            fi
            start_background
        fi ;;
esac
}
if [ "$configured" = true ] && [ "$user_mode" = false ] && [ "$ephemeral" = false ]; then
    prepare_user_install
    if [ -n "$resume_user" ]; then
        case "$mode" in
            systemd) as_root systemctl is-enabled --quiet latchet.service || new_autostart=true ;;
            launchd) [ -f "$system_plist" ] || new_autostart=true ;;
        esac
    fi
fi
if [ "$configured" = true ]; then para 'Starting Latchet...'; fi
start_service
stopped=false

if [ "$configured" = false ]; then
    para "Installed $binary." 'Supply a join key to connect.'
    check_command_path
    exit 0
fi

daemon_stopped() {
    elapsed=$1
    case "$mode" in
        background)
            if [ -s "$work/daemon.pid" ]; then
                bg_pid=$(cat "$work/daemon.pid" 2>/dev/null || true)
                if [ -n "$bg_pid" ] && ! state_run kill -0 "$bg_pid" 2>/dev/null; then
                    return 0
                fi
            fi ;;
        systemd)
            active=$(systemctl show -p ActiveState --value latchet.service 2>/dev/null || true)
            restarts=$(systemctl show -p NRestarts --value latchet.service 2>/dev/null || true)
            case "$active" in
                failed) return 0 ;;
                inactive) [ "$elapsed" -ge 2 ] && return 0 ;;
            esac
            case "$restarts" in
                ''|*[!0-9]*) ;;
                *) [ "$restarts" -ge 1 ] && return 0 ;;
            esac ;;
        usersystemd)
            active=$(systemctl --user show -p ActiveState --value latchet.service 2>/dev/null || true)
            case "$active" in
                failed) return 0 ;;
                inactive) [ "$elapsed" -ge 2 ] && return 0 ;;
            esac ;;
        useragent)
            if [ "$elapsed" -ge 2 ]; then
                linfo=$(launchctl print "gui/$uid/$agent_label" 2>/dev/null || true)
                case "$linfo" in
                    *'state = running'*) ;;
                    *'last exit code = 0'*) ;;
                    *'last exit code = '*) return 0 ;;
                esac
            fi ;;
        launchd)
            if [ "$elapsed" -ge 2 ]; then
                linfo=$(as_root launchctl print system/com.latchet.daemon 2>/dev/null || true)
                case "$linfo" in
                    *'state = running'*) ;;
                    *'last exit code = 0'*) ;;
                    *'last exit code = '*) return 0 ;;
                esac
            fi ;;
    esac
    return 1
}

wait_for_status() {
    elapsed=0
    while :; do
        status=$(state_run "$binary" --state-dir "$state_dir" status --json 2>/dev/null) || status=
        case "$status" in
            *'"state":"registered"'*|*'"state": "registered"'*)
                printf '%s\n' "$status" > "$work/status"
                return ;;
            *'"state":"failed"'*|*'"state": "failed"'*)
                printf '%s\n' "$status" > "$work/failed"
                return ;;
        esac
        if daemon_stopped "$elapsed"; then
            status=$(state_run "$binary" --state-dir "$state_dir" status --json 2>/dev/null) || status=
            case "$status" in
                *'"state":"registered"'*|*'"state": "registered"'*)
                    printf '%s\n' "$status" > "$work/status"
                    return ;;
            esac
            printf 'exited\n' > "$work/exited"
            return
        fi
        elapsed=$((elapsed + 1))
        sleep 1
    done
}

redact_log() {
    sed -E \
        -e 's/latchet1\.[A-Za-z0-9._-]+/[REDACTED_JOIN_KEY]/g' \
        -e 's/latchet1_[A-Za-z0-9._-]+/[REDACTED_JOIN_KEY]/g' \
        -e 's/lct_[A-Za-z0-9._-]+/[REDACTED_TOKEN]/g'
}

# A first join that failed leaves nothing running: the key is deleted with this
# script, so a restarted node could only fail again.
stop_unjoined_node() {
    stopped_note=
    [ "$registered" = false ] || return 0
    ! is_joined || return 0
    stop_service_for_login
    if [ "$mode" = background ]; then stop_old_daemon; fi
    case "$mode" in
        systemd) as_root systemctl disable latchet.service >/dev/null 2>&1 || true ;;
        usersystemd) systemctl --user disable latchet.service >/dev/null 2>&1 || true ;;
        # launchd loads every plist at the next boot or login; a run that joins
        # writes it again.
        launchd) as_root rm -f "$system_plist" ;;
        useragent) rm -f "$agent_plist" ;;
    esac
    [ "$ephemeral" = false ] || return 0
    uninstall="$(latchet_word) uninstall"
    if [ "$user_mode" = true ]; then
        uninstall="$(quoted "$binary") uninstall --user"
    elif [ "$root" = false ]; then
        uninstall="sudo $uninstall"
    fi
    stopped_note="Latchet is installed at $binary, but this machine did not join and the node is stopped. To retry, run the installer again with a working join key. To remove it:"
}

report_connect_failure() {
    stop_unjoined_node
    if [ -n "$stopped_note" ]; then
        note "$stopped_note" '' "    $uninstall"
    fi
    case "$mode" in
        systemd)
            log_hint='journalctl -u latchet.service -n 50 --no-pager'
            log_lines=$(as_root journalctl -u latchet.service -n 40 --no-pager -o cat 2>/dev/null | redact_log || true) ;;
        launchd)
            log_hint='/var/log/latchet.log'
            log_lines=$(as_root tail -n 40 /var/log/latchet.log 2>/dev/null | redact_log || true) ;;
        usersystemd)
            log_hint='journalctl --user -u latchet.service -n 50 --no-pager'
            log_lines=$(journalctl --user -u latchet.service -n 40 --no-pager -o cat 2>/dev/null | redact_log || true) ;;
        useragent|background)
            log_hint="$state_dir/latchet.log"
            log_lines=$(state_run tail -n 40 "$state_dir/latchet.log" 2>/dev/null | redact_log || true) ;;
    esac
    # The daemon's last error, as it printed it (message and hint), is the reason;
    # the raw log lines are only a fallback.
    last_error=$(printf '%s\n' "$log_lines" | grep '"code": *"' | grep '"message": *"' | tail -n 1 || true)
    if [ -n "$last_error" ]; then
        err_message=$(printf '%s\n' "$last_error" | sed -nE 's/.*"message": *"([^"]*)".*/\1/p')
        err_hint=$(printf '%s\n' "$last_error" | sed -nE 's/.*"hint": *"([^"]*)".*/\1/p')
        set -- "$err_message"
        if [ -n "$err_hint" ]; then set -- "$@" "$err_hint"; fi
        fail "$@" '' 'To read the full log:' '' "    $log_hint"
    fi
    tail_out=$(printf '%s\n' "$log_lines" | grep -v '^[[:space:]]*$' | tail -n 8 | sed 's/^/    /' || true)
    if [ -n "$tail_out" ]; then
        note 'The last lines of its log:' '' "$tail_out"
    fi
    if [ -s "$work/exited" ]; then
        fail 'The node stopped before it connected. To read its log:' '' "    $log_hint"
    elif [ -s "$work/failed" ]; then
        fail 'The node could not register. To read its log:' '' "    $log_hint"
    else
        fail 'The node did not connect within 60 seconds. To read its log:' '' "    $log_hint"
    fi
}

run_wait_for_status() {
    rm -f "$work/status" "$work/failed" "$work/exited"
    # Bound the whole wait, including a status call during a stuck startup.
    wait_for_status &
    poller=$!
    ( sleep 60; kill "$poller" 2>/dev/null || true ) </dev/null >/dev/null 2>&1 &
    watchdog=$!
    wait "$poller" 2>/dev/null || true
    kill "$watchdog" 2>/dev/null || true
}
run_wait_for_status
# In several networks the daemon handles a removal itself: the status names every
# network, and one that says node_removed is not the first one's identity.
if [ ! -s "$work/status" ] && [ "$registered" = true ] && [ "$had_initial_join_key" = false ] && [ "$ephemeral" = false ] &&
    ! state_run test -f "$state_dir/networks.json"; then
    removed_on_server=false
    if [ -s "$work/failed" ]; then
        case "$(cat "$work/failed" 2>/dev/null || true)" in
            *'"code":"node_removed"'*|*'"code": "node_removed"'*|*'"code":"node_expired"'*|*'"code": "node_expired"'*)
                removed_on_server=true ;;
        esac
    fi
    if [ "$removed_on_server" = false ] && ! is_joined; then
        removed_on_server=true
    fi
    if [ "$removed_on_server" = true ]; then
        para 'This node was removed on the server. Signing in to rejoin...'
        # Stop the old daemon first and clear any leftover stale identity files
        # in case wait_for_status observed node_removed before the daemon finished
        # cleaning them itself.
        stop_service_for_login
        # Without the note the daemon leaves, the settings would be taken for
        # those of whatever network comes next.
        state_run test -e "$state_dir/former-network.json" ||
            printf '{}\n' | state_run tee "$state_dir/former-network.json" >/dev/null || true
        state_run rm -f -- \
            "$state_dir/state.json" \
            "$state_dir/node.key" \
            "$state_dir/server-key-next.json" \
            "$state_dir/local-names.txt" \
            "$state_dir/cross-org-state.json" || true
        registered=false
        # The network removed it, so there is no working node to start again.
        restore=
        run_device_login "$binary" rejoin
        start_service
        run_wait_for_status
    fi
fi
[ -s "$work/status" ] || report_connect_failure
# Remove the old files only once the replacement has connected.
if [ "$user_mode" = false ] && [ "$ephemeral" = false ]; then retire_user_install; fi
if [ "$bootstrap" = true ]; then
    state_run rm -f "$bootstrap_file"
    bootstrap=false
fi
status_field() { sed -nE "s/.*\"$1\"[[:space:]]*:[[:space:]]*\"([^\"]*)\".*/\1/p" "$work/status" | head -n 1; }
actual_name=$(status_field name)
if [ -n "$new_version" ]; then
    if [ -z "$old_version" ]; then
        para "Installed Latchet $new_version."
    elif [ "$old_version" = "$new_version" ]; then
        if [ "$registered" = true ]; then
            para "Latchet $new_version is already installed."
        else
            para "Installed Latchet $new_version."
        fi
    elif version_before "$new_version" "$old_version"; then
        para "Downgraded Latchet from $old_version to $new_version."
    else
        para "Upgraded Latchet from $old_version to $new_version."
    fi
else
    gap
fi
if [ -n "$network_name" ]; then
    printf 'Connected to %s as %s.\n' "$network_name" "$actual_name"
else
    printf 'Connected as %s.\n' "$actual_name"
fi
# The name asked for (--name, or the one chosen at sign-in) is what the person
# expects to see; say so when the network gave another one.
if [ "$registered" = false ] && [ -n "$node_name" ] && [ "$node_name" != "$actual_name" ]; then
    printf 'The name %s was taken, so this node got %s.\n' "$node_name" "$actual_name"
fi
latchet_cmd=$(latchet_word)
if [ "$user_mode" = true ]; then
    case ":$PATH:" in
        *":$bin_dir:"*) ;;
        *)
            # Name the exact line for the login shell, and show the full path
            # for the commands below, which work before the shell is changed.
            latchet_cmd=$binary
            path_fix=
            case "$(basename "${SHELL:-sh}")" in
                zsh) path_fix="echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.zshrc" ;;
                bash)
                    # shellcheck disable=SC2088
                    if [ "$(uname -s)" = Darwin ]; then rc='~/.bash_profile'; else rc='~/.bashrc'; fi
                    path_fix="echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> $rc" ;;
                fish) path_fix='fish_add_path ~/.local/bin' ;;
                *) path_fix="echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.profile" ;;
            esac
            # shellcheck disable=SC2088
            para '~/.local/bin is not on your PATH (the installer does not edit your shell profile). To run latchet by name, run this and open a new terminal:'
            indented "$path_fix" ;;
    esac
fi
if [ "$ephemeral" = false ]; then
    check_command_path
    warn_other_running_daemon
fi
tun_reason=$(status_field reason)
tun_hint=$(sed -n '/"access"[[:space:]]*:/,/}/s/.*"hint"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$work/status" | head -n 1)
if [ "$tun" = true ] && [ -n "$tun_reason" ]; then
    tun=false
    if [ -n "$tun_hint" ]; then
        para "TUN is off: $tun_reason." "$tun_hint"
    else
        para "TUN is off: $tun_reason."
    fi
    if [ "$(status_field mode)" = local-proxy ]; then local_proxy=true; fi
fi
proxy_note=
if [ "$local_proxy" = true ]; then
    proxy_note=$(state_run "$binary" --state-dir "$state_dir" local-proxy --summary 2>/dev/null || true)
fi
# A system install keeps its state in a directory only root can use, so the
# commands below run through sudo; an ephemeral node keeps its state in a
# temporary directory that the commands must name.
cmd_prefix=
if [ "$user_mode" = false ] && [ "$root" = false ] && [ "$ephemeral" = false ]; then cmd_prefix='sudo '; fi
cmd_state=
if [ "$ephemeral" = true ]; then cmd_state=" --state-dir $(quoted "$state_dir")"; fi
if [ "$local_proxy" = true ]; then
    if [ -n "${proxy_note:-}" ]; then
        para "$proxy_note"
    else
        para 'Check browser proxy status and addresses:'
        indented "$cmd_prefix$latchet_cmd local-proxy$cmd_state"
    fi
fi
if [ "$tun" = true ]; then
    para 'Reach other nodes by name, for example:'
    indented 'ping NAME'
    para 'Publish a port so others can reach it:'
    indented "$cmd_prefix$latchet_cmd expose add PORT$cmd_state"
elif [ "$local_proxy" = true ]; then
    para 'See peers in your network:'
    indented "$cmd_prefix$latchet_cmd peers$cmd_state"
else
    para 'Reach a port on another node, then open http://localhost:8080:'
    indented "$cmd_prefix$latchet_cmd forward add 8080 NODE:8080$cmd_state"
fi
sudo_prefix=
if [ "$root" = false ]; then sudo_prefix='sudo '; fi
case "$mode" in
    background)
        stop_prefix=
        if [ "$user_mode" = false ] && [ "$root" = false ] && [ "$ephemeral" = false ]; then
            stop_prefix='sudo '
        fi
        stop="$stop_prefix$(quoted "$binary") --state-dir $(quoted "$state_dir") down"
        if [ "$ephemeral" = false ]; then
            para 'This node runs in the background and will not start again after a reboot. To stop it:'
            indented "$stop"
            start="nohup $(quoted "$binary") up --state-dir $(quoted "$state_dir") >>$(quoted "$state_dir/latchet.log") 2>&1 &"
            if [ -n "$stop_prefix" ]; then start="sudo sh -c '$start'"; fi
            para 'To start it again:'
            indented "$start"
        else
            para 'This node runs in the background. To stop it:'
            indented "$stop"
        fi ;;
    systemd)
        para 'The node starts at boot. To stop it:'
        indented "${sudo_prefix}systemctl disable --now latchet.service" ;;
    launchd)
        para 'The node starts at boot. To stop it:'
        indented "${sudo_prefix}launchctl bootout system/com.latchet.daemon" ;;
    usersystemd)
        para 'The node starts when you log in. To stop it:'
        indented 'systemctl --user disable --now latchet.service' ;;
    useragent)
        para 'The node starts when you log in. To stop it:'
        indented "launchctl bootout gui/$uid/$agent_label" ;;
esac
}
main "$@"
