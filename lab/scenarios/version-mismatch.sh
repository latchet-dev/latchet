#!/usr/bin/env bash
# version-mismatch: a node and a control plane of different protocol versions
# do not talk, and the error says which side to upgrade to which release.
#
#   * A node one protocol version ahead registers with the real control plane
#     (sending a member this build does not know): the answer is
#     version_unsupported naming both releases, the hint says to upgrade the
#     control plane to the node's release, and the connection closes.
#   * A client that negotiates no control ALPN is closed without an answer.
#   * The real CLI and the SDK join a control plane one protocol version ahead:
#     both stop with version_unsupported and the hint says to upgrade this node
#     to the control plane's release.
#   * The real CLI joins a control plane that negotiates no control ALPN: it
#     stops with version_unsupported and the hint says to upgrade the control
#     plane to the node's release.
#
#   * The published 0.1.1 CLI joins this control plane: it is refused with
#     version_unsupported and the hint carries the upgrade command.
#
# The newer peers are the lab's evil-server: as a client it sends one register
# the way a newer node would, and as a server it answers with the error the
# product's own code builds for a control plane one version ahead.
#
# The 0.1.1 CLI is downloaded from the release site once (see lab_old_node_binary
# in lab/lib.sh); OLD_NODE_BINARY points at a local copy instead.
#
# Usage: lab/scenarios/version-mismatch.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="version-mismatch"
LATCHET="$(lab_binary latchet)"
EVIL="$(lab_binary latchet-evil-server)"
NODE_WAIT="$(lab_binary node-wait)"
NEWER_RELEASE="99.0.0"
# The addresses in the hints come from the product's naming.
naming_const() { sed -n "s/^pub const $1: &str = \"\(.*\)\";/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs"; }
DOCS_URL="$(naming_const DOCS_URL)"
# What a control plane sends people to when it is configured with its own sites
# (a staging one): these must show up, and the production ones must not.
STAGING_GET="https://get.other.lab.example"
STAGING_DOCS="https://docs.other.lab.example"

ok=true
detail=""
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

cleanup() {
    lab_stop_helpers node_wan
    lab_stop_helpers node_a
}
trap cleanup EXIT

lab_reset
if ! lab_network_init || ! lab_server_start --download-url "$STAGING_GET" --docs-url "$STAGING_DOCS"; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
# "latchet 0.1.0 (commit)": the release is the second word.
current="$(lab_compose exec -T node_a "$LATCHET" --version 2>/dev/null | awk '{print $2}' | tr -d '[:space:]')"
if [ -z "$current" ]; then
    lab_result "$SCENARIO" false "latchet --version printed nothing"
    exit 1
fi
# The control plane names its build when it has one; `--version` prints it in
# brackets after the release.
commit="$(lab_compose exec -T node_a "$LATCHET" --version 2>/dev/null | sed -n 's/.*(\(.*\)).*/\1/p' | tr -d '[:space:]')"
case "$commit" in
    ''|unknown) build_part="" ;;
    *) build_part="build $commit, " ;;
esac

# The hints the two directions must give: the side to upgrade, the release, the
# steps page and, for a node, the install command.
node_hint() { # RELEASE
    printf 'Upgrade this node to Latchet %s, the release the control plane runs. See %s/operator/install for the steps, or run: curl -fsSL %s | sh -s -- --version %s' \
        "$1" "$STAGING_DOCS" "$STAGING_GET" "$1"
}
control_plane_hint() { # RELEASE DOCS_BASE
    printf 'The control plane needs Latchet %s to work with this node. If you run the control plane yourself, see %s/operator/server for the steps.' \
        "$1" "$2"
}

# Checks one JSON answer line: code, the whole hint and the words the message
# must carry.
check_answer() { # STEP JSON CODE HINT MESSAGE_PART...
    local step="$1" json="$2" code="$3" hint="$4"
    shift 4
    if printf '%s' "$json" | python3 -c '
import json, sys
doc = json.loads(sys.stdin.read())
code, hint, parts = sys.argv[1], sys.argv[2], sys.argv[3:]
error = doc.get("answer", doc).get("error", doc.get("answer", doc))
ok = error.get("code") == code and error.get("hint") == hint
ok = ok and all(part in error.get("message", "") for part in parts)
ok = ok and doc.get("closed_after", True) is True
sys.exit(0 if ok else 1)' "$code" "$hint" "$@" 2>/dev/null; then
        pass_step "$step"
    else
        fail_step "$step" "$(printf '%s' "$json" | head -c 400 | tr '\n' ' ')"
    fi
}

# --- 1. A newer node against the real control plane --------------------------
lab_compose exec -T node_a sh -c 'cat /lab-secrets/join.token > /tmp/vm-join.token'
answer="$(lab_compose exec -T node_a "$EVIL" register-probe --input /tmp/vm-join.token \
    --protocol 3 --release "$NEWER_RELEASE" 2>&1 | tail -1)"
check_answer newer-node-rejected "$answer" version_unsupported \
    "$(control_plane_hint "$NEWER_RELEASE" "$STAGING_DOCS")" \
    "This node runs Latchet $NEWER_RELEASE (protocol 3)." "Latchet $current (${build_part}protocol 2)." \
    "The control plane is older than this node."

# A control plane configured with staging sites names those and never the
# production ones.
if printf '%s' "$answer" | grep -qF "$DOCS_URL"; then
    fail_step staging-sites-only "$(printf '%s' "$answer" | head -c 300)"
else
    pass_step staging-sites-only
fi

# A node of an older protocol with the same version number (two builds of one
# release) is told they are different builds, and gets the install command for
# the control plane's release.
older="$(lab_compose exec -T node_a "$EVIL" register-probe --input /tmp/vm-join.token \
    --protocol 0 --release "$current" 2>&1 | tail -1)"
check_answer same-version-older-build "$older" version_unsupported \
    "$(node_hint "$current")" \
    "Both are version $current, but they are different builds." "The control plane runs Latchet $current (${build_part}protocol 2)."

# The same probe at this build's own version is admitted, so the rejection above
# is the version and nothing else.
same="$(lab_compose exec -T node_a "$EVIL" register-probe --input /tmp/vm-join.token \
    --protocol 2 --release "$current" 2>&1 | tail -1)"
if printf '%s' "$same" | grep -q 'unknown member\|invalid_params'; then
    pass_step "same-version-reaches-the-schema"
else
    fail_step same-version-reaches-the-schema "$(printf '%s' "$same" | head -c 300)"
fi

# --- 2. No control ALPN: closed without an answer -----------------------------
noalpn="$(lab_compose exec -T node_a "$EVIL" register-probe --input /tmp/vm-join.token \
    --alpn no 2>&1 | tail -1)"
if printf '%s' "$noalpn" | python3 -c '
import json, sys
doc = json.loads(sys.stdin.read())
sys.exit(0 if doc.get("answer") is None and doc.get("closed_after") is True else 1)' 2>/dev/null; then
    pass_step "no-alpn-closed"
else
    fail_step no-alpn-closed "$(printf '%s' "$noalpn" | head -c 300)"
fi

# Runs the real CLI against a control plane and prints its exit status, then
# its error output. A permanent error must end the command; the timeout only
# bounds a broken run.
cli_join() { # TOKEN_FILE STATE_DIR
    lab_compose exec -T node_a sh -c "
        LATCHET_JOIN=\$(cat $1) timeout 40 $LATCHET up --state-dir $2 >/tmp/vm-cli.out 2>/tmp/vm-cli.err
        echo \"exit=\$?\"
        cat /tmp/vm-cli.err"
}

check_cli() { # STEP OUTPUT HINT
    local step="$1" output="$2" hint="$3"
    local status
    status="$(printf '%s\n' "$output" | sed -n 's/^exit=//p' | head -1)"
    if [ -n "$status" ] && [ "$status" != 0 ] && [ "$status" != 124 ] \
        && printf '%s' "$output" | grep -qF "hint: $hint" \
        && printf '%s' "$output" | grep -qF "code: version_unsupported"; then
        pass_step "$step"
    else
        fail_step "$step" "$(printf '%s' "$output" | tail -5 | tr '\n' ' ' | head -c 400)"
    fi
}

# --- 2b. The published 0.1.1 CLI against this control plane -------------------
# 0.1.1 speaks protocol 1. It is refused at register, and what it prints is the
# error the control plane built: the side to upgrade, the release and the
# command that installs it.
if old_binary="$(lab_old_node_binary)" && [ -x "$old_binary" ] \
    && docker cp "$old_binary" "${LATCHET_LAB_PROJECT}-node-a:/tmp/latchet-0.1.1" >/dev/null 2>&1 \
    && lab_compose exec -T node_a chmod 0755 /tmp/latchet-0.1.1; then
    old_output="$(lab_compose exec -T node_a sh -c "
        LATCHET_JOIN=\$(cat /tmp/vm-join.token) timeout 40 /tmp/latchet-0.1.1 up --state-dir /tmp/vm-state-old >/tmp/vm-old.out 2>/tmp/vm-old.err
        echo \"exit=\$?\"
        cat /tmp/vm-old.err")"
    check_cli old-release-told-to-upgrade "$old_output" "$(node_hint "$current")"
    if lab_compose exec -T node_a sh -c 'test ! -e /tmp/vm-state-old/state.json'; then
        pass_step "old-release-left-no-state"
    else
        fail_step old-release-left-no-state "a refused join wrote a state file"
    fi
else
    fail_step old-release-told-to-upgrade "the 0.1.1 binary could not be fetched; set OLD_NODE_BINARY"
fi

# --- 3. This node against a control plane one version ahead -------------------
lab_compose exec -T node_wan sh -c 'head -c 32 /dev/urandom > /lab-secrets/vm-newer.seed'
lab_compose exec -T node_wan sh -c "$EVIL token --seed /lab-secrets/vm-newer.seed --endpoint ${LATCHET_LAB_WAN_IP}:7402 > /lab-secrets/vm-newer.token"
lab_exec_detached node_wan sh -c "LATCHET_DOWNLOAD_URL=$STAGING_GET LATCHET_DOCS_URL=$STAGING_DOCS $EVIL serve --listen 0.0.0.0:7402 --seed /lab-secrets/vm-newer.seed --attack newer-protocol >/tmp/vm-newer.out 2>/tmp/vm-newer.log"
sleep 0.7
upgrade_node="$(node_hint "$NEWER_RELEASE")"
check_cli cli-older-node-told-to-upgrade "$(cli_join /lab-secrets/vm-newer.token /tmp/vm-state-newer)" "$upgrade_node"

sdk="$(lab_compose exec -T node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/vm-newer.token) timeout 40 $NODE_WAIT --once 2>/dev/null; echo \"exit=\$?\"")"
if printf '%s' "$sdk" | python3 -c '
import json, sys
hint = sys.argv[1]
for line in sys.stdin.read().splitlines():
    if line.startswith("{"):
        doc = json.loads(line)
        if doc.get("event") == "error" and doc.get("code") == "version_unsupported" and doc.get("hint") == hint:
            sys.exit(0)
sys.exit(1)' "$upgrade_node" 2>/dev/null \
   && ! printf '%s' "$sdk" | grep -Eq 'exit=(0|124)$'; then
    # 124 is the timeout: the SDK must report the refusal and stop by itself.
    pass_step "sdk-older-node-told-to-upgrade"
else
    fail_step sdk-older-node-told-to-upgrade "$(printf '%s' "$sdk" | tail -3 | tr '\n' ' ' | head -c 400)"
fi
lab_stop_helpers node_wan

# --- 4. This node against a control plane without the control ALPN ------------
lab_compose exec -T node_wan sh -c "$EVIL token --seed /lab-secrets/vm-newer.seed --endpoint ${LATCHET_LAB_WAN_IP}:7403 > /lab-secrets/vm-noalpn.token"
lab_exec_detached node_wan sh -c "$EVIL serve --listen 0.0.0.0:7403 --seed /lab-secrets/vm-newer.seed --attack no-alpn >/tmp/vm-noalpn.out 2>/tmp/vm-noalpn.log"
sleep 0.7
check_cli cli-server-without-alpn-told-to-upgrade "$(cli_join /lab-secrets/vm-noalpn.token /tmp/vm-state-noalpn)" \
    "$(control_plane_hint "$current" "$DOCS_URL")"

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
