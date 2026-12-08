#!/usr/bin/env bash
# Run cargo-xwin (or --run <command>) for the Windows targets, including
# aarch64-pc-windows-msvc.
#
# Usage: scripts/xwin.sh <cargo-xwin subcommand> [args...]
#        scripts/xwin.sh --run <command> [args...]
#        e.g. scripts/xwin.sh build --release --target aarch64-pc-windows-msvc -p latchet-cli
#
# ring compiles its C and assembly with plain clang on aarch64 Windows, but
# cargo-xwin and maturin hand it clang-cl style "/imsvc<dir>" or "/imsvc <dir>"
# include flags, which clang reads as file names. This script puts a clang shim
# (this same file, invoked as "clang") first on PATH that rewrites those flags
# to "-isystem <dir>" and maps build paths out of the debug info. Calls that
# arrive as clang-cl pass through to the real clang in cl mode unchanged.
set -euo pipefail

case "$(basename "$0")" in
    clang-cl)
        # cargo-xwin links its clang-cl to the first clang on PATH, which is
        # this shim; hand those calls to the real clang in cl mode unchanged.
        exec "$LATCHET_XWIN_REAL_CLANG" --driver-mode=cl "$@" ;;
    clang)
    args=()
    next_isystem=0
    for arg in "$@"; do
        if [ "$next_isystem" = 1 ]; then
            args+=(-isystem "$arg")
            next_isystem=0
            continue
        fi
        case "$arg" in
            /imsvc) next_isystem=1 ;;
            /imsvc*) args+=(-isystem "${arg#/imsvc}") ;;
            *) args+=("$arg") ;;
        esac
    done
    exec "$LATCHET_XWIN_REAL_CLANG" \
        "-ffile-prefix-map=$LATCHET_XWIN_ROOT=latchet" \
        "-ffile-prefix-map=$LATCHET_XWIN_CARGO_HOME=cargo" \
        "${args[@]}" ;;
esac

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
shim="${CARGO_TARGET_DIR:-$ROOT/target}/xwin-shim"

if [ "${1:-}" = "--self-test" ]; then
    tmp="$(mktemp -d "${TMPDIR:-/tmp}/latchet-xwin-selftest.XXXXXXXX")"
    trap 'rm -rf -- "$tmp"' EXIT
    mkdir -p "$tmp/real-bin" "$tmp/empty-bin" "$tmp/sys-bin" "$tmp/target/xwin-shim"
    for util in bash basename dirname ln mkdir rm true env; do
        u="$(command -v "$util" 2>/dev/null || true)"
        [ -n "$u" ] && ln -sf "$u" "$tmp/sys-bin/$util"
    done
    cat > "$tmp/real-bin/clang" <<'SH'
#!/usr/bin/env bash
printf 'REAL_CLANG:%s\n' "$*"
SH
    chmod +x "$tmp/real-bin/clang"
    ln -sfn "$ROOT/scripts/xwin.sh" "$tmp/target/xwin-shim/clang"
    s="$tmp/target/xwin-shim"

    # Shim at start, middle, and end of PATH must resolve to real clang without recursing.
    for test_path in \
        "$s:$tmp/real-bin:$tmp/sys-bin" \
        "$tmp/empty-bin:$s:$tmp/real-bin:$tmp/sys-bin" \
        "$tmp/real-bin:$tmp/sys-bin:$s" \
        "$tmp/real-bin:$tmp/sys-bin:$s/"; do
        out="$(CARGO_TARGET_DIR="$tmp/target" PATH="$test_path" "$BASH" "$ROOT/scripts/xwin.sh" --run "$BASH" -c 'clang /imsvc /fake/inc -c foo.c')"
        case "$out" in
            "REAL_CLANG:"*"-isystem /fake/inc -c foo.c") ;;
            *) echo "xwin self-test failed for PATH=$test_path: $out" >&2; exit 1 ;;
        esac
    done

    # Missing real clang (including when only the shim is on PATH) must fail with a clear error.
    for test_path in "$tmp/empty-bin:$tmp/sys-bin" "$s:$tmp/sys-bin" "$tmp/sys-bin:$s"; do
        set +e
        err="$(CARGO_TARGET_DIR="$tmp/target" PATH="$test_path" "$BASH" "$ROOT/scripts/xwin.sh" --run true 2>&1)"
        rc=$?
        set -e
        if [ "$rc" -eq 0 ]; then
            echo "xwin self-test expected failure for missing clang (PATH=$test_path)" >&2
            exit 1
        fi
        case "$err" in
            *"clang not found on PATH"*) ;;
            *) echo "xwin self-test expected clear missing-clang error, got: $err" >&2; exit 1 ;;
        esac
    done
    echo "xwin self-test: PASS"
    exit 0
fi

clean_path=""
shim_norm="${shim%/}"
IFS=':' read -r -a _path_parts <<< "${PATH:-}"
for _dir in "${_path_parts[@]}"; do
    [ -n "$_dir" ] || continue
    if [ "${_dir%/}" = "$shim_norm" ]; then
        continue
    fi
    clean_path="${clean_path:+$clean_path:}$_dir"
done
LATCHET_XWIN_REAL_CLANG="$(PATH="$clean_path" command -v clang || true)"
if [ -z "$LATCHET_XWIN_REAL_CLANG" ]; then
    echo "xwin.sh: clang not found on PATH (after removing shim directory $shim); install clang before running Windows cross-builds" >&2
    exit 1
fi
LATCHET_XWIN_ROOT="$ROOT"
LATCHET_XWIN_CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export LATCHET_XWIN_REAL_CLANG LATCHET_XWIN_ROOT LATCHET_XWIN_CARGO_HOME

# The shim directory must outlive this run: cargo-xwin caches links into it.
mkdir -p "$shim"
ln -sfn "$ROOT/scripts/xwin.sh" "$shim/clang"
xwin_cache="${XWIN_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/cargo-xwin}"
if [ -L "$xwin_cache/clang-cl" ] && [ ! -e "$xwin_cache/clang-cl" ]; then
    rm -f "$xwin_cache/clang-cl"
fi
if [ "${1:-}" = "--run" ]; then
    shift
    PATH="$shim:$PATH" exec "$@"
fi
PATH="$shim:$PATH" "${CARGO:-cargo}" xwin "$@"
