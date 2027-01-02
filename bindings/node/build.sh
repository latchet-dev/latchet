#!/usr/bin/env bash
# Build the Latchet Node.js addon.
#
# Usage: bindings/node/build.sh [--target TARGET] [--debug] [--check] [--pack]
#
# With no --target the addon for this machine is built. --target builds one
# cross target instead; the Rust target must be installed already.
#   x86_64-unknown-linux-gnu    cargo build --target ...            (Linux x64)
#   aarch64-unknown-linux-gnu   cargo build --target ...            (Linux arm64)
#   riscv64gc-unknown-linux-gnu cargo zigbuild --target ...         (Linux riscv64; cargo build on a riscv64 host)
#   x86_64-unknown-linux-musl   cargo build --target ...            (Alpine)
#   x86_64-pc-windows-msvc      scripts/xwin.sh build --target ...  (Windows x64)
#   aarch64-pc-windows-msvc     scripts/xwin.sh build --target ...  (Windows arm64)
#   x86_64-apple-darwin         cargo build --target ...            (macOS, needs
#   aarch64-apple-darwin                                              a macOS host)
#
# The addon is written next to package.json as latchet-node.<platform>.node, the
# name native.js loads. --check runs the formatting, lint, unit test and
# TypeScript type checks as well; --pack writes an installable npm tarball into
# dist/.
set -euo pipefail
cd "$(dirname "$0")"

target=""
profile=release
check=0
pack=0
out_dir="dist"
features=()
while [ $# -gt 0 ]; do
    case "$1" in
        --target)
            target="${2:?--target needs a Rust target triple}"
            shift 2
            ;;
        --debug)
            profile=debug
            shift
            ;;
        --check)
            check=1
            shift
            ;;
        --pack)
            pack=1
            shift
            ;;
        --out-dir)
            out_dir="${2:?--out-dir needs a directory}"
            shift 2
            ;;
        --track-alloc)
            features+=(--features track-alloc)
            shift
            ;;
        *)
            echo "unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [ "$check" = 1 ]; then
    command -v cargo >/dev/null || {
        echo "cargo is required for --check" >&2
        exit 1
    }
    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
fi

# Preserve any previously built addon when packing a temporary instrumentation build.
backup_dir=""
if [ "$out_dir" != "dist" ]; then
    backup_dir="$(mktemp -d)"
    for existing in ./latchet-node.*.node ./latchet-node.node; do
        [ -e "$existing" ] && cp "$existing" "$backup_dir/"
    done
    trap 'rm -rf "$backup_dir"' EXIT
fi

# A package must carry only the artifact for the platform it was built for, so
# a stale addon from an earlier build cannot end up in the tarball.
rm -f ./latchet-node.*.node ./latchet-node.node

if [ -z "$target" ]; then
    target="$(rustc -vV | sed -n 's/^host: //p')"
    [ -n "$target" ] || {
        echo "could not determine the host Rust target" >&2
        exit 1
    }
fi

REPO_ROOT="$(cd ../.. && pwd)"
build=()
if [[ "$target" == *-pc-windows-msvc ]] && [ "$(uname -s)" = Linux ]; then
    if ! cargo xwin --version >/dev/null 2>&1; then
        echo "cargo-xwin is required to cross-build $target on Linux (cargo install cargo-xwin --locked)" >&2
        exit 1
    fi
    if [ -x "$REPO_ROOT/scripts/xwin.sh" ]; then
        build=(bash "$REPO_ROOT/scripts/xwin.sh" build --target "$target" ${features[@]+"${features[@]}"})
    else
        build=(cargo xwin build --target "$target" ${features[@]+"${features[@]}"})
    fi
elif [ "$target" = riscv64gc-unknown-linux-gnu ] && [ "$(uname -m)" != riscv64 ]; then
    # No riscv64 runner exists, so the addon is cross-linked with zig against
    # glibc 2.31, the same floor as the other Linux packages. The system
    # binutils of older distributions cannot link riscv64 Rust code at all.
    if ! command -v cargo-zigbuild >/dev/null 2>&1; then
        echo "cargo-zigbuild and zig are required to cross-build $target (pip install ziglang==0.14.1 cargo-zigbuild)" >&2
        exit 1
    fi
    build=(cargo zigbuild --target "$target.2.31" ${features[@]+"${features[@]}"})
else
    build=(cargo build --target "$target" ${features[@]+"${features[@]}"})
fi
if [ "$profile" = release ]; then
    build+=(--release)
fi
upper_target="$(printf '%s' "$target" | tr '[:lower:]-' '[:upper:]_')"
var_name="CARGO_TARGET_${upper_target}_RUSTFLAGS"
cur_flags="${!var_name:-}"
extra_target_flags=""
if [[ "$target" == *-pc-windows-msvc ]]; then
    # Bundle the static C runtime so Windows hosts without VCRUNTIME140 can load the addon.
    extra_target_flags=" -C target-feature=+crt-static"
elif [[ "$target" == *-linux-musl ]]; then
    # musl links statically by default, which cannot produce a shared library;
    # the addon loads into a Node process that already has the C runtime.
    extra_target_flags=" -C target-feature=-crt-static"
fi
remap_flags="--remap-path-prefix=${REPO_ROOT}=latchet --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo --remap-path-prefix=/usr/local/cargo=cargo --remap-path-prefix=/work=latchet"
(
    export "$var_name=${cur_flags:+$cur_flags }${remap_flags}${extra_target_flags}"
    if [[ "$target" == *-apple-darwin ]]; then
        # Cargo's strip leaves a dylib that current dyld refuses ("mis-aligned
        # LINKEDIT string pool"); strip it with the system tool below instead.
        export CARGO_PROFILE_RELEASE_STRIP=false
    fi
    "${build[@]}"
)

artifacts="${CARGO_TARGET_DIR:-target}/$target"
if [ "$target" = "$(rustc -vV | sed -n 's/^host: //p')" ] && [ ! -d "$artifacts" ]; then
    artifacts="${CARGO_TARGET_DIR:-target}"
fi
artifact_dir="$artifacts/$profile"

case "$target" in
    x86_64-unknown-linux-gnu) tag=linux-x64-gnu; library=liblatchet_node.so ;;
    aarch64-unknown-linux-gnu) tag=linux-arm64-gnu; library=liblatchet_node.so ;;
    riscv64gc-unknown-linux-gnu) tag=linux-riscv64-gnu; library=liblatchet_node.so ;;
    x86_64-unknown-linux-musl) tag=linux-x64-musl; library=liblatchet_node.so ;;
    aarch64-unknown-linux-musl) tag=linux-arm64-musl; library=liblatchet_node.so ;;
    x86_64-apple-darwin) tag=darwin-x64; library=liblatchet_node.dylib ;;
    aarch64-apple-darwin) tag=darwin-arm64; library=liblatchet_node.dylib ;;
    x86_64-pc-windows-msvc) tag=win32-x64-msvc; library=latchet_node.dll ;;
    aarch64-pc-windows-msvc) tag=win32-arm64-msvc; library=latchet_node.dll ;;
    *)
        echo "unsupported target: $target" >&2
        exit 1
        ;;
esac

if [ ! -f "$artifact_dir/$library" ]; then
    echo "the addon was not produced at $artifact_dir/$library" >&2
    exit 1
fi
cp "$artifact_dir/$library" "latchet-node.$tag.node"
if [[ "$target" == *-apple-darwin ]] && [ "$profile" = release ]; then
    # Strip local symbols, then sign again: stripping breaks the ad-hoc
    # signature, and arm64 macOS refuses to load an unsigned library.
    strip -x "latchet-node.$tag.node"
    codesign --force --sign - "latchet-node.$tag.node"
fi
echo "addon: $(pwd)/latchet-node.$tag.node"

if [ "$check" = 1 ]; then
    node --test tests/api.test.mjs
    command -v npm >/dev/null || {
        echo "npm is required for --check" >&2
        exit 1
    }
    if [ ! -x node_modules/.bin/tsc ]; then
        echo "node_modules/.bin/tsc is missing; run 'npm --prefix bindings/node ci' first" >&2
        exit 1
    fi
    npm run check:types
fi

if [ "$pack" = 1 ]; then
    mkdir -p "$out_dir"
    npm pack --pack-destination "$out_dir" >/dev/null
    packed="$(ls -t "$out_dir"/*.tgz | head -1)"
    # As the published packages for Linux.
    if command -v zopfli >/dev/null; then
        bash ../../scripts/repack-gzip.sh "$packed"
    fi
    echo "package: $packed"
fi

if [ -n "$backup_dir" ]; then
    rm -f ./latchet-node.*.node ./latchet-node.node
    for saved in "$backup_dir"/*; do
        if [ -e "$saved" ]; then
            cp "$saved" ./
        fi
    done
fi
