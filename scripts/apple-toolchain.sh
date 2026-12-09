#!/usr/bin/env bash
# Installs the pinned Rust toolchain for CI and exports it to the following
# workflow steps: on macOS with the Apple targets, on Linux with the host
# target only (the Android job adds its own).
#
# Everything lives under one directory (default: the runner's tool cache), so
# the machine outside that directory stays untouched. Shell profiles, Homebrew
# and ~/.cargo are left alone.
#
# Usage: scripts/apple-toolchain.sh [DIR]     (DIR defaults to $RUNNER_TOOL_CACHE/latchet-apple)
# Needs GITHUB_ENV and GITHUB_PATH when run in a workflow; outside one it only
# installs.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BASE="${1:-${RUNNER_TOOL_CACHE:?pass a directory or run inside a workflow}/latchet-apple}"
mkdir -p "$BASE"
export RUSTUP_HOME="$BASE/rustup" CARGO_HOME="$BASE/cargo"
channel=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml")

if [ ! -x "$CARGO_HOME/bin/rustup" ]; then
    case "$(uname -s)-$(uname -m)" in
        Darwin-arm64) rustup_host=aarch64-apple-darwin ;;
        Darwin-x86_64) rustup_host=x86_64-apple-darwin ;;
        Linux-x86_64) rustup_host=x86_64-unknown-linux-gnu ;;
        *) echo "apple-toolchain: unsupported host $(uname -s)-$(uname -m)" >&2; exit 1 ;;
    esac
    curl --proto '=https' --tlsv1.2 -fsSL -o "$BASE/rustup-init" \
        "https://static.rust-lang.org/rustup/dist/$rustup_host/rustup-init"
    chmod +x "$BASE/rustup-init"
    "$BASE/rustup-init" -y --no-modify-path --profile minimal \
        --default-toolchain "$channel" -c rustfmt -c clippy
fi
"$CARGO_HOME/bin/rustup" toolchain install "$channel" --profile minimal -c rustfmt -c clippy
"$CARGO_HOME/bin/rustup" default "$channel"
if [ "$(uname -s)" = Darwin ]; then
    "$CARGO_HOME/bin/rustup" target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios \
        aarch64-apple-darwin x86_64-apple-darwin
fi

# Build output goes next to the toolchain, so the jobs of one run share it.
if [ -n "${GITHUB_ENV:-}" ]; then
    {
        echo "RUSTUP_HOME=$RUSTUP_HOME"
        echo "CARGO_HOME=$CARGO_HOME"
        echo "CARGO_TARGET_DIR=$BASE/target"
        echo "CARGO_TERM_COLOR=never"
    } >> "$GITHUB_ENV"
    echo "$CARGO_HOME/bin" >> "$GITHUB_PATH"
fi
"$CARGO_HOME/bin/cargo" --version
