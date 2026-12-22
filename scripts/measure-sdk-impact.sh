#!/usr/bin/env bash
# Measure how much binary/package size each Latchet SDK adds to a minimal host
# application (with SDK minus without SDK, where the SDK app joins and dials).
#
# Usage: scripts/measure-sdk-impact.sh [options]
#   --repo DIR                 Repository checkout to measure (default: script root)
#   --only LIST                Comma-separated SDKs: rust,python,node,go,android,swift
#   --out PATH                 Output JSON path (default: <repo>/target/size-impact.json)
#   --rust-targets LIST        Space-separated Rust target triples (default: host triple)
#   --rust-profile MODE        repo | default | both (default: repo)
#   --crate-attribution PATH   Write Rust SDK per-crate/module symbol attribution JSON (repo profile)
#   --python-wheel PATH        Prebuilt .whl file to inspect instead of building
#   --node-package PATH        Prebuilt .tgz file to inspect instead of building
#   --android-aar PATH         Prebuilt .aar file to package into the Android app
#   --swift-xcframework PATH   Prebuilt Latchet.xcframework for Apple slice checks
#   --check-budgets            Run scripts/check-size-budgets.py on the written JSON
#   --strict                   Fail if any requested SDK toolchain is missing
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$SCRIPT_DIR/.." && pwd)"
ONLY="rust,python,node,go,android,swift"
OUT=""
RUST_TARGETS=""
RUST_PROFILE="repo"
CRATE_ATTR_OUT=""
PYTHON_WHEEL=""
NODE_PACKAGE=""
ANDROID_AAR=""
SWIFT_XCF=""
CHECK_BUDGETS=0
STRICT=0

while [ $# -gt 0 ]; do
    case "$1" in
        --repo) REPO="$(cd "${2:?--repo needs a directory}" && pwd)"; shift 2 ;;
        --only) ONLY="${2:?--only needs a comma-separated list}"; STRICT=1; shift 2 ;;
        --out) OUT="${2:?--out needs a file path}"; shift 2 ;;
        --rust-targets) RUST_TARGETS="${2:?--rust-targets needs triples}"; shift 2 ;;
        --rust-profile) RUST_PROFILE="${2:?--rust-profile needs repo|default|both}"; shift 2 ;;
        --crate-attribution) CRATE_ATTR_OUT="${2:?--crate-attribution needs a file path}"; shift 2 ;;
        --python-wheel) PYTHON_WHEEL="${2:?--python-wheel needs a path}"; shift 2 ;;
        --node-package) NODE_PACKAGE="${2:?--node-package needs a path}"; shift 2 ;;
        --android-aar) ANDROID_AAR="${2:?--android-aar needs a path}"; shift 2 ;;
        --swift-xcframework) SWIFT_XCF="${2:?--swift-xcframework needs a path}"; shift 2 ;;
        --check-budgets) CHECK_BUDGETS=1; shift ;;
        --strict) STRICT=1; shift ;;
        -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 0 ;;
        *) echo "measure-sdk-impact: unknown option: $1" >&2; exit 2 ;;
    esac
done

case "$RUST_PROFILE" in
    repo|default|both) ;;
    *) echo "measure-sdk-impact: --rust-profile must be repo, default, or both" >&2; exit 2 ;;
esac

[ -n "$OUT" ] || OUT="$REPO/target/size-impact.json"
mkdir -p "$(dirname "$OUT")"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/latchet-size-impact.XXXXXXXX")"
RESULTS_DIR="$WORK/results"
mkdir -p "$RESULTS_DIR"

cleanup() {
    rm -rf -- "$WORK"
}
trap cleanup EXIT

want() {
    case ",$ONLY," in
        *,"$1",*) return 0 ;;
        *) return 1 ;;
    esac
}

file_size() {
    wc -c < "$1" | tr -d ' \n'
}

strip_binary() {
    local bin="$1" target="${2:-}"
    case "$target" in
        *-pc-windows-msvc)
            return 0
            ;;
        aarch64-unknown-linux-gnu)
            if command -v aarch64-linux-gnu-strip >/dev/null 2>&1; then
                aarch64-linux-gnu-strip "$bin" 2>/dev/null || true
                return 0
            fi
            ;;
        aarch64-apple-*|x86_64-apple-*)
            strip "$bin" 2>/dev/null || true
            return 0
            ;;
    esac
    if command -v strip >/dev/null 2>&1; then
        strip "$bin" 2>/dev/null || true
    fi
}

cargo_build_env() {
    local target="$1"
    local upper_target
    upper_target="$(printf '%s' "$target" | tr '[:lower:]-' '[:upper:]_')"
    case "$target" in
        aarch64-unknown-linux-gnu)
            if [ "$(uname -m)" != "aarch64" ] && command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
                export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
                export AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar
                export "CARGO_TARGET_${upper_target}_LINKER=aarch64-linux-gnu-gcc"
            fi
            ;;
        x86_64-unknown-linux-gnu)
            if [ "$(uname -m)" != "x86_64" ] && command -v x86_64-linux-gnu-gcc >/dev/null 2>&1; then
                export CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc
                export AR_x86_64_unknown_linux_gnu=x86_64-linux-gnu-ar
                export "CARGO_TARGET_${upper_target}_LINKER=x86_64-linux-gnu-gcc"
            fi
            ;;
        *-pc-windows-msvc)
            local cur_var="CARGO_TARGET_${upper_target}_RUSTFLAGS"
            local cur_val="${!cur_var:-}"
            export "$cur_var=${cur_val:+$cur_val }-C target-feature=+crt-static"
            ;;
    esac
}

run_cargo_for_target() {
    local target="$1"
    shift
    if [[ "$target" == *-pc-windows-msvc ]] && [ "$(uname -s)" = Linux ]; then
        if [ -x "$REPO/scripts/xwin.sh" ]; then
            bash "$REPO/scripts/xwin.sh" "$@"
        else
            cargo xwin "$@"
        fi
    else
        cargo "$@"
    fi
}

write_kv() {
    local section="$1" key="$2" json_file="$3"
    mkdir -p "$RESULTS_DIR/$section"
    cp -f "$json_file" "$RESULTS_DIR/$section/${key//\//_}.json"
}

skip_or_fail() {
    local sdk="$1" msg="$2"
    if [ "$STRICT" = 1 ]; then
        echo "measure-sdk-impact: $sdk: $msg" >&2
        exit 1
    fi
    echo "measure-sdk-impact: skipping $sdk ($msg)" >&2
}

extract_repo_release_profile() {
    local include_pkgs="${1:-1}"
    python3 - "$REPO/Cargo.toml" "$include_pkgs" <<'PY'
import pathlib, platform, re, sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
include_pkgs = sys.argv[2] == "1"
skip_pkgs = {"build-override", "latchet-cli", "latchet-server", "latchet-relay", "latchet-policy", "latchet-audit", "latchet-control"}
cur_sec = None
sections = {}

for raw in text.splitlines():
    line = raw.split("#", 1)[0].strip()
    if not line:
        continue
    if line.startswith("[") and line.endswith("]"):
        cur_sec = line[1:-1].strip()
        sections.setdefault(cur_sec, {})
        continue
    if cur_sec and "=" in line:
        k, v = [p.strip() for p in line.split("=", 1)]
        sections[cur_sec][k] = v

rel = dict(sections.get("profile.release", {}))
if platform.system() == "Darwin":
    rel["strip"] = "false"

print("[profile.release]")
for k, v in rel.items():
    print(f"{k} = {v}")

if include_pkgs:
    for sec in sorted(sections):
        m = re.fullmatch(r"profile\.release\.package\.([A-Za-z0-9_-]+|\"[^\"]+\")", sec)
        if not m:
            continue
        pkg = m.group(1).strip('"')
        if pkg in skip_pkgs:
            continue
        print(f"\n[{sec}]")
        for k, v in sections[sec].items():
            print(f"{k} = {v}")
PY
}

measure_rust_target() {
    local target="$1" exe=""
    case "$target" in
        *-pc-windows-msvc) exe=".exe" ;;
    esac
    local host_dir="$WORK/rust/$target"
    mkdir -p "$host_dir/without/src" "$host_dir/with/src"
    cat >"$host_dir/without/src/main.rs" <<'RS'
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[tokio::main]
async fn main() {
    let addr = std::env::var("TARGET_ADDR").unwrap_or_else(|_| "127.0.0.1:1".into());
    if let Ok(mut stream) = TcpStream::connect(&addr).await {
        let _ = stream.write_all(b"ping").await;
        let mut buf = [0u8; 4];
        let _ = stream.read_exact(&mut buf).await;
    }
}
RS
    cat >"$host_dir/with/src/main.rs" <<'RS'
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() {
    let target = std::env::var("TARGET_NAME").unwrap_or_else(|_| "echo".into());
    if let Ok(node) = latchet::Node::builder()
        .join_from_env()
        .ephemeral()
        .name("size-probe")
        .build()
        .await
    {
        if let Ok(mut stream) = node.dial(target, 8000).await {
            let _ = stream.write_all(b"ping").await;
            let mut buf = [0u8; 4];
            let _ = stream.read_exact(&mut buf).await;
        }
        let _ = node.shutdown().await;
    }
}
RS

    local profiles=()
    case "$RUST_PROFILE" in
        repo) profiles=(repo) ;;
        default) profiles=(default) ;;
        both) profiles=(repo default) ;;
    esac

    cargo_build_env "$target"
    local repo_prof_wo repo_prof_w
    repo_prof_wo="$(extract_repo_release_profile 0)"
    repo_prof_w="$(extract_repo_release_profile 1)"

    local out_json="$WORK/rust-$target.json"
    echo '{}' >"$out_json"
    local mode
    for mode in "${profiles[@]}"; do
        local prof_wo="" prof_w=""
        if [ "$mode" = repo ]; then
            prof_wo="$repo_prof_wo"
            prof_w="$repo_prof_w"
        fi
        cat >"$host_dir/without/Cargo.toml" <<EOF
[package]
name = "host-without"
version = "0.1.0"
edition = "2021"

[dependencies]
tokio = { version = "1", features = ["rt-multi-thread", "net", "io-util", "macros", "time"] }

$prof_wo
EOF
        cat >"$host_dir/with/Cargo.toml" <<EOF
[package]
name = "host-with"
version = "0.1.0"
edition = "2021"

[dependencies]
latchet = { path = "$REPO/crates/latchet" }
tokio = { version = "1", features = ["rt-multi-thread", "net", "io-util", "macros", "time"] }

$prof_w
EOF
        cp "$REPO/Cargo.lock" "$host_dir/without/Cargo.lock"
        cp "$REPO/Cargo.lock" "$host_dir/with/Cargo.lock"

        local tdir_wo="$host_dir/target-$mode-wo" tdir_w="$host_dir/target-$mode-w"
        local nm_bin=""
        if [ "$mode" = repo ] && [ -n "$CRATE_ATTR_OUT" ]; then
            nm_bin="$(select_elf_nm "$target")"
        fi
        local keep_symbols=0
        if [ -n "$nm_bin" ]; then
            # Keep symbol tables on Linux ELF build artifacts for GNU nm
            # attribution; the copied binaries below are still stripped before
            # measuring file size. Never disable stripping on Windows/Darwin
            # where strip_binary cannot strip PE executables or GNU nm is absent.
            keep_symbols=1
        fi
        build_host_crate() {
            local dir="$1" tdir="$2"
            if [ "$keep_symbols" = 1 ]; then
                (
                    cd "$dir" || exit 1
                    CARGO_PROFILE_RELEASE_STRIP=false CARGO_TARGET_DIR="$tdir" run_cargo_for_target "$target" build --release --target "$target" --offline --quiet 2>/dev/null || \
                        CARGO_PROFILE_RELEASE_STRIP=false CARGO_TARGET_DIR="$tdir" run_cargo_for_target "$target" build --release --target "$target" --quiet
                )
            else
                (
                    cd "$dir" || exit 1
                    CARGO_TARGET_DIR="$tdir" run_cargo_for_target "$target" build --release --target "$target" --offline --quiet 2>/dev/null || \
                        CARGO_TARGET_DIR="$tdir" run_cargo_for_target "$target" build --release --target "$target" --quiet
                )
            fi
        }
        build_host_crate "$host_dir/without" "$tdir_wo"
        build_host_crate "$host_dir/with" "$tdir_w"

        local bin_wo="$tdir_wo/$target/release/host-without$exe"
        local bin_w="$tdir_w/$target/release/host-with$exe"
        local copy_wo="$host_dir/$mode-without$exe" copy_w="$host_dir/$mode-with$exe"
        cp -f "$bin_wo" "$copy_wo"
        cp -f "$bin_w" "$copy_w"
        strip_binary "$copy_wo" "$target"
        strip_binary "$copy_w" "$target"
        local sz_wo sz_w delta
        sz_wo="$(file_size "$copy_wo")"
        sz_w="$(file_size "$copy_w")"
        delta=$((sz_w - sz_wo))
        if [ -n "$nm_bin" ]; then
            mkdir -p "$(dirname "$CRATE_ATTR_OUT")"
            python3 - "$nm_bin" "$bin_wo" "$bin_w" "$target" "$sz_wo" "$sz_w" "$delta" "$CRATE_ATTR_OUT" <<'PY'
import collections, json, pathlib, re, subprocess, sys

nm_bin, bin_wo, bin_w, target, sz_wo, sz_w, delta, out_path = sys.argv[1:9]

def classify(name: str) -> tuple[str, str]:
    clean = re.sub(r"::h[0-9a-f]{16}$", "", name)
    if clean.startswith("<"):
        type_match = re.match(r"^<(\w+)::(\w+)", clean)
        if type_match:
            c, mod = type_match.group(1), type_match.group(2)
            return c, f"{c}::{mod}"
        trait_match = re.search(r" as (\w+)(?:::(\w+))?", clean)
        if trait_match:
            c, mod = trait_match.group(1), trait_match.group(2) or "<root>"
            return c, f"{c}::{mod}"
    if "::" in clean:
        parts = clean.split("::")
        c = parts[0].lstrip("_") or parts[0]
        mod = parts[1] if len(parts) > 1 else "<root>"
        if c == "latchet_core" and len(parts) > 2 and parts[1] in ("path", "transport", "sys"):
            mod = f"{parts[1]}::{parts[2]}"
        return c, f"{c}::{mod}"
    if clean.startswith(("ring_core_", "GFp_", "x25519_", "fiat_", "ecp_nistz", "nistz")):
        return "ring", "ring::<c_asm>"
    if "graviola" in clean or "mlkem" in clean or "kyber" in clean:
        return "graviola", "graviola::<asm>"
    return "<other>", "<other>"

def read_syms(path: str):
    out = subprocess.check_output(
        [nm_bin, "--print-size", "--demangle", "-t", "d", path],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    by_crate = collections.Counter()
    by_mod = collections.Counter()
    for line in out.splitlines():
        parts = line.split(None, 3)
        if len(parts) != 4:
            continue
        _, sz_s, typ, name = parts
        if typ not in "TtWwRrDdVv":
            continue
        try:
            sz = int(sz_s)
        except ValueError:
            continue
        if sz <= 0:
            continue
        c, m = classify(name)
        by_crate[c] += sz
        by_mod[m] += sz
    return by_crate, by_mod

c_wo, m_wo = read_syms(bin_wo)
c_w, m_w = read_syms(bin_w)
crate_delta = {
    k: c_w[k] - c_wo.get(k, 0)
    for k in set(c_w) | set(c_wo)
    if c_w[k] - c_wo.get(k, 0) != 0
}
latchet_mods = {
    k: v for k, v in sorted(m_w.items(), key=lambda kv: (-kv[1], kv[0])) if k.startswith("latchet")
}
payload = {
    "target": target,
    "without_bytes": int(sz_wo),
    "with_bytes": int(sz_w),
    "increment_bytes": int(delta),
    "crate_delta": dict(sorted(crate_delta.items(), key=lambda kv: (-kv[1], kv[0]))),
    "latchet_modules": latchet_mods,
}
pathlib.Path(out_path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
PY
        fi
        python3 - "$out_json" "$mode" "$sz_wo" "$sz_w" "$delta" <<'PY'
import json, pathlib, sys
path, mode, wo, w, delta = sys.argv[1:6]
obj = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
if mode == "repo":
    obj["without_bytes"] = int(wo)
    obj["with_bytes"] = int(w)
    obj["increment_bytes"] = int(delta)
else:
    obj["default_without_bytes"] = int(wo)
    obj["default_with_bytes"] = int(w)
    obj["default_increment_bytes"] = int(delta)
pathlib.Path(path).write_text(json.dumps(obj) + "\n", encoding="utf-8")
PY
    done
    write_kv rust "$target" "$out_json"
}

select_elf_nm() {
    local target="$1"
    # Crate attribution relies on GNU nm reading Linux ELF symbol sizes and
    # stripping the measured copy afterwards. Skip non-Linux targets (Windows
    # PE strip_binary is a no-op; macOS ships BSD/LLVM nm without --print-size).
    case "$target" in
        *-unknown-linux-*) ;;
        *) return 0 ;;
    esac
    local host_triple candidate=""
    host_triple="$(rustc -vV | sed -n 's/^host: //p')"
    if [ "$target" = "$host_triple" ]; then
        candidate="nm"
    else
        local arch="${target%%-*}"
        if command -v "${arch}-linux-gnu-nm" >/dev/null 2>&1; then
            candidate="${arch}-linux-gnu-nm"
        elif command -v "${arch}-linux-musl-nm" >/dev/null 2>&1; then
            candidate="${arch}-linux-musl-nm"
        fi
    fi
    if [ -n "$candidate" ] && command -v "$candidate" >/dev/null 2>&1 && \
       "$candidate" --help 2>&1 | grep -q -- '--print-size'; then
        printf '%s' "$candidate"
    fi
}

measure_rust() {
    if ! command -v cargo >/dev/null 2>&1; then
        skip_or_fail rust "cargo not found on PATH"
        return 0
    fi
    local targets="$RUST_TARGETS"
    if [ -z "$targets" ]; then
        targets="$(rustc -vV | sed -n 's/^host: //p')"
    fi
    local count=0 target
    for target in $targets; do
        count=$((count + 1))
    done
    if [ -n "$CRATE_ATTR_OUT" ] && [ "$count" -gt 1 ]; then
        echo "measure-sdk-impact: --crate-attribution supports a single Rust target (got $count)" >&2
        exit 2
    fi
    for target in $targets; do
        measure_rust_target "$target"
    done
}

measure_python() {
    local whl_dir="$WORK/python-dist" whl="$PYTHON_WHEEL"
    mkdir -p "$whl_dir"
    if [ -z "$whl" ]; then
        if ! command -v maturin >/dev/null 2>&1; then
            if [ -x /opt/lab-python/bin/maturin ]; then
                export PATH="/opt/lab-python/bin:$PATH"
            else
                skip_or_fail python "maturin not found on PATH"
                return 0
            fi
        fi
        (cd "$REPO" && bash bindings/python/build.sh --out-dir "$whl_dir" >&2)
        whl="$(find "$whl_dir" -maxdepth 1 -type f -name 'latchet-*.whl' | sort | head -n 1)"
    fi
    [ -f "$whl" ] || { echo "measure-sdk-impact: python wheel missing" >&2; exit 1; }
    local out_json="$WORK/python.json"
    python3 - "$whl" "$out_json" <<'PY'
import json, pathlib, re, sys, zipfile
whl_path = pathlib.Path(sys.argv[1])
out_path = pathlib.Path(sys.argv[2])
name = whl_path.name
# Wheel name: latchet-<ver>-cp39-abi3-<plat>.whl
m = re.match(r"latchet-[^-]+-[^-]+-[^-]+-(.+)\.whl$", name)
plat = m.group(1) if m else name
native_bytes = 0
unpacked_bytes = 0
native_names = []
with zipfile.ZipFile(whl_path, "r") as zf:
    for info in zf.infolist():
        if info.is_dir():
            continue
        unpacked_bytes += info.file_size
        base = info.filename.rsplit("/", 1)[-1]
        if base.startswith("_latchet") and (base.endswith(".so") or base.endswith(".pyd")):
            native_bytes += info.file_size
            native_names.append(info.filename)
payload = {
    "platform_tag": plat,
    "wheel_name": name,
    "wheel_bytes": whl_path.stat().st_size,
    "native_lib_bytes": native_bytes,
    "unpacked_bytes": unpacked_bytes,
    "native_entries": native_names,
}
out_path.write_text(json.dumps(payload) + "\n", encoding="utf-8")
PY
    local plat_key
    plat_key="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["platform_tag"])' "$out_json")"
    write_kv python "$plat_key" "$out_json"
}

measure_node() {
    local tgz_dir="$WORK/node-dist" tgz="$NODE_PACKAGE"
    mkdir -p "$tgz_dir"
    if [ -z "$tgz" ]; then
        if ! command -v npm >/dev/null 2>&1 || ! command -v cargo >/dev/null 2>&1; then
            skip_or_fail node "npm or cargo not found on PATH"
            return 0
        fi
        (cd "$REPO" && bash bindings/node/build.sh --pack --out-dir "$tgz_dir" >&2)
        tgz="$(find "$tgz_dir" -maxdepth 1 -type f -name '*.tgz' | sort | head -n 1)"
    fi
    [ -f "$tgz" ] || { echo "measure-sdk-impact: node package missing" >&2; exit 1; }
    local out_json="$WORK/node.json"
    python3 - "$tgz" "$out_json" <<'PY'
import json, pathlib, re, sys, tarfile
tgz_path = pathlib.Path(sys.argv[1])
out_path = pathlib.Path(sys.argv[2])
native_bytes = 0
unpacked_bytes = 0
platform_tag = "unknown"
addon_name = ""
with tarfile.open(tgz_path, "r:gz") as tf:
    for m in tf.getmembers():
        if not m.isfile():
            continue
        unpacked_bytes += m.size
        base = m.name.rsplit("/", 1)[-1]
        if base.endswith(".node"):
            native_bytes += m.size
            addon_name = base
            mm = re.match(r"latchet-node\.(.+)\.node$", base)
            if mm:
                platform_tag = mm.group(1)
payload = {
    "platform_tag": platform_tag,
    "addon_name": addon_name,
    "native_addon_bytes": native_bytes,
    "package_tgz_bytes": tgz_path.stat().st_size,
    "unpacked_bytes": unpacked_bytes,
}
out_path.write_text(json.dumps(payload) + "\n", encoding="utf-8")
PY
    local plat_key
    plat_key="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["platform_tag"])' "$out_json")"
    write_kv node "$plat_key" "$out_json"
}

measure_go() {
    if ! command -v go >/dev/null 2>&1 || ! command -v cargo >/dev/null 2>&1; then
        skip_or_fail go "go or cargo not found on PATH"
        return 0
    fi
    local goos goarch key lib_dir a_file
    goos="$(go env GOOS)"
    goarch="$(go env GOARCH)"
    key="${goos}-${goarch}"
    lib_dir="${goos}_${goarch}"
    a_file="$REPO/bindings/go/lib/$lib_dir/liblatchet_ffi.a"
    (cd "$REPO" && bash bindings/go/build.sh >&2)
    [ -f "$a_file" ] || { echo "measure-sdk-impact: missing $a_file" >&2; exit 1; }

    local go_work="$WORK/go-host"
    mkdir -p "$go_work/without" "$go_work/with"
    cat >"$go_work/without/go.mod" <<'MOD'
module hostwithout

go 1.21
MOD
    cat >"$go_work/without/main.go" <<'GO'
package main

import (
	"io"
	"net"
	"os"
)

func main() {
	addr := os.Getenv("TARGET_ADDR")
	if addr == "" {
		addr = "127.0.0.1:1"
	}
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("ping"))
	buf := make([]byte, 4)
	_, _ = io.ReadFull(conn, buf)
}
GO

    local go_mod_path
    go_mod_path="$(awk '/^module /{print $2; exit}' "$REPO/bindings/go/go.mod")"
    cat >"$go_work/with/go.mod" <<MOD
module hostwith

go 1.21

require $go_mod_path v0.0.0

replace $go_mod_path => $REPO/bindings/go
MOD
    cat >"$go_work/with/main.go" <<GO
package main

import (
	"context"
	"io"
	"os"
	"time"

	"$go_mod_path"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	node, err := latchet.Up(ctx, latchet.Options{Ephemeral: true, Name: "size-probe"})
	if err != nil {
		return
	}
	defer node.Close()
	target := os.Getenv("TARGET_NAME")
	if target == "" {
		target = "echo"
	}
	conn, err := node.Dial(ctx, target, 8000)
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("ping"))
	buf := make([]byte, 4)
	_, _ = io.ReadFull(conn, buf)
}
GO

    (cd "$go_work/without" && CGO_ENABLED=1 go build -o "$go_work/wo-plain" . && CGO_ENABLED=1 go build -ldflags="-s -w" -o "$go_work/wo-stripped" .)
    (cd "$go_work/with" && go mod tidy >&2)
    (cd "$go_work/with" && CGO_ENABLED=1 go build -o "$go_work/w-plain" . && CGO_ENABLED=1 go build -ldflags="-s -w" -o "$go_work/w-stripped" .)

    local wo_p w_p wo_s w_s out_json="$WORK/go.json"
    wo_p="$(file_size "$go_work/wo-plain")"
    w_p="$(file_size "$go_work/w-plain")"
    wo_s="$(file_size "$go_work/wo-stripped")"
    w_s="$(file_size "$go_work/w-stripped")"
    python3 - "$out_json" "$wo_p" "$w_p" "$wo_s" "$w_s" "$(file_size "$a_file")" <<'PY'
import json, pathlib, sys
out, wo_p, w_p, wo_s, w_s, a_sz = sys.argv[1:7]
payload = {
    "without_bytes": int(wo_p),
    "with_bytes": int(w_p),
    "increment_bytes": int(w_p) - int(wo_p),
    "stripped_without_bytes": int(wo_s),
    "stripped_with_bytes": int(w_s),
    "stripped_increment_bytes": int(w_s) - int(wo_s),
    "archive_bytes": int(a_sz),
}
pathlib.Path(out).write_text(json.dumps(payload) + "\n", encoding="utf-8")
PY
    write_kv go "$key" "$out_json"
}

measure_android() {
    local gradle_cmd="" ndk_home="${ANDROID_NDK_HOME:-}" sdk_home="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
    if [ -x "$REPO/bindings/kotlin/gradlew" ]; then
        gradle_cmd="$REPO/bindings/kotlin/gradlew"
    elif command -v gradle >/dev/null 2>&1; then
        gradle_cmd="gradle"
    fi
    if [ -z "$ndk_home" ] && [ -n "$sdk_home" ] && [ -d "$sdk_home/ndk" ]; then
        ndk_home="$(find "$sdk_home/ndk" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1)"
    fi
    if [ -z "$sdk_home" ] || [ -z "$gradle_cmd" ]; then
        skip_or_fail android "Android SDK or gradle not available"
        return 0
    fi
    local aar="$ANDROID_AAR"
    if [ -z "$aar" ]; then
        if [ -z "$ndk_home" ]; then
            skip_or_fail android "ANDROID_NDK_HOME missing and --android-aar not set"
            return 0
        fi
        export ANDROID_NDK_HOME="$ndk_home"
        (cd "$REPO" && bash bindings/kotlin/build.sh --android >&2)
        (cd "$REPO/bindings/kotlin" && "$gradle_cmd" --no-daemon --console=plain :android:assembleRelease >&2)
        aar="$REPO/bindings/kotlin/android/build/outputs/aar/android-release.aar"
    fi
    [ -f "$aar" ] || { echo "measure-sdk-impact: missing AAR $aar" >&2; exit 1; }

    local aar_copy="$WORK/latchet-sdk.aar"
    cp -f "$aar" "$aar_copy"

    # Build minimal Android app without and with the Latchet AAR, with minification
    # and resource shrinking enabled and per-ABI APK splits (arm64-v8a primary).
    local aw="$WORK/android-host"
    mkdir -p "$aw/app/src/main/kotlin/dev/latchet/sizeprobe"
    cat >"$aw/settings.gradle.kts" <<'GRADLE'
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "size-probe-android"
include(":app")
GRADLE
    cat >"$aw/gradle.properties" <<'PROPS'
org.gradle.jvmargs=-Xmx2g
android.useAndroidX=true
kotlin.code.style=official
PROPS
    cat >"$aw/build.gradle.kts" <<'GRADLE'
plugins {
    id("com.android.application") version "8.7.3" apply false
    kotlin("android") version "2.0.21" apply false
}
GRADLE
    cat >"$aw/app/proguard-rules.pro" <<'PRO'
-keep class dev.latchet.sizeprobe.** { *; }
PRO
    cat >"$aw/app/src/main/AndroidManifest.xml" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:label="SizeProbe" android:hasCode="true">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
XML

    build_android_variant() {
        local variant="$1" dep_line="" main_src=""
        if [ "$variant" = with ]; then
            dep_line="implementation(files(\"$aar_copy\"))"
            main_src='package dev.latchet.sizeprobe

import android.app.Activity
import android.os.Bundle
import dev.latchet.Latchet
import kotlinx.coroutines.runBlocking
import kotlin.time.Duration.Companion.seconds

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        runBlocking {
            val node = Latchet.up(
                joinKey = System.getProperty("latchet.join") ?: "",
                stateDir = filesDir.absolutePath,
                name = "size-probe",
                timeout = 10.seconds,
            )
            try {
                val sock = node.dial("echo", 8000, 10.seconds)
                sock.use {
                    it.outputStream.write(byteArrayOf(1, 2, 3, 4))
                    it.inputStream.read()
                }
            } finally {
                node.shutdown()
            }
        }
    }
}
'
        else
            main_src='package dev.latchet.sizeprobe

import android.app.Activity
import android.os.Bundle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import java.net.Socket

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        runBlocking(Dispatchers.IO) {
            Socket("127.0.0.1", 1).use { s ->
                s.getOutputStream().write(byteArrayOf(1, 2, 3, 4))
                s.getInputStream().read()
            }
        }
    }
}
'
        fi
        printf '%s' "$main_src" >"$aw/app/src/main/kotlin/dev/latchet/sizeprobe/MainActivity.kt"
        cat >"$aw/app/build.gradle.kts" <<GRADLE
plugins {
    id("com.android.application")
    kotlin("android")
}

android {
    namespace = "dev.latchet.sizeprobe"
    compileSdk = 34

    defaultConfig {
        applicationId = "dev.latchet.sizeprobe"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfig = signingConfigs.getByName("debug")
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "x86_64")
            isUniversalApk = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")
    $dep_line
}
GRADLE
        (cd "$aw" && rm -rf app/build && "$gradle_cmd" --no-daemon --console=plain :app:assembleRelease >&2)
        mkdir -p "$aw/apks/$variant"
        cp -f "$aw"/app/build/outputs/apk/release/*.apk "$aw/apks/$variant/"
    }

    build_android_variant without
    build_android_variant with

    local abi
    for abi in arm64-v8a x86_64; do
        local apk_wo apk_w out_json="$WORK/android-$abi.json"
        apk_wo="$(find "$aw/apks/without" -maxdepth 1 -type f -name "*$abi*.apk" | head -n 1)"
        apk_w="$(find "$aw/apks/with" -maxdepth 1 -type f -name "*$abi*.apk" | head -n 1)"
        [ -f "$apk_wo" ] && [ -f "$apk_w" ] || { echo "measure-sdk-impact: missing $abi APK" >&2; exit 1; }
        if command -v python3 >/dev/null 2>&1; then
            python3 - "$apk_wo" "$apk_w" "$aar_copy" "$out_json" <<'PY'
import json, pathlib, sys, zipfile
apk_wo, apk_w, aar_p, out_p = [pathlib.Path(x) for x in sys.argv[1:5]]
def apk_breakdown(path):
    total = path.stat().st_size
    so_compressed = 0
    so_uncompressed = 0
    dex_compressed = 0
    dex_uncompressed = 0
    with zipfile.ZipFile(path, "r") as zf:
        for info in zf.infolist():
            if info.filename.endswith(".so"):
                so_compressed += info.compress_size
                so_uncompressed += info.file_size
            elif info.filename.endswith(".dex"):
                dex_compressed += info.compress_size
                dex_uncompressed += info.file_size
    return total, so_compressed, so_uncompressed, dex_compressed, dex_uncompressed
t0, s0_c, s0_u, d0_c, d0_u = apk_breakdown(apk_wo)
t1, s1_c, s1_u, d1_c, d1_u = apk_breakdown(apk_w)
payload = {
    "apk_without_bytes": t0,
    "apk_with_bytes": t1,
    "increment_bytes": t1 - t0,
    "native_so_apk_bytes": s1_c - s0_c,
    "native_so_uncompressed_bytes": s1_u - s0_u,
    "dex_increment_compressed_bytes": d1_c - d0_c,
    "dex_increment_uncompressed_bytes": d1_u - d0_u,
    "aar_bytes": aar_p.stat().st_size,
}
pathlib.Path(out_p).write_text(json.dumps(payload) + "\n", encoding="utf-8")
PY
        else
            cat >"$WORK/ApkInspect.java" <<'JAVA'
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public class ApkInspect {
    static long[] breakdown(String path) throws Exception {
        long total = new File(path).length();
        long soC = 0, soU = 0, dexC = 0, dexU = 0;
        try (ZipFile zf = new ZipFile(path)) {
            Enumeration<? extends ZipEntry> entries = zf.entries();
            while (entries.hasMoreElements()) {
                ZipEntry e = entries.nextElement();
                String name = e.getName();
                long c = Math.max(0L, e.getCompressedSize());
                long u = Math.max(0L, e.getSize());
                if (name.endsWith(".so")) {
                    soC += c;
                    soU += u;
                } else if (name.endsWith(".dex")) {
                    dexC += c;
                    dexU += u;
                }
            }
        }
        return new long[] { total, soC, soU, dexC, dexU };
    }

    public static void main(String[] args) throws Exception {
        long[] a = breakdown(args[0]);
        long[] b = breakdown(args[1]);
        long aar = new File(args[2]).length();
        String json = String.format(
            "{\"aar_bytes\":%d,\"apk_with_bytes\":%d,\"apk_without_bytes\":%d,"
            + "\"dex_increment_compressed_bytes\":%d,\"dex_increment_uncompressed_bytes\":%d,"
            + "\"increment_bytes\":%d,\"native_so_apk_bytes\":%d,\"native_so_uncompressed_bytes\":%d}\n",
            aar, b[0], a[0], b[3] - a[3], b[4] - a[4], b[0] - a[0], b[1] - a[1], b[2] - a[2]
        );
        Files.write(Paths.get(args[3]), json.getBytes(StandardCharsets.UTF_8));
    }
}
JAVA
            java "$WORK/ApkInspect.java" "$apk_wo" "$apk_w" "$aar_copy" "$out_json"
        fi
        write_kv android "$abi" "$out_json"
    done
}

measure_swift() {
    if ! command -v swift >/dev/null 2>&1 || ! command -v cargo >/dev/null 2>&1; then
        skip_or_fail swift "swift or cargo not found on PATH"
        return 0
    fi
    local plat="" gc_flag=""
    case "$(uname -s)-$(uname -m)" in
        Linux-x86_64) plat="linux-x86_64"; gc_flag="--gc-sections" ;;
        Linux-aarch64) plat="linux-aarch64"; gc_flag="--gc-sections" ;;
        Darwin-arm64) plat="macos-arm64"; gc_flag="-dead_strip" ;;
        Darwin-x86_64) plat="macos-x86_64"; gc_flag="-dead_strip" ;;
        *) skip_or_fail swift "unsupported host $(uname -s)-$(uname -m)"; return 0 ;;
    esac

    (cd "$REPO" && bash bindings/swift/build.sh >&2)
    local libdir="$REPO/bindings/swift/lib/$plat"
    local archive="$libdir/liblatchet_ffi.a"
    [ -f "$archive" ] || { echo "measure-sdk-impact: missing $archive" >&2; exit 1; }

    local sw="$WORK/swift-host"
    mkdir -p "$sw/without/Sources/Host" "$sw/with/Sources/Host"
    cat >"$sw/without/Package.swift" <<'SWIFT'
// swift-tools-version:5.9
import PackageDescription
let package = Package(
    name: "HostWithout",
    platforms: [.macOS(.v12)],
    targets: [.executableTarget(name: "HostWithout", path: "Sources/Host")]
)
SWIFT
    cat >"$sw/without/Sources/Host/main.swift" <<'SWIFT'
import Foundation
let fd = socket(AF_INET, 1, 0)
if fd >= 0 { close(fd) }
SWIFT

    cat >"$sw/with/Package.swift" <<SWIFT
// swift-tools-version:5.9
import PackageDescription
let package = Package(
    name: "HostWith",
    platforms: [.macOS(.v12)],
    dependencies: [.package(name: "Latchet", path: "$REPO/bindings/swift")],
    targets: [.executableTarget(name: "HostWith", dependencies: [.product(name: "Latchet", package: "Latchet")], path: "Sources/Host")]
)
SWIFT
    cat >"$sw/with/Sources/Host/main.swift" <<'SWIFT'
import Foundation
import Latchet

func run() async {
    do {
        let node = try await Latchet.up(name: "size-probe", ephemeral: true, timeout: 10)
        let sock = try await node.dial("echo", port: 8000, timeout: 10)
        try await sock.write(Data("ping".utf8))
        _ = try await sock.read(upTo: 4)
        sock.close()
        await node.shutdown()
    } catch {}
}
let sem = DispatchSemaphore(value: 0)
Task { await run(); sem.signal() }
sem.wait()
SWIFT

    (cd "$sw/without" && swift build -c release --scratch-path "$sw/scratch-wo" -Xlinker "$gc_flag" >&2)
    (cd "$sw/with" && swift build -c release --scratch-path "$sw/scratch-w" -Xlinker "-L$libdir" -Xlinker "$gc_flag" >&2)
    local bin_dir_wo bin_dir_w bin_wo bin_w
    bin_dir_wo="$(cd "$sw/without" && swift build -c release --scratch-path "$sw/scratch-wo" --show-bin-path)"
    bin_dir_w="$(cd "$sw/with" && swift build -c release --scratch-path "$sw/scratch-w" --show-bin-path)"
    bin_wo="$bin_dir_wo/HostWithout"
    bin_w="$bin_dir_w/HostWith"
    cp -f "$bin_wo" "$sw/wo-stripped"
    cp -f "$bin_w" "$sw/w-stripped"
    strip_binary "$sw/wo-stripped" "$plat"
    strip_binary "$sw/w-stripped" "$plat"

    local wo_sz w_sz arch_copy="$sw/lib.a" out_json="$WORK/swift-$plat.json"
    cp -f "$archive" "$arch_copy"
    if [ "$(uname -s)" = Darwin ]; then
        strip -S "$arch_copy" 2>/dev/null || true
    else
        strip --strip-unneeded "$arch_copy" 2>/dev/null || true
    fi
    wo_sz="$(file_size "$sw/wo-stripped")"
    w_sz="$(file_size "$sw/w-stripped")"
    python3 - "$out_json" "$wo_sz" "$w_sz" "$(file_size "$arch_copy")" <<'PY'
import json, pathlib, sys
out, wo, w, arch = sys.argv[1:5]
payload = {
    "without_bytes": int(wo),
    "with_bytes": int(w),
    "increment_bytes": int(w) - int(wo),
    "archive_bytes": int(arch),
}
pathlib.Path(out).write_text(json.dumps(payload) + "\n", encoding="utf-8")
PY
    write_kv swift "$plat" "$out_json"

    # When --swift-xcframework is provided, measure its stripped per-slice sizes.
    if [ -n "$SWIFT_XCF" ] && [ -d "$SWIFT_XCF" ]; then
        local slice_a slice_name
        while IFS= read -r slice_a; do
            slice_name="$(basename "$(dirname "$slice_a")")"
            cp -f "$slice_a" "$sw/slice.a"
            strip -S "$sw/slice.a" 2>/dev/null || true
            python3 - "$sw/slice-$slice_name.json" "$(file_size "$sw/slice.a")" <<'PY'
import json, pathlib, sys
pathlib.Path(sys.argv[1]).write_text(json.dumps({"archive_bytes": int(sys.argv[2])}) + "\n", encoding="utf-8")
PY
            write_kv swift "xcframework-$slice_name" "$sw/slice-$slice_name.json"
        done < <(find "$SWIFT_XCF" -name 'liblatchet_ffi.a' -type f | sort)
    fi

    # When Xcode + Apple iOS targets are present, also measure single-slice iOS increments.
    if [ "$(uname -s)" = Darwin ] && command -v xcodebuild >/dev/null 2>&1; then
        local dev_dir="${DEVELOPER_DIR:-}"
        if [ -z "$dev_dir" ] && [ -d /Applications/Xcode.app/Contents/Developer ]; then
            dev_dir=/Applications/Xcode.app/Contents/Developer
        fi
        local target_dir="${CARGO_TARGET_DIR:-$REPO/target}"
        if [ -n "$dev_dir" ] && rustup target list --installed 2>/dev/null | grep -qx "aarch64-apple-ios"; then
            local xcf_log="$WORK/xcframework.log"
            DEVELOPER_DIR="$dev_dir" bash "$REPO/bindings/swift/build-xcframework.sh" --ios-only --sizes >"$xcf_log" 2>&1 || true
            local ios_a="$target_dir/aarch64-apple-ios/release/liblatchet_ffi.a"
            if [ -f "$ios_a" ] && grep -q 'aarch64-apple-ios: linked and stripped' "$xcf_log"; then
                python3 - "$xcf_log" "$WORK/swift-ios-arm64.json" <<'PY'
import json, pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
m = re.search(r"aarch64-apple-ios: linked and stripped, with the library\s+(\d+)\s+bytes, without\s+(\d+)\s+bytes, increment\s+(\d+)\s+bytes", text)
a = re.search(r"aarch64-apple-ios: stripped archive\s+(\d+)\s+bytes", text)
if m:
    pathlib.Path(sys.argv[2]).write_text(json.dumps({
        "without_bytes": int(m.group(2)),
        "with_bytes": int(m.group(1)),
        "increment_bytes": int(m.group(3)),
        "archive_bytes": int(a.group(1)) if a else 0,
    }) + "\n", encoding="utf-8")
PY
                [ -f "$WORK/swift-ios-arm64.json" ] && write_kv swift "ios-arm64" "$WORK/swift-ios-arm64.json"
            fi
        fi
    fi
}

if want rust; then measure_rust; fi
if want python; then measure_python; fi
if want node; then measure_node; fi
if want go; then measure_go; fi
if want android; then measure_android; fi
if want swift; then measure_swift; fi

if command -v python3 >/dev/null 2>&1; then
    python3 - "$REPO" "$RESULTS_DIR" "$OUT" <<'PY'
import json, pathlib, subprocess, sys
repo, res_dir, out_path = sys.argv[1:4]
try:
    commit = subprocess.check_output(["git", "-C", repo, "rev-parse", "--short=8", "HEAD"], text=True).strip()
except (OSError, subprocess.CalledProcessError):
    commit = "unknown"
version = ""
for line in (pathlib.Path(repo) / "Cargo.toml").read_text(encoding="utf-8").splitlines():
    if line.startswith("version"):
        version = line.split("=", 1)[1].strip().strip('"')
        break
report = {
    "commit": commit,
    "version": version,
    "rust": {},
    "python": {},
    "node": {},
    "go": {},
    "android": {},
    "swift": {},
}
for sec in ("rust", "python", "node", "go", "android", "swift"):
    sec_dir = pathlib.Path(res_dir) / sec
    if not sec_dir.is_dir():
        continue
    for p in sorted(sec_dir.glob("*.json")):
        report[sec][p.stem] = json.loads(p.read_text(encoding="utf-8"))
pathlib.Path(out_path).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"wrote {out_path}")
PY
else
    _commit="$(git -C "$REPO" rev-parse --short=8 HEAD 2>/dev/null || echo unknown)"
    _version="$(awk -F= '/^version[[:space:]]*=/{gsub(/["[:space:]]/, "", $2); print $2; exit}' "$REPO/Cargo.toml")"
    {
        printf '{\n  "commit": "%s",\n  "version": "%s"' "$_commit" "$_version"
        for _sec in rust python node go android swift; do
            printf ',\n  "%s": {' "$_sec"
            _first=1
            if [ -d "$RESULTS_DIR/$_sec" ]; then
                for _f in "$RESULTS_DIR/$_sec"/*.json; do
                    [ -f "$_f" ] || continue
                    _k="$(basename "$_f" .json)"
                    if [ "$_first" = 1 ]; then _first=0; else printf ','; fi
                    printf '\n    "%s": %s' "$_k" "$(tr -d '\n' < "$_f")"
                done
            fi
            printf '\n  }'
        done
        printf '\n}\n'
    } >"$OUT"
    echo "wrote $OUT"
fi

if [ "$CHECK_BUDGETS" = 1 ]; then
    python3 "$SCRIPT_DIR/check-size-budgets.py" --size-json "$OUT"
fi
