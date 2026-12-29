#!/usr/bin/env bash
# Package language SDK distributions for the download site.
#
# Usage: scripts/build-sdk-packages.sh [--out DIR] [--only LIST] [--require-all]
#            [--swift-xcframework PATH] [--node-addon PATH]... [--python-wheel PATH]...
#            [--sign-key PATH] [--sign-public-key PATH] [--versioned]
#
# Outputs into SDK_DIST (default dist/sdk):
#   latchet-<version>-*.whl                 Python abi3 wheel (built with maturin, or the
#                                           --python-wheel files when given: the download
#                                           site's wheel comes from the Debian 11 release
#                                           image so that it runs on glibc 2.31)
#   latchet-<version>.tgz                   Node.js npm package (when npm/node are present)
#   latchet-<version>.aar                   Kotlin Android AAR (when Android SDK/NDK are set)
#   latchet-swift-<version>-src.tar.gz      Swift source archive
#   latchet-swift-<version>.xcframework.zip Swift XCFramework zip (with --swift-xcframework)
#   latchet-swift-<version>.tar.gz          SwiftPM bundle with Latchet.xcframework
#   latchet-go-<version>.tar.gz             Standalone Go SDK + C ABI source archive
#   latchet-rust-<version>.tar.gz           Standalone Rust SDK workspace archive
#   SHA256SUMS                              SHA-256 checksums for all artifacts
#   SHA256SUMS.sig                          Optional ssh signature (--sign-key, --sign-public-key)
set -euo pipefail

# Sign FILE (SHA256SUMS) with the ssh private key KEY, namespace latchet-release,
# then check the result against the allowed_signers file SIGNERS before keeping it.
sign_sums() {
    local key="$1" signers="$2" file="$3" identity
    identity="$(awk 'NF && $1 !~ /^#/ {print $1; exit}' "$signers")"
    [ -n "$identity" ] || { echo "no signer identity in $signers" >&2; return 1; }
    rm -f -- "$file.sig"
    ssh-keygen -Y sign -q -f "$key" -n latchet-release "$file"
    ssh-keygen -Y verify -f "$signers" -I "$identity" -n latchet-release -s "$file.sig" < "$file" >/dev/null
}

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDK_DIST="${SDK_DIST:-$ROOT/dist/sdk}"
ONLY="${SDK_ONLY:-python,node,kotlin,swift,go,rust}"
REQUIRE_ALL=0
EXPLICIT_ONLY=0
SWIFT_XCF=""
SIGN_KEY="${SIGN_KEY:-}"
SIGN_PUBLIC_KEY="${SIGN_PUBLIC_KEY:-}"
VERSIONED="${SDK_VERSIONED:-0}"
NODE_ADDONS=()
PYTHON_WHEELS=()

while [ $# -gt 0 ]; do
    case "$1" in
        --out) SDK_DIST="${2:?--out needs a directory}"; shift 2 ;;
        --only) ONLY="${2:?--only needs a comma-separated list}"; EXPLICIT_ONLY=1; shift 2 ;;
        --require-all) REQUIRE_ALL=1; shift ;;
        --swift-xcframework) SWIFT_XCF="${2:?--swift-xcframework needs a path}"; shift 2 ;;
        --node-addon) NODE_ADDONS+=("${2:?--node-addon needs a file path}"); shift 2 ;;
        --python-wheel) PYTHON_WHEELS+=("${2:?--python-wheel needs a file path}"); shift 2 ;;
        --sign-key) SIGN_KEY="${2:?--sign-key needs a key path}"; shift 2 ;;
        --sign-public-key) SIGN_PUBLIC_KEY="${2:?--sign-public-key needs a public key path}"; shift 2 ;;
        --versioned) VERSIONED=1; shift ;;
        -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

# The SDK packages go to the public package registries: they carry the
# production site names, never a staging build's.
if [ -n "${LATCHET_DOWNLOAD_URL:-}${LATCHET_DOCS_URL:-}${LATCHET_LOGIN_URL:-}" ]; then
    echo "build-sdk-packages: LATCHET_DOWNLOAD_URL / LATCHET_DOCS_URL / LATCHET_LOGIN_URL are set; SDK packages are built with the production site names" >&2
    exit 1
fi

want() {
    case ",$ONLY," in
        *,"$1",*) return 0 ;;
        *) return 1 ;;
    esac
}

fail_or_skip() {
    local sdk="$1" msg="$2"
    if [ "$REQUIRE_ALL" = 1 ] || [ "$EXPLICIT_ONLY" = 1 ]; then
        echo "build-sdk-packages: $sdk: $msg" >&2
        exit 1
    fi
    echo "build-sdk-packages: skipping $sdk ($msg)" >&2
}

VERSION="$(awk '/^\[workspace\.package\]/{in_ws=1; next} /^\[/{in_ws=0} in_ws && /^version[[:space:]]*=/{gsub(/.*=[[:space:]]*"|".*/, ""); print; exit}' "$ROOT/Cargo.toml")"
[ -n "$VERSION" ] || { echo "build-sdk-packages: could not read workspace version" >&2; exit 1; }
COMMIT="${LATCHET_BUILD_COMMIT:-$(git -C "$ROOT" rev-parse --short=8 HEAD 2>/dev/null || echo unknown)}"
export LATCHET_BUILD_COMMIT="$COMMIT"

if ! command -v maturin >/dev/null 2>&1 && [ -x /opt/lab-python/bin/maturin ]; then
    export PATH="/opt/lab-python/bin:$PATH"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/latchet-sdk-pack.XXXXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT

mkdir -p "$SDK_DIST"

# Pack a directory deterministically into a gzipped tarball without platform tar quirks.
pack_dir_targz() {
    local src_dir="$1" archive="$2" top_name="$3"
    python3 - "$src_dir" "$archive" "$top_name" <<'PY'
import os, sys, tarfile
src_dir, archive, top_name = sys.argv[1], sys.argv[2], sys.argv[3]
with tarfile.open(archive, "w:gz", format=tarfile.PAX_FORMAT) as tf:
    for root_path, dirs, files in sorted(os.walk(src_dir)):
        dirs.sort()
        files.sort()
        rel_dir = os.path.relpath(root_path, src_dir)
        for name in files:
            full = os.path.join(root_path, name)
            rel = name if rel_dir == "." else os.path.join(rel_dir, name)
            info = tf.gettarinfo(full, arcname=os.path.join(top_name, rel))
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mtime = 0
            if info.isreg():
                with open(full, "rb") as f:
                    tf.addfile(info, f)
            else:
                tf.addfile(info)
PY
}

if want python; then
    if [ "${#PYTHON_WHEELS[@]}" -eq 0 ] && ! command -v maturin >/dev/null 2>&1; then
        fail_or_skip python "maturin not found on PATH"
    else
        # Wheels passed in were built elsewhere; building one here would add the
        # tag of this machine's glibc next to them.
        if [ "${#PYTHON_WHEELS[@]}" -eq 0 ]; then
            (cd "$ROOT" && bindings/python/build.sh)
            PYTHON_WHEELS=("$ROOT"/bindings/python/dist/latchet-*.whl)
        fi
        copied=0
        for whl in "${PYTHON_WHEELS[@]}"; do
            [ -f "$whl" ] || continue
            cp -f -- "$whl" "$SDK_DIST/$(basename "$whl")"
            copied=$((copied + 1))
        done
        [ "$copied" -gt 0 ] || { echo "build-sdk-packages: no wheel produced" >&2; exit 1; }
    fi
fi

if want node; then
    if ! command -v npm >/dev/null 2>&1 || ! command -v node >/dev/null 2>&1; then
        fail_or_skip node "node or npm not found on PATH"
    else
        (cd "$ROOT" && bindings/node/build.sh)
        stage_node="$WORK/node"
        mkdir -p "$stage_node"
        tar -C "$ROOT/bindings/node" -cf - package.json index.js index.d.ts native.js README.md \
            | tar -C "$stage_node" -xf -
        cp -f "$ROOT/LICENSE-APACHE" "$stage_node/LICENSE-APACHE"
        cp -f "$ROOT/NOTICE" "$stage_node/NOTICE"
        for addon in "$ROOT"/bindings/node/latchet-node.*.node "${NODE_ADDONS[@]+"${NODE_ADDONS[@]}"}"; do
            [ -f "$addon" ] || continue
            cp -f -- "$addon" "$stage_node/$(basename "$addon")"
        done
        (cd "$stage_node" && npm pack --pack-destination "$SDK_DIST" >/dev/null)
        [ -f "$SDK_DIST/latchet-$VERSION.tgz" ] || {
            echo "build-sdk-packages: expected $SDK_DIST/latchet-$VERSION.tgz" >&2
            exit 1
        }
    fi
fi

if want kotlin; then
    ndk_home="${ANDROID_NDK_HOME:-}"
    if [ -z "$ndk_home" ] && [ -n "${ANDROID_HOME:-}" ] && [ -d "$ANDROID_HOME/ndk" ]; then
        ndk_home="$(find "$ANDROID_HOME/ndk" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1)"
    fi
    gradle_cmd=""
    if [ -x "$ROOT/bindings/kotlin/gradlew" ]; then
        gradle_cmd="$ROOT/bindings/kotlin/gradlew"
    elif command -v gradle >/dev/null 2>&1; then
        gradle_cmd="gradle"
    fi
    if [ -z "$ndk_home" ] || { [ -z "${ANDROID_HOME:-}" ] && [ -z "${ANDROID_SDK_ROOT:-}" ]; } || [ -z "$gradle_cmd" ]; then
        fail_or_skip kotlin "Android SDK, ANDROID_NDK_HOME, or gradle missing"
    else
        export ANDROID_NDK_HOME="$ndk_home"
        (cd "$ROOT" && bindings/kotlin/build.sh --android)
        (cd "$ROOT/bindings/kotlin" && "$gradle_cmd" --no-daemon :android:assembleRelease)
        aar="$ROOT/bindings/kotlin/android/build/outputs/aar/android-release.aar"
        [ -f "$aar" ] || { echo "build-sdk-packages: missing $aar" >&2; exit 1; }
        cp -f -- "$aar" "$SDK_DIST/latchet-$VERSION.aar"
    fi
fi

if want swift; then
    stage_swift="$WORK/swift"
    mkdir -p "$stage_swift"
    # Whitelist strictly user-needed SwiftPM files (exclude lab/, Tests/, build*.sh).
    python3 - "$ROOT" "$stage_swift" <<'PY'
import shutil, subprocess, sys
from pathlib import Path
root, dst = Path(sys.argv[1]), Path(sys.argv[2])
tracked = [
    raw.decode()
    for raw in subprocess.check_output(["git", "-C", str(root), "ls-files", "-z", "--", "bindings/swift"]).split(b"\0")
    if raw
]
allowed_exact = {"bindings/swift/Package.swift", "bindings/swift/README.md"}
for rel in tracked:
    if rel in allowed_exact or rel.startswith("bindings/swift/Sources/"):
        sub = rel.removeprefix("bindings/swift/")
        out = dst / sub
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / rel, out)
PY
    cp -f "$ROOT/crates/latchet-ffi/include/latchet.h" "$stage_swift/Sources/CLatchet/latchet.h"
    cp -f "$ROOT/LICENSE-APACHE" "$stage_swift/LICENSE-APACHE"
    cp -f "$ROOT/NOTICE" "$stage_swift/NOTICE"
    pack_dir_targz "$stage_swift" "$SDK_DIST/latchet-swift-$VERSION-src.tar.gz" "latchet-swift-$VERSION-src"

    xcf_src="$SWIFT_XCF"
    if [ -z "$xcf_src" ] && [ -d "$ROOT/bindings/swift/Latchet.xcframework" ]; then
        xcf_src="$ROOT/bindings/swift/Latchet.xcframework"
    fi
    if [ -n "$xcf_src" ]; then
        rm -rf "$stage_swift/Latchet.xcframework"
        if [ -d "$xcf_src" ]; then
            cp -R "$xcf_src" "$stage_swift/Latchet.xcframework"
        elif [ -f "$xcf_src" ]; then
            python3 -m zipfile -e "$xcf_src" "$stage_swift"
        else
            echo "build-sdk-packages: --swift-xcframework not found: $xcf_src" >&2
            exit 1
        fi
        [ -d "$stage_swift/Latchet.xcframework" ] || {
            echo "build-sdk-packages: Latchet.xcframework missing inside $xcf_src" >&2
            exit 1
        }
        (cd "$stage_swift" && python3 -m zipfile -c "$SDK_DIST/latchet-swift-$VERSION.xcframework.zip" Latchet.xcframework)
        pack_dir_targz "$stage_swift" "$SDK_DIST/latchet-swift-$VERSION.tar.gz" "latchet-swift-$VERSION"
    fi
fi

if want go; then
    stage_go="$WORK/go"
    mkdir -p "$stage_go"
    # Whitelist strictly Go SDK source files and the minimal Rust crates needed
    # by latchet-ffi (no lab/, tests/, latchet-cli, latchet-control,
    # latchet-policy, latchet-audit, latchet-server, or latchet-relay).
    python3 - "$ROOT" "$stage_go" "$COMMIT" <<'PY'
import importlib.util, re, shutil, subprocess, sys
from pathlib import Path
root, dst, commit = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
exp_spec = importlib.util.spec_from_file_location("sync_mirrors", root / "scripts/sync-mirrors.py")
exp = importlib.util.module_from_spec(exp_spec)
exp_spec.loader.exec_module(exp)

def copy_file(src_rel, dst_rel, executable=False):
    out = dst / dst_rel
    out.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(root / src_rel, out)
    out.chmod(0o755 if executable else 0o644)

copy_file("LICENSE-APACHE", "LICENSE-APACHE")
copy_file("NOTICE", "NOTICE")
copy_file("scripts/mirrors/Makefile", "Makefile")
copy_file("crates/latchet-ffi/include/latchet.h", "include/latchet.h")
copy_file("crates/latchet-ffi/include/latchet_packet.h", "include/latchet_packet.h")

go_tracked = [
    raw.decode()
    for raw in subprocess.check_output(["git", "-C", str(root), "ls-files", "-z", "--", "bindings/go"]).split(b"\0")
    if raw
]
for rel in go_tracked:
    sub = rel.removeprefix("bindings/go/")
    if sub.endswith("_test.go") or ("/" in sub and not sub.startswith("internal/")):
        continue
    if sub in ("README.md", "go.mod", "go.sum", "build.sh") or sub.endswith(".go"):
        copy_file(rel, sub, executable=(sub == "build.sh"))

# Minimal native workspace for latchet-ffi (including optional packet feature).
native_base = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "LICENSE-APACHE", "NOTICE", "README.md")
for rel in native_base:
    copy_file(rel, f"native/{rel}")

def unused_in_build(rel):
    # `#[cfg(test)]` modules, and the lock files of vendored crates: Cargo reads
    # only the workspace's lock file.
    if rel.startswith("third_party/") and rel.endswith("/Cargo.lock"):
        return True
    return rel.endswith("/tests.rs") or "/src/tests/" in rel

def without_tests(source):
    # Test modules written inside a source file go the same way. rustfmt puts
    # the closing brace of a top-level module in the first column.
    return re.sub(
        r"^#\[cfg\((?:test|all\(test, [^\n]*\))\)\]\n(?:#\[[^\n]*\]\n)*mod \w+ \{\n.*?^\}\n",
        "",
        source,
        flags=re.MULTILINE | re.DOTALL,
    )

go_crates = (
    "crates/latchet/",
    "crates/latchet-core/",
    "crates/latchet-proto/",
    "crates/latchet-sys/",
    "crates/latchet-tun/",
    "crates/latchet-ffi/",
)
all_tracked = [
    raw.decode()
    for raw in subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"]).split(b"\0")
    if raw
]
for rel in all_tracked:
    if not any(rel.startswith(prefix) for prefix in go_crates) or unused_in_build(rel):
        continue
    parts = rel.split("/")
    # Keep Cargo.toml, build.rs, README.md, src/**, and include/** only (no tests/).
    if len(parts) >= 3 and (parts[2] in ("Cargo.toml", "build.rs", "README.md", "src", "include")):
        copy_file(rel, f"native/{rel}")
        out = dst / "native" / rel
        if rel.endswith(".rs"):
            out.write_text(without_tests(out.read_text(encoding="utf-8")), encoding="utf-8")
        elif rel.endswith("/Cargo.toml"):
            # Only tests and benches use these; both are omitted from the archive.
            manifest = out.read_text(encoding="utf-8")
            manifest = re.sub(r"(?ms)^\[dev-dependencies\]\n.*?(?=^\[|\Z)", "", manifest)
            manifest = re.sub(r"(?ms)^\[\[bench\]\]\n.*?(?=^\[|\Z)", "", manifest)
            out.write_text(manifest, encoding="utf-8")
# The workspace patches crates.io crates with local copies; without them the
# [patch] path is missing and Cargo refuses to build the archive.
for rel in all_tracked:
    if rel.startswith("third_party/") and not unused_in_build(rel):
        copy_file(rel, f"native/{rel}")

exp.select_workspace(dst / "native")
(dst / ".latchet-commit").write_text(commit + "\n", encoding="utf-8")
(dst / "native/.latchet-commit").write_text(commit + "\n", encoding="utf-8")
PY
    pack_dir_targz "$stage_go" "$SDK_DIST/latchet-go-$VERSION.tar.gz" "latchet-go-$VERSION"
fi

if want rust; then
    stage_rust="$WORK/rust"
    mkdir -p "$stage_rust/crates"
    python3 - "$ROOT" "$stage_rust" "$COMMIT" <<'PY'
import importlib.util, re, shutil, subprocess, sys
from pathlib import Path
root, dst, commit = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
exp_spec = importlib.util.spec_from_file_location("sync_mirrors", root / "scripts/sync-mirrors.py")
exp = importlib.util.module_from_spec(exp_spec)
exp_spec.loader.exec_module(exp)
def unused_in_build(rel):
    # `#[cfg(test)]` modules, and the lock files of vendored crates: Cargo reads
    # only the workspace's lock file.
    if rel.startswith("third_party/") and rel.endswith("/Cargo.lock"):
        return True
    return rel.endswith("/tests.rs") or "/src/tests/" in rel

sdk_crates = ("crates/latchet/", "crates/latchet-core/", "crates/latchet-proto/", "crates/latchet-sys/")
base_files = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "LICENSE-APACHE", "NOTICE", "README.md")
tracked = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"]).split(b"\0")
for raw in tracked:
    if not raw:
        continue
    rel = raw.decode()
    if unused_in_build(rel):
        continue
    if rel in base_files:
        out = dst / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / rel, out)
    elif rel.startswith(sdk_crates) or rel.startswith("third_party/"):
        # third_party/ holds the patched crates.io crates the workspace
        # [patch] section points at; the archive does not build without them.
        parts = rel.split("/")
        if rel.startswith("third_party/") or (len(parts) >= 3 and parts[2] in ("Cargo.toml", "build.rs", "README.md", "src")):
            out = dst / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / rel, out)
            if rel.startswith(sdk_crates) and rel.endswith("/Cargo.toml"):
                # Benches are omitted from the source archive.
                manifest = out.read_text(encoding="utf-8")
                manifest = re.sub(r"(?ms)^\[\[bench\]\]\n.*?(?=^\[|\Z)", "", manifest)
                out.write_text(manifest, encoding="utf-8")
exp.select_workspace(dst)
(dst / ".latchet-commit").write_text(commit + "\n", encoding="utf-8")
PY
    pack_dir_targz "$stage_rust" "$SDK_DIST/latchet-rust-$VERSION.tar.gz" "latchet-rust-$VERSION"
fi

artifacts=()
while IFS= read -r item; do
    artifacts+=("$item")
done < <(find "$SDK_DIST" -maxdepth 1 -type f \( -name '*.whl' -o -name '*.tgz' -o -name '*.aar' -o -name '*.tar.gz' -o -name '*.zip' \) -exec basename {} \; | LC_ALL=C sort)

[ "${#artifacts[@]}" -gt 0 ] || { echo "build-sdk-packages: no SDK artifacts produced" >&2; exit 1; }

python3 "$ROOT/scripts/check-size-budgets.py" --budgets "$ROOT/scripts/size-budgets.json" --sdk-dir "$SDK_DIST"

(
    cd "$SDK_DIST"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${artifacts[@]}" > "$WORK/SHA256SUMS"
    else
        shasum -a 256 "${artifacts[@]}" > "$WORK/SHA256SUMS"
    fi
)
mv -f -- "$WORK/SHA256SUMS" "$SDK_DIST/SHA256SUMS"

rm -f "$SDK_DIST/SHA256SUMS.sig"
if [ -n "$SIGN_KEY" ]; then
    [ -n "$SIGN_PUBLIC_KEY" ] && [ -f "$SIGN_PUBLIC_KEY" ] || { echo "--sign-key needs --sign-public-key with an existing allowed_signers file" >&2; exit 2; }
    sign_sums "$SIGN_KEY" "$SIGN_PUBLIC_KEY" "$SDK_DIST/SHA256SUMS"
fi

if [ "$VERSIONED" = 1 ]; then
    mkdir -p "$SDK_DIST/$VERSION"
    for f in "${artifacts[@]}" SHA256SUMS; do
        cp -f -- "$SDK_DIST/$f" "$SDK_DIST/$VERSION/$f"
    done
    if [ -f "$SDK_DIST/SHA256SUMS.sig" ]; then
        cp -f -- "$SDK_DIST/SHA256SUMS.sig" "$SDK_DIST/$VERSION/SHA256SUMS.sig"
    fi
fi

printf 'SDK packages written to %s (%s artifacts)\n' "$SDK_DIST" "${#artifacts[@]}"
