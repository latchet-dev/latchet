#!/usr/bin/env bash
# Build local Latchet release artifacts.
#
# The Linux binaries are built in BUILD_IMAGE, a pinned Debian 11 image
# (scripts/release-build.Dockerfile) whose glibc is 2.31. A glibc build links
# against the C library it is built on, so MIN_GLIBC is the oldest glibc the
# glibc packages run on; the installer sends older systems, musl systems and
# architectures without a glibc package to the static musl build of the CLI.
#
# Usage: scripts/build-release.sh
#        scripts/build-release.sh --stage-installer TARGET [BINARY]
#        scripts/build-release.sh --stage-gateway TARGET [BINARY]
#        scripts/build-release.sh --stage-skill
#        scripts/build-release.sh --stage-sbom
#        scripts/build-release.sh --finalize-installer
#        scripts/build-release.sh --package-helm [OUT_DIR]
#        scripts/build-release.sh --build-linux TARGET CARGO_BUILD_ARGS...
#
# DIST selects the local install.sh layout (default dist/release): bin/ holds the
# glibc build for this machine's architecture, targets/TRIPLE/ every build.
# TARGETS lists the Linux targets to build (default: both glibc targets, plus the
# static musl CLI for each architecture; the server and relay have no musl build).
# RELEASE_NATIVE=1 builds with the local toolchain instead of BUILD_IMAGE, for
# a host that already is the pinned Debian 11 environment.
# RELEASE_RUSTFLAGS adds compiler flags to --build-linux (the lab builds the
# memory-first profile with --cfg latchet_memory_first); such a build uses its
# own target directory and copies its programs to RELEASE_COPY_DIR.
# INSTALLER_DIST selects the download layout (default dist/installer).
# Use the toolchain for each installer target or pass its prebuilt binary.
# Set SIGN_KEY (an unencrypted ssh private key) to sign and SIGN_PUBLIC_KEY to the
# allowed_signers file that holds its public key.
# LATCHET_RELEASE_SIGNERS holds the allowed_signers lines of a site that signs with
# other keys, for the CLI and the installers alike (default: the lines in
# crates/latchet-cli/src/release-signers).
# DOWNLOAD_BASE is the site the installers download from (default https://get.latchet.dev).
# RELEASE_IMAGE overrides the container image repository in generated k8s.yaml
# (default: CONTAINER_IMAGE from NAMING.md).
# RELEASE_IMAGE_TAG overrides the image tag in root k8s.yaml (default: the Cargo
# workspace version unless overridden or targeting an alternate preview host).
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

BUILD_IMAGE="${BUILD_IMAGE:-}"
MIN_GLIBC=2.31
BUILD_IMAGE_RISCV64="${BUILD_IMAGE_RISCV64:-}"
# The RISC-V binary is linked on Debian 12 (2.36) but references nothing newer than
# glibc 2.34; stage_installer checks that, so the installer's floor stays true.
MIN_GLIBC_RISCV64=2.34

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="${DIST:-$ROOT/dist/release}"
TARGET="${TARGET:-x86_64-unknown-linux-gnu}"
TARGETS="${TARGETS:-x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu riscv64gc-unknown-linux-gnu x86_64-unknown-linux-musl aarch64-unknown-linux-musl}"
CARGO="${CARGO:-cargo}"

INSTALLER_DIST="${INSTALLER_DIST:-$ROOT/dist/installer}"

# Keep the CLI and its companion programs in one build directory even
# when the CLI adds flags. Each invocation copies all binaries from it.
BUILD_SUFFIX="${RELEASE_RUSTFLAGS:+-flags}"

# Run a command in the target's pinned Linux build image with /work mounted.
in_build_image() {
    local target="$1"; shift
    # The default tags carry the pinned compiler: an image made for an older one
    # lacks the new compiler's targets and is only rebuilt when its tag is missing.
    local toolchain
    toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml")"
    local image="${BUILD_IMAGE:-latchet-release-build:debian11-$toolchain}"
    local dockerfile="$ROOT/scripts/release-build.Dockerfile"
    local target_dir="/work/target/build-image$BUILD_SUFFIX"
    if [ "$target" = riscv64gc-unknown-linux-gnu ]; then
        image="${BUILD_IMAGE_RISCV64:-latchet-rv-build:bookworm-$toolchain}"
        dockerfile="$ROOT/scripts/release-build-riscv64.Dockerfile"
        # Debian 12 proc macros/build scripts cannot execute in Debian 11 later.
        target_dir="/work/target/build-image-riscv64$BUILD_SUFFIX"
    fi
    # The lab alternates aborting CLI and unwinding server builds. Isolate
    # their build scripts and outputs so Cargo can reuse both profiles.
    if [ "${LAB_PARALLEL:-0}" = 1 ]; then
        target_dir+="-lab${CARGO_PROFILE_RELEASE_PANIC:+-cli}"
    fi
    if ! docker image inspect "$image" >/dev/null 2>&1; then
        docker build --build-arg "REGISTRY_PREFIX=${REGISTRY_PREFIX:-}" \
            -t "$image" -f "$dockerfile" "$ROOT/scripts" >&2
    fi
    # Build scripts and proc macros run on the build machine and link its glibc,
    # so ones left in target/ by a newer system would not run here. The image
    # keeps its own target directory for that reason. Always pass
    # --remap-path-prefix via the target-specific RUSTFLAGS variable so
    # image-provided linker flags (such as aarch64 musl's clang/lld flags) stay
    # intact and compiled binaries never embed /work or /usr/local/cargo paths.
    local flags=() commit
    [ -n "${RELEASE_RUSTFLAGS:-}" ] && flags=(-e "RELEASE_RUSTFLAGS=$RELEASE_RUSTFLAGS")
    [ -n "${CARGO_PROFILE_RELEASE_PANIC:-}" ] && flags+=(-e "CARGO_PROFILE_RELEASE_PANIC=$CARGO_PROFILE_RELEASE_PANIC")
    # The lab invokes this image once per manifest. Select the pinned
    # compiler directly so rustup does not fetch lint tools on every run.
    if [[ ${LAB_PARALLEL:-0} == 1 ]]; then
        flags+=(-e "RUSTUP_TOOLCHAIN=$toolchain")
    fi
    commit="${LATCHET_BUILD_COMMIT:-$(git -C "$ROOT" rev-parse --short=8 HEAD 2>/dev/null || true)}"
    if [ -n "$commit" ]; then
        flags+=(-e "LATCHET_BUILD_COMMIT=$commit")
    fi
    docker run --rm -v "$ROOT":/work -w /work \
        -v latchet-cargo-registry:/usr/local/cargo/registry \
        -v latchet-cargo-git:/usr/local/cargo/git \
        -e CARGO_TARGET_DIR="$target_dir" \
        ${flags[@]+"${flags[@]}"} -e RELEASE_COPY_DIR="${RELEASE_COPY_DIR:-}" \
        -e CARGO_TERM_COLOR=never "$image" "$@"
}

# Append --remap-path-prefix flags to CARGO_TARGET_<TRIPLE>_RUSTFLAGS so release
# binaries contain clean `latchet/...` and `cargo/...` source paths instead of
# build-machine paths, without overriding per-target linker settings.
append_target_remap_flags() {
    local target="$1" root_dir="$2" extra="${3:-}"
    local upper_target var_name current remap cargo_home c_target cflags_var cflags_cur c_remap
    upper_target="$(printf '%s' "$target" | tr '[:lower:]-' '[:upper:]_')"
    var_name="CARGO_TARGET_${upper_target}_RUSTFLAGS"
    current="${!var_name:-}"
    cargo_home="${CARGO_HOME:-$HOME/.cargo}"
    remap="--remap-path-prefix=${root_dir}=latchet --remap-path-prefix=${cargo_home}=cargo --remap-path-prefix=/usr/local/cargo=cargo --remap-path-prefix=/work=latchet"
    export "$var_name=${current:+$current }${remap}${extra:+ $extra}"
    # Remap C/assembly compile paths (e.g. ring) on macOS and Linux targets too.
    c_target="$(printf '%s' "$target" | tr '-' '_')"
    cflags_var="CFLAGS_${c_target}"
    cflags_cur="${!cflags_var:-}"
    c_remap="-ffile-prefix-map=${root_dir}=latchet -ffile-prefix-map=${cargo_home}=cargo -ffile-prefix-map=/usr/local/cargo=cargo -ffile-prefix-map=/work=latchet"
    export "$cflags_var=${cflags_cur:+$cflags_cur }${c_remap}"
}

# The CLI is built with panic=abort, so the binary carries no unwinding code
# (on Windows that is about a third of it). The two work together with the
# panic hook in crates/latchet-cli/src/cli.rs: the hook prints the panic and
# exits with status 101 before the abort is reached, so a panic leaves no core
# file or Windows Error Reporting dump with keys from memory, and the service
# manager starts the daemon again. The SDK libraries keep unwinding, because
# latchet-ffi turns a panic into an error with catch_unwind, so the setting goes
# to the CLI's own cargo invocations instead of [profile.release]. The server
# and the relay keep unwinding as well.
CLI_PANIC=abort

# Build packages for one Linux target. Target directories are separate per
# target, so the glibc and musl builds never overwrite each other. The CLI,
# when it is among the packages, is built on its own with CLI_PANIC; any
# other options go to both invocations.
build_linux() {
    local target="$1"; shift
    local cli=false others=false options=() packages=()
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -p|--package)
                if [ "${2:-}" = latchet-cli ]; then cli=true; else packages+=("$1" "${2:-}"); others=true; fi
                shift 2 || shift ;;
            *) options+=("$1"); shift ;;
        esac
    done
    if [ "$cli" = true ]; then
        # Nothing unwinds an aborting program, so the index into its unwind
        # tables would only take space.
        local opt=z cli_flags="${RELEASE_RUSTFLAGS:+$RELEASE_RUSTFLAGS }-C link-arg=-Wl,--no-eh-frame-hdr"
        if [ "$target" = x86_64-unknown-linux-gnu ]; then
            # z costs direct TUN throughput here. Limit inlining just enough
            # to fit the installer with the pinned Rust toolchain.
            opt=s
            cli_flags="$cli_flags -C llvm-args=-inline-threshold=49"
        fi
        RELEASE_RUSTFLAGS="$cli_flags" CARGO_PROFILE_RELEASE_PANIC="$CLI_PANIC" \
            build_linux_once "$target" --config "profile.release.opt-level=\"$opt\"" \
                -p latchet-cli ${options[@]+"${options[@]}"}
    fi
    if [ "$cli" = false ] || [ "$others" = true ]; then
        build_linux_once "$target" ${packages[@]+"${packages[@]}"} ${options[@]+"${options[@]}"}
    fi
}

build_linux_once() {
    local target="$1"; shift
    if [ "${RELEASE_NATIVE:-}" = 1 ]; then
        (
            cd "$ROOT"
            append_target_remap_flags "$target" "$ROOT" "${RELEASE_RUSTFLAGS:-}"
            "$CARGO" build --release --target "$target" "$@"
        )
    else
        # The programs are copied to target/TRIPLE/release, where a local build
        # would put them and where the lab and the steps below look.
        # shellcheck disable=SC2016
        in_build_image "$target" bash -c '
            upper="$(printf "%s" "$0" | tr "[:lower:]-" "[:upper:]_")"
            var="CARGO_TARGET_${upper}_RUSTFLAGS"
            remap="--remap-path-prefix=/work=latchet --remap-path-prefix=/usr/local/cargo=cargo"
            cur="${!var:-}"
            export "$var=${cur:+$cur }${remap}${RELEASE_RUSTFLAGS:+ $RELEASE_RUSTFLAGS}"
            out="${RELEASE_COPY_DIR:-target/$0/release}" &&
            cargo build --release --target "$0" "$@" &&
            mkdir -p "$out" &&
            find "$CARGO_TARGET_DIR/$0/release" -maxdepth 1 -type f -perm -u+x -exec cp -p -t "$out/" {} +' \
            "$target" "$@"
    fi
}

# Archive members belong to root, not to whoever builds: unpacking under sudo
# keeps the stored owner, and that account could then replace the program.
# macOS archives are packed by BSD tar, which spells the options differently.
root_tar() {
    local owner=(--owner=0 --group=0)
    case "$(tar --version)" in
        *'GNU tar'*) ;;
        *) owner=(--uid 0 --gid 0 --uname '' --gname '') ;;
    esac
    # COPYFILE_DISABLE=1 stops BSD tar from adding AppleDouble ._* metadata entries.
    COPYFILE_DISABLE=1 tar "${owner[@]}" --numeric-owner "$@"
}

stage_installer() (
    local target="$1" binary="${2:-}" os arch format exe unit libc=
    case "$target" in
        x86_64-*) arch=amd64 ;;
        aarch64-*) arch=arm64 ;;
        riscv64gc-*|riscv64-*) arch=riscv64 ;;
        *) echo "unsupported installer target: $target" >&2; return 2 ;;
    esac
    case "${target#*-}" in
        unknown-linux-gnu)
            os=linux format=tar.gz exe=latchet unit=systemd/latchet.service ;;
        unknown-linux-musl)
            if [ "$arch" = riscv64 ]; then
                echo "unsupported installer target: $target" >&2
                return 2
            fi
            os=linux libc=-musl format=tar.gz exe=latchet unit=systemd/latchet.service ;;
        apple-darwin)
            os=darwin format=tar.gz exe=latchet unit=launchd/com.latchet.daemon.plist ;;
        pc-windows-msvc)
            os=windows format=zip exe=latchet.exe unit= ;;
        *) echo "unsupported installer target: $target" >&2; return 2 ;;
    esac
    if [ -z "$binary" ]; then
        (
            cd "$ROOT"
            # A clean Windows install has no Visual C++ runtime, so the
            # binary carries its C runtime instead of importing VCRUNTIME140.
            export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS="${CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS:-} -C target-feature=+crt-static"
            export CARGO_TARGET_AARCH64_PC_WINDOWS_MSVC_RUSTFLAGS="${CARGO_TARGET_AARCH64_PC_WINDOWS_MSVC_RUSTFLAGS:-} -C target-feature=+crt-static"
            append_target_remap_flags "$target" "$ROOT"
            export CARGO_PROFILE_RELEASE_PANIC="$CLI_PANIC"
            if [ "$os" = linux ]; then
                build_linux "$target" -p latchet-cli
            elif [ "$os" = windows ] && [ "$(uname -s)" = Linux ]; then
                CARGO="$CARGO" "$ROOT/scripts/xwin.sh" build --release --target "$target" -p latchet-cli
            else
                "$CARGO" build --release --target "$target" -p latchet-cli
            fi
        )
        binary="${CARGO_TARGET_DIR:-target}/$target/release/$exe"
        if [[ "$binary" != /* ]]; then binary="$ROOT/$binary"; fi
    fi
    if [ "$os" = linux ] && [ -z "$libc" ]; then
        local floor="$MIN_GLIBC"
        [ "$arch" = riscv64 ] && floor="$MIN_GLIBC_RISCV64"
        python3 - "$binary" "$floor" <<'PY'
import re, sys

# The installer promises this glibc floor; a binary that references a newer
# symbol version would fail to start on the machines it accepts.
data = open(sys.argv[1], "rb").read()
floor = tuple(int(part) for part in sys.argv[2].split("."))
newest = max((tuple(int(part) for part in m.group(1).split(b".")) for m in re.finditer(rb"GLIBC_(\d+\.\d+)(?![\d.])", data)), default=(0, 0))
if newest > floor:
    sys.exit("%s needs glibc %d.%d, newer than the installer floor %s" % (sys.argv[1], *newest, sys.argv[2]))
PY
    fi
    # The Windows binaries are in no release directory, so the installer stage
    # is where their size meets the budget.
    if [ "$os" = windows ]; then
        python3 "$ROOT/scripts/check-size-budgets.py" --budgets "$ROOT/scripts/size-budgets.json" --binary "$target=$binary"
    fi
    mkdir -p "$INSTALLER_DIST"
    local archive
    scratch="$(mktemp -d "$INSTALLER_DIST/.stage.XXXXXXXX")"
    trap 'rm -rf -- "$scratch"' EXIT
    mkdir "$scratch/payload"
    install -m 0755 "$binary" "$scratch/payload/$exe"
    if [ -n "$unit" ]; then
        mkdir "$scratch/payload/$(dirname "$unit")"
        install -m 0644 "$ROOT/packaging/$unit" "$scratch/payload/$unit"
    fi
    archive="latchet-$os-$arch$libc.$format"
    if [ "$os" = linux ]; then
        # zopfli writes ordinary gzip data that is about 3% smaller than gzip -9.
        if ! command -v zopfli >/dev/null 2>&1; then
            echo "zopfli is needed to pack the Linux archives; install the zopfli package" >&2
            return 1
        fi
        root_tar -cf "$scratch/payload.tar" -C "$scratch/payload" "$exe" "$unit"
        zopfli --i5 -c "$scratch/payload.tar" >"$scratch/$archive"
    elif [ "$format" = zip ]; then
        python3 -m zipfile -c "$scratch/$archive" "$scratch/payload/$exe"
    else
        root_tar -czf "$scratch/$archive" -C "$scratch/payload" "$exe" "$unit"
    fi
    mv -f -- "$scratch/$archive" "$INSTALLER_DIST/$archive"
    printf 'staged %s\n' "$INSTALLER_DIST/$archive"
)

# latchet-gateway is one static program for each architecture, so a small box in
# an office or a plant runs it whatever its Linux distribution is.
stage_gateway() (
    local target="$1" binary="${2:-}" arch archive
    case "$target" in
        x86_64-unknown-linux-musl) arch=amd64 ;;
        aarch64-unknown-linux-musl) arch=arm64 ;;
        *) echo "unsupported gateway target: $target" >&2; return 2 ;;
    esac
    if ! command -v zopfli >/dev/null 2>&1; then
        echo "zopfli is needed to pack the Linux archives; install the zopfli package" >&2
        return 1
    fi
    if [ -z "$binary" ]; then
        (cd "$ROOT" && build_linux "$target" -p latchet-gateway)
        binary="$ROOT/target/$target/release/latchet-gateway"
    fi
    mkdir -p "$INSTALLER_DIST"
    scratch="$(mktemp -d "$INSTALLER_DIST/.stage.XXXXXXXX")"
    trap 'rm -rf -- "$scratch"' EXIT
    install -m 0755 "$binary" "$scratch/latchet-gateway"
    archive="latchet-gateway-linux-$arch.tar.gz"
    root_tar -cf "$scratch/payload.tar" -C "$scratch" latchet-gateway
    zopfli --i5 -c "$scratch/payload.tar" >"$scratch/$archive"
    mv -f -- "$scratch/$archive" "$INSTALLER_DIST/$archive"
    printf 'staged %s\n' "$INSTALLER_DIST/$archive"
)

# The agent skill as one archive: SKILL.md with its reference pages and
# scripts, and the service profiles the scripts read. The bytes depend only on
# the files, so two builds of one commit give the same checksum.
build_skill_archive() {
    local out="$1"
    python3 - "$ROOT/agent-kit" "$out" <<'PY'
import gzip
import io
import sys
import tarfile
from pathlib import Path

kit, out = Path(sys.argv[1]), Path(sys.argv[2])
sources = [
    (kit / "skills" / "latchet", "latchet"),
    (kit / "profiles", "latchet/profiles"),
]
files = {"latchet/LICENSE-APACHE": kit / "LICENSE-APACHE"}
for root, prefix in sources:
    for path in root.rglob("*"):
        if path.is_file() and "__pycache__" not in path.parts and not path.name.endswith(".pyc"):
            files[f"{prefix}/{path.relative_to(root).as_posix()}"] = path
raw = io.BytesIO()
with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
    dirs = sorted({d for name in files for d in (str(p) for p in Path(name).parents) if d != "."})
    for name in dirs:
        info = tarfile.TarInfo(name + "/")
        info.type, info.mode = tarfile.DIRTYPE, 0o755
        tar.addfile(info)
    for name in sorted(files):
        data = files[name].read_bytes()
        info = tarfile.TarInfo(name)
        info.size = len(data)
        info.mode = 0o755 if files[name].stat().st_mode & 0o111 else 0o644
        tar.addfile(info, io.BytesIO(data))
with open(out, "wb") as handle:
    with gzip.GzipFile(filename="", mode="wb", fileobj=handle, mtime=0, compresslevel=9) as gz:
        gz.write(raw.getvalue())
PY
}

workspace_version() {
    python3 -c 'import pathlib, sys, tomllib; print(tomllib.loads(pathlib.Path(sys.argv[1]).read_text())["workspace"]["package"]["version"])' "$ROOT/Cargo.toml"
}

# The dependency list published beside the archives. It needs cargo, so it is
# staged like an archive and finalize only lists it.
stage_sbom() {
    local out
    mkdir -p "$INSTALLER_DIST"
    out="$INSTALLER_DIST/latchet-$(workspace_version).cdx.json"
    python3 "$ROOT/scripts/sbom.py" --manifest-path "$ROOT/Cargo.toml" --output "$out"
    printf 'staged %s\n' "$out"
}

finalize_installer() (
    local file public_key_file="${SIGN_PUBLIC_KEY:-}" signers signers_line version
    local -a expected=(
        latchet-linux-amd64.tar.gz
        latchet-linux-arm64.tar.gz
        latchet-linux-riscv64.tar.gz
        latchet-linux-amd64-musl.tar.gz
        latchet-linux-arm64-musl.tar.gz
        latchet-darwin-amd64.tar.gz
        latchet-darwin-arm64.tar.gz
        latchet-windows-amd64.zip
        latchet-windows-arm64.zip
        latchet-gateway-linux-amd64.tar.gz
        latchet-gateway-linux-arm64.tar.gz
    )
    local -a archives=() missing=()
    version=$(workspace_version)
    local sbom="latchet-$version.cdx.json"
    for file in "${expected[@]}"; do
        if [ -s "$INSTALLER_DIST/$file" ]; then
            archives+=("$file")
        else
            missing+=("$file")
        fi
    done
    if [ "${REQUIRE_ALL_PLATFORMS:-0}" = 1 ] && [ "${#missing[@]}" -gt 0 ]; then
        printf 'missing required installer archives (%d of %d): %s\n' \
            "${#missing[@]}" "${#expected[@]}" "${missing[*]}" >&2
        return 1
    fi
    if [ "${REQUIRE_ALL_PLATFORMS:-0}" = 1 ] && [ ! -s "$INSTALLER_DIST/$sbom" ]; then
        echo "missing $sbom; run scripts/build-release.sh --stage-sbom" >&2
        return 1
    fi
    if [ "${#archives[@]}" -eq 0 ]; then
        echo 'no installer archives found; stage at least one target first' >&2
        return 1
    fi
    python3 "$ROOT/scripts/check-size-budgets.py" --budgets "$ROOT/scripts/size-budgets.json" --installer-dir "$INSTALLER_DIST"
    build_skill_archive "$INSTALLER_DIST/latchet-skill.tar.gz"
    archives+=(latchet-skill.tar.gz)
    # Listed with the archives, so the same checksum and signature cover it.
    if [ -s "$INSTALLER_DIST/$sbom" ]; then
        archives+=("$sbom")
    fi
    scratch="$(mktemp -d "$INSTALLER_DIST/.finalize.XXXXXXXX")"
    trap 'rm -rf -- "$scratch"' EXIT
    local base="${DOWNLOAD_BASE:-https://get.latchet.dev}"
    base="${base%/}"
    # The value is pasted into both installers, so keep it to plain URL characters.
    if [[ ! "$base" =~ ^https?://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~-]+)*$ ]]; then
        echo 'DOWNLOAD_BASE must be an http(s) URL without a query, fragment or trailing slash' >&2
        return 1
    fi
    # The sign-in site sits beside the download site (get.X -> app.X); any other
    # host leaves it empty, and the installer then uses the command's default.
    local login_server='' login_host
    if [[ "$base" == https://get.* ]]; then
        login_host="${base#https://}"
        login_host="${login_host%%/*}"
        login_server="https://app.${login_host#get.}"
    fi
    for file in get.sh get.ps1; do
        sed -e "s|@LATCHET_DOWNLOAD_BASE@|$base|g" \
            -e "s|@LATCHET_LOGIN_SERVER@|$login_server|g" \
            -e "s|@LATCHET_MIN_GLIBC@|$MIN_GLIBC|g" \
            -e "s|@LATCHET_MIN_GLIBC_RISCV64@|$MIN_GLIBC_RISCV64|g" \
            "$ROOT/scripts/$file" > "$scratch/$file"
    done
    # One line per signer, joined with "~"; the installers split it again.
    if [ -n "$public_key_file" ]; then
        signers="$(cat "$public_key_file")"
    else
        signers="${LATCHET_RELEASE_SIGNERS:-$(cat "$ROOT/crates/latchet-cli/src/release-signers")}"
    fi
    signers_line="$(awk 'NF && $1 !~ /^#/' <<<"$signers" | tr -d '\r' | paste -sd '~' -)"
    if [ -z "$signers_line" ]; then
        echo 'there is no release signer to put into the installers' >&2
        return 1
    fi
    for file in get.sh get.ps1; do
        # Keys use base64 and the fixed namespaces option: no sed delimiter or replacement metacharacters.
        sed "s|@LATCHET_ALLOWED_SIGNERS@|$signers_line|g" "$scratch/$file" > "$INSTALLER_DIST/$file"
    done
    # The installers are listed too: latchet update runs only one that is.
    archives+=(get.sh get.ps1)
    (
        cd "$INSTALLER_DIST"
        if command -v sha256sum >/dev/null 2>&1; then
            sha256sum "${archives[@]}"
        else
            shasum -a 256 "${archives[@]}"
        fi
    ) > "$scratch/SHA256SUMS"
    if [ -n "${SIGN_KEY:-}" ]; then
        if [ -z "$public_key_file" ]; then
            echo 'SIGN_PUBLIC_KEY must name the allowed_signers file for SIGN_KEY' >&2
            return 1
        fi
        sign_sums "$SIGN_KEY" "$public_key_file" "$scratch/SHA256SUMS"
    fi
    rm -f "$INSTALLER_DIST/SHA256SUMS.sig"
    local container_image target_image target_tag
    container_image=$(awk -F'|' '/`CONTAINER_IMAGE`/ {gsub(/^[[:space:]]+|[[:space:]]+$/, "", $3); print $3; exit}' "$ROOT/NAMING.md")
    if [ -z "$container_image" ]; then
        echo 'NAMING.md is missing CONTAINER_IMAGE' >&2
        return 1
    fi
    target_image="${RELEASE_IMAGE:-$container_image}"
    local preview_label
    preview_label="st""aging"
    if [ -n "${RELEASE_IMAGE_TAG:-}" ]; then
        target_tag="$RELEASE_IMAGE_TAG"
    elif [[ "$base" == *".${preview_label}."* ]]; then
        target_tag="$preview_label"
    else
        target_tag="$version"
    fi
    if [[ ! "$target_image" =~ ^[A-Za-z0-9./_-]+$ ]] || [[ ! "$target_tag" =~ ^[A-Za-z0-9._-]+$ ]]; then
        echo 'RELEASE_IMAGE and RELEASE_IMAGE_TAG must contain plain container reference characters' >&2
        return 1
    fi
    # The Kubernetes manifest is served beside the installers as k8s.yaml with
    # both the download URL and the target container image rewritten for the site.
    sed -e "s|https://get\.latchet\.dev|$base|g" \
        -e "s|image: ${container_image}:${version}|image: ${target_image}:${target_tag}|g" \
        "$ROOT/packaging/kubernetes/latchet.yaml" > "$scratch/k8s.yaml"
    mv -f -- "$scratch/k8s.yaml" "$scratch/SHA256SUMS" "$INSTALLER_DIST/"
    if [ -n "${SIGN_KEY:-}" ]; then
        mv -f -- "$scratch/SHA256SUMS.sig" "$INSTALLER_DIST/"
    fi
    if [ "${INSTALLER_VERSIONED:-0}" = 1 ]; then
        mkdir -p "$INSTALLER_DIST/$version"
        for file in "${archives[@]}" SHA256SUMS; do
            cp -f -- "$INSTALLER_DIST/$file" "$INSTALLER_DIST/$version/$file"
        done
        # The versioned manifest pins both its download URL and image tag to this version.
        sed -e "s|https://get\.latchet\.dev/k8s\.yaml|${base}/${version}/k8s.yaml|g" \
            -e "s|https://get\.latchet\.dev|$base|g" \
            -e "s|image: ${container_image}:${version}|image: ${target_image}:${version}|g" \
            "$ROOT/packaging/kubernetes/latchet.yaml" > "$INSTALLER_DIST/$version/k8s.yaml"
        if [ -f "$INSTALLER_DIST/SHA256SUMS.sig" ]; then
            cp -f -- "$INSTALLER_DIST/SHA256SUMS.sig" "$INSTALLER_DIST/$version/SHA256SUMS.sig"
        fi
    fi
)

package_helm() {
    local out_dir="${1:-$ROOT/dist/helm}" version helm_image
    local charts=(packaging/helm/latchet packaging/helm/latchet-operator)
    helm_image="${LATCHET_HELM_IMAGE:-alpine/helm:3.17.3}"
    version=$(python3 -c 'import pathlib, sys, tomllib; print(tomllib.loads(pathlib.Path(sys.argv[1]).read_text())["workspace"]["package"]["version"])' "$ROOT/Cargo.toml")
    mkdir -p "$out_dir"
    if command -v helm >/dev/null 2>&1; then
        helm package "${charts[@]/#/$ROOT/}" --version "$version" --app-version "$version" --destination "$out_dir"
    elif command -v docker >/dev/null 2>&1; then
        docker run --rm -v "$ROOT:/work:ro" -v "$out_dir:/out" -w /work "$helm_image" \
            package "${charts[@]}" --version "$version" --app-version "$version" --destination /out
    else
        echo 'neither helm nor docker is available to package the Helm chart' >&2
        return 1
    fi
}

case "${1:-}" in
    --stage-installer)
        [ "$#" -ge 2 ] && [ "$#" -le 3 ] || exit 2
        stage_installer "$2" "${3:-}"
        exit ;;
    --stage-gateway)
        [ "$#" -ge 2 ] && [ "$#" -le 3 ] || exit 2
        stage_gateway "$2" "${3:-}"
        exit ;;
    --stage-skill)
        [ "$#" -eq 1 ] || exit 2
        mkdir -p "$INSTALLER_DIST"
        build_skill_archive "$INSTALLER_DIST/latchet-skill.tar.gz"
        printf 'staged %s\n' "$INSTALLER_DIST/latchet-skill.tar.gz"
        exit ;;
    --stage-sbom)
        [ "$#" -eq 1 ] || exit 2
        stage_sbom
        exit ;;
    --finalize-installer)
        [ "$#" -eq 1 ] || exit 2
        finalize_installer
        exit ;;
    --package-helm)
        [ "$#" -ge 1 ] && [ "$#" -le 2 ] || exit 2
        package_helm "${2:-}"
        exit ;;
    --build-linux)
        # The lab builds its binaries in the same image the release uses.
        [ "$#" -ge 2 ] || exit 2
        shift
        cd "$ROOT"
        build_linux "$@"
        exit ;;
    -h|--help)
        sed -n '2,/^set -euo/p' "$0" | sed '$d'
        exit ;;
    '') ;;
    *) echo 'unknown option; see --help' >&2; exit 2 ;;
esac

cd "$ROOT"
rm -rf "${DIST:?}"
mkdir -p "$DIST/bin" "$DIST/sbom" "$DIST/bindings" "$DIST/systemd" "$DIST/launchd"

# glibc targets carry all three programs; the musl targets only the CLI, which
# is what small systems run. The server and relay run on ordinary servers.
for target in $TARGETS; do
    case "$target" in
        *-linux-gnu) packages=(-p latchet-cli -p latchet-server -p latchet-relay -p latchet-k8s-operator); names="latchet latchet-server latchet-relay latchet-k8s-operator" ;;
        *-linux-musl) packages=(-p latchet-cli); names="latchet" ;;
        *) echo "unsupported release target: $target" >&2; exit 2 ;;
    esac
    echo "building $target"
    build_linux "$target" "${packages[@]}"
    mkdir -p "$DIST/targets/$target"
    for name in $names; do
        cp "target/$target/release/$name" "$DIST/targets/$target/$name"
        chmod 0755 "$DIST/targets/$target/$name"
    done
done
host_target="$(uname -m)-unknown-linux-gnu"
if [ -d "$DIST/targets/$host_target" ]; then
    cp "$DIST/targets/$host_target"/* "$DIST/bin/"
fi

# The service units travel with the binaries: the lab installs them straight
# from this layout and a host admin copies them into /etc/systemd/system.
for unit in latchet latchet-server latchet-relay; do
    cp "packaging/systemd/$unit.service" "$DIST/systemd/$unit.service"
    chmod 0644 "$DIST/systemd/$unit.service"
done
cp packaging/launchd/com.latchet.daemon.plist "$DIST/launchd/com.latchet.daemon.plist"
chmod 0644 "$DIST/launchd/com.latchet.daemon.plist"

# The binding packages are owned by the binding workspaces; this script only
# calls their build scripts and collects what they produced. A tree that has not
# built them yet still gets binaries and a SBOM. SKIP_BINDINGS=1 packages the
# Rust artifacts only, which is enough for a server or relay image build.
if [ "${SKIP_BINDINGS:-}" != "1" ] && [ -x bindings/python/build.sh ]; then
    echo "building the Python wheel"
    if ! bash bindings/python/build.sh; then
        echo "warning: the Python wheel did not build; packaging continues without it" >&2
    fi
fi
if [ "${SKIP_BINDINGS:-}" != "1" ] && [ -x bindings/node/build.sh ]; then
    echo "building the Node package"
    if ! bash bindings/node/build.sh; then
        echo "warning: the Node package did not build; packaging continues without it" >&2
    fi
fi
for package in bindings/python/dist/*.whl bindings/node/dist/*.tgz; do
    [ -f "$package" ] || continue
    cp "$package" "$DIST/bindings/"
done

echo "writing the SBOM"
python3 scripts/sbom.py --output "$DIST/sbom/latchet.cdx.json"

echo "writing checksums"
(
    cd "$DIST"
    rm -f sha256sums.txt
    # The name filter keeps the output file out of the input list.
    # shellcheck disable=SC2094
    find . -type f ! -name sha256sums.txt -print0 | sort -z | xargs -0 sha256sum > sha256sums.txt
)

echo "artifacts:"
ls -lR "$DIST/targets"
ls -l "$DIST/bin" "$DIST/bindings" "$DIST/sbom" "$DIST/systemd" "$DIST/launchd" "$DIST/sha256sums.txt"
python3 "$ROOT/scripts/check-size-budgets.py" --budgets "$ROOT/scripts/size-budgets.json" --release-dir "$DIST"
