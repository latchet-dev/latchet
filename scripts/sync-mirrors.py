#!/usr/bin/env python3
"""Generate the mirror repositories from a commit of this repository.

Usage: scripts/sync-mirrors.sh [--rev REV] [--libs DIR] [--commit] OUT

Writes latchet-go, latchet-docs and latchet-skills under OUT, as listed in
scripts/mirrors/manifest.txt. OUT/<mirror> is either missing (a new repository
is started) or a clone of that mirror, whose files are replaced (deletions
included). The files come from REV (default HEAD), not from the working tree.
Every mirror is linted like this repository before anything is written to Git.
With --commit each changed mirror gets one signed commit made with $MIRROR_GIT
(default git). Nothing is pushed.

With --libs DIR the latchet-go mirror also gets the prebuilt static libraries
DIR/<goos>_<goarch>/liblatchet_ffi.a in lib/, with lib/SHA256SUMS and lib/SOURCE
(the revision they were built from), so that `go get` followed by `go build`
needs no Rust toolchain. They are about 50 MiB per release, so they belong in the
commit a release tag points at, not on main: sync main without --libs, check
out the mirror detached, run this again with --libs --commit, and tag that
commit. A sync without --libs leaves no lib/ behind.
"""

import argparse
import hashlib
import importlib.util
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("public_lint", HERE / "lint-public.py")
lint = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lint)

MIRRORS = ("latchet-go", "latchet-docs", "latchet-skills")
TEMPLATES = "scripts/mirrors"
# Every mirror gets these, from TEMPLATES.
COMMON = {"CONTRIBUTING.md": "CONTRIBUTING.md.in", ".gitignore": "gitignore", "Makefile": "Makefile"}
# The AGPL-3.0 code never goes into a mirror.
NEVER = ("crates/latchet-server/", "crates/latchet-relay/", "lab/")


def git(*args, cwd, **kwargs):
    return subprocess.run(["git", *args], cwd=cwd, check=True, **kwargs)


def tree(root, rev):
    """Mode of every file at rev."""
    out = git("ls-tree", "-r", "-z", rev, cwd=root, capture_output=True).stdout.decode()
    files = {}
    for record in out.split("\0"):
        if record:
            meta, name = record.split("\t", 1)
            mode, kind, _ = meta.split()
            if kind == "blob":
                files[name] = mode
    return files


def plan(root, files):
    """Destination -> source for each mirror, after checking the manifest."""
    entries = {mirror: [] for mirror in MIRRORS}
    for n, raw in enumerate((root / TEMPLATES / "manifest.txt").read_text().splitlines(), 1):
        if not raw or raw.startswith("#"):
            continue
        mirror, source, *rest = raw.split("\t")
        if mirror not in entries or len(rest) > 1:
            raise ValueError(f"manifest.txt:{n}: invalid line {raw!r}")
        entries[mirror].append((n, source, rest[0] if rest else None))
    result = {}
    for mirror, lines in entries.items():
        excluded = {lint.relative_path(source[1:]) for _, source, _ in lines if source.startswith("-")}
        out = {}
        covered = set()

        def add(destination, source, n):
            if destination in out:
                raise ValueError(f"manifest.txt:{n}: {mirror} gets {destination} twice")
            out[destination] = source

        for n, source, destination in lines:
            if source.startswith("-"):
                continue
            if source.endswith("/"):
                prefix = lint.relative_path(source.rstrip("/")) + "/"
                target = "" if destination in (None, "./") else destination
                if target and not target.endswith("/"):
                    raise ValueError(f"manifest.txt:{n}: a directory maps to a directory ending in /")
                below = sorted(name for name in files if name.startswith(prefix))
                if not below:
                    raise ValueError(f"manifest.txt:{n}: nothing tracked below {prefix}")
                for name in below:
                    if name in excluded:
                        covered.add(name)
                        continue
                    add(target + name[len(prefix):] if destination is not None else name, name, n)
            else:
                source = lint.relative_path(source)
                if source not in files:
                    raise ValueError(f"manifest.txt:{n}: {source} is not tracked")
                add(lint.relative_path(destination) if destination else source, source, n)
        if excluded - covered:
            raise ValueError(f"{mirror}: excluded paths outside its directories: {sorted(excluded - covered)}")
        for destination, template in COMMON.items():
            add(destination, f"{TEMPLATES}/{template}", 0)
        add(".github/workflows/ci.yml", f"{TEMPLATES}/{mirror}/ci.yml", 0)
        leaked = sorted(source for source in out.values() if source.startswith(NEVER))
        if leaked:
            raise ValueError(f"{mirror}: never-mirrored paths: {leaked}")
        result[mirror] = out
    return result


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


def select_workspace(native):
    """Keep only the workspace members that were copied, and their lock entries."""
    manifest = native / "Cargo.toml"

    def select(match):
        lines = match[1].splitlines(keepends=True)
        return "members = [" + "".join(line for line in lines if not line.strip() or
                                        (native / line.strip().strip(',"') / "Cargo.toml").is_file()) + "]"

    manifest.write_text(re.sub(r"(?m)^members = \[([^\]]*)\]", select, manifest.read_text(), count=1))
    lock = native / "Cargo.lock"
    prologue, *blocks = lock.read_text().split("\n[[package]]")
    local = {path.parent.name for path in native.glob("crates/*/Cargo.toml")}
    local |= {path.parent.name for path in native.glob("third_party/*/Cargo.toml")}
    blocks = [block for block in blocks if "source = " in block or
              re.search(r'^name = "([^"]+)"', block, re.M)[1] in local]
    lock.write_text("\n[[package]]".join([prologue, *blocks]))


# The platforms the Go binding has link settings for (bindings/go/link_base.go).
GO_PLATFORMS = ("linux_amd64", "linux_arm64", "linux_riscv64", "darwin_amd64", "darwin_arm64")
ARCHIVE = "liblatchet_ffi.a"


def add_libs(checkout, libs, rev):
    """Copy the prebuilt archives into checkout/lib and record what they are."""
    found = {}
    for entry in sorted(libs.iterdir()) if libs.is_dir() else ():
        archive = entry / ARCHIVE
        if entry.name not in GO_PLATFORMS and archive.exists():
            raise ValueError(f"{archive}: {entry.name} is not a platform of the Go binding")
        if entry.name in GO_PLATFORMS and archive.is_file():
            found[entry.name] = archive
    if not found:
        raise ValueError(f"{libs}: no <goos>_<goarch>/{ARCHIVE} found")
    # Each archive says which commit its build job ran at; a library built from
    # any other commit than the mirrored one must not be published as its binary.
    expected = f"latchet-dev/latchet@{rev}"
    for platform, archive in found.items():
        marker = archive.parent / "SOURCE"
        if not marker.is_file():
            raise ValueError(f"{marker}: missing; the build job records the commit it built")
        built = marker.read_text().strip()
        if built != expected:
            raise ValueError(f"{marker}: {platform} was built from {built}, not {expected}")
    sums = []
    for platform, archive in found.items():
        data = archive.read_bytes()
        if not data.startswith(b"!<arch>\n"):
            raise ValueError(f"{archive}: not a static library")
        destination = checkout / "lib" / platform / ARCHIVE
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        sums.append(f"{hashlib.sha256(data).hexdigest()}  lib/{platform}/{ARCHIVE}\n")
    (checkout / "lib" / "SHA256SUMS").write_text("".join(sums))
    (checkout / "lib" / "SOURCE").write_text(f"{expected}\n")
    return sorted(found)


def write(checkout, source_root, files, modes):
    if (checkout / ".git").is_dir():
        for entry in checkout.iterdir():
            if entry.name == ".git":
                continue
            if entry.is_dir() and not entry.is_symlink():
                shutil.rmtree(entry)
            else:
                entry.unlink()
    elif checkout.exists() and any(checkout.iterdir()):
        raise ValueError(f"{checkout} is neither empty nor a Git clone")
    else:
        checkout.mkdir(parents=True, exist_ok=True)
        git("init", "-q", "-b", "main", cwd=checkout)
    for destination, source in files.items():
        path = checkout / destination
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source_root / source, path)
        path.chmod(0o755 if modes[source] == "100755" else 0o644)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rev", default="HEAD", help="commit to mirror (default HEAD)")
    parser.add_argument("--libs", type=Path, help="directory of prebuilt Go archives, <goos>_<goarch>/liblatchet_ffi.a")
    parser.add_argument("--commit", action="store_true", help="commit each changed mirror with $MIRROR_GIT")
    parser.add_argument("out", type=Path, help="directory holding one directory per mirror")
    args = parser.parse_args()
    root = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], cwd=HERE, text=True).strip())
    try:
        rev = git("rev-parse", "--verify", f"{args.rev}^{{commit}}", cwd=root, capture_output=True, text=True).stdout.strip()
        modes = tree(root, rev)
        mirrors = plan(root, modes)
        with tempfile.TemporaryDirectory() as tmp:
            source_root = Path(tmp)
            archive = git("archive", "--format=tar", rev, cwd=root, capture_output=True).stdout
            with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
                tar.extractall(source_root, filter="data")
            for mirror, files in mirrors.items():
                checkout = args.out.resolve() / mirror
                write(checkout, source_root, files, modes)
                libs = []
                if mirror == "latchet-go":
                    select_workspace(checkout / "native")
                    if args.libs:
                        libs = add_libs(checkout, args.libs.resolve(), rev)
                errors = list(lint.content_errors(checkout, files))
                errors += list(lint.link_errors(checkout, {name: name for name in files}, generated=()))
                if errors:
                    raise ValueError("\n".join(f"{mirror}: {error}" for error in errors))
                print(f"{mirror}: {len(files)} files in {checkout}")
                if not args.commit:
                    continue
                mirror_git = os.environ.get("MIRROR_GIT", "git").split()
                subprocess.run([*mirror_git, "-C", str(checkout), "add", "--all"], check=True)
                if libs:
                    subprocess.run([*mirror_git, "-C", str(checkout), "add", "--force", "lib"], check=True)
                if subprocess.run(["git", "-C", str(checkout), "diff", "--cached", "--quiet"]).returncode == 0:
                    print(f"{mirror}: no change")
                    continue
                subject = git("log", "-1", "--format=%s", rev, cwd=root, capture_output=True, text=True).stdout.strip()
                message = f"Sync with latchet-dev/latchet@{rev[:12]}\n\nUp to: {subject}\n"
                if libs:
                    message += f"Prebuilt libraries: {', '.join(libs)}\n"
                subprocess.run([*mirror_git, "-C", str(checkout), "commit", "--quiet", "-S", "-m", message], check=True)
                print(f"{mirror}: committed; push it with git -C {checkout} push origin main")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"sync-mirrors: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
