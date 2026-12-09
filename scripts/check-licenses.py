#!/usr/bin/env python3
"""Keep the AGPL-3.0 code apart from the Apache-2.0 code.

Usage: scripts/check-licenses.py

The license follows the directory: the packages under AGPL_DIRS are
AGPL-3.0-only and every Rust source file in them starts with that SPDX line;
everything else is Apache-2.0. An Apache-2.0 package must never depend on an
AGPL package, in any dependency table (normal, dev, build, per target, or
inherited from the workspace), so the Apache crates build and ship without
the server. Every package in crates/ states its license.
Exits non-zero and lists each problem.
"""

import subprocess
import sys
import tomllib
from pathlib import Path, PurePosixPath

AGPL = "AGPL-3.0-only"
APACHE = "Apache-2.0"
AGPL_DIRS = ("crates/latchet-server", "crates/latchet-relay", "lab/evil-server")
SPDX_AGPL = f"// SPDX-License-Identifier: {AGPL}"
# Vendored upstream source keeps its own license and has no path to our crates.
SKIP_PREFIXES = ("third_party/",)
DEP_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")


def tracked(root, *patterns):
    out = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z", "--", *patterns])
    return [name for name in out.decode().split("\0") if name and not name.startswith(SKIP_PREFIXES)]


def in_agpl_dir(path):
    return any(path == d or path.startswith(d + "/") for d in AGPL_DIRS)


def dependency_tables(manifest):
    for table in DEP_TABLES:
        yield manifest.get(table, {})
    for target in manifest.get("target", {}).values():
        for table in DEP_TABLES:
            yield target.get(table, {})


def workspace_root(root, directory):
    """The manifest of the workspace a package belongs to, if any."""
    for parent in [directory, *directory.parents]:
        manifest = root / parent / "Cargo.toml"
        if manifest.is_file() and "workspace" in tomllib.loads(manifest.read_text()):
            return parent
        if parent == PurePosixPath("."):
            break
    return None


def main():
    root = Path.cwd()
    problems = []
    packages = {}
    for name in tracked(root, "Cargo.toml", "*/Cargo.toml"):
        manifest = tomllib.loads((root / name).read_text())
        if "package" not in manifest:
            continue
        directory = PurePosixPath(name).parent
        license = manifest["package"].get("license")
        workspace = workspace_root(root, directory)
        if isinstance(license, dict) and license.get("workspace") and workspace is not None:
            ws = tomllib.loads((root / workspace / "Cargo.toml").read_text())
            license = ws.get("workspace", {}).get("package", {}).get("license")
        packages[directory.as_posix()] = {
            "manifest": manifest,
            "name": manifest["package"]["name"],
            "license": license,
            "workspace": workspace,
        }

    agpl_names = set()
    for directory, package in packages.items():
        license = package["license"]
        if in_agpl_dir(directory):
            if license != AGPL:
                problems.append(f"{directory}/Cargo.toml: license must be {AGPL!r} in this directory, not {license!r}")
            agpl_names.add(package["name"])
        elif license is not None and "AGPL" in license:
            problems.append(f"{directory}/Cargo.toml: {license!r} outside the AGPL directories {', '.join(AGPL_DIRS)}")
        elif license is None and directory.startswith("crates/"):
            problems.append(f"{directory}/Cargo.toml: no license")
        elif license not in (None, APACHE) and not in_agpl_dir(directory):
            problems.append(f"{directory}/Cargo.toml: license {license!r}; Apache-2.0 code says {APACHE!r}")

    for directory, package in packages.items():
        if in_agpl_dir(directory):
            continue
        ws_deps = {}
        if package["workspace"] is not None:
            ws = tomllib.loads((root / package["workspace"] / "Cargo.toml").read_text())
            ws_deps = ws.get("workspace", {}).get("dependencies", {})
        for table in dependency_tables(package["manifest"]):
            for key, spec in table.items():
                spec = spec if isinstance(spec, dict) else {"version": spec}
                base = directory
                if spec.get("workspace"):
                    spec = ws_deps.get(key, {})
                    spec = spec if isinstance(spec, dict) else {"version": spec}
                    base = package["workspace"].as_posix()
                target_name = spec.get("package", key)
                target_dir = None
                if "path" in spec:
                    target_dir = (root / base / spec["path"]).resolve().relative_to(root.resolve()).as_posix()
                if target_name in agpl_names or (target_dir is not None and in_agpl_dir(target_dir)):
                    problems.append(f"{directory}/Cargo.toml: depends on the AGPL package {target_name!r}")

    for name in tracked(root, "*.rs"):
        first = (root / name).read_text(encoding="utf-8").split("\n", 1)[0]
        if in_agpl_dir(name) and first != SPDX_AGPL:
            problems.append(f"{name}: first line must be {SPDX_AGPL!r}")
        elif not in_agpl_dir(name) and "AGPL" in first:
            problems.append(f"{name}: AGPL header outside the AGPL directories")

    for problem in problems:
        print(problem, file=sys.stderr)
    if not problems:
        print(f"licenses: {len(packages)} packages, AGPL only in {', '.join(AGPL_DIRS)}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
