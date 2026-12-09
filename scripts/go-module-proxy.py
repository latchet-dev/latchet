#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Turn a directory that holds a Go module into a file-based module proxy.

Usage: scripts/go-module-proxy.py MODULE_DIR VERSION OUT

`GOPROXY=file://OUT GOSUMDB=off go get <module>@VERSION` then fetches the module
the way `go get` fetches a published one: from a module zip, which the go
command checks against its size and path rules. CI uses it to prove that the
latchet-go module, with its prebuilt libraries, builds on a machine that has
only Go and a C compiler.
"""

import json
import re
import sys
import zipfile
from pathlib import Path

SKIPPED_DIRS = {".git", ".hg", ".bzr", ".svn", "vendor"}


def module_path(go_mod):
    match = re.search(r"(?m)^module\s+(\S+)\s*$", go_mod.read_text())
    if not match:
        raise ValueError(f"{go_mod}: no module line")
    return match[1]


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    source, version, out = Path(argv[0]).resolve(), argv[1], Path(argv[2]).resolve()
    if not re.fullmatch(r"v\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?", version):
        raise ValueError(f"{version}: not a semantic version with a v prefix")
    path = module_path(source / "go.mod")
    base = out / path / "@v"
    base.mkdir(parents=True, exist_ok=True)
    nested = {p.parent for p in source.rglob("go.mod") if p.parent != source}
    with zipfile.ZipFile(base / f"{version}.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for file in sorted(source.rglob("*")):
            relative = file.relative_to(source)
            if not file.is_file() or SKIPPED_DIRS & set(relative.parts):
                continue
            if any(parent in nested for parent in file.parents):
                continue
            archive.write(file, f"{path}@{version}/{relative.as_posix()}")
    (base / f"{version}.mod").write_bytes((source / "go.mod").read_bytes())
    (base / f"{version}.info").write_text(json.dumps({"Version": version, "Time": "2026-01-01T00:00:00Z"}))
    (base / "list").write_text(version + "\n")
    print(f"{path}@{version} in {base}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError) as error:
        print(f"go-module-proxy: {error}", file=sys.stderr)
        sys.exit(1)
