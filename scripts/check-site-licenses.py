#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the licenses of what the documentation site is built from and ships.

Usage: scripts/check-site-licenses.py [--site DIR] [--dist DIR] [--lock-only] [--self-test]

Two checks, both against site/package-lock.json:

  Shipped files. Everything in the built site that comes from a package is
  traced to that package (scripts through their source maps, styles, fonts and
  the search runtime by name). Each package must be under MIT, ISC,
  Apache-2.0, BSD-2-Clause, BSD-3-Clause or 0BSD; font files may also be
  OFL-1.1. An unrecognised file in _astro/ fails the check.

  Whole lock file. Every package in the lock must meet the same list, except
  the build-only packages named in BUILD_ONLY below. They are tools that never
  reach the output (a CSS minifier, an image library the build does not use,
  data tables). A package outside the list and not named there fails.

Standard library only.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHIPPED_OK = {"MIT", "ISC", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "0BSD"}
FONT_OK = SHIPPED_OK | {"OFL-1.1"}
FONT_PACKAGES = ("@fontsource-variable/inter", "@fontsource/jetbrains-mono")
# name pattern -> licenses the package may carry. None of these reaches the output.
BUILD_ONLY = {
    "lightningcss": {"MPL-2.0"},
    "lightningcss-*": {"MPL-2.0"},
    "@img/sharp-libvips-*": {"LGPL-3.0-or-later"},
    "@img/sharp-*": {"Apache-2.0", "Apache-2.0 AND LGPL-3.0-or-later", "Apache-2.0 AND LGPL-3.0-or-later AND MIT"},
    "common-ancestor-path": {"BlueOak-1.0.0"},
    "lru-cache": {"BlueOak-1.0.0"},
    "sax": {"BlueOak-1.0.0"},
    "mdn-data": {"CC0-1.0"},
    "argparse": {"Python-2.0"},
}
# Output files without a source map, and the packages they come from.
EXPRESSIVE_CODE = lambda name: name == "astro-expressive-code" or name.startswith("@expressive-code/")
PAGEFIND = lambda name: name == "pagefind" or name.startswith("@pagefind/")
STARLIGHT_STYLES = lambda name: name in ("@astrojs/starlight", "@pagefind/default-ui")


def license_ok(expression, allowed):
    """True when an SPDX expression is satisfied by the allowed licenses (OR: one, AND: all)."""
    expression = expression.replace("(", " ").replace(")", " ")
    for alternative in re.split(r"\s+OR\s+", expression.strip()):
        parts = [p for p in re.split(r"\s+AND\s+", alternative.strip()) if p]
        if parts and all(p in allowed for p in parts):
            return True
    return False


def load_lock(site):
    with open(os.path.join(site, "package-lock.json"), encoding="utf-8") as handle:
        lock = json.load(handle)
    packages = {}
    for key, value in lock["packages"].items():
        if not key:
            continue
        name = value.get("name") or key.split("node_modules/")[-1]
        license_value = value.get("license")
        if isinstance(license_value, dict):
            license_value = license_value.get("type")
        elif isinstance(license_value, list):
            parts = [item.get("type") if isinstance(item, dict) else str(item) for item in license_value if item]
            license_value = " OR ".join(p for p in parts if p)
        packages.setdefault(name, license_value or "UNKNOWN")
    return packages


def build_only_allows(name, license_value):
    return any(fnmatch.fnmatch(name, pattern) and license_value in licenses for pattern, licenses in BUILD_ONLY.items())


def lock_problems(packages):
    problems = []
    for name, license_value in sorted(packages.items()):
        if name in FONT_PACKAGES:
            if license_value != "OFL-1.1":
                problems.append("%s: font package under %s, expected OFL-1.1" % (name, license_value))
        elif not license_ok(license_value, SHIPPED_OK) and not build_only_allows(name, license_value):
            problems.append("%s: license %s is not on the list and the package is not a registered build-only tool" % (name, license_value))
    return problems


def package_of(source):
    found = re.findall(r"node_modules/((?:@[^/]+/)?[^/]+)", source)
    return found[-1] if found else None


def shipped_problems(packages, dist):
    problems = []
    traced = {}  # package -> why

    def need(name, why, allowed=SHIPPED_OK):
        traced.setdefault(name, why)
        license_value = packages.get(name)
        if license_value is None:
            problems.append("%s: shipped (%s) but missing from package-lock.json" % (name, why))
        elif not license_ok(license_value, allowed):
            problems.append("%s: ships (%s) under %s" % (name, why, license_value))

    asset_dir = os.path.join(dist, "_astro")
    for name in sorted(os.listdir(asset_dir)) if os.path.isdir(asset_dir) else []:
        stem, _, extension = name.partition(".")
        if extension.endswith(".map"):
            continue
        path = os.path.join(asset_dir, name)
        if name.endswith(".js"):
            map_path = path + ".map"
            if os.path.isfile(map_path):
                with open(map_path, encoding="utf-8") as handle:
                    sources = json.load(handle).get("sources", [])
                for source in sources:
                    package = package_of(source)
                    if package:
                        need(package, "script " + name)
            elif stem == "ec":
                for package in packages:
                    if EXPRESSIVE_CODE(package):
                        need(package, "script " + name)
            elif "astro_astro_type_script" in name:
                # A component script that only wraps one of Starlight's own; the build keeps no map for it.
                need("@astrojs/starlight", "script " + name)
            else:
                problems.append("_astro/" + name + ": script without a source map; cannot trace it to a package")
        elif name.endswith(".css"):
            for package in packages:
                if STARLIGHT_STYLES(package):
                    need(package, "styles " + name)
            if stem == "ec":
                for package in packages:
                    if EXPRESSIVE_CODE(package):
                        need(package, "styles " + name)
        elif name.endswith((".woff2", ".woff")):
            font = re.sub(r"\.[A-Za-z0-9_-]{6,12}(\.woff2?)$", r"\1", name)
            owners = [p for p in FONT_PACKAGES if os.path.exists(os.path.join(ROOT, "site", "node_modules", p, "files", font))]
            if not owners:
                problems.append("_astro/" + name + ": font file not found in any registered font package")
            for owner in owners:
                need(owner, "font " + name, FONT_OK)
        elif name.endswith(".svg"):
            continue  # the project's own logo
        else:
            problems.append("_astro/" + name + ": unrecognised file type; add it to the tracing rules")
    if os.path.isdir(os.path.join(dist, "pagefind")):
        for package in packages:
            if PAGEFIND(package):
                need(package, "search runtime")
    return problems, traced


def self_test():
    assert license_ok("MIT", SHIPPED_OK)
    assert license_ok("(MIT OR GPL-3.0-only)", SHIPPED_OK)
    assert not license_ok("MIT AND LGPL-3.0-or-later", SHIPPED_OK)
    assert not license_ok("GPL-3.0-only", SHIPPED_OK)
    assert not license_ok("OFL-1.1", SHIPPED_OK) and license_ok("OFL-1.1", FONT_OK)
    problems = lock_problems({"left-pad": "WTFPL", "lightningcss": "MPL-2.0", "mdn-data": "CC0-1.0", "sax": "ISC", "other": "MPL-2.0"})
    assert [p.split(":")[0] for p in problems] == ["left-pad", "other"], problems
    assert lock_problems({"lru-cache": "GPL-3.0-only"})
    assert lock_problems({"@fontsource/jetbrains-mono": "MIT"})
    assert not lock_problems({"argparse": "Python-2.0"})
    assert license_ok("MIT OR Apache2", SHIPPED_OK)
    print("check-site-licenses: self-test passed")
    return 0


def main(argv):
    site = os.path.join(ROOT, "site")
    dist = os.path.join(ROOT, "target", "site")
    lock_only = False
    args = argv[1:]
    while args:
        arg = args.pop(0)
        if arg in ("-h", "--help"):
            print(__doc__.strip())
            return 0
        if arg == "--self-test":
            return self_test()
        if arg == "--site" and args:
            site = os.path.abspath(args.pop(0))
        elif arg == "--dist" and args:
            dist = os.path.abspath(args.pop(0))
        elif arg == "--lock-only":
            lock_only = True
        else:
            print("unknown argument: " + arg, file=sys.stderr)
            return 2
    packages = load_lock(site)
    problems = lock_problems(packages)
    traced = {}
    if not lock_only:
        more, traced = shipped_problems(packages, dist)
        problems += more
    print("check-site-licenses: %d packages in the lock, %d traced into the output" % (len(packages), len(traced)))
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
