#!/usr/bin/env python3
"""Write a CycloneDX SBOM for the Rust workspace dependency closure.

Usage: scripts/sbom.py [--output FILE] [--metadata FILE] [--manifest-path PATH]
                       [--version VERSION]

The license of every component comes from the package metadata cargo already
resolves, so the SBOM cannot disagree with the build about versions or licenses.
The output has no timestamps and no paths, so two builds of the same commit
write the same bytes.
"""

import argparse
import json
import re
import subprocess
import sys

# A single SPDX identifier. Expressions with operators, parentheses or the legacy
# cargo "A/B" dual-license form are written as an SPDX expression instead.
SPDX_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+-]*$")


def cargo_metadata(manifest_path):
    command = ["cargo", "metadata", "--format-version", "1", "--locked"]
    if manifest_path:
        command += ["--manifest-path", manifest_path]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        raise SystemExit("cargo metadata failed")
    return json.loads(result.stdout)


def normalize_license(expression):
    # Cargo allows the old "A/B" spelling for a dual license; SPDX writes it as
    # "A OR B". Packages still use it, so translate before emitting.
    if "/" in expression and not any(token in expression for token in [" OR ", " AND ", " WITH ", "("]):
        return " OR ".join(part.strip() for part in expression.split("/"))
    return expression


def license_entry(expression):
    if not expression:
        return []
    expression = normalize_license(expression)
    if not SPDX_ID.match(expression):
        return [{"expression": expression}]
    return [{"license": {"id": expression}}]


def component(package):
    return {
        "type": "library",
        "name": package["name"],
        "version": package["version"],
        "purl": f"pkg:cargo/{package['name']}@{package['version']}",
        "licenses": license_entry(package.get("license")),
    }


def workspace_version(metadata):
    members = set(metadata["workspace_members"])
    versions = {package["version"] for package in metadata["packages"] if package["id"] in members}
    if len(versions) != 1:
        raise SystemExit("the workspace crates do not share one version: " + ", ".join(sorted(versions)))
    return versions.pop()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="-")
    parser.add_argument("--metadata", default=None, help="read cargo metadata from this file instead of running cargo")
    parser.add_argument("--manifest-path", default=None)
    parser.add_argument("--version", default=None, help="version of the product component (default: the workspace version)")
    args = parser.parse_args()

    if args.metadata:
        with open(args.metadata) as handle:
            metadata = json.load(handle)
    else:
        metadata = cargo_metadata(args.manifest_path)
    workspace_names = {package["name"] for package in metadata["packages"] if package["id"] in metadata["workspace_members"]}
    version = args.version or workspace_version(metadata)
    components = [component(package) for package in metadata["packages"]]
    # The product component is the SDK crate itself; listing it twice would make
    # the document ambiguous about what it describes.
    components = [entry for entry in components if (entry["name"], entry["version"]) != ("latchet", version)]
    components.sort(key=lambda item: (item["name"], item["version"]))

    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": [{"vendor": "scripts/sbom.py", "name": "latchet-sbom"}],
            "component": {
                "type": "application",
                "name": "latchet",
                "version": version,
                "licenses": [{"expression": "Apache-2.0 OR AGPL-3.0-only"}],
            },
        },
        "components": components,
    }
    text = json.dumps(document, indent=2) + "\n"
    if args.output == "-":
        sys.stdout.write(text)
    else:
        with open(args.output, "w") as handle:
            handle.write(text)
    sys.stderr.write(f"wrote {len(components)} components ({len(workspace_names)} workspace crates)\n")


if __name__ == "__main__":
    main()
