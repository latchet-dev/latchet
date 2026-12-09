#!/usr/bin/env python3
"""Write the third-party license notice that ships next to the binaries.

Usage: scripts/third-party.py --metadata FILE --deny FILE [--version VERSION]
                              [--output FILE]

The list of components and their license expressions comes from the
"cargo metadata --locked" document the packaging run already wrote; the license
check result comes from the JSON diagnostics of "cargo deny check licenses".
Both inputs are fixed for a given lock file, so the notice has no timestamps and
two builds of the same commit write the same bytes.
"""

import argparse
import json
import sys


def load_metadata(path):
    with open(path) as handle:
        return json.load(handle)


def load_deny(path):
    summary = None
    errors = 0
    with open(path) as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get("type") == "summary":
                summary = record.get("fields", {}).get("licenses")
            elif record.get("type") == "diagnostic":
                if record.get("fields", {}).get("severity") == "error":
                    errors += 1
    if summary is not None:
        errors = max(errors, summary.get("errors", 0))
    else:
        summary = {"errors": errors, "warnings": 0, "notes": 0}
    return errors, summary


def cell(text):
    return text.replace("|", "\\|")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--deny", required=True)
    parser.add_argument("--output", default="-")
    parser.add_argument("--version", default=None)
    args = parser.parse_args()

    metadata = load_metadata(args.metadata)
    errors, summary = load_deny(args.deny)
    if errors:
        raise SystemExit(f"cargo deny check licenses reported {errors} error(s)")

    members = set(metadata["workspace_members"])
    packages = metadata["packages"]
    workspace = sorted((package for package in packages if package["id"] in members), key=lambda item: item["name"])
    third_party = sorted(
        (package for package in packages if package["id"] not in members),
        key=lambda item: (item["name"], item["version"]),
    )
    if args.version:
        version = args.version
    else:
        version = workspace[0]["version"] if len({package["version"] for package in workspace}) == 1 else ""

    lines = []
    lines.append("# Third-party licenses")
    lines.append("")
    title = "Latchet " + version if version else "Latchet"
    lines.append(f"This release of {title} contains the third-party components listed")
    lines.append(f"below ({len(third_party)} components, {len(workspace)} Latchet crates). The list and")
    lines.append("the license expressions come from the locked Cargo metadata used for the build.")
    lines.append("")
    lines.append("The complete license text of each third-party component is in that component's")
    lines.append("source distribution, which cargo keeps in the registry cache of the build machine.")
    lines.append("Latchet itself is covered by LICENSE-APACHE for the Apache-2.0 crates and by")
    lines.append("LICENSE-AGPL for the AGPL-3.0-only control server and relay; each archive carries")
    lines.append("the texts that apply to the binaries it contains, and NOTICE lists them.")
    lines.append("")
    check_line = (
        "License check: cargo deny check licenses passed for this dependency set "
        f"({summary.get('errors', 0)} errors, {summary.get('warnings', 0)} warnings, "
        f"{summary.get('notes', 0)} notes)."
    )
    lines.append(check_line)
    lines.append("")
    lines.append("## Third-party components")
    lines.append("")
    lines.append("| Component | Version | License |")
    lines.append("| --- | --- | --- |")
    for package in third_party:
        license_text = package.get("license") or "unreported"
        lines.append(f"| {cell(package['name'])} | {cell(package['version'])} | {cell(license_text)} |")
    lines.append("")
    lines.append("## Latchet crates")
    lines.append("")
    lines.append("| Crate | License |")
    lines.append("| --- | --- |")
    for package in workspace:
        license_text = package.get("license") or "unreported"
        lines.append(f"| {cell(package['name'])} | {cell(license_text)} |")
    lines.append("")
    text = "\n".join(lines)

    if args.output == "-":
        sys.stdout.write(text)
    else:
        with open(args.output, "w") as handle:
            handle.write(text)
    sys.stderr.write(f"wrote {len(third_party)} third-party components and {len(workspace)} Latchet crates\n")


if __name__ == "__main__":
    main()
