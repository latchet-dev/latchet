#!/usr/bin/env python3
"""Check that every shipped package carries the workspace version.

Usage: python3 scripts/check-versions.py

The node reports its version to the control plane, which compares it with the
release it recommends; a binding or crate that drifts would be told to upgrade
to the version it already runs. Every shipped binary, crate, and language SDK
must share one clean SemVer version (`X.Y.Z` or `X.Y.Z-rc.N`). Python writes
`X.Y.ZrcN` in pyproject.toml for Cargo/npm `X.Y.Z-rc.N`.

It also checks that the lists of crates to publish name every crate after the
ones it needs: crates.io refuses a crate whose dependency is not there yet.
"""
import json
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
SEMVER_RE = re.compile(r"^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-rc\.(?:[1-9]\d*|0))?$")


def cargo_version(path):
    data = tomllib.loads((ROOT / path).read_text(encoding="utf-8"))
    if "workspace" in data and "package" in data["workspace"]:
        return data["workspace"]["package"]["version"]
    return data["package"]["version"]


def python_version(path):
    version = tomllib.loads((ROOT / path).read_text(encoding="utf-8"))["project"]["version"]
    return re.sub(r"(\d+\.\d+\.\d+)rc(\d+)$", r"\1-rc.\2", version)


def gradle_version(path):
    text = (ROOT / path).read_text(encoding="utf-8")
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"\s*$', text)
    return match[1] if match else None


def go_version(path):
    text = (ROOT / path).read_text(encoding="utf-8")
    match = re.search(r'(?m)^const nodeVersion = "([^"]+)"$', text)
    return match[1] if match else None


def go_readme_version(path):
    text = (ROOT / path).read_text(encoding="utf-8")
    match = re.search(r"`go get latchet\.dev/latchet@v([^`\s]+)`", text)
    return match[1] if match else None


def naming_constant(name):
    text = (ROOT / "NAMING.md").read_text(encoding="utf-8")
    match = re.search(rf'(?m)^\|\s*`{re.escape(name)}`\s*\|\s*([^|\s]+)\s*\|', text)
    return match[1] if match else None


def kubernetes_image_version(path, expected_repo):
    text = (ROOT / path).read_text(encoding="utf-8")
    match = re.search(r'(?m)^\s*image:\s*(\S+)\s*$', text)
    if not match:
        return None
    image = match[1]
    prefix = f"{expected_repo}:"
    if not image.startswith(prefix):
        return f"wrong image repo {image!r} (expected {prefix}<version>)"
    return image[len(prefix):]


def helm_chart_versions(path):
    text = (ROOT / path).read_text(encoding="utf-8")
    ver = re.search(r'(?m)^version:\s*["\']?([^"\'\s]+)["\']?\s*$', text)
    app = re.search(r'(?m)^appVersion:\s*["\']?([^"\'\s]+)["\']?\s*$', text)
    return (ver[1] if ver else None, app[1] if app else None)


def helm_values_repo(path, expected_repo):
    text = (ROOT / path).read_text(encoding="utf-8")
    match = re.search(r'(?m)^\s*repository:\s*(\S+)\s*$', text)
    if not match:
        return "missing image.repository"
    if match[1] != expected_repo:
        return f"wrong image repo {match[1]!r} (expected {expected_repo!r})"
    return "ok"


def compose_service_image_version(path, service_name, expected_repo):
    text = (ROOT / path).read_text(encoding="utf-8")
    block = re.search(
        rf'(?ms)^  {re.escape(service_name)}:\s*\n(.*?)(?=^  [\w-]+:|\Z)',
        text,
    )
    if not block:
        return f"missing service {service_name!r}"
    match = re.search(r'(?m)^\s*image:\s*(\S+)\s*$', block[1])
    if not match:
        return f"service {service_name!r} missing image"
    image = match[1]
    prefix = f"{expected_repo}:"
    if not image.startswith(prefix):
        return f"service {service_name!r} has wrong image repo {image!r} (expected {prefix}<version>)"
    return image[len(prefix):]


PUBLISH_LISTS = (
    "scripts/publish-crates.sh",
    "scripts/crates-dry-run.sh",
    ".github/workflows/release-packages.yml",
    "scripts/verify-release.sh",
)


def publish_order_problems():
    problems = []
    for path in PUBLISH_LISTS:
        text = (ROOT / path).read_text(encoding="utf-8")
        lists = re.findall(
            r'(?:CRATES="|for crate in )(latchet-proto [a-z -]+)', text.replace("\\\n", " ")
        )
        if not lists:
            problems.append(f"{path}: the list of crates to publish was not found")
        for crates in (found.split() for found in lists):
            for place, crate in enumerate(crates):
                manifest = tomllib.loads(
                    (ROOT / f"crates/{crate}/Cargo.toml").read_text(encoding="utf-8")
                )
                for name, needs in manifest.get("dependencies", {}).items():
                    if isinstance(needs, dict) and "path" in needs and name not in crates[:place]:
                        problems.append(f"{path}: {crate} is listed before {name}, which it needs")
    return problems


def main():
    expected = cargo_version("Cargo.toml")
    problems = []
    if not SEMVER_RE.match(expected):
        problems.append(
            f"Cargo.toml workspace version {expected!r} must match X.Y.Z or X.Y.Z-rc.N"
        )
    container_image = naming_constant("CONTAINER_IMAGE")
    operator_image = naming_constant("OPERATOR_IMAGE")
    server_image = naming_constant("SERVER_IMAGE")
    relay_image = naming_constant("RELAY_IMAGE")
    helm_chart_oci = naming_constant("HELM_CHART_OCI")
    operator_helm_chart_oci = naming_constant("OPERATOR_HELM_CHART_OCI")
    if not container_image:
        problems.append("NAMING.md is missing CONTAINER_IMAGE")
    if not operator_image:
        problems.append("NAMING.md is missing OPERATOR_IMAGE")
    if not server_image:
        problems.append("NAMING.md is missing SERVER_IMAGE")
    if not relay_image:
        problems.append("NAMING.md is missing RELAY_IMAGE")
    if not helm_chart_oci or not helm_chart_oci.startswith("oci://"):
        problems.append("NAMING.md is missing valid HELM_CHART_OCI")
    if not operator_helm_chart_oci or not operator_helm_chart_oci.startswith("oci://"):
        problems.append("NAMING.md is missing valid OPERATOR_HELM_CHART_OCI")
    chart_ver, chart_app_ver = helm_chart_versions("packaging/helm/latchet/Chart.yaml")
    op_chart_ver, op_chart_app_ver = helm_chart_versions(
        "packaging/helm/latchet-operator/Chart.yaml"
    )
    if container_image:
        repo_status = helm_values_repo("packaging/helm/latchet/values.yaml", container_image)
        if repo_status != "ok":
            problems.append(f"packaging/helm/latchet/values.yaml: {repo_status}")
    if operator_image:
        op_repo_status = helm_values_repo(
            "packaging/helm/latchet-operator/values.yaml", operator_image
        )
        if op_repo_status != "ok":
            problems.append(f"packaging/helm/latchet-operator/values.yaml: {op_repo_status}")
    found = {
        "bindings/python/Cargo.toml": cargo_version("bindings/python/Cargo.toml"),
        "bindings/python/pyproject.toml": python_version("bindings/python/pyproject.toml"),
        "bindings/node/Cargo.toml": cargo_version("bindings/node/Cargo.toml"),
        "bindings/node/package.json": json.loads(
            (ROOT / "bindings/node/package.json").read_text(encoding="utf-8")
        )["version"],
        "bindings/go/version.go": go_version("bindings/go/version.go"),
        "bindings/go/README.md": go_readme_version("bindings/go/README.md"),
        "bindings/kotlin/jvm/build.gradle.kts": gradle_version(
            "bindings/kotlin/jvm/build.gradle.kts"
        ),
        "bindings/kotlin/android/build.gradle.kts": gradle_version(
            "bindings/kotlin/android/build.gradle.kts"
        ),
        "packaging/kubernetes/latchet.yaml": (
            kubernetes_image_version("packaging/kubernetes/latchet.yaml", container_image)
            if container_image
            else None
        ),
        "packaging/helm/latchet/Chart.yaml (version)": chart_ver,
        "packaging/helm/latchet/Chart.yaml (appVersion)": chart_app_ver,
        "packaging/helm/latchet-operator/Chart.yaml (version)": op_chart_ver,
        "packaging/helm/latchet-operator/Chart.yaml (appVersion)": op_chart_app_ver,
        "packaging/docker/compose-node.yml": (
            kubernetes_image_version("packaging/docker/compose-node.yml", container_image)
            if container_image
            else None
        ),
        "packaging/docker/compose-sidecar.yml": (
            kubernetes_image_version("packaging/docker/compose-sidecar.yml", container_image)
            if container_image
            else None
        ),
        "packaging/docker/compose.yml (server)": (
            compose_service_image_version("packaging/docker/compose.yml", "server", server_image)
            if server_image
            else None
        ),
        "packaging/docker/compose.yml (relay)": (
            compose_service_image_version("packaging/docker/compose.yml", "relay", relay_image)
            if relay_image
            else None
        ),
        "examples/private-database/compose.yml (server)": (
            compose_service_image_version("examples/private-database/compose.yml", "server", server_image)
            if server_image
            else None
        ),
        "examples/private-database/compose.yml (db-node)": (
            compose_service_image_version("examples/private-database/compose.yml", "db-node", container_image)
            if container_image
            else None
        ),
        "packaging/docker/compose.yml (cli-tun)": (
            compose_service_image_version("packaging/docker/compose.yml", "cli-tun", container_image)
            if container_image
            else None
        ),
    }
    for manifest in sorted(ROOT.glob("crates/*/Cargo.toml")):
        rel = manifest.relative_to(ROOT).as_posix()
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        pkg_version = data.get("package", {}).get("version")
        if pkg_version == {"workspace": True}:
            found[rel] = expected
        elif isinstance(pkg_version, str):
            found[rel] = pkg_version
        else:
            found[rel] = None
        text = manifest.read_text(encoding="utf-8")
        for match in re.finditer(
            r'^(latchet[a-z-]*)\s*=\s*\{\s*version\s*=\s*"([^"]+)"[^}]*path\s*=',
            text,
            re.M,
        ):
            found[f"{rel} ({match[1]})"] = match[2]
    for page in ("docs/changelog.md", "docs/zh/changelog.md"):
        text = (ROOT / page).read_text(encoding="utf-8")
        listed = re.search(rf"^## {re.escape(expected)}(?=[ （])", text, re.M)
        found[page] = expected if listed else None
    for path, version in sorted(found.items()):
        if version != expected:
            problems.append(f"{path}: {version!r}, expected {expected!r}")
    problems += publish_order_problems()
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        return 1
    print(f"all packages at {expected}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
