#!/usr/bin/env python3
"""Generate Homebrew tap and WinGet portable manifests from signed SHA256SUMS.

Verifies SHA256SUMS against SHA256SUMS.sig using crates/latchet-cli/src/release-signers
(via `ssh-keygen -Y verify` in namespace `latchet-release`) before reading any archive
checksums, checks that SHA256SUMS binds to the requested release version via its SBOM
entry, and renders deterministic manifests from packaging/homebrew/ and packaging/winget/.

Usage:
    python3 scripts/gen-pkg-manifests.py \
        --version 0.2.7 \
        --sums /path/to/SHA256SUMS \
        --sig /path/to/SHA256SUMS.sig \
        --out-dir /path/to/output
    python3 scripts/gen-pkg-manifests.py --self-test
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

NAMESPACE = "latchet-release"
DEFAULT_DOWNLOAD_BASE = "https://get.latchet.dev"
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$")
URL_RE = re.compile(r"^https?://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~-]+)*$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

REQUIRED_ARCHIVES = (
    "latchet-darwin-arm64.tar.gz",
    "latchet-darwin-amd64.tar.gz",
    "latchet-windows-amd64.zip",
    "latchet-windows-arm64.zip",
)


class ManifestError(Exception):
    """Raised when signature verification, checksum parsing, or rendering fails."""


def repo_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parent.parent


def parse_signers_principal(signers_path: pathlib.Path) -> str:
    """Validate an allowed_signers file and return its single signer principal."""
    if not signers_path.is_file():
        raise ManifestError(f"signers file not found: {signers_path}")
    text = signers_path.read_text(encoding="utf-8")
    principals: set[str] = set()
    count = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            raise ManifestError(f"malformed signers line in {signers_path}")
        principal = parts[0]
        if any(ch in principal for ch in ",*?!"):
            raise ManifestError(f"signer principal must be a plain identity: {principal}")
        rest = parts[1:]
        if rest[0].startswith("namespaces="):
            if rest[0] != f'namespaces="{NAMESPACE}"':
                raise ManifestError(f'unexpected namespaces option in {signers_path}: {rest[0]}')
            rest = rest[1:]
        if len(rest) != 2:
            raise ManifestError(f"unexpected fields in {signers_path}")
        principals.add(principal)
        count += 1
    if count == 0:
        raise ManifestError(f"no release signers found in {signers_path}")
    if len(principals) != 1:
        raise ManifestError(f"signers file must use a single principal: {signers_path}")
    return next(iter(principals))


def verify_signature(
    sums_path: pathlib.Path,
    sig_path: pathlib.Path,
    signers_path: pathlib.Path,
) -> bytes:
    """Verify SHA256SUMS against SHA256SUMS.sig using ssh-keygen -Y verify."""
    if not sums_path.is_file():
        raise ManifestError(f"SHA256SUMS not found: {sums_path}")
    if not sig_path.is_file():
        raise ManifestError(f"SHA256SUMS.sig not found: {sig_path}")

    principal = parse_signers_principal(signers_path)
    keygen = shutil.which("ssh-keygen")
    if not keygen:
        raise ManifestError(
            "ssh-keygen is not installed; refusing to read unverified SHA256SUMS"
        )

    sums_bytes = sums_path.read_bytes()
    proc = subprocess.run(
        [
            keygen,
            "-Y",
            "verify",
            "-f",
            str(signers_path),
            "-I",
            principal,
            "-n",
            NAMESPACE,
            "-s",
            str(sig_path),
        ],
        input=sums_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip()
        raise ManifestError(
            f"SHA256SUMS signature verification failed against {signers_path}"
            + (f": {detail}" if detail else "")
        )
    return sums_bytes


def parse_sha256sums(sums_bytes: bytes, version: str) -> dict[str, str]:
    """Parse verified SHA256SUMS bytes and validate version binding and archive hashes."""
    try:
        text = sums_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestError(f"SHA256SUMS is not valid UTF-8: {exc}") from exc

    entries: dict[str, str] = {}
    for line_no, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip():
            continue
        if "  " not in raw:
            raise ManifestError(f"malformed SHA256SUMS line {line_no}: {raw!r}")
        digest, filename = raw.split("  ", 1)
        if not SHA256_RE.fullmatch(digest):
            raise ManifestError(f"invalid SHA-256 on line {line_no}: {digest!r}")
        if not filename or filename != filename.strip():
            raise ManifestError(f"invalid filename on line {line_no}: {filename!r}")
        if filename in entries:
            raise ManifestError(f"duplicate entry in SHA256SUMS: {filename}")
        entries[filename] = digest

    # Bind the signed list to the requested version via its versioned SBOM entry.
    sbom_name = f"latchet-{version}.cdx.json"
    if sbom_name not in entries:
        raise ManifestError(
            f"SHA256SUMS does not contain {sbom_name}; refusing mismatched release version {version}"
        )

    missing = [name for name in REQUIRED_ARCHIVES if name not in entries]
    if missing:
        raise ManifestError(
            "SHA256SUMS is missing required archive(s): " + ", ".join(missing)
        )
    return entries


def render_template(template_path: pathlib.Path, replacements: dict[str, str]) -> str:
    if not template_path.is_file():
        raise ManifestError(f"template not found: {template_path}")
    text = template_path.read_text(encoding="utf-8")
    for placeholder, value in replacements.items():
        text = text.replace(placeholder, value)
    leftover = re.findall(r"@[0-9A-Z_]+@", text)
    if leftover:
        raise ManifestError(
            f"unreplaced placeholder(s) in {template_path}: {', '.join(sorted(set(leftover)))}"
        )
    return text


def generate_manifests(
    version: str,
    sums_path: pathlib.Path,
    sig_path: pathlib.Path,
    out_dir: pathlib.Path,
    signers_path: pathlib.Path,
    download_base: str = DEFAULT_DOWNLOAD_BASE,
    packaging_dir: pathlib.Path | None = None,
) -> list[pathlib.Path]:
    """Verify SHA256SUMS and write Homebrew and WinGet manifests under out_dir."""
    if not SEMVER_RE.fullmatch(version):
        raise ManifestError(
            f"invalid version {version!r} (expected semantic version such as 0.2.7)"
        )
    base = download_base.rstrip("/")
    if not URL_RE.fullmatch(base):
        raise ManifestError(
            f"invalid download base URL {download_base!r} (expected plain http(s) URL)"
        )

    sums_bytes = verify_signature(sums_path, sig_path, signers_path)
    entries = parse_sha256sums(sums_bytes, version)

    pkg_dir = packaging_dir or (repo_root() / "packaging")
    replacements = {
        "@VERSION@": version,
        "@DOWNLOAD_BASE@": base,
        "@DARWIN_ARM64_SHA256@": entries["latchet-darwin-arm64.tar.gz"],
        "@DARWIN_AMD64_SHA256@": entries["latchet-darwin-amd64.tar.gz"],
        "@WINDOWS_AMD64_SHA256@": entries["latchet-windows-amd64.zip"].upper(),
        "@WINDOWS_ARM64_SHA256@": entries["latchet-windows-arm64.zip"].upper(),
    }

    outputs: list[tuple[pathlib.Path, pathlib.Path]] = [
        (
            pkg_dir / "homebrew" / "latchet.rb.tmpl",
            out_dir / "homebrew" / "Formula" / "latchet.rb",
        ),
        (
            pkg_dir / "winget" / "Latchet.Latchet.yaml.tmpl",
            out_dir
            / "winget"
            / "manifests"
            / "l"
            / "Latchet"
            / "Latchet"
            / version
            / "Latchet.Latchet.yaml",
        ),
        (
            pkg_dir / "winget" / "Latchet.Latchet.installer.yaml.tmpl",
            out_dir
            / "winget"
            / "manifests"
            / "l"
            / "Latchet"
            / "Latchet"
            / version
            / "Latchet.Latchet.installer.yaml",
        ),
        (
            pkg_dir / "winget" / "Latchet.Latchet.locale.en-US.yaml.tmpl",
            out_dir
            / "winget"
            / "manifests"
            / "l"
            / "Latchet"
            / "Latchet"
            / version
            / "Latchet.Latchet.locale.en-US.yaml",
        ),
    ]

    written: list[pathlib.Path] = []
    for template_path, dest_path in outputs:
        rendered = render_template(template_path, replacements)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_text(rendered, encoding="utf-8", newline="\n")
        written.append(dest_path)
    return written


def run_self_test() -> int:
    """Offline self-test using the real YubiKey-signed 0.2.6 SHA256SUMS vector."""
    root = repo_root()
    signers_path = root / "crates" / "latchet-cli" / "src" / "release-signers"

    # Real YubiKey-signed SHA256SUMS and signature from release 0.2.6.
    signed_sums = (
        "6ead04a509fa1618fc4a4813bfae3520ed1a405dcbfb8c334f4c81741b61e1aa  latchet-linux-amd64.tar.gz\n"
        "1cd8db3f09a6df2a8e336ba03fe663b53a70b133b7fe9724de608cc7a805b405  latchet-linux-arm64.tar.gz\n"
        "a10378aedffc4b32e7279800d59deb5b1cb8f61e1584227a029d9a287d6caa51  latchet-linux-riscv64.tar.gz\n"
        "ec40c5410222eaf503cfe31ce262613c0013f4c8ec8f9a9c3162629a69f09fdf  latchet-linux-amd64-musl.tar.gz\n"
        "014f8e54cbef6848dcff49a086907c3fdbbca5a6bd19f9c6d642ca2cd36ee2f9  latchet-linux-arm64-musl.tar.gz\n"
        "2351ebe2d173f4429b743e885a37c0f5aedd1ecfe320e26acc9a5bba620460e6  latchet-darwin-amd64.tar.gz\n"
        "f531c99c77e1ac15b8f6dd40991ed7f4375787c5c3b4a13017e1ebf7c6ce2005  latchet-darwin-arm64.tar.gz\n"
        "fae2affb6e6237ff8b3fefe29a0fbc2e9696c6d285687c23d4b7d141e17f9cd5  latchet-windows-amd64.zip\n"
        "47f107c5357385d86f51b1a01a2bbfc73d880014c963ab84df2a5054e9c5455a  latchet-windows-arm64.zip\n"
        "ec7fd114f022509b336dfa76309208d081c805d6b2c204fef9e54d565ef3a6f8  latchet-skill.tar.gz\n"
        "a0ba7cf2f03309ede0c7d466cfcd1fd591a4aef280d2ba9cb2633226f1ced41b  latchet-0.2.6.cdx.json\n"
    )
    signed_sig = (
        "-----BEGIN SSH SIGNATURE-----\n"
        "U1NIU0lHAAAAAQAAAFkAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAgh0/6Vk\n"
        "nnkrhsOS9H0xF+avRCig2rK5UmqzTbvBt6l9sAAAATc3NoOmxhdGNoZXQtcmVsZWFzZQAA\n"
        "AA9sYXRjaGV0LXJlbGVhc2UAAAAAAAAABnNoYTUxMgAAAGcAAAAac2stc3NoLWVkMjU1MT\n"
        "lAb3BlbnNzaC5jb20AAABAWN9z+sDVaulnz+3Rl7CY6j7zhUx/XrYt6RjDB7U9ivM7JKkd\n"
        "p1uOIYN6HBpBiKWRhhyIpg3rFdebODY6RgrNAwUAAAA9\n"
        "-----END SSH SIGNATURE-----\n"
    )

    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(tmp)
        sums_path = work / "SHA256SUMS"
        sig_path = work / "SHA256SUMS.sig"
        sums_path.write_text(signed_sums, encoding="utf-8")
        sig_path.write_text(signed_sig, encoding="utf-8")

        out1 = work / "out1"
        out2 = work / "out2"
        files1 = generate_manifests("0.2.6", sums_path, sig_path, out1, signers_path)
        files2 = generate_manifests("0.2.6", sums_path, sig_path, out2, signers_path)
        assert len(files1) == 4, f"expected 4 files, got {len(files1)}"

        # Determinism: two runs must produce byte-for-byte identical outputs.
        for f1, f2 in zip(files1, files2):
            assert f1.read_bytes() == f2.read_bytes(), f"non-deterministic output: {f1.name}"

        # Validate Homebrew formula content and security guardrails.
        formula = (out1 / "homebrew" / "Formula" / "latchet.rb").read_text(encoding="utf-8")
        assert 'version "0.2.6"' in formula
        assert 'url "https://get.latchet.dev/0.2.6/latchet-darwin-arm64.tar.gz"' in formula
        assert 'sha256 "f531c99c77e1ac15b8f6dd40991ed7f4375787c5c3b4a13017e1ebf7c6ce2005"' in formula
        assert 'url "https://get.latchet.dev/0.2.6/latchet-darwin-amd64.tar.gz"' in formula
        assert 'sha256 "2351ebe2d173f4429b743e885a37c0f5aedd1ecfe320e26acc9a5bba620460e6"' in formula
        assert 'bin.install "latchet"' in formula
        assert "service do" not in formula
        assert "com.latchet.daemon" not in formula
        assert "/Library/Latchet" in formula

        ruby = shutil.which("ruby")
        if ruby:
            proc = subprocess.run(
                [ruby, "-c", str(out1 / "homebrew" / "Formula" / "latchet.rb")],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            assert proc.returncode == 0, f"ruby syntax check failed: {proc.stderr.decode()}"

        # Validate WinGet manifests content and guardrails.
        wg_dir = out1 / "winget" / "manifests" / "l" / "Latchet" / "Latchet" / "0.2.6"
        version_yaml = (wg_dir / "Latchet.Latchet.yaml").read_text(encoding="utf-8")
        installer_yaml = (wg_dir / "Latchet.Latchet.installer.yaml").read_text(encoding="utf-8")
        locale_yaml = (wg_dir / "Latchet.Latchet.locale.en-US.yaml").read_text(encoding="utf-8")

        assert "PackageIdentifier: Latchet.Latchet\n" in version_yaml
        assert "PackageVersion: 0.2.6\n" in version_yaml
        assert "InstallerType: zip\n" in installer_yaml
        assert "NestedInstallerType: portable\n" in installer_yaml
        assert "RelativeFilePath: latchet.exe\n" in installer_yaml
        assert "PortableCommandAlias: latchet\n" in installer_yaml
        assert "InstallerUrl: https://get.latchet.dev/0.2.6/latchet-windows-amd64.zip\n" in installer_yaml
        assert (
            "InstallerSha256: FAE2AFFB6E6237FF8B3FEFE29A0FBC2E9696C6D285687C23D4B7D141E17F9CD5\n"
            in installer_yaml
        )
        assert "InstallerUrl: https://get.latchet.dev/0.2.6/latchet-windows-arm64.zip\n" in installer_yaml
        assert (
            "InstallerSha256: 47F107C5357385D86F51B1A01A2BBFC73D880014C963AB84DF2A5054E9C5455A\n"
            in installer_yaml
        )
        assert "wintun" not in installer_yaml.lower()
        assert "License: Apache-2.0\n" in locale_yaml

        # Tampered SHA256SUMS must fail before generating any files.
        tampered_sums = work / "SHA256SUMS.tampered"
        tampered_sums.write_text(signed_sums.replace("f531c99c", "00000000", 1), encoding="utf-8")
        tampered_out = work / "tampered_out"
        try:
            generate_manifests("0.2.6", tampered_sums, sig_path, tampered_out, signers_path)
            raise AssertionError("expected tampered SHA256SUMS to fail")
        except ManifestError:
            pass
        assert not tampered_out.exists(), "tampered SHA256SUMS must not create output files"

        # Mismatched version must fail.
        mismatch_out = work / "mismatch_out"
        try:
            generate_manifests("0.2.7", sums_path, sig_path, mismatch_out, signers_path)
            raise AssertionError("expected mismatched version to fail")
        except ManifestError:
            pass
        assert not mismatch_out.exists(), "mismatched version must not create output files"

    print("gen-pkg-manifests: self-test passed")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Generate Homebrew tap and WinGet portable manifests from signed SHA256SUMS."
    )
    parser.add_argument("--self-test", action="store_true", help="Run offline self-tests")
    parser.add_argument("--version", help="Release semantic version (for example 0.2.7)")
    parser.add_argument("--sums", type=pathlib.Path, help="Path to signed SHA256SUMS")
    parser.add_argument("--sig", type=pathlib.Path, help="Path to SHA256SUMS.sig")
    parser.add_argument("--out-dir", type=pathlib.Path, help="Output directory for manifests")
    parser.add_argument(
        "--signers",
        type=pathlib.Path,
        default=repo_root() / "crates" / "latchet-cli" / "src" / "release-signers",
        help="Path to allowed_signers file (defaults to crates/latchet-cli/src/release-signers)",
    )
    parser.add_argument(
        "--download-base",
        default=DEFAULT_DOWNLOAD_BASE,
        help=f"Release download base URL (default: {DEFAULT_DOWNLOAD_BASE})",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    missing = [
        flag
        for flag, val in (
            ("--version", args.version),
            ("--sums", args.sums),
            ("--sig", args.sig),
            ("--out-dir", args.out_dir),
        )
        if val is None
    ]
    if missing:
        parser.error("missing required argument(s): " + ", ".join(missing))

    try:
        written = generate_manifests(
            version=args.version,
            sums_path=args.sums,
            sig_path=args.sig,
            out_dir=args.out_dir,
            signers_path=args.signers,
            download_base=args.download_base,
        )
    except ManifestError as exc:
        print(f"gen-pkg-manifests: {exc}", file=sys.stderr)
        return 1

    for path in written:
        print(os.fspath(path))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
