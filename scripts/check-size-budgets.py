#!/usr/bin/env python3
"""Check SDK size increments, release artifacts, and idle memory increments against budgets.

Usage:
  scripts/check-size-budgets.py [--budgets PATH] [--size-json PATH] [--baseline-size-json PATH]
                                [--crate-attribution PATH] [--baseline-crate-attribution PATH]
                                [--report-md PATH] [--release-dir PATH]
                                [--installer-dir PATH] [--sdk-dir PATH] [--memory-json PATH]
                                [--fleet-memory-json PATH] [--resource-json PATH]
                                [--validate-budgets] [--guard-base-ref REF] [--strict] [--self-test]
"""

from __future__ import annotations

import argparse
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_BUDGETS = ROOT / "scripts" / "size-budgets.json"
SDK_BUDGET_APPROVED_RE = re.compile(r"^SDK-BUDGET-APPROVED:[ \t]+\S", re.MULTILINE)

REQUIRED_BUDGET_SCHEMA = {
    "sdk_size_increments": {
        "rust": {
            "x86_64-unknown-linux-gnu": ("max_increment_bytes", "max_default_increment_bytes"),
            "aarch64-unknown-linux-gnu": ("max_increment_bytes", "max_default_increment_bytes"),
            "x86_64-pc-windows-msvc": ("max_increment_bytes", "max_default_increment_bytes"),
            "aarch64-pc-windows-msvc": ("max_increment_bytes", "max_default_increment_bytes"),
            "aarch64-apple-darwin": ("max_increment_bytes", "max_default_increment_bytes"),
        },
        "python": {
            "linux_x86_64": ("max_native_lib_bytes", "max_wheel_bytes"),
        },
        "node": {
            "linux-x64-gnu": ("max_native_addon_bytes", "max_package_tgz_bytes"),
            "darwin-arm64": ("max_native_addon_bytes", "max_package_tgz_bytes"),
        },
        "go": {
            "linux-amd64": ("max_increment_bytes", "max_stripped_increment_bytes", "max_archive_bytes"),
            "darwin-arm64": ("max_increment_bytes", "max_stripped_increment_bytes", "max_archive_bytes"),
        },
        "android": {
            "__scalar__": ("max_aar_bytes",),
            "arm64-v8a": ("max_increment_bytes", "max_native_so_bytes"),
            "x86_64": ("max_increment_bytes", "max_native_so_bytes"),
        },
        "swift": {
            "linux-x86_64": ("max_increment_bytes", "max_archive_bytes"),
            "macos-arm64": ("max_increment_bytes", "max_archive_bytes"),
            "ios-arm64": ("max_increment_bytes", "max_archive_bytes"),
            "ios-arm64-simulator": ("max_archive_bytes",),
            "x86_64-ios-simulator": ("max_archive_bytes",),
        },
        "packages": (
            "max_go_targz_bytes",
            "max_rust_targz_bytes",
            "max_swift_src_targz_bytes",
        ),
    },
    "release_artifacts": {
        "cli_binary_bytes": (
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64gc-unknown-linux-gnu",
            "x86_64-unknown-linux-musl",
            "aarch64-unknown-linux-musl",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ),
        "mcu_gateway_binary_bytes": (
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
        ),
        "installer_archive_bytes": (
            "latchet-linux-amd64.tar.gz",
            "latchet-linux-arm64.tar.gz",
            "latchet-linux-riscv64.tar.gz",
            "latchet-linux-amd64-musl.tar.gz",
            "latchet-linux-arm64-musl.tar.gz",
            "latchet-darwin-amd64.tar.gz",
            "latchet-darwin-arm64.tar.gz",
            "latchet-windows-amd64.zip",
            "latchet-windows-arm64.zip",
            "latchet-skill.tar.gz",
        ),
    },
    "sdk_idle_memory_kb": {
        "network_sizes": {
            "10": {
                "rust": "max_idle_increment_kb",
                "cli": "max_idle_increment_kb",
                "python": "max_idle_increment_kb",
                "node": "max_idle_increment_kb",
                "go": "max_idle_increment_kb",
                "kotlin": "max_idle_increment_kb",
                "swift": "max_idle_increment_kb",
                "android": "max_idle_pss_increment_kb",
            },
            "200": {
                "rust": "max_idle_increment_kb",
                "cli": "max_idle_increment_kb",
                "python": "max_idle_increment_kb",
                "node": "max_idle_increment_kb",
                "go": "max_idle_increment_kb",
                "kotlin": "max_idle_increment_kb",
                "swift": "max_idle_increment_kb",
                "android": "max_idle_pss_increment_kb",
            },
        },
    },
    "mcu_gateway_memory": {
        "idle": ("max_per_node_mib", "max_total_mb"),
        "active": ("max_per_node_mib", "max_total_mb"),
    },
}

GUARDED_BUDGET_SECTIONS = (
    "sdk_size_increments",
    "release_artifacts",
    "sdk_idle_memory_kb",
    "mcu_gateway_memory",
)


def _positive_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val > 0


def _positive_number(val: object) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and val > 0


def validate_budgets_config(budgets: dict) -> list[str]:
    problems: list[str] = []
    if not isinstance(budgets, dict):
        return ["budgets config must be a JSON object"]

    sdk_cfg = budgets.get("sdk_size_increments")
    if not isinstance(sdk_cfg, dict):
        problems.append("budgets: missing sdk_size_increments object")
    else:
        for sdk, spec in REQUIRED_BUDGET_SCHEMA["sdk_size_increments"].items():
            entry = sdk_cfg.get(sdk)
            if not isinstance(entry, dict):
                problems.append(f"budgets: missing sdk_size_increments.{sdk}")
                continue
            if isinstance(spec, tuple):
                for key in spec:
                    if not _positive_int(entry.get(key)):
                        problems.append(f"budgets: missing or invalid sdk_size_increments.{sdk}.{key}")
                continue
            for target, fields in spec.items():
                if target == "__scalar__":
                    for key in fields:
                        if not _positive_int(entry.get(key)):
                            problems.append(f"budgets: missing or invalid sdk_size_increments.{sdk}.{key}")
                    continue
                t_cfg = entry.get(target)
                if not isinstance(t_cfg, dict):
                    problems.append(f"budgets: missing sdk_size_increments.{sdk}.{target}")
                    continue
                for key in fields:
                    if not _positive_int(t_cfg.get(key)):
                        problems.append(
                            f"budgets: missing or invalid sdk_size_increments.{sdk}.{target}.{key}"
                        )

    rel_cfg = budgets.get("release_artifacts")
    if not isinstance(rel_cfg, dict):
        problems.append("budgets: missing release_artifacts object")
    else:
        for section, keys in REQUIRED_BUDGET_SCHEMA["release_artifacts"].items():
            sec_cfg = rel_cfg.get(section)
            if not isinstance(sec_cfg, dict):
                problems.append(f"budgets: missing release_artifacts.{section}")
                continue
            for key in keys:
                if not _positive_int(sec_cfg.get(key)):
                    problems.append(f"budgets: missing or invalid release_artifacts.{section}.{key}")

    mem_cfg = (budgets.get("sdk_idle_memory_kb") or {}).get("network_sizes")
    if not isinstance(mem_cfg, dict):
        problems.append("budgets: missing sdk_idle_memory_kb.network_sizes object")
    else:
        for size_key, sdks in REQUIRED_BUDGET_SCHEMA["sdk_idle_memory_kb"]["network_sizes"].items():
            size_entry = mem_cfg.get(size_key)
            if not isinstance(size_entry, dict):
                problems.append(f"budgets: missing sdk_idle_memory_kb.network_sizes.{size_key}")
                continue
            for sdk, limit_key in sdks.items():
                s_cfg = size_entry.get(sdk)
                if not isinstance(s_cfg, dict) or not _positive_int(s_cfg.get(limit_key)):
                    problems.append(
                        f"budgets: missing or invalid sdk_idle_memory_kb.network_sizes.{size_key}.{sdk}.{limit_key}"
                    )

    gw_mem_cfg = budgets.get("mcu_gateway_memory")
    if not isinstance(gw_mem_cfg, dict):
        problems.append("budgets: missing mcu_gateway_memory object")
    else:
        for moment, keys in REQUIRED_BUDGET_SCHEMA["mcu_gateway_memory"].items():
            m_cfg = gw_mem_cfg.get(moment)
            if not isinstance(m_cfg, dict):
                problems.append(f"budgets: missing mcu_gateway_memory.{moment}")
                continue
            for key in keys:
                if not _positive_number(m_cfg.get(key)):
                    problems.append(f"budgets: missing or invalid mcu_gateway_memory.{moment}.{key}")

    return problems


def _normalize_python_platform(tag: str) -> list[str]:
    candidates = [tag]
    if "x86_64" in tag and ("manylinux" in tag or "linux" in tag):
        candidates.append("linux_x86_64")
    elif ("aarch64" in tag or "arm64" in tag) and ("manylinux" in tag or "linux" in tag):
        candidates.append("linux_aarch64")
    elif "arm64" in tag and "macosx" in tag:
        candidates.append("macosx_arm64")
    elif "x86_64" in tag and "macosx" in tag:
        candidates.append("macosx_x86_64")
    return candidates


def _lookup_platform_budget(table: dict, key: str, aliases: list[str] | None = None):
    if key in table:
        return table[key]
    for alias in aliases or ():
        if alias in table:
            return table[alias]
    return None


def _inspect_wheel(whl_path: pathlib.Path) -> tuple[str, int, int]:
    m = re.match(r"latchet-[^-]+-[^-]+-[^-]+-(.+)\.whl$", whl_path.name)
    plat = m.group(1) if m else whl_path.name
    native_bytes = 0
    with zipfile.ZipFile(whl_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            base = info.filename.rsplit("/", 1)[-1]
            if base.startswith("_latchet") and (base.endswith(".so") or base.endswith(".pyd")):
                native_bytes += info.file_size
    return plat, whl_path.stat().st_size, native_bytes


def _inspect_node_tgz(tgz_path: pathlib.Path) -> tuple[list[tuple[str, int]], int]:
    addons = []
    with tarfile.open(tgz_path, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            base = member.name.rsplit("/", 1)[-1]
            if base.endswith(".node"):
                mm = re.match(r"latchet-node\.(.+)\.node$", base)
                tag = mm.group(1) if mm else base
                addons.append((tag, member.size))
    return addons, tgz_path.stat().st_size


def _inspect_aar_jni(aar_path: pathlib.Path) -> dict[str, int]:
    so_sizes: dict[str, int] = {}
    with zipfile.ZipFile(aar_path, "r") as zf:
        for info in zf.infolist():
            if info.filename.startswith("jni/") and info.filename.endswith(".so"):
                parts = info.filename.split("/")
                if len(parts) >= 3:
                    abi = parts[1]
                    so_sizes[abi] = so_sizes.get(abi, 0) + info.file_size
    return so_sizes


def _check_limit(
    problems: list[str], label: str, metrics: dict, field: str, cfg: dict, limit_key: str
) -> None:
    if field not in metrics:
        return
    if limit_key not in cfg or not _positive_int(cfg[limit_key]):
        problems.append(f"{label}: missing budget key {limit_key}")
        return
    val = metrics[field]
    limit = cfg[limit_key]
    if val > limit:
        problems.append(f"{label} {field}={val} exceeds budget {limit}")


def check_size_json(size_data: dict, budgets: dict, strict: bool = False) -> list[str]:
    del strict  # Missing budget entries always fail.
    problems: list[str] = []
    sdk_budgets = budgets.get("sdk_size_increments", {})

    for triple, metrics in sorted(size_data.get("rust", {}).items()):
        cfg = sdk_budgets.get("rust", {}).get(triple)
        if not isinstance(cfg, dict):
            problems.append(f"rust[{triple}]: missing budget entry")
            continue
        _check_limit(problems, f"rust[{triple}]", metrics, "increment_bytes", cfg, "max_increment_bytes")
        _check_limit(
            problems, f"rust[{triple}]", metrics, "default_increment_bytes", cfg, "max_default_increment_bytes"
        )

    for plat, metrics in sorted(size_data.get("python", {}).items()):
        cfg = _lookup_platform_budget(
            sdk_budgets.get("python", {}), plat, _normalize_python_platform(plat)
        )
        if not isinstance(cfg, dict):
            problems.append(f"python[{plat}]: missing budget entry")
            continue
        _check_limit(problems, f"python[{plat}]", metrics, "native_lib_bytes", cfg, "max_native_lib_bytes")
        _check_limit(problems, f"python[{plat}]", metrics, "wheel_bytes", cfg, "max_wheel_bytes")

    for tag, metrics in sorted(size_data.get("node", {}).items()):
        cfg = sdk_budgets.get("node", {}).get(tag)
        if not isinstance(cfg, dict):
            problems.append(f"node[{tag}]: missing budget entry")
            continue
        _check_limit(problems, f"node[{tag}]", metrics, "native_addon_bytes", cfg, "max_native_addon_bytes")
        _check_limit(problems, f"node[{tag}]", metrics, "package_tgz_bytes", cfg, "max_package_tgz_bytes")

    for plat, metrics in sorted(size_data.get("go", {}).items()):
        cfg = sdk_budgets.get("go", {}).get(plat)
        if not isinstance(cfg, dict):
            problems.append(f"go[{plat}]: missing budget entry")
            continue
        _check_limit(problems, f"go[{plat}]", metrics, "increment_bytes", cfg, "max_increment_bytes")
        _check_limit(
            problems, f"go[{plat}]", metrics, "stripped_increment_bytes", cfg, "max_stripped_increment_bytes"
        )
        _check_limit(problems, f"go[{plat}]", metrics, "archive_bytes", cfg, "max_archive_bytes")

    android_cfg = sdk_budgets.get("android", {})
    for abi, metrics in sorted(size_data.get("android", {}).items()):
        cfg = android_cfg.get(abi)
        if not isinstance(cfg, dict):
            problems.append(f"android[{abi}]: missing budget entry")
            continue
        _check_limit(problems, f"android[{abi}]", metrics, "increment_bytes", cfg, "max_increment_bytes")
        _check_limit(
            problems, f"android[{abi}]", metrics, "native_so_uncompressed_bytes", cfg, "max_native_so_bytes"
        )
        _check_limit(problems, f"android[{abi}]", metrics, "aar_bytes", android_cfg, "max_aar_bytes")

    for plat, metrics in sorted(size_data.get("swift", {}).items()):
        cfg = sdk_budgets.get("swift", {}).get(plat)
        if not isinstance(cfg, dict):
            problems.append(f"swift[{plat}]: missing budget entry")
            continue
        _check_limit(problems, f"swift[{plat}]", metrics, "increment_bytes", cfg, "max_increment_bytes")
        _check_limit(problems, f"swift[{plat}]", metrics, "archive_bytes", cfg, "max_archive_bytes")

    pkg_metrics = size_data.get("packages")
    if isinstance(pkg_metrics, dict):
        pkg_budgets = sdk_budgets.get("packages", {})
        for field, limit_key in (
            ("go_targz_bytes", "max_go_targz_bytes"),
            ("rust_targz_bytes", "max_rust_targz_bytes"),
            ("swift_src_targz_bytes", "max_swift_src_targz_bytes"),
        ):
            _check_limit(problems, "packages", pkg_metrics, field, pkg_budgets, limit_key)

    return problems


def check_sdk_dir(sdk_dir: pathlib.Path, budgets: dict, strict: bool = False) -> list[str]:
    del strict  # Missing budget entries always fail.
    problems: list[str] = []
    sdk_budgets = budgets.get("sdk_size_increments", {})

    for whl in sorted(sdk_dir.glob("latchet-*.whl")):
        plat, whl_bytes, native_bytes = _inspect_wheel(whl)
        cfg = _lookup_platform_budget(
            sdk_budgets.get("python", {}), plat, _normalize_python_platform(plat)
        )
        if not isinstance(cfg, dict):
            problems.append(f"sdk-dir {whl.name}: missing python[{plat}] budget")
            continue
        if not _positive_int(cfg.get("max_wheel_bytes")):
            problems.append(f"sdk-dir {whl.name}: missing python[{plat}].max_wheel_bytes budget")
        elif whl_bytes > cfg["max_wheel_bytes"]:
            problems.append(f"sdk-dir {whl.name} size={whl_bytes} exceeds budget {cfg['max_wheel_bytes']}")
        if not _positive_int(cfg.get("max_native_lib_bytes")):
            problems.append(f"sdk-dir {whl.name}: missing python[{plat}].max_native_lib_bytes budget")
        elif native_bytes > cfg["max_native_lib_bytes"]:
            problems.append(
                f"sdk-dir {whl.name} native_lib_bytes={native_bytes} exceeds budget {cfg['max_native_lib_bytes']}"
            )

    for tgz in sorted(sdk_dir.glob("latchet-*.tgz")):
        addons, tgz_bytes = _inspect_node_tgz(tgz)
        if not addons:
            problems.append(f"sdk-dir {tgz.name}: no native .node addon found")
            continue
        for tag, addon_bytes in addons:
            cfg = sdk_budgets.get("node", {}).get(tag)
            if not isinstance(cfg, dict):
                problems.append(f"sdk-dir {tgz.name}: missing node[{tag}] budget")
                continue
            if not _positive_int(cfg.get("max_package_tgz_bytes")):
                problems.append(f"sdk-dir {tgz.name}: missing node[{tag}].max_package_tgz_bytes budget")
            elif tgz_bytes > cfg["max_package_tgz_bytes"]:
                problems.append(
                    f"sdk-dir {tgz.name} size={tgz_bytes} exceeds budget {cfg['max_package_tgz_bytes']}"
                )
            if not _positive_int(cfg.get("max_native_addon_bytes")):
                problems.append(f"sdk-dir {tgz.name}: missing node[{tag}].max_native_addon_bytes budget")
            elif addon_bytes > cfg["max_native_addon_bytes"]:
                problems.append(
                    f"sdk-dir {tgz.name} ({tag}) native_addon_bytes={addon_bytes} exceeds budget {cfg['max_native_addon_bytes']}"
                )

    android_cfg = sdk_budgets.get("android", {})
    for aar in sorted(sdk_dir.glob("latchet-*.aar")):
        aar_bytes = aar.stat().st_size
        if not _positive_int(android_cfg.get("max_aar_bytes")):
            problems.append(f"sdk-dir {aar.name}: missing android.max_aar_bytes budget")
        elif aar_bytes > android_cfg["max_aar_bytes"]:
            problems.append(
                f"sdk-dir {aar.name} size={aar_bytes} exceeds budget {android_cfg['max_aar_bytes']}"
            )
        jni_so = _inspect_aar_jni(aar)
        if not jni_so:
            problems.append(f"sdk-dir {aar.name}: no jni/<abi>/*.so found")
        for abi, so_bytes in sorted(jni_so.items()):
            abi_cfg = android_cfg.get(abi)
            if not isinstance(abi_cfg, dict) or not _positive_int(abi_cfg.get("max_native_so_bytes")):
                problems.append(f"sdk-dir {aar.name}: missing android[{abi}].max_native_so_bytes budget")
            elif so_bytes > abi_cfg["max_native_so_bytes"]:
                problems.append(
                    f"sdk-dir {aar.name} jni/{abi} size={so_bytes} exceeds budget {abi_cfg['max_native_so_bytes']}"
                )

    pkg_budgets = sdk_budgets.get("packages", {})
    for prefix, limit_key in (
        ("latchet-go-", "max_go_targz_bytes"),
        ("latchet-rust-", "max_rust_targz_bytes"),
        ("latchet-swift-", "max_swift_src_targz_bytes"),
    ):
        for arc in sorted(sdk_dir.glob(f"{prefix}*.tar.gz")):
            if arc.name.endswith("-src.tar.gz") and prefix != "latchet-swift-":
                continue
            if prefix == "latchet-swift-" and not arc.name.endswith("-src.tar.gz"):
                continue
            limit = pkg_budgets.get(limit_key)
            if not _positive_int(limit):
                problems.append(f"sdk-dir {arc.name}: missing packages.{limit_key} budget")
            elif arc.stat().st_size > limit:
                problems.append(f"sdk-dir {arc.name} size={arc.stat().st_size} exceeds budget {limit}")

    return problems


def check_release_dir(release_dir: pathlib.Path, budgets: dict, strict: bool = False) -> list[str]:
    problems: list[str] = []
    rel_cfg = budgets.get("release_artifacts", {})
    cli_budgets = rel_cfg.get("cli_binary_bytes", {})
    gw_budgets = rel_cfg.get("mcu_gateway_binary_bytes", {})
    targets_dir = release_dir / "targets"
    if targets_dir.is_dir():
        for triple_dir in sorted(p for p in targets_dir.iterdir() if p.is_dir()):
            triple = triple_dir.name
            for exe_names, label, table in (
                (("latchet", "latchet.exe"), "cli", cli_budgets),
                (("latchet-mcu-gateway", "latchet-mcu-gateway.exe"), "mcu-gateway", gw_budgets),
            ):
                limit = table.get(triple)
                for exe_name in exe_names:
                    exe = triple_dir / exe_name
                    if exe.is_file():
                        if not _positive_int(limit):
                            problems.append(f"release-dir {label}[{triple}]: missing budget entry")
                        elif exe.stat().st_size > limit:
                            problems.append(
                                f"release-dir targets/{triple}/{exe_name} size={exe.stat().st_size} exceeds budget {limit}"
                            )
    bindings_dir = release_dir / "bindings"
    if bindings_dir.is_dir():
        problems.extend(check_sdk_dir(bindings_dir, budgets, strict=strict))
    return problems


def check_binary(spec: str, budgets: dict) -> list[str]:
    """Check one built binary given as [KIND:]TRIPLE=PATH against release_artifacts."""
    lhs, _, raw = spec.partition("=")
    path = pathlib.Path(raw)
    if not lhs or not raw or not path.is_file():
        return [f"binary {spec!r}: expected [KIND:]TRIPLE=PATH of an existing file"]
    if ":" in lhs:
        kind, _, triple = lhs.partition(":")
    else:
        triple = lhs
        kind = (
            "mcu-gateway"
            if path.name in ("latchet-mcu-gateway", "latchet-mcu-gateway.exe")
            else "cli"
        )
    section_map = {
        "cli": "cli_binary_bytes",
        "mcu-gateway": "mcu_gateway_binary_bytes",
    }
    section = section_map.get(kind)
    if not section or not triple:
        return [f"binary {spec!r}: unsupported binary kind {kind!r} (expected 'cli' or 'mcu-gateway')"]
    limit = budgets.get("release_artifacts", {}).get(section, {}).get(triple)
    if not _positive_int(limit):
        return [f"binary {kind}[{triple}]: missing budget entry"]
    size = path.stat().st_size
    if size > limit:
        return [
            f"binary {triple} {path.name} size={size} exceeds budget {limit} "
            f"(release_artifacts.{section} in scripts/size-budgets.json)"
        ]
    return []


def check_installer_dir(installer_dir: pathlib.Path, budgets: dict, strict: bool = False) -> list[str]:
    problems: list[str] = []
    arc_budgets = budgets.get("release_artifacts", {}).get("installer_archive_bytes", {})
    present = sorted(
        p
        for p in installer_dir.iterdir()
        if p.is_file()
        and p.name.startswith("latchet-")
        and (p.name.endswith(".tar.gz") or p.name.endswith(".zip"))
    )
    for path in present:
        limit = arc_budgets.get(path.name)
        if not _positive_int(limit):
            problems.append(f"installer {path.name}: missing budget entry")
            continue
        sz = path.stat().st_size
        if sz > limit:
            problems.append(f"installer {path.name} size={sz} exceeds budget {limit}")
    if strict:
        present_names = {p.name for p in present}
        for name in sorted(arc_budgets):
            if name not in present_names:
                problems.append(f"installer {name}: missing archive")
    return problems


def check_memory_json(mem_data: dict, budgets: dict, strict: bool = False) -> list[str]:
    del strict  # Missing budget entries always fail.
    problems: list[str] = []
    mem_budgets = budgets.get("sdk_idle_memory_kb", {}).get("network_sizes", {})
    sizes = mem_data.get("sizes", {})
    if not sizes:
        return ["memory-json: sizes map is empty"]
    first_size = str(min(sizes, key=lambda s: int(s)))
    controls = sizes[first_size]

    for size_key, entries in sorted(sizes.items(), key=lambda kv: int(kv[0])):
        size_cfg = mem_budgets.get(str(size_key))
        if not isinstance(size_cfg, dict):
            problems.append(f"memory[{size_key}]: missing budget entry")
            continue
        for sdk, entry in sorted(entries.items()):
            cfg = size_cfg.get(sdk)
            if not isinstance(cfg, dict):
                problems.append(f"memory[{size_key}].{sdk}: missing budget entry")
                continue
            if sdk == "android":
                if "pss_idle" not in entry or "pss_harness" not in entry:
                    continue
                limit = cfg.get("max_idle_pss_increment_kb")
                if not _positive_int(limit):
                    problems.append(f"memory[{size_key}].android: missing max_idle_pss_increment_kb budget")
                    continue
                inc = entry["pss_idle"] - entry["pss_harness"]
                if inc > limit:
                    problems.append(
                        f"android@{size_key} idle PSS increment={inc} KiB exceeds budget {limit} KiB"
                    )
                continue
            if "idle" not in entry:
                continue
            limit = cfg.get("max_idle_increment_kb")
            if not _positive_int(limit):
                problems.append(f"memory[{size_key}].{sdk}: missing max_idle_increment_kb budget")
                continue
            ctrl_idle = controls.get(sdk, {}).get("control_idle", 0)
            inc = entry["idle"] - ctrl_idle
            if inc > limit:
                problems.append(
                    f"{sdk}@{size_key} idle memory increment={inc} KiB (idle={entry['idle']} control={ctrl_idle}) exceeds budget {limit} KiB"
                )
    return problems


def check_fleet_memory_json(fleet_data: dict, budgets: dict) -> list[str]:
    """Check fleet-memory.json outputs against mcu_gateway_memory budgets."""
    problems: list[str] = []
    gw_budgets = budgets.get("mcu_gateway_memory")
    if not isinstance(gw_budgets, dict):
        return ["fleet-memory: missing mcu_gateway_memory budget section"]
    sizes = fleet_data.get("sizes")
    gates = fleet_data.get("gates")
    if not isinstance(sizes, dict) and not isinstance(gates, dict):
        return ["fleet-memory: missing sizes and gates maps"]

    for moment in REQUIRED_BUDGET_SCHEMA["mcu_gateway_memory"]:
        m_cfg = gw_budgets.get(moment)
        if not isinstance(m_cfg, dict):
            problems.append(f"fleet-memory[{moment}]: missing budget entry")
            continue
        max_per_node = m_cfg.get("max_per_node_mib")
        max_total = m_cfg.get("max_total_mb")
        if not _positive_number(max_per_node) or not _positive_number(max_total):
            problems.append(f"fleet-memory[{moment}]: invalid budget limits")
            continue

        per_node_mib: float | None = None
        total_mb: float | None = None
        if isinstance(sizes, dict) and isinstance(sizes.get(moment), dict):
            by_size = {int(k): v for k, v in sizes[moment].items()}
            largest = max(by_size) if by_size else 0
            if 1 not in by_size or largest <= 1:
                problems.append(f"fleet-memory[{moment}]: requires measurements at size 1 and a size > 1")
                continue
            per_node_mib = (by_size[largest]["rss_kib"] - by_size[1]["rss_kib"]) / (largest - 1) / 1024.0
            total_mb = by_size[largest]["rss_kib"] * 1024.0 / 1e6
        elif isinstance(gates, dict) and isinstance(gates.get(moment), dict):
            gate_entry = gates[moment]
            if "per_node_mib" in gate_entry and "total_mb" in gate_entry:
                per_node_mib = float(gate_entry["per_node_mib"])
                total_mb = float(gate_entry["total_mb"])
        if per_node_mib is None or total_mb is None:
            problems.append(f"fleet-memory[{moment}]: missing measurement data")
            continue

        if per_node_mib > max_per_node:
            problems.append(
                f"fleet-memory[{moment}] per_node_mib={per_node_mib:.3f} exceeds budget {max_per_node} MiB"
            )
        if total_mb > max_total:
            problems.append(
                f"fleet-memory[{moment}] total_mb={total_mb:.1f} exceeds budget {max_total} MB"
            )
    return problems


def check_resource_json(res_data: dict, budgets: dict, strict: bool = False) -> list[str]:
    problems: list[str] = []
    size_impact = res_data.get("size_impact")
    if not isinstance(size_impact, dict):
        problems.append("resource-json: missing size_impact object")
    else:
        problems.extend(check_size_json(size_impact, budgets, strict=strict))
    problems.extend(check_memory_json(res_data, budgets, strict=strict))
    return problems


def _unwrap_size_json(data: dict) -> dict:
    if isinstance(data.get("size_impact"), dict):
        return data["size_impact"]
    return data


def _extract_size_rows(size_data: dict, budgets: dict) -> list[tuple[str, str, int, int | None]]:
    """Return `(label, field, value_bytes, budget_bytes)` rows for reporting."""
    rows: list[tuple[str, str, int, int | None]] = []
    sdk_budgets = budgets.get("sdk_size_increments", {})

    def add(label: str, metrics: dict, field: str, cfg: dict | None, limit_key: str) -> None:
        if field not in metrics:
            return
        limit = cfg.get(limit_key) if isinstance(cfg, dict) else None
        rows.append((label, field, int(metrics[field]), limit if _positive_int(limit) else None))

    for triple, metrics in sorted(size_data.get("rust", {}).items()):
        cfg = sdk_budgets.get("rust", {}).get(triple)
        add(f"rust[{triple}]", metrics, "increment_bytes", cfg, "max_increment_bytes")
        add(f"rust[{triple}]", metrics, "default_increment_bytes", cfg, "max_default_increment_bytes")

    for plat, metrics in sorted(size_data.get("python", {}).items()):
        cfg = _lookup_platform_budget(
            sdk_budgets.get("python", {}), plat, _normalize_python_platform(plat)
        )
        add(f"python[{plat}]", metrics, "native_lib_bytes", cfg, "max_native_lib_bytes")
        add(f"python[{plat}]", metrics, "wheel_bytes", cfg, "max_wheel_bytes")

    for tag, metrics in sorted(size_data.get("node", {}).items()):
        cfg = sdk_budgets.get("node", {}).get(tag)
        add(f"node[{tag}]", metrics, "native_addon_bytes", cfg, "max_native_addon_bytes")
        add(f"node[{tag}]", metrics, "package_tgz_bytes", cfg, "max_package_tgz_bytes")

    for plat, metrics in sorted(size_data.get("go", {}).items()):
        cfg = sdk_budgets.get("go", {}).get(plat)
        add(f"go[{plat}]", metrics, "increment_bytes", cfg, "max_increment_bytes")
        add(f"go[{plat}]", metrics, "stripped_increment_bytes", cfg, "max_stripped_increment_bytes")
        add(f"go[{plat}]", metrics, "archive_bytes", cfg, "max_archive_bytes")

    android_cfg = sdk_budgets.get("android", {})
    for abi, metrics in sorted(size_data.get("android", {}).items()):
        cfg = android_cfg.get(abi)
        add(f"android[{abi}]", metrics, "increment_bytes", cfg, "max_increment_bytes")
        add(f"android[{abi}]", metrics, "native_so_uncompressed_bytes", cfg, "max_native_so_bytes")
        add(f"android[{abi}]", metrics, "aar_bytes", android_cfg, "max_aar_bytes")

    for plat, metrics in sorted(size_data.get("swift", {}).items()):
        cfg = sdk_budgets.get("swift", {}).get(plat)
        add(f"swift[{plat}]", metrics, "increment_bytes", cfg, "max_increment_bytes")
        add(f"swift[{plat}]", metrics, "archive_bytes", cfg, "max_archive_bytes")

    return rows


def _lookup_baseline_metric(baseline: dict | None, label: str, field: str) -> int | None:
    if not isinstance(baseline, dict):
        return None
    m = re.fullmatch(r"([a-z]+)\[(.+)\]", label)
    if not m:
        return None
    sdk, key = m.group(1), m.group(2)
    sec = baseline.get(sdk)
    if not isinstance(sec, dict):
        return None
    entry = sec.get(key)
    if entry is None and sdk == "python":
        # Match across manylinux platform tag bumps on the same architecture.
        want = set(_normalize_python_platform(key))
        for bkey, bval in sec.items():
            if want & set(_normalize_python_platform(bkey)):
                entry = bval
                break
    if isinstance(entry, dict) and isinstance(entry.get(field), int):
        return entry[field]
    return None


def _fmt_bytes(val: int) -> str:
    return f"{val:,} B ({val / 1048576:.2f} MiB)"


def _fmt_delta(delta: int, base: int) -> str:
    pct = (delta / base * 100.0) if base else 0.0
    return f"{delta:+,} B ({pct:+.2f}%)"


def build_size_report_md(
    size_data: dict,
    budgets: dict,
    baseline_size: dict | None = None,
    crate_attr: dict | None = None,
    baseline_crate_attr: dict | None = None,
) -> str:
    """Format a Markdown report of SDK size deltas vs baseline and per-crate attribution."""
    lines = ["## SDK Size Report", ""]
    rows = _extract_size_rows(size_data, budgets)
    if rows:
        lines.append("| SDK / Target | Metric | Baseline | Current | Delta vs Baseline | Budget | Status |")
        lines.append("|---|---|---:|---:|---:|---:|---|")
        for label, field, val, limit in rows:
            base = _lookup_baseline_metric(baseline_size, label, field)
            base_s = _fmt_bytes(base) if base is not None else "—"
            delta_s = _fmt_delta(val - base, base) if base is not None else "—"
            if limit is None:
                budget_s = "missing"
                status = "FAIL"
            else:
                headroom = (limit - val) / limit * 100.0
                budget_s = _fmt_bytes(limit)
                status = f"PASS ({headroom:+.2f}%)" if val <= limit else f"FAIL ({val - limit:+,} B)"
            lines.append(
                f"| `{label}` | `{field}` | {base_s} | {_fmt_bytes(val)} | {delta_s} | {budget_s} | {status} |"
            )
        lines.append("")

    if isinstance(crate_attr, dict):
        target = crate_attr.get("target", "unknown")
        cur_crates = crate_attr.get("crate_delta") or {}
        base_crates = (baseline_crate_attr or {}).get("crate_delta") if isinstance(baseline_crate_attr, dict) else None

        if isinstance(base_crates, dict):
            lines.append(f"### Rust SDK Crate Delta vs Baseline (`{target}`)")
            lines.append("")
            diffs = []
            for crate in set(cur_crates) | set(base_crates):
                c_val = int(cur_crates.get(crate, 0))
                b_val = int(base_crates.get(crate, 0))
                d = c_val - b_val
                if d != 0:
                    diffs.append((d, crate, b_val, c_val))
            diffs.sort(key=lambda item: (-abs(item[0]), item[1]))
            if diffs:
                lines.append("| Crate | Baseline (B) | Current (B) | Delta (B) |")
                lines.append("|---|---:|---:|---:|")
                for d, crate, b_val, c_val in diffs[:20]:
                    lines.append(f"| `{crate}` | {b_val:,} | {c_val:,} | {d:+,} |")
            else:
                lines.append("No per-crate symbol size changes relative to baseline.")
            lines.append("")

        lines.append(f"### Rust SDK Top Crates by Linked Symbol Size (`{target}`)")
        lines.append("")
        lines.append("| Crate | Linked Delta (B) |")
        lines.append("|---|---:|")
        for crate, sz in sorted(cur_crates.items(), key=lambda kv: (-kv[1], kv[0]))[:15]:
            lines.append(f"| `{crate}` | {int(sz):+,} |")
        lines.append("")

    return "\n".join(lines)


def _iter_sdk_budget_leaves(
    obj: object, prefix: str = "sdk_size_increments"
) -> dict[str, int | float]:
    leaves: dict[str, int | float] = {}
    if isinstance(obj, dict):
        for key, val in obj.items():
            path = f"{prefix}.{key}" if prefix else key
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                leaves[path] = val
            elif isinstance(val, dict):
                leaves.update(_iter_sdk_budget_leaves(val, path))
    return leaves


def _budget_unit(key: str) -> str:
    if key.endswith("_kb"):
        return " KiB"
    if key.endswith("_mib"):
        return " MiB"
    if key.endswith("_mb"):
        return " MB"
    if key.endswith("_bytes") or ".cli_binary_bytes." in key or ".mcu_gateway_binary_bytes." in key or ".installer_archive_bytes." in key:
        return " B"
    return ""


def find_sdk_budget_increases(
    base_budgets: dict, cur_budgets: dict
) -> list[tuple[str, int | float, int | float]]:
    base_leaves: dict[str, int | float] = {}
    cur_leaves: dict[str, int | float] = {}
    for section in GUARDED_BUDGET_SECTIONS:
        base_leaves.update(_iter_sdk_budget_leaves(base_budgets.get(section, {}), section))
        cur_leaves.update(_iter_sdk_budget_leaves(cur_budgets.get(section, {}), section))
    increases: list[tuple[str, int | float, int | float]] = []
    for key in sorted(set(base_leaves) & set(cur_leaves)):
        if cur_leaves[key] > base_leaves[key]:
            increases.append((key, base_leaves[key], cur_leaves[key]))
    return increases


def check_sdk_budget_increases(
    base_budgets: dict, cur_budgets: dict, message: str
) -> list[str]:
    increases = find_sdk_budget_increases(base_budgets, cur_budgets)
    if not increases or SDK_BUDGET_APPROVED_RE.search(message):
        return []
    problems: list[str] = []
    for key, old_val, new_val in increases:
        delta = new_val - old_val
        delta_s = f"{delta:+}" if isinstance(delta, int) else f"{delta:+.3g}"
        unit = _budget_unit(key)
        problems.append(
            f"{key} increased {old_val} -> {new_val} ({delta_s}{unit}) without approval; "
            "add a line 'SDK-BUDGET-APPROVED: <reason>' to the commit message (requires reviewer approval)"
        )
    return problems


def check_sdk_budget_guard_git(
    budgets_path: pathlib.Path, cur_budgets: dict, base_ref: str, repo_root: pathlib.Path | None = None
) -> list[str]:
    root = (repo_root or ROOT).resolve()
    resolved_budgets = budgets_path.resolve()
    try:
        rel_path = resolved_budgets.relative_to(root).as_posix()
    except ValueError:
        return [f"guard-base-ref: budgets path {budgets_path} is outside repository {root}"]

    verify = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--verify", f"{base_ref}^{{commit}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if verify.returncode != 0:
        return [f"guard-base-ref: unknown git commit {base_ref!r}"]

    base_spec = f"{base_ref}:{rel_path}"
    exists = subprocess.run(
        ["git", "-C", str(root), "cat-file", "-e", base_spec],
        capture_output=True,
        text=True,
        check=False,
    )
    if exists.returncode != 0:
        return []

    git = ["git", "-C", str(root)]

    def at(revision: str) -> dict:
        return json.loads(subprocess.check_output([*git, "show", f"{revision}:{rel_path}"]))

    # Follow the commits that changed the file through the CI merge commit.
    revisions = subprocess.check_output(
        [*git, "log", "--reverse", "--format=%H", f"{base_ref}..HEAD", "--", rel_path], text=True,
    )
    problems = []
    for revision in revisions.splitlines():
        message = subprocess.check_output([*git, "show", "-s", "--format=%B", revision], text=True)
        for problem in check_sdk_budget_increases(at(revision + "^"), at(revision), message):
            problems.append(f"{revision[:12]}: {problem}")
    problems.extend(check_sdk_budget_increases(at("HEAD"), cur_budgets, ""))
    return problems


def run_self_test() -> int:
    budgets = {
        "sdk_size_increments": {
            "rust": {"x86_64-unknown-linux-gnu": {"max_increment_bytes": 1000}},
            "python": {"linux_x86_64": {"max_native_lib_bytes": 500, "max_wheel_bytes": 700}},
            "node": {"linux-x64-gnu": {"max_native_addon_bytes": 500, "max_package_tgz_bytes": 700}},
            "android": {
                "max_aar_bytes": 1200,
                "arm64-v8a": {"max_increment_bytes": 900, "max_native_so_bytes": 600},
            },
            "packages": {
                "max_go_targz_bytes": 800,
                "max_rust_targz_bytes": 600,
                "max_swift_src_targz_bytes": 400,
            },
        },
        "release_artifacts": {
            "cli_binary_bytes": {"x86_64-unknown-linux-gnu": 2000},
            "mcu_gateway_binary_bytes": {"x86_64-unknown-linux-gnu": 1800},
            "installer_archive_bytes": {"latchet-linux-amd64.tar.gz": 1500},
        },
        "sdk_idle_memory_kb": {
            "network_sizes": {
                "10": {
                    "rust": {"max_idle_increment_kb": 8000},
                    "python": {"max_idle_increment_kb": 15000},
                }
            }
        },
        "mcu_gateway_memory": {
            "idle": {"max_per_node_mib": 2.0, "max_total_mb": 150.0},
            "active": {"max_per_node_mib": 2.0, "max_total_mb": 150.0},
        },
    }

    ok_size = {
        "rust": {"x86_64-unknown-linux-gnu": {"increment_bytes": 1000}},
        "python": {"manylinux_2_31_x86_64": {"native_lib_bytes": 500, "wheel_bytes": 700}},
        "node": {"linux-x64-gnu": {"native_addon_bytes": 500, "package_tgz_bytes": 700}},
        "android": {"arm64-v8a": {"increment_bytes": 900, "native_so_uncompressed_bytes": 600, "aar_bytes": 1200}},
        "packages": {"go_targz_bytes": 800, "rust_targz_bytes": 600, "swift_src_targz_bytes": 400},
    }
    assert not check_size_json(ok_size, budgets), "valid size_json must pass"

    over_rust = json.loads(json.dumps(ok_size))
    over_rust["rust"]["x86_64-unknown-linux-gnu"]["increment_bytes"] = 1001
    probs = check_size_json(over_rust, budgets)
    assert probs and "rust[x86_64-unknown-linux-gnu]" in probs[0], "over-budget rust size must fail"

    over_android = json.loads(json.dumps(ok_size))
    over_android["android"]["arm64-v8a"]["increment_bytes"] = 901
    probs = check_size_json(over_android, budgets)
    assert probs and "android[arm64-v8a]" in probs[0], "over-budget android size must fail"

    # Missing budget entries must fail even without --strict.
    missing_target_budgets = json.loads(json.dumps(budgets))
    del missing_target_budgets["sdk_size_increments"]["rust"]["x86_64-unknown-linux-gnu"]
    probs = check_size_json(ok_size, missing_target_budgets)
    assert probs and "missing budget entry" in probs[0], "missing target budget in size_json must fail"

    missing_key_budgets = json.loads(json.dumps(budgets))
    del missing_key_budgets["sdk_size_increments"]["rust"]["x86_64-unknown-linux-gnu"]["max_increment_bytes"]
    probs = check_size_json(ok_size, missing_key_budgets)
    assert probs and "missing budget key max_increment_bytes" in probs[0], "missing field budget key in size_json must fail"

    ok_mem = {
        "sizes": {
            "10": {
                "rust": {"control_idle": 2000, "idle": 10000},
                "python": {"control_idle": 20000, "idle": 35000},
            }
        }
    }
    assert not check_memory_json(ok_mem, budgets), "valid memory_json must pass"

    over_mem = json.loads(json.dumps(ok_mem))
    over_mem["sizes"]["10"]["rust"]["idle"] = 10001
    probs = check_memory_json(over_mem, budgets)
    assert probs and "rust@10 idle memory increment=8001" in probs[0], "over-budget idle memory must fail"

    missing_mem_sdk = json.loads(json.dumps(budgets))
    del missing_mem_sdk["sdk_idle_memory_kb"]["network_sizes"]["10"]["rust"]
    probs = check_memory_json(ok_mem, missing_mem_sdk)
    assert probs and "memory[10].rust: missing budget entry" in probs[0], "missing SDK memory budget must fail"

    missing_mem_size = json.loads(json.dumps(budgets))
    del missing_mem_size["sdk_idle_memory_kb"]["network_sizes"]["10"]
    probs = check_memory_json(ok_mem, missing_mem_size)
    assert probs and "memory[10]: missing budget entry" in probs[0], "missing size memory budget must fail"

    # Real size-budgets.json must pass schema validation, and removing a key must fail.
    if DEFAULT_BUDGETS.is_file():
        real_budgets = json.loads(DEFAULT_BUDGETS.read_text(encoding="utf-8"))
        assert not validate_budgets_config(real_budgets), f"real {DEFAULT_BUDGETS} failed schema validation"
        broken = json.loads(json.dumps(real_budgets))
        del broken["release_artifacts"]["cli_binary_bytes"]["x86_64-unknown-linux-gnu"]
        probs = validate_budgets_config(broken)
        assert probs and "cli_binary_bytes.x86_64-unknown-linux-gnu" in probs[0], "schema check must reject missing budget entry"
        broken_gw = json.loads(json.dumps(real_budgets))
        del broken_gw["release_artifacts"]["mcu_gateway_binary_bytes"]["x86_64-unknown-linux-gnu"]
        probs = validate_budgets_config(broken_gw)
        assert probs and "mcu_gateway_binary_bytes.x86_64-unknown-linux-gnu" in probs[0], "schema check must reject missing gateway binary entry"
        broken_gw_mem = json.loads(json.dumps(real_budgets))
        del broken_gw_mem["mcu_gateway_memory"]["active"]["max_per_node_mib"]
        probs = validate_budgets_config(broken_gw_mem)
        assert probs and "mcu_gateway_memory.active.max_per_node_mib" in probs[0], "schema check must reject missing gateway memory entry"

    with tempfile.TemporaryDirectory(prefix="latchet-budget-selftest.") as tmp_s:
        tmp = pathlib.Path(tmp_s)
        sdk_dir = tmp / "sdk"
        sdk_dir.mkdir()
        whl = sdk_dir / "latchet-0.1.0-cp39-abi3-manylinux_2_31_x86_64.whl"
        with zipfile.ZipFile(whl, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("latchet/_latchet.abi3.so", b"x" * 500)
        assert not check_sdk_dir(sdk_dir, budgets), "valid wheel under budget must pass"

        no_py = json.loads(json.dumps(budgets))
        del no_py["sdk_size_increments"]["python"]["linux_x86_64"]
        probs = check_sdk_dir(sdk_dir, no_py)
        assert probs and "missing python" in probs[0], "missing wheel platform budget must fail"

        with zipfile.ZipFile(whl, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("latchet/_latchet.abi3.so", b"x" * 501)
        probs = check_sdk_dir(sdk_dir, budgets)
        assert probs and "native_lib_bytes=501" in probs[0], "over-budget wheel native lib must fail"
        with zipfile.ZipFile(whl, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("latchet/_latchet.abi3.so", b"x" * 500)

        tgz = sdk_dir / "latchet-0.1.0.tgz"
        with tarfile.open(tgz, "w:gz") as tf:
            ti = tarfile.TarInfo("package/latchet-node.linux-x64-gnu.node")
            payload = b"y" * 500
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
        assert not check_sdk_dir(sdk_dir, budgets), "valid npm tgz under budget must pass"
        no_node = json.loads(json.dumps(budgets))
        del no_node["sdk_size_increments"]["node"]["linux-x64-gnu"]
        probs = check_sdk_dir(sdk_dir, no_node)
        assert probs and "missing node[linux-x64-gnu] budget" in probs[0], "missing node tag budget must fail"
        with tarfile.open(tgz, "w:gz") as tf:
            ti = tarfile.TarInfo("package/latchet-node.linux-x64-gnu.node")
            payload = b"y" * 501
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
        probs = check_sdk_dir(sdk_dir, budgets)
        assert probs and "native_addon_bytes=501" in probs[0], "over-budget npm addon must fail"
        tgz.unlink()

        aar = sdk_dir / "latchet-0.1.0.aar"
        with zipfile.ZipFile(aar, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("jni/arm64-v8a/liblatchet_jni.so", b"z" * 600)
        assert not check_sdk_dir(sdk_dir, budgets), "valid android aar under budget must pass"
        no_abi = json.loads(json.dumps(budgets))
        del no_abi["sdk_size_increments"]["android"]["arm64-v8a"]
        probs = check_sdk_dir(sdk_dir, no_abi)
        assert probs and "missing android[arm64-v8a]" in probs[0], "missing aar abi budget must fail"
        with zipfile.ZipFile(aar, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("jni/arm64-v8a/liblatchet_jni.so", b"z" * 601)
        probs = check_sdk_dir(sdk_dir, budgets)
        assert probs and "jni/arm64-v8a size=601" in probs[0], "over-budget aar native .so must fail"
        aar.unlink()

        rel_dir = tmp / "release"
        cli = rel_dir / "targets" / "x86_64-unknown-linux-gnu" / "latchet"
        cli.parent.mkdir(parents=True)
        cli.write_bytes(b"a" * 2000)
        assert not check_release_dir(rel_dir, budgets), "valid CLI under budget must pass"
        no_cli = json.loads(json.dumps(budgets))
        del no_cli["release_artifacts"]["cli_binary_bytes"]["x86_64-unknown-linux-gnu"]
        probs = check_release_dir(rel_dir, no_cli)
        assert probs and "missing budget entry" in probs[0], "missing CLI triple budget must fail"
        cli.write_bytes(b"a" * 2001)
        probs = check_release_dir(rel_dir, budgets)
        assert probs and "size=2001" in probs[0], "over-budget CLI binary must fail"
        cli.write_bytes(b"a" * 2000)

        gw = rel_dir / "targets" / "x86_64-unknown-linux-gnu" / "latchet-mcu-gateway"
        gw.write_bytes(b"g" * 1800)
        assert not check_binary(f"x86_64-unknown-linux-gnu={gw}", budgets), "valid gateway binary under budget must pass"
        assert not check_release_dir(rel_dir, budgets), "valid release dir with gateway binary must pass"
        gw.write_bytes(b"g" * 1801)
        probs = check_binary(f"x86_64-unknown-linux-gnu={gw}", budgets)
        assert probs and "mcu_gateway_binary_bytes" in probs[0], "over-budget gateway binary must fail"
        probs = check_release_dir(rel_dir, budgets)
        assert probs and "latchet-mcu-gateway" in probs[0], "over-budget gateway binary in release dir must fail"
        gw.unlink()

        inst_dir = tmp / "installer"
        inst_dir.mkdir()
        arc = inst_dir / "latchet-linux-amd64.tar.gz"
        with tarfile.open(arc, "w:gz") as tf:
            ti = tarfile.TarInfo("latchet")
            payload = b"z" * 100
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
        assert not check_installer_dir(inst_dir, budgets), "valid installer under budget must pass"
        no_inst = json.loads(json.dumps(budgets))
        del no_inst["release_artifacts"]["installer_archive_bytes"]["latchet-linux-amd64.tar.gz"]
        probs = check_installer_dir(inst_dir, no_inst)
        assert probs and "missing budget entry" in probs[0], "missing installer archive budget must fail"
        arc.write_bytes(b"b" * 1501)
        probs = check_installer_dir(inst_dir, budgets)
        assert probs and "size=1501" in probs[0], "over-budget installer archive must fail"

    # Report generation with baseline diff and crate attribution.
    base_size = {
        "rust": {"x86_64-unknown-linux-gnu": {"increment_bytes": 1100}},
        "python": {"manylinux_2_34_x86_64": {"native_lib_bytes": 550, "wheel_bytes": 750}},
    }
    base_attr = {"target": "x86_64-unknown-linux-gnu", "crate_delta": {"latchet_core": 900, "rustls": 200}}
    cur_attr = {"target": "x86_64-unknown-linux-gnu", "crate_delta": {"latchet_core": 800, "rustls": 200}}
    md = build_size_report_md(ok_size, budgets, base_size, cur_attr, base_attr)
    assert "rust[x86_64-unknown-linux-gnu]" in md and "-100 B" in md, "report must include baseline delta"
    assert "Crate Delta vs Baseline" in md and "`latchet_core`" in md, "report must include crate attribution delta"

    # Fleet memory JSON validation.
    ok_fleet = {
        "sizes": {
            "idle": {
                "1": {"rss_kib": 20000},
                "50": {"rss_kib": 100000},
            },
            "active": {
                "1": {"rss_kib": 22000},
                "50": {"rss_kib": 110000},
            },
        }
    }
    assert not check_fleet_memory_json(ok_fleet, budgets), "valid fleet-memory.json must pass"

    over_fleet_per_node = json.loads(json.dumps(ok_fleet))
    over_fleet_per_node["sizes"]["active"]["50"]["rss_kib"] = 22000 + int(49 * 2.1 * 1024)
    probs = check_fleet_memory_json(over_fleet_per_node, budgets)
    assert probs and "fleet-memory[active] per_node_mib" in probs[0], "over-budget fleet per-node memory must fail"

    over_fleet_total = json.loads(json.dumps(ok_fleet))
    over_fleet_total["sizes"]["idle"]["1"]["rss_kib"] = 80000
    over_fleet_total["sizes"]["idle"]["50"]["rss_kib"] = 150000  # ~153.6 MB > 150 MB
    probs = check_fleet_memory_json(over_fleet_total, budgets)
    assert probs and "fleet-memory[idle] total_mb" in probs[0], "over-budget fleet total memory must fail"

    # Guard against unapproved increases across all budget sections.
    raised_sdk = json.loads(json.dumps(budgets))
    raised_sdk["sdk_size_increments"]["rust"]["x86_64-unknown-linux-gnu"]["max_increment_bytes"] = 1001
    probs = check_sdk_budget_increases(budgets, raised_sdk, "chore: bump budget")
    assert probs and "SDK-BUDGET-APPROVED: <reason>" in probs[0], "unapproved SDK budget increase must fail"
    probs = check_sdk_budget_increases(budgets, raised_sdk, "chore: bump\n\nSDK-BUDGET-APPROVED:   \n")
    assert probs, "empty SDK-BUDGET-APPROVED reason must fail"
    probs = check_sdk_budget_increases(
        budgets, raised_sdk, "chore: bump\n\nSDK-BUDGET-APPROVED:\nSigned-off-by: Test <t@e>\n"
    )
    assert probs, "empty SDK-BUDGET-APPROVED followed by Signed-off-by must fail"
    probs = check_sdk_budget_increases(
        budgets, raised_sdk, "chore: bump\n\nSDK-BUDGET-APPROVED:   \nSigned-off-by: Test <t@e>\n"
    )
    assert probs, "whitespace-only SDK-BUDGET-APPROVED followed by Signed-off-by must fail"
    assert not check_sdk_budget_increases(
        budgets, raised_sdk, "feat: new feature\n\nSDK-BUDGET-APPROVED: reviewer approved +1 B"
    ), "approved SDK budget increase must pass"

    lowered_sdk = json.loads(json.dumps(budgets))
    lowered_sdk["sdk_size_increments"]["rust"]["x86_64-unknown-linux-gnu"]["max_increment_bytes"] = 900
    assert not check_sdk_budget_increases(budgets, lowered_sdk, ""), "SDK budget decrease must pass without approval"

    raised_cli = json.loads(json.dumps(budgets))
    raised_cli["release_artifacts"]["cli_binary_bytes"]["x86_64-unknown-linux-gnu"] = 2500
    probs = check_sdk_budget_increases(budgets, raised_cli, "chore: bump cli")
    assert probs and "release_artifacts.cli_binary_bytes.x86_64-unknown-linux-gnu" in probs[0], (
        "unapproved release_artifacts.cli_binary_bytes increase must fail"
    )
    assert not check_sdk_budget_increases(
        budgets, raised_cli, "chore: bump cli\n\nSDK-BUDGET-APPROVED: reviewed"
    ), "approved release_artifacts increase must pass"

    raised_gw = json.loads(json.dumps(budgets))
    raised_gw["release_artifacts"]["mcu_gateway_binary_bytes"]["x86_64-unknown-linux-gnu"] = 1900
    probs = check_sdk_budget_increases(budgets, raised_gw, "")
    assert probs and "release_artifacts.mcu_gateway_binary_bytes.x86_64-unknown-linux-gnu" in probs[0], (
        "unapproved release_artifacts.mcu_gateway_binary_bytes increase must fail"
    )

    raised_idle = json.loads(json.dumps(budgets))
    raised_idle["sdk_idle_memory_kb"]["network_sizes"]["10"]["rust"]["max_idle_increment_kb"] = 8100
    probs = check_sdk_budget_increases(budgets, raised_idle, "")
    assert probs and "sdk_idle_memory_kb.network_sizes.10.rust.max_idle_increment_kb" in probs[0], (
        "unapproved sdk_idle_memory_kb increase must fail"
    )
    assert not check_sdk_budget_increases(
        budgets, raised_idle, "SDK-BUDGET-APPROVED: reviewed"
    ), "approved sdk_idle_memory_kb increase must pass"

    raised_gw_mem = json.loads(json.dumps(budgets))
    raised_gw_mem["mcu_gateway_memory"]["active"]["max_per_node_mib"] = 2.5
    probs = check_sdk_budget_increases(budgets, raised_gw_mem, "")
    assert probs and "mcu_gateway_memory.active.max_per_node_mib" in probs[0], (
        "unapproved mcu_gateway_memory increase must fail"
    )
    assert not check_sdk_budget_increases(
        budgets, raised_gw_mem, "SDK-BUDGET-APPROVED: reviewed"
    ), "approved mcu_gateway_memory increase must pass"

    # End-to-end git guard check in an isolated temporary repository.
    with tempfile.TemporaryDirectory(prefix="latchet-budget-git-selftest.") as git_s:
        repo = pathlib.Path(git_s)
        bfile = repo / "scripts" / "size-budgets.json"
        bfile.parent.mkdir(parents=True)
        bfile.write_text(json.dumps(budgets, indent=2) + "\n", encoding="utf-8")
        git_env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@e",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@e",
        }
        subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(repo), "add", "scripts/size-budgets.json"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "--no-gpg-sign", "-m", "base"], env=git_env, check=True)
        base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

        # A pull request runs on a synthetic merge of the topic into its base.
        subprocess.run(["git", "-C", str(repo), "switch", "-qc", "topic"], check=True)
        bfile.write_text(json.dumps(raised_sdk, indent=2) + "\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "commit", "-aq", "--no-gpg-sign", "-m", "raise without approval"], env=git_env, check=True)
        probs = check_sdk_budget_guard_git(bfile, raised_sdk, base_sha, repo_root=repo)
        assert probs and "max_increment_bytes" in probs[0], "git guard must reject unapproved SDK budget increase"

        subprocess.run(
            ["git", "-C", str(repo), "commit", "--amend", "-q", "--no-gpg-sign", "-m", "raise\n\nSDK-BUDGET-APPROVED: approved in review"],
            env=git_env,
            check=True,
        )
        assert not check_sdk_budget_guard_git(bfile, raised_sdk, base_sha, repo_root=repo), (
            "git guard must allow SDK budget increase with SDK-BUDGET-APPROVED trailer"
        )

        subprocess.run(["git", "-C", str(repo), "switch", "-q", "--detach", base_sha], check=True)
        subprocess.run(["git", "-C", str(repo), "merge", "--no-ff", "--no-gpg-sign", "-qm", "merge topic", "topic"], env=git_env, check=True)
        assert not check_sdk_budget_guard_git(bfile, raised_sdk, base_sha, repo_root=repo)

        raised_sdk["sdk_size_increments"]["python"]["linux_x86_64"]["max_wheel_bytes"] += 100
        bfile.write_text(json.dumps(raised_sdk), encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "commit", "-aq", "--no-gpg-sign", "-m", "raise wheel"], env=git_env, check=True)
        problems = check_sdk_budget_guard_git(bfile, raised_sdk, base_sha, repo_root=repo)
        assert len(problems) == 1 and "max_wheel_bytes" in problems[0], problems

    print(
        "check-size-budgets self-test: PASS (size, package, release, installer, idle memory, missing-entry, attribution, and SDK budget increase guard verified)"
    )
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--budgets", type=pathlib.Path, default=DEFAULT_BUDGETS)
    parser.add_argument("--size-json", type=pathlib.Path)
    parser.add_argument("--baseline-size-json", type=pathlib.Path)
    parser.add_argument("--crate-attribution", type=pathlib.Path)
    parser.add_argument("--baseline-crate-attribution", type=pathlib.Path)
    parser.add_argument("--report-md", type=pathlib.Path)
    parser.add_argument("--release-dir", type=pathlib.Path)
    parser.add_argument("--installer-dir", type=pathlib.Path)
    parser.add_argument("--binary", action="append", default=[], metavar="[KIND:]TRIPLE=PATH",
                        help="a built binary to check against release_artifacts (repeatable)")
    parser.add_argument("--sdk-dir", type=pathlib.Path)
    parser.add_argument("--memory-json", type=pathlib.Path)
    parser.add_argument("--fleet-memory-json", type=pathlib.Path)
    parser.add_argument("--resource-json", type=pathlib.Path)
    parser.add_argument("--validate-budgets", action="store_true")
    parser.add_argument(
        "--guard-base-ref",
        metavar="REF",
        help="fail if any budget increased vs REF without 'SDK-BUDGET-APPROVED: <reason>'",
    )
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    has_target = any(
        (
            args.size_json,
            args.release_dir,
            args.installer_dir,
            args.binary,
            args.sdk_dir,
            args.memory_json,
            args.fleet_memory_json,
            args.resource_json,
            args.validate_budgets,
            args.guard_base_ref,
        )
    )

    if args.self_test:
        rc = run_self_test()
        if rc != 0 or not has_target:
            return rc

    if not has_target:
        parser.error(
            "pass at least one target (--size-json, --release-dir, --installer-dir, --sdk-dir, "
            "--binary, --memory-json, --fleet-memory-json, --resource-json, --validate-budgets, "
            "--guard-base-ref) or --self-test"
        )

    budgets = json.loads(args.budgets.read_text(encoding="utf-8"))
    problems: list[str] = []
    if args.validate_budgets:
        problems.extend(validate_budgets_config(budgets))
    if args.guard_base_ref:
        problems.extend(check_sdk_budget_guard_git(args.budgets, budgets, args.guard_base_ref))
    if args.size_json:
        size_data = _unwrap_size_json(json.loads(args.size_json.read_text(encoding="utf-8")))
        problems.extend(check_size_json(size_data, budgets, strict=args.strict))
        if args.baseline_size_json or args.crate_attribution or args.report_md:
            base_size = (
                _unwrap_size_json(json.loads(args.baseline_size_json.read_text(encoding="utf-8")))
                if args.baseline_size_json and args.baseline_size_json.is_file()
                else None
            )
            cur_attr = (
                json.loads(args.crate_attribution.read_text(encoding="utf-8"))
                if args.crate_attribution and args.crate_attribution.is_file()
                else None
            )
            base_attr = (
                json.loads(args.baseline_crate_attribution.read_text(encoding="utf-8"))
                if args.baseline_crate_attribution and args.baseline_crate_attribution.is_file()
                else None
            )
            report = build_size_report_md(size_data, budgets, base_size, cur_attr, base_attr)
            print(report)
            if args.report_md:
                args.report_md.parent.mkdir(parents=True, exist_ok=True)
                with args.report_md.open("a", encoding="utf-8") as handle:
                    handle.write(report + "\n")
    if args.release_dir:
        problems.extend(check_release_dir(args.release_dir, budgets, strict=args.strict))
    if args.installer_dir:
        problems.extend(check_installer_dir(args.installer_dir, budgets, strict=args.strict))
    for spec in args.binary:
        problems.extend(check_binary(spec, budgets))
    if args.sdk_dir:
        problems.extend(check_sdk_dir(args.sdk_dir, budgets, strict=args.strict))
    if args.memory_json:
        problems.extend(
            check_memory_json(json.loads(args.memory_json.read_text(encoding="utf-8")), budgets, strict=args.strict)
        )
    if args.fleet_memory_json:
        problems.extend(
            check_fleet_memory_json(json.loads(args.fleet_memory_json.read_text(encoding="utf-8")), budgets)
        )
    if args.resource_json:
        problems.extend(
            check_resource_json(json.loads(args.resource_json.read_text(encoding="utf-8")), budgets, strict=args.strict)
        )

    if problems:
        for problem in problems:
            print(f"size-budget FAILED: {problem}", file=sys.stderr)
        return 1
    print("size-budgets: all checked metrics within limits")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
