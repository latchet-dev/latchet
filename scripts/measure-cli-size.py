#!/usr/bin/env python3
"""Measure CLI binary size and attribute linked symbols by crate and module.

Reuses the GNU nm symbol classifier from scripts/measure-sdk-impact.sh to
produce per-crate and per-module byte totals for an unstripped Linux ELF CLI
binary, measures its stripped release size, and renders a Markdown delta report
against a baseline measurement.

Usage:
  scripts/measure-cli-size.py --binary PATH [--target TRIPLE] [--nm NM]
                              [--strip STRIP] --out-json PATH
  scripts/measure-cli-size.py --compare CURRENT_JSON [BASELINE_JSON]
                              [--budgets PATH] [--report-md PATH]
  scripts/measure-cli-size.py --self-test
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_BUDGETS = ROOT / "scripts" / "size-budgets.json"
DEFAULT_TARGET = "x86_64-unknown-linux-gnu"


def classify_symbol(name: str) -> tuple[str, str]:
    """Classify a demangled ELF symbol into (crate, module)."""
    clean = re.sub(r"::h[0-9a-f]{16}$", "", name)
    if clean.startswith("<"):
        type_match = re.match(r"^<(\w+)::(\w+)(?:::(\w+))?", clean)
        if type_match:
            c, mod = type_match.group(1), type_match.group(2)
            sub = type_match.group(3)
            if (
                c in ("latchet_cli", "latchet_core")
                and sub
                and sub[0].islower()
                and mod in (
                    "cli",
                    "daemon",
                    "doctor",
                    "login",
                    "path",
                    "sys",
                    "transport",
                )
            ):
                return c, f"{c}::{mod}::{sub}"
            return c, f"{c}::{mod}"
        trait_match = re.search(r" as (\w+)(?:::(\w+))?", clean)
        if trait_match:
            c, mod = trait_match.group(1), trait_match.group(2) or "<root>"
            return c, f"{c}::{mod}"
    if "::" in clean:
        parts = clean.split("::")
        c = parts[0].lstrip("_") or parts[0]
        mod = parts[1] if len(parts) > 1 else "<root>"
        if c in ("latchet_cli", "latchet_core") and len(parts) > 2 and parts[1] in (
            "cli",
            "daemon",
            "doctor",
            "login",
            "path",
            "sys",
            "transport",
        ):
            mod = f"{parts[1]}::{parts[2]}"
        return c, f"{c}::{mod}"
    if clean.startswith(("ring_core_", "GFp_", "x25519_", "fiat_", "ecp_nistz", "nistz")):
        return "ring", "ring::<c_asm>"
    if "graviola" in clean or "mlkem" in clean or "kyber" in clean:
        return "graviola", "graviola::<asm>"
    return "<other>", "<other>"


def parse_nm_output(text: str) -> tuple[dict[str, int], dict[str, int]]:
    by_crate: collections.Counter[str] = collections.Counter()
    by_mod: collections.Counter[str] = collections.Counter()
    for line in text.splitlines():
        parts = line.split(None, 3)
        if len(parts) != 4:
            continue
        _, sz_s, typ, name = parts
        if typ not in "TtWwRrDdVv":
            continue
        try:
            sz = int(sz_s)
        except ValueError:
            continue
        if sz <= 0:
            continue
        crate, mod = classify_symbol(name)
        by_crate[crate] += sz
        by_mod[mod] += sz
    return (
        dict(sorted(by_crate.items(), key=lambda kv: (-kv[1], kv[0]))),
        dict(sorted(by_mod.items(), key=lambda kv: (-kv[1], kv[0]))),
    )


def measure_binary(
    binary: pathlib.Path,
    target: str = DEFAULT_TARGET,
    nm_bin: str = "nm",
    strip_bin: str = "strip",
) -> dict:
    if not binary.is_file():
        raise FileNotFoundError(f"CLI binary not found: {binary}")

    nm_out = subprocess.check_output(
        [nm_bin, "--print-size", "--demangle", "-t", "d", str(binary)],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    crates, modules = parse_nm_output(nm_out)

    with tempfile.TemporaryDirectory(prefix="latchet-cli-strip.") as tmp_s:
        copy = pathlib.Path(tmp_s) / binary.name
        shutil.copy2(binary, copy)
        subprocess.run([strip_bin, str(copy)], check=True, stderr=subprocess.DEVNULL)
        stripped_bytes = copy.stat().st_size

    latchet_modules = {
        k: v for k, v in modules.items() if k.startswith("latchet")
    }
    return {
        "target": target,
        "stripped_bytes": int(stripped_bytes),
        "unstripped_bytes": int(binary.stat().st_size),
        "crates": crates,
        "modules": modules,
        "latchet_modules": latchet_modules,
    }


def _fmt_bytes(val: int) -> str:
    return f"{val:,} B ({val / 1048576:.2f} MiB)"


def _fmt_delta(delta: int, base: int) -> str:
    pct = (delta / base * 100.0) if base else 0.0
    return f"{delta:+,} B ({pct:+.2f}%)"


def build_cli_report_md(
    current: dict,
    baseline: dict | None = None,
    budgets: dict | None = None,
    top_n: int = 20,
) -> str:
    target = current.get("target", DEFAULT_TARGET)
    cur_bytes = int(current["stripped_bytes"])
    base_bytes = int(baseline["stripped_bytes"]) if isinstance(baseline, dict) and "stripped_bytes" in baseline else None

    budget = None
    if isinstance(budgets, dict):
        budget = budgets.get("release_artifacts", {}).get("cli_binary_bytes", {}).get(target)

    lines = [f"## CLI Size & Attribution Report (`{target}`)", ""]
    lines.append("| Artifact | Baseline | Current | Delta vs Baseline | Budget | Status |")
    lines.append("|---|---:|---:|---:|---:|---|")
    base_s = _fmt_bytes(base_bytes) if base_bytes is not None else "—"
    delta_s = _fmt_delta(cur_bytes - base_bytes, base_bytes) if base_bytes is not None else "—"
    if isinstance(budget, int):
        headroom = (budget - cur_bytes) / budget * 100.0
        budget_s = _fmt_bytes(budget)
        status = f"PASS ({headroom:+.2f}%)" if cur_bytes <= budget else f"FAIL ({cur_bytes - budget:+,} B)"
    else:
        budget_s = "—"
        status = "—"
    lines.append(
        f"| `latchet` (`{target}`) | {base_s} | {_fmt_bytes(cur_bytes)} | {delta_s} | {budget_s} | {status} |"
    )
    lines.append("")

    cur_crates = current.get("crates") or {}
    base_crates = baseline.get("crates") if isinstance(baseline, dict) else None
    if isinstance(base_crates, dict):
        lines.append("### CLI Crate Delta vs Baseline")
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
            for d, crate, b_val, c_val in diffs[:top_n]:
                lines.append(f"| `{crate}` | {b_val:,} | {c_val:,} | {d:+,} |")
        else:
            lines.append("No per-crate symbol size changes relative to baseline.")
        lines.append("")

    cur_mods = current.get("latchet_modules") or {}
    base_mods = baseline.get("latchet_modules") if isinstance(baseline, dict) else None
    if isinstance(base_mods, dict):
        lines.append("### CLI Module Delta vs Baseline (`latchet*`)")
        lines.append("")
        mdiffs = []
        for mod in set(cur_mods) | set(base_mods):
            c_val = int(cur_mods.get(mod, 0))
            b_val = int(base_mods.get(mod, 0))
            d = c_val - b_val
            if d != 0:
                mdiffs.append((d, mod, b_val, c_val))
        mdiffs.sort(key=lambda item: (-abs(item[0]), item[1]))
        if mdiffs:
            lines.append("| Module | Baseline (B) | Current (B) | Delta (B) |")
            lines.append("|---|---:|---:|---:|")
            for d, mod, b_val, c_val in mdiffs[:top_n]:
                lines.append(f"| `{mod}` | {b_val:,} | {c_val:,} | {d:+,} |")
        else:
            lines.append("No per-module symbol size changes relative to baseline.")
        lines.append("")

    lines.append("### CLI Top Crates by Linked Symbol Size")
    lines.append("")
    lines.append("| Crate | Linked Size (B) |")
    lines.append("|---|---:|")
    for crate, sz in sorted(cur_crates.items(), key=lambda kv: (-kv[1], kv[0]))[:15]:
        lines.append(f"| `{crate}` | {int(sz):,} |")
    lines.append("")

    return "\n".join(lines)


def run_self_test() -> int:
    sample_nm = "\n".join(
        [
            "0000000000001000 0000000000004000 T latchet_cli::cli::policy::format_explain::h0123456789abcdef",
            "0000000000005000 0000000000002500 t <latchet_cli::daemon::DaemonState>::handle::hfedcba9876543210",
            "0000000000008000 0000000000001200 R webpki_roots::TLS_SERVER_ROOTS::h1111222233334444",
            "0000000000009200 0000000000000800 T ring_core_0_17_8_aes_hw_encrypt",
            "000000000000a000 0000000000000400 B ignored_bss_symbol",
        ]
    )
    crates, mods = parse_nm_output(sample_nm)
    assert crates["latchet_cli"] == 6500, crates
    assert crates["webpki_roots"] == 1200, crates
    assert crates["ring"] == 800, crates
    assert "<other>" not in crates, crates
    assert mods["latchet_cli::cli::policy"] == 4000, mods
    assert mods["latchet_cli::daemon"] == 2500, mods

    base = {
        "target": DEFAULT_TARGET,
        "stripped_bytes": 9800000,
        "crates": {"latchet_cli": 2000000, "webpki_roots": 250000, "ring": 500000},
        "latchet_modules": {"latchet_cli::cli::policy": 40000, "latchet_cli::login::http": 20000},
    }
    cur = {
        "target": DEFAULT_TARGET,
        "stripped_bytes": 8700000,
        "crates": {"latchet_cli": 1950000, "ring": 420000},
        "latchet_modules": {"latchet_cli::cli::policy": 40000, "latchet_cli::login::http": 12000},
    }
    budgets = {"release_artifacts": {"cli_binary_bytes": {DEFAULT_TARGET: 8840000}}}
    md = build_cli_report_md(cur, base, budgets)
    assert "CLI Crate Delta vs Baseline" in md, md
    assert "CLI Module Delta vs Baseline" in md, md
    assert "`webpki_roots`" in md and "-250,000" in md, md
    assert "`latchet_cli::login::http`" in md and "-8,000" in md, md
    assert "PASS" in md, md

    print("measure-cli-size self-test: PASS")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=pathlib.Path, help="unstripped ELF CLI binary to measure")
    parser.add_argument("--target", default=DEFAULT_TARGET)
    parser.add_argument("--nm", default="nm")
    parser.add_argument("--strip", default="strip")
    parser.add_argument("--out-json", type=pathlib.Path)
    parser.add_argument(
        "--compare",
        nargs="+",
        metavar="JSON",
        help="CURRENT_JSON [BASELINE_JSON] to render Markdown crate and module deltas",
    )
    parser.add_argument("--budgets", type=pathlib.Path, default=DEFAULT_BUDGETS)
    parser.add_argument("--report-md", type=pathlib.Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if args.binary:
        payload = measure_binary(args.binary, target=args.target, nm_bin=args.nm, strip_bin=args.strip)
        if args.out_json:
            args.out_json.parent.mkdir(parents=True, exist_ok=True)
            args.out_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        else:
            print(json.dumps(payload, indent=2))
        return 0

    if args.compare:
        if len(args.compare) > 2:
            parser.error("--compare takes 1 or 2 paths: CURRENT_JSON [BASELINE_JSON]")
        cur = json.loads(pathlib.Path(args.compare[0]).read_text(encoding="utf-8"))
        base = None
        if len(args.compare) == 2 and pathlib.Path(args.compare[1]).is_file():
            base = json.loads(pathlib.Path(args.compare[1]).read_text(encoding="utf-8"))
        budgets = json.loads(args.budgets.read_text(encoding="utf-8")) if args.budgets.is_file() else None
        report = build_cli_report_md(cur, base, budgets)
        print(report)
        if args.report_md:
            args.report_md.parent.mkdir(parents=True, exist_ok=True)
            with args.report_md.open("a", encoding="utf-8") as handle:
                handle.write(report + "\n")
        return 0

    parser.error("pass --binary, --compare, or --self-test")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
