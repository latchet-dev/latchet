#!/usr/bin/env python3
"""Turn the tab separated scenario output of run-all.sh into target/lab-work/lab.json.

Usage:
  summarize.py INPUT.tsv OUTPUT.json
  summarize.py --check-line JSON_LINE
  summarize.py --self-test
"""
import json
import sys


def split_detail_tokens(detail: str) -> list[str]:
    """Split detail on ';' outside parentheses or brackets."""
    tokens = []
    current = []
    depth = 0
    for ch in detail:
        if ch in "([{":
            depth += 1
        elif ch in ")]}" and depth > 0:
            depth -= 1
        if ch == ";" and depth == 0:
            item = "".join(current).strip()
            if item:
                tokens.append(item)
            current = []
        else:
            current.append(ch)
    tail = "".join(current).strip()
    if tail:
        tokens.append(tail)
    return tokens


def extract_skipped(detail: str) -> list[str]:
    """Return skipped step entries from a scenario detail string.

    Passing assertions whose step name happens to mention skipping (such as
    `route.only-conflict-skipped:ok`) carry status `ok` and are excluded.
    """
    skipped = []
    for token in split_detail_tokens(detail):
        lower = token.lower()
        if lower.startswith("short nat: skipped"):
            skipped.append(token)
            continue
        if "old-server-skips" in lower:
            skipped.append(token)
            continue
        _, sep, status = token.partition(":")
        if sep == ":":
            status_lower = status.strip().lower()
            if status_lower == "skipped" or status_lower.startswith(
                ("skipped(", "skipped-", "skipped:")
            ):
                skipped.append(token)
    return skipped


def normalize_row(name: str, status: int, duration: int, line: str) -> dict:
    try:
        row = json.loads(line) if line else {}
    except json.JSONDecodeError:
        row = {}
    if not isinstance(row, dict) or "scenario" not in row:
        row = {
            "scenario": name,
            "ok": False,
            "detail": "scenario produced no result line",
        }
    detail = str(row.get("detail", ""))
    seen = set()
    skipped = []
    for item in list(row.get("skipped") or []) + extract_skipped(detail):
        if item not in seen:
            seen.add(item)
            skipped.append(item)
    raw_ok = bool(row.get("ok")) and status == 0
    row["skipped"] = skipped
    if skipped:
        # Never treat a scenario with skipped steps as cleanly ok.
        row["ok"] = False
        row["status"] = "skipped" if raw_ok else "fail"
    else:
        row["ok"] = raw_ok
        row["status"] = "pass" if raw_ok else "fail"
    row["duration_ms"] = duration
    row["exit"] = status
    return row


def summarize_file(tsv_path: str, json_path: str) -> int:
    rows = []
    with open(tsv_path, encoding="utf-8") as source:
        for raw in source:
            parts = raw.rstrip("\n").split("\t")
            if len(parts) < 4:
                continue
            name, status, duration, line = parts[0], parts[1], parts[2], parts[3]
            rows.append(normalize_row(name, int(status), int(duration), line))
    with open(json_path, "w", encoding="utf-8") as target:
        json.dump(rows, target, indent=2)
        target.write("\n")

    passed = sum(1 for row in rows if row.get("ok"))
    skipped_rows = [row for row in rows if row.get("skipped")]
    failed_rows = [row for row in rows if row.get("status") == "fail"]
    skipped_items = sum(len(row["skipped"]) for row in skipped_rows)
    print(
        f"wrote {json_path}: {passed}/{len(rows)} passed"
        f" ({len(skipped_rows)} skipped scenario(s) / {skipped_items} step(s),"
        f" {len(failed_rows)} failed)"
    )
    for row in skipped_rows:
        print(f"  SKIPPED {row['scenario']}: {'; '.join(row['skipped'])}")
    for row in failed_rows:
        print(f"  FAILED {row['scenario']}: {row.get('detail', '')}")
    return 0 if passed == len(rows) else 1


def self_test() -> int:
    assert extract_skipped("route.only-conflict-skipped:ok;other:ok;") == []
    assert extract_skipped(
        "android:SKIPPED(no SDK; install);unit-tests-12-lab-deferred-17:ok;emulator:SKIPPED(no kvm);"
    ) == [
        "android:SKIPPED(no SDK; install)",
        "emulator:SKIPPED(no kvm)",
    ]
    assert extract_skipped(
        "window 600s; default: out 1; short NAT: skipped: router unsupported"
    ) == ["short NAT: skipped: router unsupported"]
    assert extract_skipped("node-echo:skipped(no probe);rust-echo:ok;") == [
        "node-echo:skipped(no probe)"
    ]
    assert extract_skipped("capture:skipped-cloud;") == ["capture:skipped-cloud"]
    assert extract_skipped("node-via:skipped(no image);") == ["node-via:skipped(no image)"]
    assert extract_skipped("tags:skipped(locked);") == ["tags:skipped(locked)"]
    assert extract_skipped("admin-stats:skipped(old-server);") == [
        "admin-stats:skipped(old-server)"
    ]

    row = normalize_row(
        "sdk-kotlin",
        0,
        1000,
        '{"scenario":"sdk-kotlin","ok":true,"detail":"emulator:SKIPPED(set env);"}',
    )
    assert row["ok"] is False
    assert row["status"] == "skipped"
    assert row["skipped"] == ["emulator:SKIPPED(set env)"]

    clean = normalize_row(
        "tun-conflicts",
        0,
        1000,
        '{"scenario":"tun-conflicts","ok":true,"detail":"route.only-conflict-skipped:ok;"}',
    )
    assert clean["ok"] is True
    assert clean["status"] == "pass"
    assert clean["skipped"] == []
    print("summarize.py self-test passed")
    return 0


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        return self_test()
    if len(sys.argv) == 3 and sys.argv[1] == "--check-line":
        try:
            row = json.loads(sys.argv[2]) if sys.argv[2] else {}
        except json.JSONDecodeError:
            row = {}
        detail = str(row.get("detail", "")) if isinstance(row, dict) else ""
        skipped = extract_skipped(detail)
        if skipped:
            print("; ".join(skipped))
        return 0
    if len(sys.argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    return summarize_file(sys.argv[1], sys.argv[2])


if __name__ == "__main__":
    sys.exit(main())
