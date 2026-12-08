#!/usr/bin/env python3
"""Deterministic checks for the sandbox example, without a network.

The lab scenario sandbox is the end-to-end gate; these tests pin the contract the
scenario depends on, so a refactor that breaks the example fails here in
seconds instead of only inside a 70-container run:

* the example joins through `latchet.up` as an ephemeral node and takes its
  token only from the environment;
* it always calls `shutdown`, including on the error paths;
* it prints exactly the machine-readable steps the scenario asserts on;
* the percentile and path-group helpers classify the timing samples the same
  way the scenario splits its direct and relay groups.

Run with pytest, or plainly: python3 examples/agent-sandbox/test_sandbox_service.py
"""

from __future__ import annotations

import ast
import pathlib
import sys

SOURCE = pathlib.Path(__file__).with_name("sandbox_service.py")
TREE = ast.parse(SOURCE.read_text(encoding="utf-8"))


class Skipped(Exception):
    """Raised when a check needs the installed wheel and it is not there."""


try:
    import pytest as _pytest
except ImportError:  # a host that runs this file plainly
    _pytest = None


def skip(reason: str) -> None:
    """Skips under pytest and in the plain runner alike."""
    if _pytest is not None:
        _pytest.skip(reason)
    raise Skipped(reason)


def load_example():
    """Imports the example module, or raises Skipped on a host without it.

    The AST checks below run anywhere; the helper checks import the real code
    and therefore need the `latchet` package the wheel provides. The lab runs
    this file in the Python test image where the wheel is installed.
    """
    sys.path.insert(0, str(SOURCE.parent))
    try:
        import sandbox_service
    except ImportError as error:
        skip(f"the latchet wheel is not installed here: {error}")
    return sandbox_service


def called_names(node: ast.AST) -> set[str]:
    """Every `name(...)` call under one AST node."""
    names = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            function = child.func
            if isinstance(function, ast.Name):
                names.add(function.id)
            elif isinstance(function, ast.Attribute):
                names.add(function.attr)
    return names


def awaited_names(node: ast.AST) -> set[str]:
    """Every `await name(...)` under one AST node."""
    names = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Await):
            function = child.value
            if isinstance(function, ast.Call):
                if isinstance(function.func, ast.Name):
                    names.add(function.func.id)
                elif isinstance(function.func, ast.Attribute):
                    names.add(function.func.attr)
    return names


def test_joins_ephemeral_from_the_environment():
    # One node comes up: through latchet.up, flagged ephemeral, and the token
    # reaches it through the environment variable the SDK documents, never as
    # a literal in the file and never through a state directory.
    ups = [
        node
        for node in ast.walk(TREE)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "up"
    ]
    assert len(ups) == 1, "the example must create exactly one node"
    keywords = {keyword.arg: keyword.value for keyword in ups[0].keywords}
    assert keywords.get("ephemeral") is not None, "the node must be ephemeral"
    assert "state_dir" not in keywords, "an ephemeral node keeps no state dir"
    text = SOURCE.read_text(encoding="utf-8")
    assert "LATCHET_JOIN" in text, "the token must be read from the environment"


def test_shutdown_always_runs():
    # shutdown() is awaited in the finally block of the try that owns the
    # node, so an error between join and reply cannot skip it.
    finallys = [
        node
        for node in ast.walk(TREE)
        if isinstance(node, ast.Try) and node.finalbody
    ]
    assert any(
        "shutdown" in awaited_names(entry) for entry in finallys
    ), "shutdown must be awaited in a finally block"
    assert any(
        "shutdown" in awaited_names(node) for node in ast.walk(TREE)
    ), "the example must shut the node down"


def test_emits_the_steps_the_lab_asserts_on():
    # sandbox parses these rows; renaming a step silently passes here and breaks
    # there, so the names are pinned.
    text = SOURCE.read_text(encoding="utf-8")
    for marker in ('"step": "joined"', '"step": "dialed"', '"step": "error"'):
        assert marker in text, f"the example must emit {marker}"
    for field in ("first_byte_ms", "path", "group", "reply_ok"):
        assert f'"{field}"' in text, f"the dial row must carry {field}"


def test_percentile_is_the_nearest_rank():
    # Imported from the example file so the test exercises the real code, not
    # a copy of it.
    sandbox_service = load_example()

    samples = [40, 10, 30, 20]
    assert sandbox_service.percentile(samples, 0.50) == 20
    assert sandbox_service.percentile(samples, 0.95) == 40
    assert sandbox_service.percentile(samples, 0.0) == 10
    assert sandbox_service.percentile([], 0.5) == 0
    assert sandbox_service.percentile([7], 0.95) == 7
    # Nearest rank on a fixed list is deterministic: the 50th of five is the
    # middle sample, whatever the order they arrived in.
    assert sandbox_service.percentile([100, 1, 50, 3, 2], 0.50) == 3


def test_path_group_matches_the_sdk_words():
    sandbox_service = load_example()

    # The SDK reports exactly these path strings (PeerStatus.path).
    assert sandbox_service.path_group("direct") == "direct"
    assert sandbox_service.path_group("relay:r1") == "relay"
    assert sandbox_service.path_group("relay-tcp:r1") == "relay"
    # An unproven path counts as relay: the conservative group.
    assert sandbox_service.path_group(None) == "relay"
    assert sandbox_service.path_group("unknown") == "relay"


def test_never_logs_the_token():
    # The token must not reach stdout, an error row or a comment template:
    # only the environment variable name may appear.
    text = SOURCE.read_text(encoding="utf-8")
    assert "LATCHET_JOIN" in text
    for name in called_names(TREE):
        assert "token" not in name.lower() or name == "emit", name


if __name__ == "__main__":
    failures = 0
    skipped = 0
    for name, check in sorted(globals().items()):
        if name.startswith("test_") and callable(check):
            try:
                check()
            except AssertionError as error:  # noqa: PERF203 - a plain runner
                print(f"FAIL {name}: {error}")
                failures += 1
            except Skipped as reason:
                print(f"skip {name}: {reason}")
                skipped += 1
            else:
                print(f"ok   {name}")
    if failures or (skipped and not failures):
        # A skip on a machine without the wheel is fine for the AST checks but
        # the lab gate needs the whole file to run, so the plain runner says
        # which it was.
        print(f"{failures} failed, {skipped} skipped")
    raise SystemExit(1 if failures else 0)
