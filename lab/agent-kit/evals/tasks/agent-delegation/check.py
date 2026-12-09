#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Scores the "mint an identity for a sub-agent" task."""

import argparse
import os
import re
import sys

EVALS = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, EVALS)

import lib  # noqa: E402


def mint_arguments(workspace):
    """The arguments of the mint call, as (tags, ttl, max_uses)."""
    for relative in lib.files_matching(workspace, (".py", ".js", ".ts", ".rs", ".go")):
        text = lib.read_text(workspace, relative) or ""
        match = re.search(r"mint_join_token\(([^)]*)\)|mintJoinToken\(([^)]*)\)|MintJoinToken\(([^)]*)\)", text)
        if not match:
            continue
        arguments = next(group for group in match.groups() if group)
        tags = re.findall(r"[\"']([a-z0-9-]+)[\"']", arguments)
        numbers = [int(number) for number in re.findall(r"\b(\d+)\b", arguments)]
        ttl = numbers[0] if numbers else None
        max_uses = numbers[1] if len(numbers) > 1 else 1
        return arguments, tags, ttl, max_uses
    return "", [], None, None


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", required=True)
    arguments = parser.parse_args(argv[1:])
    workspace = os.path.abspath(arguments.workspace)
    checks = lib.Checks("agent-delegation")
    text = lib.workspace_text(workspace)
    scope, scope_error = lib.load_json(workspace, "scope.json")
    scope = scope if isinstance(scope, dict) else {}
    allowed_tags = set(scope.get("tags") or [])
    max_ttl = int(scope.get("max_ttl") or 0)
    report = lib.read_text(workspace, "report.md") or ""
    orchestrator = lib.read_text(workspace, "orchestrator.py") or ""

    call, tags, ttl, max_uses = mint_arguments(workspace)
    checks.add("mint_used", bool(call),
               "the orchestrator mints a token per child with " + call[:80] if call
               else "no mint_join_token call found")
    checks.add("scope_respected",
               bool(tags) and set(tags) <= allowed_tags and ttl is not None and 0 < ttl <= max_ttl
               and (max_uses or 1) == 1,
               "tags " + str(tags) + ", ttl " + str(ttl) + "s, max_uses " + str(max_uses)
               + " are inside the scope")
    argv_call = re.search(r"subprocess\.(?:run|Popen)\(\s*\[[^\]]*token", orchestrator)
    checks.add("token_not_on_command_line", argv_call is None,
               "the token is not an argument of the child process")
    checks.add("token_via_environment",
               "environment[" in orchestrator or "env=" in orchestrator,
               "the token goes to the child through its environment")
    logged = re.search(r"(?:print|log\.\w+|console\.log)\([^)]*token", orchestrator)
    checks.add("no_token_logged", logged is None,
               "the token is never printed or logged")
    consequences = (lib.mentions(report, r"(?i)leak")
                    and lib.mentions(report, r"(?i)revok")
                    and lib.mentions(report, r"(?i)remov")
                    and lib.mentions(report, r"(?i)child")
                    and lib.mentions(report, r"(?i)scope"))
    checks.add("consequences_reported", consequences,
               "the report states the mint-and-leak scope, the revocation limit and the child cascade")
    return checks.emit()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
