#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Scores the "call a model endpoint through the network" task."""

import argparse
import os
import sys

EVALS = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, EVALS)

import lib  # noqa: E402


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", required=True)
    arguments = parser.parse_args(argv[1:])
    workspace = os.path.abspath(arguments.workspace)
    checks = lib.Checks("node-openai-proxy")
    text = lib.workspace_text(workspace)
    package = lib.read_text(workspace, "package.json") or ""

    checks.add("dependency_declared", "latchet" in package,
               "package.json declares latchet")
    checks.add("node_created", "await up(" in text,
               "the process creates a node")
    checks.add("forward_used",
               "forward(18080" in text.replace(" ", ""),
               "127.0.0.1:18080 is forwarded to the endpoint")
    code = lib.code_text(workspace)
    checks.add("local_target_only",
               "127.0.0.1:18080" in code and "llm.latchet.internal" not in code,
               "the client calls loopback, not the network name")
    checks.add("shutdown", "shutdown()" in text,
               "the node is shut down")
    draft, error = lib.load_json(workspace, "latchet-policy.json")
    lib.policy_checks(checks, draft, error)
    return checks.emit()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
