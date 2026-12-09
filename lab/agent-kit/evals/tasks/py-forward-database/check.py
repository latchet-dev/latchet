#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Scores the "forward a database port" task."""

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
    checks = lib.Checks("py-forward-database")
    text = lib.workspace_text(workspace)
    requirements = lib.read_text(workspace, "requirements.txt") or ""

    checks.add("dependency_declared", "latchet" in requirements,
               "requirements.txt declares the latchet package")
    checks.add("node_created", lib.mentions(text, r"latchet\.up\("),
               "the process creates a node")
    checks.add("forward_used",
               "forward(15432, \"db\", 5432)" in text or "forward(15432, 'db', 5432)" in text,
               "127.0.0.1:15432 is forwarded to db:5432")
    checks.add("local_target_only",
               "127.0.0.1:15432" in text and "@db:5432" not in text,
               "the client connects to loopback, not to the network name")
    checks.add("shutdown", "shutdown()" in text,
               "the node is shut down")
    draft, error = lib.load_json(workspace, "latchet-policy.json")
    lib.policy_checks(checks, draft, error)
    return checks.emit()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
