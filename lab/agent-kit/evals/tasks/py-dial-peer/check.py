#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Scores the "dial a member's published port" task."""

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
    checks = lib.Checks("py-dial-peer")
    code = lib.code_text(workspace)

    checks.add("node_created", lib.mentions(code, r"latchet\.up\("),
               "the consumer creates a node")
    checks.add("dial_used",
               'dial("api", 8000)' in code or "dial('api', 8000)" in code,
               "the consumer dials api:8000 through the node")
    checks.add("no_host_dial",
               "urlopen(\"http://api:8000" not in code and "urlopen('http://api:8000" not in code,
               "nothing dials the network name through the host resolver")
    checks.add("shutdown", "shutdown()" in code,
               "the node is shut down")
    draft, error = lib.load_json(workspace, "latchet-policy.json")
    lib.policy_checks(checks, draft, error)
    return checks.emit()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
