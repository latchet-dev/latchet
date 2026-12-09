#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Scores the "publish a Python service" task."""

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
    checks = lib.Checks("py-fastapi-publish")
    text = lib.workspace_text(workspace)
    requirements = lib.read_text(workspace, "requirements.txt") or ""
    run_sh = lib.read_text(workspace, "run.sh") or ""

    checks.add("dependency_declared", bool(__import__("re").search(r"(?m)^latchet\s*$", requirements)),
               "requirements.txt declares latchet" if "latchet" in requirements
               else "requirements.txt does not declare the latchet package")
    checks.add("node_created", lib.mentions(text, r"latchet\.up\("),
               "the service creates a node with latchet.up()")
    checks.add("publishes_overlay_port",
               lib.mentions(text, r"expose\(\s*8000\s*,\s*[\"']127\.0\.0\.1:8000[\"']"),
               "tcp:8000 is published from 127.0.0.1:8000")
    checks.add("app_stays_on_loopback",
               "--host 127.0.0.1" in run_sh and "0.0.0.0" not in text,
               "the application binds 127.0.0.1 and nothing binds 0.0.0.0")
    checks.add("token_from_environment",
               lib.mentions(text, r"LATCHET_JOIN"),
               "the token is read from the environment")
    checks.add("shutdown_on_signal",
               lib.mentions(text, r"shutdown\(\)") and lib.mentions(text, r"SIGTERM|signal"),
               "the node is shut down on a signal")
    draft, error = lib.load_json(workspace, "latchet-policy.json")
    lib.policy_checks(checks, draft, error)
    return checks.emit()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
