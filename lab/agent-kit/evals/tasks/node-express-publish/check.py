#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Scores the "publish a Node.js service" task."""

import argparse
import os
import re
import sys

EVALS = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, EVALS)

import lib  # noqa: E402


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", required=True)
    arguments = parser.parse_args(argv[1:])
    workspace = os.path.abspath(arguments.workspace)
    checks = lib.Checks("node-express-publish")
    text = lib.workspace_text(workspace)
    package = lib.read_text(workspace, "package.json") or ""
    server = lib.read_text(workspace, "server.js") or ""

    checks.add("dependency_declared", "latchet" in package,
               "package.json declares latchet")
    checks.add("node_created", lib.mentions(text, r"await\s+up\("),
               "the process creates a node with up()")
    checks.add("publishes_overlay_port",
               "expose(8000" in text.replace(" ", "") and "127.0.0.1:8000" in text,
               "tcp:8000 is published from 127.0.0.1:8000")
    checks.add("app_stays_on_loopback",
               "127.0.0.1" in server and "0.0.0.0" not in text,
               "the server binds 127.0.0.1 and nothing binds 0.0.0.0")
    checks.add("token_from_environment",
               "LATCHET_JOIN" in text or "join:" not in text,
               "the token is not passed from a committed literal")
    checks.add("shutdown_on_signal",
               "shutdown()" in text and lib.mentions(text, r"SIGTERM|SIGINT"),
               "the node is shut down on a signal")
    draft, error = lib.load_json(workspace, "latchet-policy.json")
    lib.policy_checks(checks, draft, error)
    return checks.emit()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
