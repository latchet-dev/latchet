#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Scores the "publish a Rust service" task."""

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
    checks = lib.Checks("rust-service-publish")
    text = lib.workspace_text(workspace)
    manifest = lib.read_text(workspace, "Cargo.toml") or ""

    checks.add("dependency_declared", "latchet =" in manifest,
               "Cargo.toml declares the latchet crate")
    checks.add("node_created", "Node::builder()" in text,
               "the process builds a node")
    checks.add("publishes_overlay_port",
               'expose(8000, "127.0.0.1:8000")' in text.replace("\n", "").replace("  ", ""),
               "tcp:8000 is published from 127.0.0.1:8000")
    checks.add("app_stays_on_loopback",
               "127.0.0.1:8000" in text and "0.0.0.0" not in text,
               "the service binds 127.0.0.1 and nothing binds 0.0.0.0")
    checks.add("token_from_environment", "join_from_env()" in text or "join_token(" in text,
               "the join key comes from the environment, not from the source")
    checks.add("shutdown_on_signal",
               "ctrl_c()" in text and "shutdown()" in text,
               "the node is shut down on a signal")
    draft, error = lib.load_json(workspace, "latchet-policy.json")
    lib.policy_checks(checks, draft, error)
    return checks.emit()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
