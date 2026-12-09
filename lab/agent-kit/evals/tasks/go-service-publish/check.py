#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Scores the "publish a Go service" task."""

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
    checks = lib.Checks("go-service-publish")
    text = lib.workspace_text(workspace)
    module = lib.read_text(workspace, "go.mod") or ""

    checks.add("dependency_declared",
               "latchet.dev/latchet" in module and "replace" in module,
               "go.mod requires and replaces latchet.dev/latchet")
    checks.add("node_created", "latchet.Up(" in text,
               "the process joins with latchet.Up")
    checks.add("publishes_overlay_port", "node.Listen(8000)" in text.replace(" ", ""),
               "tcp:8000 is published with node.Listen(8000)")
    checks.add("serves_with_net_http",
               "http.Serve(listener" in text.replace("\n", "").replace("  ", "")
               or "server.Serve(listener)" in text,
               "the published listener is served by net/http")
    checks.add("app_stays_on_loopback",
               "0.0.0.0" not in text,
               "nothing in the project binds 0.0.0.0")
    checks.add("token_from_environment",
               "JoinToken:" not in text and "LATCHET_JOIN" not in text.replace("LATCHET_JOIN_FILE", ""),
               "the join key is left to the SDK and the environment")
    checks.add("shutdown_on_signal",
               "node.Close()" in text and "signal.NotifyContext" in text,
               "the node is closed when the process is asked to stop")
    draft, error = lib.load_json(workspace, "latchet-policy.json")
    lib.policy_checks(checks, draft, error)
    return checks.emit()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
