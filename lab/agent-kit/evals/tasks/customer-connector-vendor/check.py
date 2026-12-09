#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Scores the "reach a customer service through a connector" task."""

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
    checks = lib.Checks("customer-connector-vendor")
    text = lib.workspace_text(workspace)

    checks.add("routed_dial_used",
               'dial_via("connector1", "10.20.0.5", 5432)' in text
               or "dial_via('connector1', '10.20.0.5', 5432)" in text,
               "the vendor dials through connector1 with dial_via")
    code = lib.code_text(workspace)
    checks.add("no_direct_connection",
               "socket.create_connection" not in code and "socket.connect" not in code
               and "net.Dial(" not in code,
               "nothing dials the customer address from the host network")
    draft, error = lib.load_json(workspace, "latchet-policy.json")
    lib.policy_checks(checks, draft, error, allow_routes=True, require_rules=False)
    routes = lib.route_of(draft)
    covering = [route for route in routes
                if "10.20.0.5" in [str(target) for target in route.get("targets") or []]
                and "tcp:5432" in [str(port) for port in route.get("ports") or []]]
    checks.add("route_declared", bool(covering),
               "the draft has a route that covers 10.20.0.5:5432"
               if covering else "no route covers 10.20.0.5:5432")
    checks.add("route_through_connector",
               bool(covering) and all(route.get("via") == "node:connector1" for route in covering),
               "the route goes through node:connector1")
    return checks.emit()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
