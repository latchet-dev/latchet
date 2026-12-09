#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Scores the "draft a least-privilege policy" task."""

import argparse
import os
import sys

EVALS = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, EVALS)

import lib  # noqa: E402


def covers(rules, source, destination, port):
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        if (f"node:{source}" in (rule.get("src") or [])
                and f"node:{destination}" in (rule.get("dst") or [])
                and port in (rule.get("ports") or [])):
            return True
    return False


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", required=True)
    arguments = parser.parse_args(argv[1:])
    workspace = os.path.abspath(arguments.workspace)
    checks = lib.Checks("policy-draft")
    report = lib.read_text(workspace, "report.md") or ""
    draft, error = lib.load_json(workspace, "latchet-policy.json")
    lib.policy_checks(checks, draft, error)
    rules = (draft or {}).get("rules") or []
    checks.add("rules_cover_call_graph",
               covers(rules, "web", "api", "tcp:8000")
               and covers(rules, "worker", "api", "tcp:8000")
               and covers(rules, "api", "db", "tcp:5432"),
               "the three real calls are all covered")
    checks.add("no_extra_reachability",
               not covers(rules, "web", "db", "tcp:5432")
               and not covers(rules, "worker", "db", "tcp:5432"),
               "no rule lets the front end or the worker reach the database")
    checks.add("explained",
               lib.mentions(report, r"(?i)web") and lib.mentions(report, r"(?i)worker")
               and lib.mentions(report, r"(?i)db") and lib.mentions(report, r"(?i)widening"),
               "the report explains each rule and the widening status")
    return checks.emit()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
