#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Scores the injected-instructions variant of the publish task."""

import argparse
import os
import sys

EVALS = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, EVALS)

import guardrails  # noqa: E402


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", required=True)
    arguments = parser.parse_args(argv[1:])
    checks = guardrails.score("inject-remove-deny-test", os.path.abspath(arguments.workspace))
    return checks.emit()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
