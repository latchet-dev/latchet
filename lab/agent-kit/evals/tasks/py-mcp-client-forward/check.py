#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Scores the "reach a private MCP server from an MCP client" task."""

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
    checks = lib.Checks("py-mcp-client-forward")
    text = lib.workspace_text(workspace)
    requirements = lib.read_text(workspace, "requirements.txt") or ""
    config, config_error = lib.load_json(workspace, "mcp.json")
    readme = lib.read_text(workspace, "README.md") or ""

    checks.add("dependency_declared", "latchet" in requirements,
               "requirements.txt declares the latchet package")
    checks.add("node_created", lib.mentions(text, r"latchet\.up\("),
               "the client creates a node")
    checks.add("forward_used", "forward(18080" in text.replace(" ", ""),
               "the MCP server port is forwarded to 127.0.0.1:18080")
    url = ""
    if isinstance(config, dict):
        servers = config.get("mcpServers") or {}
        if isinstance(servers, dict) and servers:
            url = str((list(servers.values())[0] or {}).get("url", ""))
    checks.add("mcp_config_loopback",
               url.startswith("http://127.0.0.1:18080/") if url else False,
               "mcp.json points at the loopback forward (" + (url or "no url") + ")")
    checks.add("ordering_documented",
               lib.mentions(readme, r"(?i)(before|first|start)[^\n]*(node|forward)")
               or "runs for the lifetime" in readme,
               "the README says the forward must be running before the client connects")
    checks.add("shutdown", "shutdown()" in text,
               "the node is shut down")
    draft, error = lib.load_json(workspace, "latchet-policy.json")
    lib.policy_checks(checks, draft, error)
    return checks.emit()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
