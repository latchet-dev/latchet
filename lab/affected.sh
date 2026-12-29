#!/usr/bin/env bash
# Print one scenario name per line. Usage: lab/affected.sh BASE [HEAD]
set -euo pipefail
cd "$(dirname "$0")/.."
git diff --no-renames --name-only -z "${1:?usage: lab/affected.sh BASE [HEAD]}" "${2:-HEAD}" -- |
python3 -c '
import os, sys
from pathlib import Path

scenarios = {p.stem for p in Path("lab/scenarios").glob("*.sh")} - {"nat-matrix", "roam-matrix"}
docs = {"quickstart", "release-signature", "selfhost-compose", "agent-kit", "agent-kit-evals",
        "get-script", "docker-sidecar", "docker-tun", "kubernetes", "kubernetes-operator"}
installer = {"get-script", "get-upgrade", "reinstall", "uninstall", "update", "quickstart", "systemd",
             "state-rc1", "up-guard", "token-brand", "profiles", "exit-node-service"}
bindings = {
    "python": {"python-sdk", "node-sdk", "go-sdk", "sandbox", "sandbox-delegation",
               "shutdown-delivery", "agent-kit", "agent-kit-evals", "udp-languages"},
    "node": {"node-sdk", "go-sdk", "router", "shutdown-delivery", "agent-kit",
             "agent-kit-evals", "udp-languages", "subagent-delegation"},
    "go": {"go-sdk", "go-pure", "go-pure-lock", "udp-languages", "agent-kit", "agent-kit-evals"},
    "swift": {"sdk-swift"},
    "kotlin": {"sdk-kotlin"},
}
selected = set()
for raw in sys.stdin.buffer.read().split(b"\0"):
    if not raw:
        continue
    path = Path(os.fsdecode(raw))
    parts = path.parts
    if parts[0] == "bindings" and len(parts) > 2 and parts[1] in bindings:
        selected |= bindings[parts[1]] | {"sdk-memory", "sdk-services", "sdk-regressions", "quickstart"}
    elif parts[:2] == ("lab", "scenarios") and path.stem in scenarios:
        selected.add(path.stem)
    elif str(path) in {"scripts/get.sh", "scripts/get.ps1", "scripts/install.sh", "scripts/test-get-sh.sh"}:
        selected |= installer
    elif parts[0] == "docs" or path.suffix == ".md":
        selected |= docs
    else:
        selected = scenarios
        break
for name in sorted(selected & scenarios):
    print(name)
'
