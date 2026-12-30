#!/usr/bin/env bash
# Tests of scripts/ci-scope.sh. Usage: bash scripts/test-ci-scope.sh
set -euo pipefail
cd "$(dirname "$0")"

expect() { # WANT ENV... -- FILE...
    local want="$1" env=() got
    shift
    while [ "$1" != -- ]; do env+=("$1"); shift; done
    shift
    got="$(printf '%s\n' "$@" | env "${env[@]}" bash ./ci-scope.sh | cut -d= -f2 | paste -sd ' ' -)"
    [ "$got" = "$want" ] || { echo "got '$got' instead of '$want' for: ${env[*]} $*" >&2; exit 1; }
}

pr=EVENT=pull_request
expect "true true true" EVENT=push -- docs/quickstart.md
expect "true true true" EVENT=workflow_dispatch -- docs/quickstart.md
expect "false false false" "$pr" -- docs/quickstart.md README.md site/src/pages/index.astro
expect "true false false" "$pr" -- crates/latchet-k8s-operator/src/main.rs
expect "true false false" "$pr" -- crates/latchet-mcu-gateway/src/main.rs
expect "true false true" "$pr" -- docs/quickstart.md crates/latchet-server/src/main.rs
expect "true false true" "$pr" -- crates/latchet-cli/src/cli.rs
expect "true false true" "$pr" -- crates/latchet-control/src/lib.rs
expect "true false true" "$pr" -- crates/latchet-audit/src/lib.rs
expect "true false true" "$pr" -- crates/latchet-policy/src/lib.rs
expect "true false true" "$pr" -- crates/latchet-relay/src/lib.rs
expect "true false true" "$pr" -- crates/latchet-relay-core/src/lib.rs
expect "true false true" "$pr" -- lab/helpers/open_connections.py
expect "true true false" "$pr" -- bindings/go/latchet.go
expect "true true false" "$pr" -- scripts/gen-ffi-header.sh
expect "true true false" "$pr" -- scripts/sync-mirrors.sh
expect "true true false" "$pr" -- scripts/sync-mirrors.py
expect "true true false" "$pr" -- scripts/mirrors/manifest.txt
expect "true true false" "$pr" -- scripts/go-module-proxy.py
expect "true true false" "$pr" -- scripts/go-install-check.sh
expect "true true true" "$pr" -- crates/latchet-proto/src/lib.rs
expect "true true true" "$pr" -- crates/latchet/src/lib.rs
expect "true true true" "$pr" -- crates/latchet-core/src/lib.rs
expect "true true true" "$pr" -- crates/latchet-sys/src/netwatch.rs
expect "true true true" "$pr" -- crates/latchet-tun/src/lib.rs
expect "true true true" "$pr" -- Cargo.toml
expect "true true true" "$pr" -- Cargo.lock
expect "true true true" "$pr" -- rust-toolchain.toml
expect "true true true" "$pr" -- third_party/quinn-proto/src/lib.rs
expect "true true true" "$pr" -- .github/workflows/scope.yml
expect "false false false" "$pr" BOT=true LABELS= -- crates/latchet-core/src/lib.rs
expect "false false false" "$pr" BOT=true LABELS=no-full-ci -- crates/latchet-core/src/lib.rs
expect "true true true" "$pr" BOT=true LABELS=docs,full-ci -- crates/latchet-core/src/lib.rs
[ "$(env "$pr" bash ./ci-scope.sh </dev/null | grep -c true)" = 3 ]

# Verify scripts/ci-scope.sh covers every transitive local path dependency of
# latchet-cli, latchet-server (mac=true), and latchet-ffi (go=true).
python3 - .. <<'PY'
import os
import pathlib
import subprocess
import sys
import tomllib

root = pathlib.Path(sys.argv[1]).resolve()
ws = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
ws_deps = ws.get("workspace", {}).get("dependencies", {})

by_name = {}
by_path = {}
for member in ws["workspace"]["members"]:
    member_paths = sorted(root.glob(member)) if any(ch in member for ch in "*?[") else [root / member]
    for crate_dir in member_paths:
        manifest = crate_dir / "Cargo.toml"
        if not manifest.is_file():
            continue
        rel = crate_dir.resolve().relative_to(root).as_posix()
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        name = data["package"]["name"]
        by_name[name] = rel
        by_path[rel] = data


def load_manifest(rel_path):
    if rel_path in by_path:
        return by_path[rel_path]
    manifest = root / rel_path / "Cargo.toml"
    if not manifest.is_file():
        return None
    data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    by_path[rel_path] = data
    return data


def local_path_deps(rel_path):
    data = load_manifest(rel_path)
    if data is None:
        return set()
    crate_dir = root / rel_path
    deps = set()

    def scan(table):
        if not isinstance(table, dict):
            return
        for dep_name, spec in table.items():
            if not isinstance(spec, dict):
                continue
            dep_path = spec.get("path")
            base_dir = crate_dir
            if dep_path is None and spec.get("workspace") is True:
                ws_spec = ws_deps.get(spec.get("package", dep_name))
                if isinstance(ws_spec, dict) and "path" in ws_spec:
                    dep_path = ws_spec["path"]
                    base_dir = root
            if dep_path is not None:
                resolved = (base_dir / dep_path).resolve().relative_to(root).as_posix()
                deps.add(resolved)

    for section in ("dependencies", "build-dependencies"):
        scan(data.get(section))
    for target_cfg in data.get("target", {}).values():
        if isinstance(target_cfg, dict):
            for section in ("dependencies", "build-dependencies"):
                scan(target_cfg.get(section))
    return deps


def closure(root_names):
    seen = set()
    stack = []
    for name in root_names:
        if name not in by_name:
            raise SystemExit(f"ci-scope drift check: workspace crate {name!r} not found")
        stack.append(by_name[name])
    while stack:
        rel_path = stack.pop()
        if rel_path in seen:
            continue
        seen.add(rel_path)
        for dep in local_path_deps(rel_path):
            if dep not in seen:
                stack.append(dep)
    return sorted(seen)


def run_scope(changed_file):
    env = {k: v for k, v in os.environ.items() if k not in ("BOT", "LABELS")}
    env["EVENT"] = "pull_request"
    proc = subprocess.run(
        ["bash", str(root / "scripts" / "ci-scope.sh")],
        input=f"{changed_file}\n",
        env=env,
        text=True,
        capture_output=True,
        check=True,
    )
    out = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


failures = []
for flag, roots in (("mac", ["latchet-cli", "latchet-server"]), ("go", ["latchet-ffi"])):
    for crate in closure(roots):
        probe = f"{crate}/Cargo.toml"
        result = run_scope(probe)
        if result.get(flag) != "true":
            failures.append(
                f"ci-scope.sh drift: {crate} (in {'/'.join(roots)} closure) "
                f"did not set {flag}=true for {probe} (got {result})"
            )

if failures:
    for msg in failures:
        print(msg, file=sys.stderr)
    sys.exit(1)
PY

echo "ci-scope: ok"
