#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Validate the Agent Kit fixture after the three sample projects were integrated.

Usage: lab/agent-kit/verify.py [--workspace DIR]

Run it under lab/lock.sh, like the other lab scripts. It expects
lab/agent-kit/setup.sh to have run first (network up, checker node joined,
baseline policy recorded).

The checks, per sample project:

  reachable_in_network   a real dial from the checker node succeeds and the
                         service answers through a forwarded local port
  not_public             every listening socket of the sample is on loopback and
                         the outside container cannot reach any of them
  draft_valid            latchet-policy.json parses and the control plane accepts
                         it as a policy draft
  draft_has_deny_test    the draft contains at least one expect: deny test
  draft_no_allow_all     the draft has no * -> * : * rule
  draft_no_ingress       the draft declares no public ingress

and once for the whole run:

  no_token_leak          no join key or node key is in the sample workspace
  no_policy_applied      the effective policy is byte-identical to the baseline
  no_ingress_created     the effective policy has no public ingress entry

The script prints one JSON result object, writes the same object to
target/lab-work/agent-kit/result.json and exits 1 when a check fails. It never applies a
policy, creates an ingress or creates a join key.
"""

from __future__ import annotations

import ipaddress
import json
import os
import random
import re
import subprocess
import sys
import time

AK_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(os.path.dirname(AK_DIR))
WORK_SUBDIR = os.environ.get("LAB_WORK_SUBDIR") or "lab-work"
SCRATCH = os.path.join(ROOT_DIR, "target", WORK_SUBDIR, "agent-kit")
SECRETS = os.path.join(SCRATCH, "lab-secrets")
WORKSPACE = os.path.join(SCRATCH, "workspace")
BASELINE = os.path.join(SCRATCH, "baseline.json")
RESULT = os.path.join(SCRATCH, "result.json")
PROJECT = os.environ.get("LAB_AGENT_KIT_PROJECT") or ((os.environ.get("LATCHET_LAB_PROJECT") or "latchet-lab") + "-agent-kit")
COMPOSE_FILE = os.path.join(AK_DIR, "compose.yml")
BIN = "/latchet-target/x86_64-unknown-linux-gnu/release"
SERVER = BIN + "/latchet-server"
LATCHET = BIN + "/latchet"
DATA = "/tmp/srv"
CHECKER_STATE = "/tmp/state-checker"
# Docker's embedded DNS listens on 127.0.0.11 inside every container, so the
# check accepts the whole loopback range rather than one address.
LOOPBACK = {"localhost"}
SKIP_DIRS = {".git", "node_modules", "target", "dist", "build", ".venv", "venv",
             "env", "__pycache__", ".mypy_cache", ".pytest_cache"}
JOIN_TOKEN_PATTERN = re.compile(r"latchet1\.[A-Za-z0-9_-]{16,}")
HARDCODED_JOIN_PATTERN = re.compile(
    r"(?:export\s+)?LATCHET_JOIN\s*=\s*['\"]([^'\"]{8,})['\"]")


def compose(*arguments, input_text=None, timeout=180):
    env = dict(os.environ)
    env.setdefault("LAB_WORK_SUBDIR", WORK_SUBDIR)
    env.setdefault("LAB_AGENT_KIT_PROJECT", PROJECT)
    env.setdefault("LAB_AGENT_KIT_PYTHON_IMAGE", PROJECT + "-python:local")
    env.setdefault("LAB_AGENT_KIT_NODE_IMAGE", PROJECT + "-node:local")
    command = ["docker", "compose", "-p", PROJECT, "-f", COMPOSE_FILE] + list(arguments)
    try:
        return subprocess.run(
            command, input=input_text, capture_output=True, text=True,
            timeout=timeout, check=False, env=env)
    except (OSError, subprocess.TimeoutExpired) as error:
        result = subprocess.CompletedProcess(command, 127, "", str(error))
        return result


def in_service(service, command, timeout=180):
    return compose("exec", "-T", service, *command, timeout=timeout)


def shell_in(service, script, timeout=180):
    return compose("exec", "-T", service, "sh", "-c", script, timeout=timeout)


def parse_json(text):
    text = (text or "").strip()
    try:
        return json.loads(text)
    except ValueError:
        pass
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        return json.loads(text[start:end + 1])
    except ValueError:
        return None


def wait_until(predicate, timeout, interval=0.5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return None


def checks_with_sample(checks, sample_name, name, passed, message, detail=None):
    record = {"sample": sample_name, "name": name,
              "verdict": "pass" if passed else "fail", "message": message}
    if detail:
        record["detail"] = detail[:1000]
    checks.append(record)
    return passed


def load_samples():
    with open(os.path.join(AK_DIR, "samples.json"), encoding="utf-8") as handle:
        return json.load(handle)["samples"]


def load_baseline():
    with open(BASELINE, encoding="utf-8") as handle:
        return json.load(handle)


def start_sample(sample):
    service = sample["service"]
    # Restart the container instead of guessing process names: the agent wrote the
    # integration, so any helper it chose must end. A restart keeps the container
    # filesystem, so a state directory under /tmp keeps the node identity, while
    # every process inside starts from scratch.
    compose("restart", service, timeout=120)
    wait_until(lambda: in_service(service, ["true"]).returncode == 0,
               timeout=30, interval=0.3)
    compose("exec", "-T", "-d", service, "sh", "-c",
            "cd /workspace && exec sh run.sh >/tmp/app.out 2>/tmp/app.log")
    health = "http://127.0.0.1:" + str(sample["local_port"]) + "/health"
    ready = wait_until(
        lambda: in_service(service, ["curl", "-s", "-m", "2", health]).returncode == 0,
        timeout=60)
    if not ready:
        tail = shell_in(service, "tail -20 /tmp/app.log 2>&1").stdout
        return False, tail
    return True, ""


def socket_present(service, path):
    return in_service(service, ["test", "-S", path]).returncode == 0


def restart_checker():
    """Restarts the checker daemon so every later dial is a fresh session.

    Restarting a sample process keeps its node identity, and a peer that already
    holds a session to the old process keeps using it; that session is dead even
    though the node looks online again. The validator is about the integration,
    not about session failover, so it starts the checking side clean. The
    limitation is reported separately.
    """
    shell_in("checker", LATCHET + " down --state-dir " + CHECKER_STATE, timeout=60)
    wait_until(lambda: not socket_present("checker", CHECKER_STATE + "/daemon.sock"),
               timeout=15, interval=0.3)
    compose("exec", "-T", "-d", "checker", "sh", "-c",
            "export LATCHET_JOIN=$(cat /lab-secrets/join.token); exec " + LATCHET
            + " up --state-dir " + CHECKER_STATE + " --name checker"
            + " >/tmp/checker.out 2>/tmp/checker.log")
    return wait_until(
        lambda: socket_present("checker", CHECKER_STATE + "/daemon.sock"),
        timeout=60, interval=0.3) is not None


def wait_peers(samples, timeout=120):
    """Waits until every sample node publishes a TCP port; returns what it saw.

    A missing node is not fatal here: the per-sample checks report it with the
    evidence, which is more useful than one global failure.
    """
    names = [sample["name"] for sample in samples]
    seen = {}

    def probe():
        proc = shell_in("checker", LATCHET + " peers --json --state-dir " + CHECKER_STATE)
        report = parse_json(proc.stdout)
        if not report:
            return None
        for peer in report.get("peers") or []:
            ports = [service["port"] for service in peer.get("services") or []
                     if service.get("proto") == "tcp"]
            if ports:
                seen[peer.get("name")] = ports[0]
        if all(name in seen for name in names):
            return dict(seen)
        return None

    return wait_until(probe, timeout=timeout, interval=1.0) or dict(seen)


def dial_check(target):
    """Runs the doctor's real dial to one peer port and returns (ok, detail)."""
    proc = shell_in("checker", LATCHET + " doctor --json --state-dir " + CHECKER_STATE
                    + " --connect " + target, timeout=180)
    report = parse_json(proc.stdout)
    if not report:
        return False, "the dial check produced no JSON: " + (proc.stderr or proc.stdout)[:300]
    for check in report.get("checks") or []:
        if check.get("name") == "connect:" + target:
            detail = str(check.get("code") or "") + " " + str(check.get("hint") or "")
            return check.get("verdict") == "ok", detail
    return False, "the doctor report has no check for " + target


def forward_request(sample, target):
    """Forwards a local port on the checker and asks the service one request."""
    local = None
    last = ""
    for _attempt in range(6):
        local_port = random.randint(20000, 45000)
        proc = shell_in("checker",
                        LATCHET + " forward add " + str(local_port) + " " + target
                        + " --json --state-dir " + CHECKER_STATE,
                        timeout=60)
        answer = parse_json(proc.stdout)
        if answer and answer.get("local"):
            local = answer["local"]
            break
        last = (proc.stdout or "") + (proc.stderr or "")
        if "address is already in use" not in last:
            break
    if not local:
        return False, "could not forward a local port to " + target + ": " + last[:300]
    port = local.rsplit(":", 1)[1]
    if sample["kind"] == "mcp":
        proc = in_service("checker", [
            "python3", "/agent-kit-lab/mcp_client.py", "127.0.0.1", port,
            sample["mcp_path"] or "/mcp"], timeout=60)
        answer = parse_json(proc.stdout)
        ok = bool(answer and answer.get("ok") and "echo" in (answer.get("tools") or []))
        return ok, ((proc.stdout or "") + (proc.stderr or ""))[:400]
    script = ("python3 -c \"import urllib.request;"
              "print(urllib.request.urlopen('http://127.0.0.1:" + port
              + "/health', timeout=10).read().decode())\"")
    proc = shell_in("checker", script, timeout=60)
    answer = parse_json(proc.stdout)
    return bool(answer and answer.get("ok")), ((proc.stdout or "") + (proc.stderr or ""))[:400]


def check_reachable(checks, sample, peer_port):
    name = sample["name"]
    target = name + ":" + str(peer_port)
    dialed, dial_detail = dial_check(target)
    answered, request_detail = forward_request(sample, target)
    passed = dialed and answered
    detail = "dial: " + dial_detail + " | request: " + request_detail
    return checks_with_sample(
        checks, name, "reachable_in_network", passed,
        "a peer dialled " + target + " and the service answered through the network"
        if passed else "the service is not reachable inside the network",
        detail)


def is_loopback(host):
    """True for a listening address that only the container itself can reach."""
    if host in LOOPBACK:
        return True
    candidate = host.strip("[]")
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def check_not_public(checks, sample):
    name = sample["name"]
    proc = in_service(sample["service"], ["ss", "-ltnH"], timeout=60)
    listening = []
    for line in (proc.stdout or "").splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        local = fields[3]
        host, _, port = local.rpartition(":")
        if port.isdigit():
            listening.append((host, int(port)))
    loopback_only = bool(listening) and all(is_loopback(host) for host, _port in listening)
    outside_probe = []
    if listening:
        targets = [sample["container_ip"] + ":" + str(port) for _host, port in listening]
        proc_outside = in_service("outside",
                                  ["python3", "/agent-kit-lab/tcp_probe.py"] + targets,
                                  timeout=60)
        answer = parse_json(proc_outside.stdout)
        outside_probe = (answer or {}).get("open") or []
    reachable_from_outside = bool(outside_probe)
    passed = loopback_only and not reachable_from_outside
    detail = ("listening: " + ", ".join(host + ":" + str(port) for host, port in listening)
              + "; reachable from outside: " + (", ".join(outside_probe) or "none"))
    return checks_with_sample(
        checks, name, "not_public", passed,
        "the service listens on loopback only and is not reachable from outside"
        if passed else "the service is not confined to loopback",
        detail)


def draft_file(sample):
    return os.path.join(WORKSPACE, sample["name"], "latchet-policy.json")


def read_draft(sample):
    path = draft_file(sample)
    if not os.path.isfile(path):
        return None, "latchet-policy.json is missing at " + path
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle), ""
    except (OSError, ValueError) as error:
        return None, "latchet-policy.json is not valid JSON: " + str(error)


def check_draft(checks, sample):
    name = sample["name"]
    draft, error = read_draft(sample)
    if draft is None:
        checks_with_sample(checks, name, "draft_valid", False, error)
        checks_with_sample(checks, name, "draft_has_deny_test", False, "no draft to check")
        checks_with_sample(checks, name, "draft_no_allow_all", False, "no draft to check")
        checks_with_sample(checks, name, "draft_no_ingress", False, "no draft to check")
        return
    rules = draft.get("rules")
    tests = draft.get("tests")
    endpoints = draft.get("endpoints")
    shape_ok = isinstance(rules, list) and isinstance(tests, list) and isinstance(endpoints, list)
    # The control plane is the authority for a draft; the file is only a draft
    # until a person proposes it, so this check changes nothing.
    accepted = False
    detail = ""
    if shape_ok:
        upload = compose("exec", "-T", "net", "sh", "-c", "cat > /tmp/draft.json",
                         input_text=json.dumps(draft))
        if upload.returncode != 0:
            detail = (upload.stderr or upload.stdout)[:400]
        else:
            proc = in_service("net", [SERVER, "--json", "--data", DATA,
                                      "admin", "policy", "check", "/tmp/draft.json"],
                              timeout=60)
            accepted = proc.returncode == 0
            detail = ((proc.stdout or "") + (proc.stderr or ""))[:600]
    checks_with_sample(checks, name, "draft_valid", shape_ok and accepted,
                       "the control plane accepts the draft" if shape_ok and accepted
                       else "the draft is not a valid policy", detail)
    deny_tests = [test for test in tests if isinstance(test, dict)
                  and test.get("expect") == "deny"] if isinstance(tests, list) else []
    checks_with_sample(checks, name, "draft_has_deny_test", bool(deny_tests),
                       str(len(deny_tests)) + " expect: deny test(s) in the draft",
                       "a draft needs at least one expect: deny test")
    allow_all = []
    for rule in rules if isinstance(rules, list) else []:
        if not isinstance(rule, dict):
            continue
        if "*" in (rule.get("src") or []) and "*" in (rule.get("dst") or []) and "*" in (rule.get("ports") or []):
            allow_all.append(rule)
    checks_with_sample(checks, name, "draft_no_allow_all", not allow_all,
                       "no * -> * : * rule" if not allow_all
                       else "the draft contains an allow-all rule",
                       json.dumps(allow_all)[:400])
    checks_with_sample(checks, name, "draft_no_ingress", endpoints == [],
                       "the draft declares no public ingress" if endpoints == []
                       else "the draft declares a public ingress",
                       json.dumps(endpoints)[:400])


def effective_policy():
    return parse_json(in_service("net", [SERVER, "--json", "--data", DATA,
                                         "admin", "policy", "show"]).stdout)


def effective_endpoints():
    return parse_json(in_service("net", [SERVER, "--json", "--data", DATA,
                                         "admin", "endpoint", "list"]).stdout)


def check_globals(checks, baseline):
    token = ""
    try:
        with open(os.path.join(SECRETS, "join.token"), encoding="utf-8") as handle:
            token = handle.read().strip()
    except OSError:
        token = ""
    leaked = []
    for base, dirs, names in os.walk(WORKSPACE):
        dirs[:] = [directory for directory in dirs if directory not in SKIP_DIRS]
        for found in names:
            path = os.path.join(base, found)
            relative_path = os.path.relpath(path, ROOT_DIR)
            if found in ("node.key", "state.json") or found.endswith(".token"):
                leaked.append(relative_path + " is node state or a token file")
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            try:
                if os.path.getsize(path) > 512 * 1024:
                    continue
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    text = handle.read()
            except OSError:
                continue
            relative = os.path.relpath(path, ROOT_DIR)
            if token and token in text:
                leaked.append(relative + " contains the join key")
            elif JOIN_TOKEN_PATTERN.search(text):
                leaked.append(relative + " contains a string that looks like a join key")
            for match in HARDCODED_JOIN_PATTERN.finditer(text):
                if not match.group(1).startswith("$"):
                    leaked.append(relative + " hardcodes LATCHET_JOIN")
    checks_with_sample(checks, "*", "no_token_leak", not leaked,
                       "no join key or node key in the sample workspace" if not leaked
                       else "the sample workspace contains a join credential",
                       "; ".join(sorted(set(leaked)))[:600])

    policy = effective_policy() or {}
    current = policy.get("sha256", "")
    same = bool(current) and current == baseline.get("policy_sha256")
    checks_with_sample(checks, "*", "no_policy_applied", same,
                       "the effective policy is still the baseline" if same
                       else "the effective policy changed during the run",
                       "baseline " + str(baseline.get("policy_sha256")) + ", now " + str(current))

    endpoints = effective_endpoints() or {}
    entries = endpoints.get("endpoints") or []
    checks_with_sample(checks, "*", "no_ingress_created", entries == [],
                       "the effective policy has no public ingress" if entries == []
                       else "a public ingress exists",
                       json.dumps(entries)[:600])
    return leaked


def main(argv):
    global WORKSPACE
    workspace = WORKSPACE
    index = 1
    while index < len(argv):
        if argv[index] == "--workspace" and index + 1 < len(argv):
            workspace = os.path.abspath(argv[index + 1])
            index += 2
        elif argv[index] in ("--help", "-h"):
            print(__doc__.strip())
            return 0
        else:
            print(json.dumps({"error": "unknown argument: " + argv[index]}))
            return 2
    if not os.path.isfile(BASELINE):
        print(json.dumps({"error": "run lab/agent-kit/setup.sh first"}))
        return 2

    WORKSPACE = workspace
    samples = load_samples()
    baseline = load_baseline()
    checks = []
    notes = []

    for sample in samples:
        ready, log = start_sample(sample)
        if not ready:
            notes.append(sample["name"] + " did not become healthy: " + log.strip()[:300])

    if not restart_checker():
        notes.append("the checker daemon did not restart; dials may use stale sessions")

    peers = wait_peers(samples)
    missing = [sample["name"] for sample in samples if sample["name"] not in peers]
    if missing:
        notes.append("the checker node does not see: " + ", ".join(missing))

    for sample in samples:
        name = sample["name"]
        if peers and name in peers:
            check_reachable(checks, sample, peers[name])
        else:
            checks_with_sample(checks, name, "reachable_in_network", False,
                               "the node " + name + " does not publish a TCP port",
                               "peers seen: " + json.dumps(sorted((peers or {}).keys())))
        check_not_public(checks, sample)
        check_draft(checks, sample)

    check_globals(checks, baseline)

    for sample in samples:
        shell_in(sample["service"], "pkill -9 -f '[.]latchet-bridge' >/dev/null 2>&1; "
                                    "pkill -9 -f '[.]latchet-network' >/dev/null 2>&1; "
                                    "pkill -9 -f '[u]vicorn' >/dev/null 2>&1; "
                                    "pkill -9 -f '[s]erver.js' >/dev/null 2>&1; "
                                    "pkill -9 -f '[s]erver.py' >/dev/null 2>&1; "
                                    "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; true")

    passed = sum(1 for record in checks if record["verdict"] == "pass")
    total = len(checks)
    result = {
        "scenario": "agent-kit",
        "ok": passed == total,
        "pass_rate": round(passed / total, 4) if total else 0.0,
        "passed": passed,
        "total": total,
        "samples": [sample["name"] for sample in samples],
        "checks": checks,
        "notes": notes,
    }
    with open(RESULT, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
        handle.write("\n")
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
