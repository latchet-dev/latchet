#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit checks for the service profile library and the render tool.

Usage: lab/profiles/unit.py

Runs locally without Docker, network access, or a control plane. It renders
every profile, checks the fragment against the profile it came from and the
shape a latchet-policy.json document must have, merges the fragments the way a
draft is built, and checks that detect-project suggests the profile for a
project that uses the service.

The end-to-end proof for the profiles that name a real service runs in
lab/scenarios/profiles.sh: it starts the real service images (PostgreSQL,
Ollama, Jupyter, Gitea, MinIO, Qdrant and Grafana), renders the fragments, runs
the control plane's read-only policy check and dials the published ports. This
file is the fast check for the parts that need no container.

Exit status is 0 when every check passes and 1 otherwise.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PROFILE_DIR = os.path.join(ROOT, "agent-kit", "profiles")
PROFILE_TOOL = os.path.join(ROOT, "agent-kit", "skills", "latchet", "scripts", "profile")
DETECT_TOOL = os.path.join(ROOT, "agent-kit", "skills", "latchet", "scripts", "detect-project")

EXPECTED = ["comfyui", "gitea", "grafana", "jupyter", "minio", "ollama",
            "open-webui", "postgresql", "qdrant", "redis"]
CLIENT = "node:client"
failures = []


def check(name, condition, detail=""):
    if condition:
        print("ok   " + name)
        return
    failures.append(name)
    print("FAIL " + name + (": " + detail if detail else ""))


def run(command, timeout=60):
    completed = subprocess.run(command, capture_output=True, text=True,
                               timeout=timeout, check=False)
    return completed.returncode, completed.stdout, completed.stderr


def load_profiles():
    profiles = {}
    for name in sorted(os.listdir(PROFILE_DIR)):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(PROFILE_DIR, name), "r", encoding="utf-8") as handle:
            profiles[name[:-len(".json")]] = json.load(handle)
    return profiles


def substitute(value, client, server):
    if isinstance(value, str):
        return value.replace("{client}", client).replace("{server}", server)
    if isinstance(value, list):
        return [substitute(item, client, server) for item in value]
    if isinstance(value, dict):
        return {key: substitute(item, client, server) for key, item in value.items()}
    return value


def single_port(text):
    if not isinstance(text, str) or not text.startswith(("tcp:", "udp:")):
        return None
    proto, _, port = text.partition(":")
    if not port.isdigit():
        return None
    value = int(port)
    return value if 1 <= value <= 65535 else None


def check_fragment_shape(name, fragment, profile, client, server):
    """The shape the control plane accepts, checked without the control plane."""
    check(name + ".members", set(fragment) == {"rules", "tests", "endpoints"},
          "the fragment must have exactly rules, tests and endpoints")
    check(name + ".endpoints-empty", fragment.get("endpoints") == [],
          "the fragment must carry an empty endpoints list")
    rules = fragment.get("rules") or []
    tests = fragment.get("tests") or []
    check(name + ".rules", bool(rules), "no rules")
    check(name + ".tests", bool(tests), "no tests")
    allowed = set()
    for index, rule in enumerate(rules):
        check(name + ".rule" + str(index) + ".members", set(rule) == {"src", "dst", "ports"})
        check(name + ".rule" + str(index) + ".selectors",
              rule.get("src") == [client] and rule.get("dst") == [server],
              "a rule does not name the client as src and the server as dst")
        for spec in rule.get("ports") or []:
            port = single_port(spec)
            check(name + ".rule" + str(index) + ".port", port is not None,
                  "a rule port is not one tcp:<port> or udp:<port>")
            if port is not None:
                allowed.add(port)
    listening = [record["port"] for record in profile.get("listening_ports", [])]
    must_not = [record["port"] for record in profile.get("must_not_publish", [])]
    for port in listening:
        check(name + ".allows-" + str(port), port in allowed, "the listening port has no rule")
    allow_tests = 0
    deny_ports = set()
    for index, test in enumerate(tests):
        check(name + ".test" + str(index) + ".members",
              set(test) == {"src", "dst", "port", "expect"})
        check(name + ".test" + str(index) + ".selectors",
              test.get("src") == client and test.get("dst") == server,
              "a test does not name the client and the server")
        port = single_port(test.get("port"))
        check(name + ".test" + str(index) + ".single-port", port is not None,
              "a test port is not one tcp:<port> or udp:<port>")
        if test.get("expect") == "allow":
            allow_tests += 1
            check(name + ".test" + str(index) + ".allowed", port in allowed,
                  "an allow test uses a port no rule allows")
        elif test.get("expect") == "deny":
            deny_ports.add(port)
        else:
            check(name + ".test" + str(index) + ".expect", False,
                  "expect is not allow or deny")
    check(name + ".has-allow-test", allow_tests > 0, "no allow test")
    check(name + ".has-deny-test", bool(deny_ports), "no deny test")
    for port in must_not:
        check(name + ".denies-" + str(port), port in deny_ports,
              "a must-not-publish port has no deny test")


def check_render(profiles):
    merged = {"rules": [], "tests": [], "endpoints": [], "routes": []}
    for slug in EXPECTED:
        profile = profiles.get(slug)
        if profile is None:
            check("render." + slug, False, "the profile file is missing")
            continue
        server = "node:" + slug
        code, out, err = run([PROFILE_TOOL, "render", slug,
                              "--client", CLIENT, "--server", server])
        check("render." + slug + ".exit", code == 0, "exit " + str(code) + " " + err.strip())
        try:
            fragment = json.loads(out)
        except ValueError:
            check("render." + slug + ".json", False, "stdout is not one JSON object: " + out[:200])
            continue
        expected = {"rules": substitute(profile["policy"]["rules"], CLIENT, server),
                    "tests": substitute(profile["policy"]["tests"], CLIENT, server),
                    "endpoints": []}
        check("render." + slug + ".fragment", fragment == expected,
              "the fragment is not the profile policy with the selectors substituted")
        check_fragment_shape("render." + slug, fragment, profile, CLIENT, server)
        merged["rules"].extend(fragment["rules"])
        merged["tests"].extend(fragment["tests"])
        # Tag selectors are a first-class form of the same fragment.
        code, out, err = run([PROFILE_TOOL, "render", slug,
                              "--client", "tag:app", "--server", "tag:" + slug])
        try:
            tagged = json.loads(out)
        except ValueError:
            tagged = None
        check("render." + slug + ".tag-selectors",
              code == 0 and tagged == {"rules": substitute(profile["policy"]["rules"], "tag:app", "tag:" + slug),
                                       "tests": substitute(profile["policy"]["tests"], "tag:app", "tag:" + slug),
                                       "endpoints": []},
              "the tag selectors were not substituted")
    total_rules = sum(len(profiles[slug]["policy"]["rules"]) for slug in EXPECTED if slug in profiles)
    total_tests = sum(len(profiles[slug]["policy"]["tests"]) for slug in EXPECTED if slug in profiles)
    check("merge.rule-count", len(merged["rules"]) == total_rules,
          str(len(merged["rules"])) + " instead of " + str(total_rules))
    check("merge.test-count", len(merged["tests"]) == total_tests,
          str(len(merged["tests"])) + " instead of " + str(total_tests))
    # A merged draft is one document; it must carry no wildcard and no member a
    # policy file does not have.
    text = json.dumps(merged)
    check("merge.no-wildcard", '"*"' not in text, "a wildcard selector leaked into the draft")
    check("merge.document-members", set(merged) == {"rules", "tests", "endpoints", "routes"})
    check("merge.deny-tests", sum(1 for test in merged["tests"] if test["expect"] == "deny") >= len(EXPECTED),
          "fewer deny tests than profiles")


def check_errors():
    cases = [
        ("errors.unknown-service", ["render", "nope", "--client", CLIENT, "--server", "node:x"],
         "unknown_service"),
        ("errors.wildcard", ["render", "redis", "--client", "*", "--server", "node:x"],
         "invalid_selector"),
        ("errors.missing-server", ["render", "redis", "--client", CLIENT], "missing_selector"),
        ("errors.missing-service", ["render"], "missing_service"),
        ("errors.unknown-command", ["frobnicate"], "unknown_command"),
    ]
    for name, args, code_name in cases:
        code, out, _err = run([PROFILE_TOOL] + args)
        try:
            error = json.loads(out)
        except ValueError:
            check(name, False, "no JSON error object: " + out[:120])
            continue
        check(name, code == 1 and error.get("code") == code_name and error.get("hint"),
              "exit " + str(code) + " object " + out[:160])


def check_list_and_show(profiles):
    code, out, _err = run([PROFILE_TOOL, "list"])
    try:
        listed = {row["profile"] for row in json.loads(out)["profiles"]}
    except (ValueError, KeyError):
        listed = set()
    check("list.profiles", code == 0 and listed == set(profiles),
          "listed " + str(sorted(listed)))
    for slug in EXPECTED:
        if slug not in profiles:
            continue
        code, out, _err = run([PROFILE_TOOL, "show", slug])
        try:
            shown = json.loads(out)
        except ValueError:
            shown = None
        check("show." + slug, code == 0 and shown == profiles[slug],
              "show does not print the profile file")


def detect(project):
    code, out, _err = run([DETECT_TOOL, project])
    if code != 0:
        return None
    return json.loads(out)


def check_detect():
    with tempfile.TemporaryDirectory(prefix="latchet-profiles-unit-") as base:
        compose = os.path.join(base, "compose")
        os.makedirs(compose)
        with open(os.path.join(compose, "compose.yml"), "w", encoding="utf-8") as handle:
            handle.write("services:\n"
                         "  db:\n    image: postgres:16-alpine\n"
                         "  cache:\n    image: redis:7-bookworm\n"
                         "  ui:\n    image: ghcr.io/open-webui/open-webui:main\n")
        result = detect(compose)
        profiles = {row["profile"]: row for row in (result or {}).get("suggested_profiles", [])}
        check("detect.schema", (result or {}).get("schema_version") == 2,
              "schema_version is not 2")
        for slug in ("postgresql", "redis", "open-webui"):
            row = profiles.get(slug)
            check("detect.image." + slug, row is not None and row["confidence"] == "high",
                  "the image did not suggest the profile")
            if row is not None:
                check("detect.image." + slug + ".render",
                      "scripts/profile render " + slug in row.get("render", ""),
                      "the suggestion does not name the render command")

        # The five services added to the library are recognised from their
        # published images.
        services = os.path.join(base, "services")
        os.makedirs(services)
        with open(os.path.join(services, "compose.yml"), "w", encoding="utf-8") as handle:
            handle.write("services:\n"
                         "  notebook:\n    image: quay.io/jupyter/base-notebook:2026-11-10\n"
                         "  git:\n    image: gitea/gitea:28.3.0\n"
                         "  objects:\n    image: bitnamilegacy/minio:2025.7.23-debian-12-r5\n"
                         "  vectors:\n    image: qdrant/qdrant:v1.20.1\n"
                         "  dashboards:\n    image: grafana/grafana:13.2.6\n")
        result = detect(services)
        profiles = {row["profile"]: row for row in (result or {}).get("suggested_profiles", [])}
        for slug in ("jupyter", "gitea", "minio", "qdrant", "grafana"):
            row = profiles.get(slug)
            check("detect.image." + slug, row is not None and row["confidence"] == "high",
                  "the image did not suggest the profile")
            if row is not None:
                check("detect.image." + slug + ".render",
                      "scripts/profile render " + slug in row.get("render", ""),
                      "the suggestion does not name the render command")

        # The same five are recognised from a start command, for a project that
        # names the process instead of the image.
        commands = os.path.join(base, "commands")
        os.makedirs(commands)
        with open(os.path.join(commands, "compose.yml"), "w", encoding="utf-8") as handle:
            handle.write("services:\n"
                         "  notebook:\n    image: debian:bookworm-slim\n"
                         "    command: jupyter lab --no-browser\n"
                         "  git:\n    image: debian:bookworm-slim\n"
                         "    command: gitea web\n"
                         "  objects:\n    image: debian:bookworm-slim\n"
                         "    command: minio server /data\n"
                         "  vectors:\n    image: debian:bookworm-slim\n    command:\n"
                         "      - qdrant\n      - --config-path\n      - /qdrant/config.yaml\n"
                         "  dashboards:\n    image: debian:bookworm-slim\n"
                         "    command: sh -c 'grafana-server --homepath /usr/share/grafana'\n")
        result = detect(commands)
        profiles = {row["profile"]: row for row in (result or {}).get("suggested_profiles", [])}
        for slug in ("jupyter", "gitea", "minio", "qdrant", "grafana"):
            row = profiles.get(slug)
            check("detect.command." + slug,
                  row is not None and row["confidence"] == "high"
                  and any("start command" in item for item in row.get("evidence", [])),
                  "the start command did not suggest the profile")

        # A start command that names no service suggests nothing.
        plain = os.path.join(base, "plain")
        os.makedirs(plain)
        with open(os.path.join(plain, "Dockerfile"), "w", encoding="utf-8") as handle:
            handle.write("FROM python:3.13-slim\nCMD [\"python\", \"app.py\"]\n")
        result = detect(plain)
        check("detect.command-none", (result or {}).get("suggested_profiles") == [],
              "an unrelated start command suggested a profile")

        python = os.path.join(base, "python")
        os.makedirs(python)
        with open(os.path.join(python, "requirements.txt"), "w", encoding="utf-8") as handle:
            handle.write("psycopg2-binary==2.9.9\n")
        result = detect(python)
        profiles = {row["profile"]: row for row in (result or {}).get("suggested_profiles", [])}
        check("detect.dependency.postgresql",
              profiles.get("postgresql", {}).get("confidence") == "high",
              "the dependency did not suggest PostgreSQL")

        port_only = os.path.join(base, "port-only")
        os.makedirs(port_only)
        with open(os.path.join(port_only, "app.py"), "w", encoding="utf-8") as handle:
            handle.write("import uvicorn\nuvicorn.run(app, host='127.0.0.1', port=8188)\n")
        result = detect(port_only)
        profiles = {row["profile"]: row for row in (result or {}).get("suggested_profiles", [])}
        check("detect.port.comfyui",
              profiles.get("comfyui", {}).get("confidence") == "medium",
              "the port alone did not suggest ComfyUI at medium confidence")

        bare = os.path.join(base, "bare")
        os.makedirs(bare)
        with open(os.path.join(bare, "README.md"), "w", encoding="utf-8") as handle:
            handle.write("nothing to see\n")
        result = detect(bare)
        check("detect.bare", (result or {}).get("suggested_profiles") == [],
              "a bare project suggested a profile")


def main():
    profiles = load_profiles()
    check("profiles.files", list(profiles) == EXPECTED, "profile files are " + str(sorted(profiles)))
    missing = [slug for slug in EXPECTED if slug not in profiles]
    if missing:
        print("cannot continue without " + ", ".join(missing))
        return 1
    check_render(profiles)
    check_errors()
    check_list_and_show(profiles)
    check_detect()
    if failures:
        print(str(len(failures)) + " check(s) failed")
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
