#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate the LLM documentation files from their single sources.

Usage: scripts/gen-docs.py [--check]

Sources:

  agent-kit/AGENT.md                    the agent entry point
  agent-kit/skills/latchet/SKILL.md      the agent skill
  agent-kit/skills/latchet/reference/*   the reference pages
  agent-kit/profiles/*.json             the service profiles
  docs/spec/*.md                        the protocol specification
  docs/threat-model.md                  the threat model
  docs/troubleshooting.md               how to confirm and fix each error code,
                                        and the checks latchet doctor runs
  docs/resource-usage.json              the memory measurements the lab's
                                        sdk-memory scenario and
                                        lab/resource-budget.sh produced

Outputs:

  docs/AGENT.md                         published copy of the entry point
  docs/skill/SKILL.md                   published copy of the skill
  docs/reference/*.md                   published copies of the references
  agent-kit/skills/latchet/reference/profiles.md
                                        the profiles page, built from the
                                        profile files above
  docs/llms.txt                         the LLM index
  docs/llms-full-*.txt                  the pages grouped by topic, each file
                                        small enough for one model context
  docs/resource-usage.md                the memory page, built from the
                                        measurements above

The copies exist so the documentation site can serve the agent kit from one
place; they are generated, never edited. Without --check, a fresh
target/lab-work/sdk-memory.json (what lab/scenarios/sdk-memory.sh writes) first
replaces docs/resource-usage.json except its "node", "builds", "mobile", and
"size_impact" members; a fresh target/lab-work/resource-budget.json (what
lab/resource-budget.sh writes) replaces "node"; fresh
target/lab-work/perf-gnu.json and perf-musl.json (what lab/bench.sh writes)
replace "builds"; and a fresh target/lab-work/size-impact.json (what
scripts/measure-sdk-impact.sh writes) replaces "size_impact", so a release
reruns those measurements and then this script. The "mobile" member takes the
lines the Android and Swift memory tests print on the CI runners
(.github/workflows/android-memory.yml and ios-memory.yml), saved as
target/lab-work/mobile/android-arm64-v8a.txt and ios-simulator.txt. The Android
workflow runs an x86_64 emulator, so its output is not an arm64-v8a reading and
this script refuses it under that name; the arm64-v8a file has to come from an
arm64 device or emulator. The memory-first bench is
target/lab-work/perf-memory-first.json, the perf-gnu.json of lab/bench.sh run
with the memory-first build
(LAB_NODE_BIN_DIR=/latchet-target/memory-first/x86_64-unknown-linux-gnu/release
after lab/build-binaries.sh memory-first). The x86_64 Android emulator rows come
with the sdk-memory result when it measured android. --check does not write: it
compares the outputs with the sources and exits 1 when any output is stale,
which is what the build gate runs. Both modes also fail when the error code table
in docs/spec/errors.md has a code that docs/troubleshooting.md does not explain.

The script must stay deterministic: no timestamps, no environment values.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT = "agent-kit/AGENT.md"
SKILL = "agent-kit/skills/latchet/SKILL.md"
REFERENCE_DIR = "agent-kit/skills/latchet/reference"
PROFILES_DIR = "agent-kit/profiles"
PROFILES_PAGE = REFERENCE_DIR + "/profiles.md"
DOCS = "docs"

# Reference page, short description for the index.
REFERENCES = [
    ("install-sdk.md", "Installing the SDKs from PyPI, npm, crates.io and the Go module, or from a source build."),
    ("api-rust.md", "Rust SDK: join, serve, expose, forward, proxy, routes, delegation, UDP, events and errors."),
    ("api-python.md", "Python SDK: asyncio and blocking calls, ASGI middleware, httpx adapter, UDP, routes, delegation."),
    ("api-node.md", "Node.js SDK: join, publish, dial, forward, proxy, routes, delegation, UDP and events."),
    ("api-go.md", "Go SDK: join, listen and serve net/http, dial, forward, proxy, routes and delegation."),
    ("api-kotlin.md", "Kotlin SDK for Android and the JVM: coroutine calls, socket streams, UDP, forward, proxy, OkHttp and mobile limits."),
    ("api-swift.md", "Swift SDK for iOS and macOS: async calls, DispatchIO streams, UDP, forward, proxy, URLSession and mobile limits."),
    ("cli.md", "The latchet command line: login, daemon, settings, status, expose, forward, nc, routes, proxy, local-proxy, doctor, events, uninstall, JSON output."),
    ("workflow.md", "Add Latchet to a project: probe, choose the integration, edit, draft a policy, verify, report."),
    ("guardrails.md", "The hard safety limits for an agent working on a Latchet project."),
    ("recipe-fastapi.md", "FastAPI and ASGI services on the network."),
    ("recipe-express.md", "Express and Node.js HTTP services on the network."),
    ("recipe-go.md", "A Go service on the network with the Go SDK."),
    ("recipe-mcp-server.md", "Publish an MCP server inside the network."),
    ("recipe-mcp-client.md", "Reach an in-network MCP server from an MCP client."),
    ("recipe-openai-proxy.md", "Call an OpenAI-compatible endpoint through the network."),
    ("recipe-agent-framework.md", "Agent frameworks behind the loopback proxy, including off-network targets."),
    ("recipe-database.md", "Reach a database through a forwarded local port."),
    ("recipe-pi-roam.md", "Use Pi Roam, the browser interface for the Pi agent, from another machine."),
    ("recipe-docker-compose.md", "A service in Docker Compose."),
    ("recipe-ci-ephemeral.md", "Ephemeral nodes in CI."),
    ("recipe-router.md", "Deploy a router node and use the routes a policy names."),
    ("browser-access.md", "Open private DNS names in the user's browser, command line tools or proxy app: detect, set the proxy environment variables, connect Clash, Mihomo, sing-box or Surge, or the system proxy script, and check."),
    ("recipe-split-domain.md", "The same domain on the public internet and in the private network, with your own certificate."),
    ("recipe-full-tunnel-linux.md", "Send the traffic of a Linux or macOS machine that no more specific route claims through an exit node with latchet set exit-node on."),
    ("recipe-cross-org.md", "Authorize cross-organization access to named services."),
    ("recipe-proxy-protocol.md", "Pass authenticated node identity to an HTTP proxy."),
    ("recipe-customer-connector.md", "A customer-side connector and the vendor application behind it."),
    ("recipe-delegation.md", "Mint a narrower, shorter lived identity for a sub-agent."),
    ("recipe-sub-agents.md", "Three sub-agents, three outcomes: a refused mint, an expired identity and the worker that keeps working."),
    ("policy-guide.md", "How to write a policy, routes, widening, exit routes and counter-examples."),
    ("profiles.md", "The port each well-known service publishes, the ports that must not be published, and the policy fragment to render."),
    ("error-codes.md", "Handle stable error codes without exposing credentials."),
]

# Documentation pages that live outside the agent kit. Each entry is
# (source path, page path, title, description, index section).
EXTRA_PAGES = [
    ("docs/quickstart.md", "quickstart.md", "Quick start",
     "Join two Python processes to a hosted network and reach one from the other; the self-hosted server walkthrough follows.",
     "Start here"),
    ("docs/audit.md", "audit.md", "Verify an approval log",
     "How an auditor verifies a policy approval log offline: the export, the log key, the checkpoint and the append-only consistency check.",
     "Background"),
    ("docs/verify.md", "verify.md", "Verify a release package",
     "Verifying a release download: the SHA256SUMS check and the ssh signature over it, with the release keys.",
     "Background"),
    ("docs/threat-model.md", "threat-model.md", "Threat model",
     "Assets, trust boundaries and what a compromised control plane or relay can do.",
     "Background"),
    ("docs/api-parity.md", "api-parity.md", "SDK and CLI features",
     "Choose an SDK or the CLI by the features it supports.",
     "Background"),
    ("docs/stability.md", "stability.md", "What is stable",
     "Which SDK, C ABI and CLI interfaces are stable, which are experimental and what the promise means.",
     "Background"),
    ("docs/changelog.md", "changelog.md", "Changelog",
     "What changed for users in each release, and what to do before you upgrade.",
     "Background"),
    ("docs/operator/install.md", "operator/install.md", "Install a Latchet node",
     "Join a Linux, macOS or Windows host to a network with the installer: sign in from the browser, or use a join key for unattended installs.",
     "Operate"),
    ("docs/operator/android.md", "operator/android.md", "Latchet for Android",
     "Install the APK, join a network and reach private services through the system VPN.",
     "Operate"),
    ("docs/operator/kubernetes.md", "operator/kubernetes.md", "Run a Latchet node in Kubernetes",
     "One manifest runs one node in a cluster.",
     "Operate"),
    ("docs/operator/kubernetes-operator.md", "operator/kubernetes-operator.md", "Kubernetes operator",
     "Publish Kubernetes Services, inject sidecars, reach private nodes and offer routes through Connectors.",
     "Operate"),
    ("docs/operator/aws-vpc.md", "operator/aws-vpc.md", "Connect an AWS VPC",
     "Run a small router node in a VPC with Terraform, so other nodes reach private addresses there under policy.",
     "Operate"),
    ("docs/operator/mcu-gateway.md", "operator/mcu-gateway.md", "MCU gateway",
     "Give each microcontroller on your local network its own node: build, start, approve and remove devices.",
     "Operate"),
    ("docs/operator/server.md", "operator/server.md", "Operate a Latchet server",
     "Run a server; data layout, backups, file descriptor limits and event export.",
     "Operate"),
    ("docs/operator/relay.md", "operator/relay.md", "Operate a Latchet relay",
     "Deploying relays, rotating relay keys, Docker host networking, limits and statistics.",
     "Operate"),
    ("docs/operator/local-proxy.md", "operator/local-proxy.md", "Open private DNS names from a browser, curl and git",
     "Reach private services by their own names from a browser, curl, git, Clash, Mihomo, sing-box or Surge, without TUN and without changing the system DNS.",
     "Operate"),
    ("docs/reference/recipe-public-tcp-udp.md", "reference/recipe-public-tcp-udp.md", "Recipe: publish a private TCP or UDP service with your own nginx",
     "Put a private TCP or UDP service behind your own public reverse proxy: a Latchet node and nginx stream on a machine you control.",
     "Operate"),
    ("docs/reference/cold-standby.md", "reference/cold-standby.md", "Running a standby control plane",
     "Running a standby self-hosted control plane: periodic backup, manual switch, and the one-server-at-a-time rule.",
     "Operate"),
    ("docs/operator/node-networking.md", "operator/node-networking.md", "TUN, DNS and declarative node config",
     "Host DNS integration, TUN diagnostics, declarative configuration and container health checks.",
     "Operate"),
    ("docs/operator/migrate-from-tailscale.md", "operator/migrate-from-tailscale.md", "Migrate from Tailscale",
     "Map Tailscale commands, MagicDNS, ACLs, subnet routers, exit nodes and tsnet to Latchet, running side by side during cutover.",
     "Operate"),
    ("docs/operator/migrate-from-wireguard.md", "operator/migrate-from-wireguard.md", "Migrate from WireGuard",
     "Replace static wg0.conf peer files, AllowedIPs and keepalives with Latchet join keys, policies and QUIC traversal.",
     "Operate"),
    ("docs/resource-usage.md", "resource-usage.md", "SDK size and memory",
     "Measured binary size increment and memory use of each SDK across desktop and mobile platforms, plus per-peer and per-stream cost.",
     "Reference"),
    ("docs/c-abi.md", "c-abi.md", "C ABI",
     "The C library other languages build on: its two builds and the symbols each one exports.",
     "Reference"),
    ("docs/troubleshooting.md", "troubleshooting.md", "Troubleshooting",
     "What each error code means, the command that confirms it and the fix, plus every check latchet doctor runs.",
     "Reference"),
    ("docs/reference/firewall-ports.md", "reference/firewall-ports.md", "Firewall ports and NAT traversal",
     "Required outbound and self-hosted inbound ports, NAT traversal, TLS inspection exclusions and latchet doctor checks.",
     "Reference"),
]

# The specification's error code table is the single source of the codes; the
# troubleshooting page explains each one.
ERRORS_SPEC = "docs/spec/errors.md"
TROUBLESHOOTING = "docs/troubleshooting.md"
# A row of the error code table, and a heading in the troubleshooting page
# (which may group several codes with the same resolution on one heading line).
CODE_ROW = re.compile(r"^\|\s*`([a-z][a-z0-9_]{2,39})`\s*\|", re.M)
CODE_HEADING_LINE = re.compile(r"^#{2,6}\s+(`([a-z][a-z0-9_]{2,39})`(,\s*`([a-z][a-z0-9_]{2,39})`)*)\s*$", re.M)
CODE_TOKEN = re.compile(r"`([a-z][a-z0-9_]{2,39})`")
# Every code section states the three things a reader needs.
CODE_LABELS = ("**When it appears.**", "**How to confirm.**", "**What to do.**")

# The scenario's output and the committed copy the memory page is built from.
RESOURCE_LAB_RESULT = "target/lab-work/sdk-memory.json"
RESOURCE_BUDGET_RESULT = "target/lab-work/resource-budget.json"
RESOURCE_SIZE_RESULT = "target/lab-work/size-impact.json"
SDK_FOOTPRINT_REF_FILES = (
    "install-sdk.md",
    "api-rust.md",
    "api-python.md",
    "api-node.md",
    "api-go.md",
    "api-kotlin.md",
    "api-swift.md",
)
# lab/bench.sh writes one file per build of the C library.
RESOURCE_BENCH_RESULTS = {
    "glibc": "target/lab-work/perf-gnu.json",
    "musl": "target/lab-work/perf-musl.json",
}
RESOURCE_DATA = "docs/resource-usage.json"
RESOURCE_PAGE = "resource-usage.md"
RESOURCE_SDKS = [
    ("rust", "Rust SDK"),
    ("cli", "CLI daemon"),
    ("python", "Python"),
    ("node", "Node.js"),
    ("go", "Go"),
    ("kotlin", "Kotlin (JVM)"),
    ("swift", "Swift (Linux)"),
]
RESOURCE_MOMENTS = ("idle", "connections", "peak", "transfer")
# The libraries move the data eight times in one process; the first reading is
# the "transfer" moment, these come after it.
RESOURCE_REPEATS = tuple("transfer" + str(n) for n in range(2, 9)) + ("fds_idle", "fds_after")
RESOURCE_HEAP_MOMENTS = ("heap_idle", "heap_connections", "heap_transfer") + tuple(
    "heap_transfer" + str(n) for n in range(2, 9)
)
# The phone measurements: what the Android and Swift memory tests print when run
# on the CI runners, and lab/bench.sh run with the memory-first build.
MOBILE_LOGS = {
    "android-arm64-v8a": "target/lab-work/mobile/android-arm64-v8a.txt",
    "ios-simulator": "target/lab-work/mobile/ios-simulator.txt",
}
MOBILE_BENCH = "target/lab-work/perf-memory-first.json"
PHONE_MOMENTS = ("harness", "idle", "connections", "peak", "after", "settled")
RESOURCE_LIBRARIES = ("rust", "python", "node", "go", "kotlin", "swift")

GENERATED_NOTE = (
    "<!-- Generated from the agent kit and the protocol specification. "
    "Do not edit this copy; edit the source. -->\n"
)


def read(relative):
    with open(os.path.join(ROOT, relative), "r", encoding="utf-8") as handle:
        return handle.read()


def spec_pages():
    """Reads the specification index table so descriptions have one source."""
    index = read("docs/spec/README.md")
    start = index.find("## Documents")
    end = index.find("\n## ", start + len("## Documents"))
    if start == -1:
        return []
    section = index[start:end if end != -1 else len(index)]
    pages = []
    seen = set()
    pattern = re.compile(r"^\|\s*\[([^\]]+)\]\(([^)]+)\)\s*\|\s*([^|\n]+?)\s*\|")
    for line in section.splitlines():
        match = pattern.match(line.strip())
        if not match:
            continue
        name, target, description = match.group(1), match.group(2), match.group(3).strip()
        if not target.endswith(".md") or target.startswith("http") or not description:
            continue
        if target in seen:
            continue
        seen.add(target)
        pages.append(("docs/spec/" + target, "spec/" + target, name, description))
    return pages


def title_of(text):
    for line in text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return ""


def spec_error_codes():
    """The error codes in the specification table, in table order."""
    text = read(ERRORS_SPEC)
    start = text.find("## 2. The table")
    if start == -1:
        raise SystemExit(ERRORS_SPEC + ": the error code table is missing")
    end = text.find("\n## ", start + len("## 2. The table"))
    section = text[start:end if end != -1 else len(text)]
    codes = []
    for code in CODE_ROW.findall(section):
        if code not in codes:
            codes.append(code)
    return codes


def check_troubleshooting():
    """Stops the generation when an error code has no troubleshooting section.

    The specification is the single source of the code table, so a code added
    there without a section in the troubleshooting page makes this fail. Each
    section must also keep the three labelled lines that page promises.
    """
    if not os.path.isfile(os.path.join(ROOT, TROUBLESHOOTING)):
        raise SystemExit(TROUBLESHOOTING + ": the troubleshooting page is missing")
    codes = spec_error_codes()
    text = read(TROUBLESHOOTING)
    headings = [(CODE_TOKEN.findall(match.group(1)), match.start()) for match in CODE_HEADING_LINE.finditer(text)]
    found = {code for codes_in_h, _start in headings for code in codes_in_h}
    missing = [code for code in codes if code not in found]
    if missing:
        raise SystemExit(TROUBLESHOOTING + ": no section for the error code " +
                         ", ".join(missing) + " (" + ERRORS_SPEC + ")")
    extra = sorted(found - set(codes))
    if extra:
        raise SystemExit(ERRORS_SPEC + ": missing table row for the error code " +
                         ", ".join(extra) + " (" + TROUBLESHOOTING + ")")
    check_cli_doc_links(text, found)
    for index, (codes_in_h, start) in enumerate(headings):
        end = headings[index + 1][1] if index + 1 < len(headings) else len(text)
        body = text[start:end]
        for label in CODE_LABELS:
            if label not in body:
                raise SystemExit(TROUBLESHOOTING + ": the section for " + ", ".join(codes_in_h) +
                                 " has no " + label.strip("*") + " line")


CLI_DOCS_LINK = "crates/latchet-cli/src/docs_link.rs"
ERRORS_RS = "crates/latchet-proto/src/errors.rs"


def heading_slug(heading):
    """The anchor the docs site gives a heading: lower case, backticks and
    punctuation dropped, spaces turned into hyphens (github-slugger)."""
    text = heading.lower().replace("`", "")
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def check_cli_doc_links(text, documented):
    """Keeps the links the CLI prints in step with the troubleshooting page.

    Every error code in the Rust enum has a section, no section names a code
    that does not exist, each code's anchor is what the CLI builds, and the
    doctor checks the CLI links to are the page's check sections.
    """
    errors_rs = read(ERRORS_RS)
    block = errors_rs.split("pub const fn as_str")[1].split("\n    }")[0]
    rust_codes = set(re.findall(r'ErrorCode::\w+\s*=>\s*"([a-z0-9_]+)"', block))
    if not rust_codes:
        raise SystemExit(ERRORS_RS + ": no error codes found")
    for code in sorted(rust_codes - documented):
        raise SystemExit(TROUBLESHOOTING + ": no section for the error code " + code)
    for code in sorted(documented - rust_codes):
        raise SystemExit(TROUBLESHOOTING + ": a heading names " + code + ", which is not an error code")
    cli = read(CLI_DOCS_LINK)
    table = cli.split("GROUPED_ANCHORS")[1].split("];")[0]
    grouped = dict(re.findall(r'\(\s*"([a-z_]+)",\s*"([a-z_-]+)",?\s*\)', table))
    anchors = {}
    for match in CODE_HEADING_LINE.finditer(text):
        slug = heading_slug(match.group(0).lstrip("#").strip())
        for code in CODE_TOKEN.findall(match.group(1)):
            anchors[code] = slug
    for code, slug in anchors.items():
        built = grouped.get(code, code)
        if built != slug:
            raise SystemExit(CLI_DOCS_LINK + ": the link for " + code + " is #" + built +
                             " but the page's heading gives #" + slug)
    stray = sorted(set(grouped) - {code for code, slug in anchors.items() if slug != code})
    if stray:
        raise SystemExit(CLI_DOCS_LINK + ": grouped anchors for " + ", ".join(stray) +
                         " that need none")
    doctor_part = text.split("## The checks", 1)[1]
    sections = {m[1] for m in re.finditer(r"^### ([a-z][a-z0-9-]*)\s*$", doctor_part, re.M)}
    listed = set(re.findall(r'"([a-z][a-z0-9-]*)"', cli.split("DOCTOR_SECTIONS")[1].split("];")[0]))
    if listed != sections:
        raise SystemExit(CLI_DOCS_LINK + ": doctor sections differ from the page: only in code " +
                         str(sorted(listed - sections)) + ", only on page " + str(sorted(sections - listed)))


def page_source(relative):
    return os.path.join(DOCS, relative)


def read_json(relative):
    with open(os.path.join(ROOT, relative), "r", encoding="utf-8") as handle:
        return json.load(handle)


PORT_SPEC = re.compile(r'^(?:tcp|udp):(\d{1,5})$')


def check_profile(relative, profile):
    """Stops the generation when a profile is missing what the page prints."""

    def require(condition, message):
        if not condition:
            raise SystemExit(relative + ": " + message)

    def port_record(record, where):
        require(isinstance(record, dict), where + " must be an object")
        port = record.get("port")
        require(isinstance(port, int) and 1 <= port <= 65535,
                where + " needs a port between 1 and 65535")
        require(record.get("proto", "tcp") in ("tcp", "udp"),
                where + " proto must be tcp or udp")
        return port

    require(isinstance(profile, dict), "the profile must be a JSON object")
    require(isinstance(profile.get("service"), str) and profile["service"],
            "service must be a non-empty string")
    require(isinstance(profile.get("summary"), str) and profile["summary"],
            "summary must be a non-empty string")
    listening = profile.get("listening_ports")
    require(isinstance(listening, list) and listening,
            "listening_ports must be a non-empty list")
    listening_ports = set()
    for index, record in enumerate(listening):
        port = port_record(record, "listening_ports[" + str(index) + "]")
        require(isinstance(record.get("purpose"), str) and record["purpose"],
                "listening_ports[" + str(index) + "] needs a purpose")
        listening_ports.add(port)
    must_not = profile.get("must_not_publish")
    require(isinstance(must_not, list) and must_not,
            "must_not_publish must be a non-empty list")
    must_not_ports = set()
    for index, record in enumerate(must_not):
        port = port_record(record, "must_not_publish[" + str(index) + "]")
        require(isinstance(record.get("reason"), str) and record["reason"],
                "must_not_publish[" + str(index) + "] needs a reason")
        must_not_ports.add(port)
    policy = profile.get("policy")
    require(isinstance(policy, dict), "policy must be an object")
    rules = policy.get("rules")
    require(isinstance(rules, list) and rules, "policy.rules must be a non-empty list")
    allowed = set()
    for index, rule in enumerate(rules):
        where = "policy.rules[" + str(index) + "]"
        require(rule.get("src") == ["{client}"], where + ".src must be [{client}]")
        require(rule.get("dst") == ["{server}"], where + ".dst must be [{server}]")
        ports = rule.get("ports")
        require(isinstance(ports, list) and ports, where + " has no ports")
        for spec in ports:
            match = PORT_SPEC.match(str(spec))
            require(match is not None, where + " has an invalid port " + str(spec))
            allowed.add(int(match.group(1)))
    tests = policy.get("tests")
    require(isinstance(tests, list) and tests, "policy.tests must be a non-empty list")
    allow_tests = set()
    deny_tests = set()
    for index, test in enumerate(tests):
        where = "policy.tests[" + str(index) + "]"
        require(test.get("src") == "{client}", where + ".src must be {client}")
        require(test.get("dst") == "{server}", where + ".dst must be {server}")
        match = PORT_SPEC.match(str(test.get("port")))
        require(match is not None, where + " port must be one tcp:<port> or udp:<port>")
        port = int(match.group(1))
        if test.get("expect") == "allow":
            require(port in allowed, where + " allows a port no rule allows")
            allow_tests.add(port)
        elif test.get("expect") == "deny":
            deny_tests.add(port)
        else:
            raise SystemExit(where + " expect must be allow or deny")
    require(allow_tests, "policy.tests needs at least one allow test")
    require(deny_tests, "policy.tests needs at least one deny test")
    for port in sorted(listening_ports):
        require(port in allow_tests, "the listening port " + str(port) + " needs an allow test")
    for port in sorted(must_not_ports):
        require(port in deny_tests, "the port " + str(port) + " needs a deny test")
    detect = profile.get("detect", {})
    require(isinstance(detect, dict), "detect must be an object")
    for field in ("images", "dependencies"):
        values = detect.get(field, [])
        require(isinstance(values, list) and all(isinstance(item, str) for item in values),
                "detect." + field + " must be a list of strings")
    ports = detect.get("ports", [])
    require(isinstance(ports, list) and all(isinstance(port, int) for port in ports),
            "detect.ports must be a list of port numbers")


def profile_files():
    """Returns (slug, profile) for every profile file, sorted by slug."""
    try:
        names = sorted(name for name in os.listdir(os.path.join(ROOT, PROFILES_DIR))
                       if name.endswith(".json"))
    except OSError:
        names = []
    profiles = []
    for name in names:
        relative = PROFILES_DIR + "/" + name
        profile = read_json(relative)
        check_profile(relative, profile)
        profiles.append((name[:-len(".json")], profile))
    return profiles


def render_fragment(profile, client, server):
    """The same substitution the profile render tool does."""

    def substitute(value):
        if isinstance(value, str):
            return value.replace("{client}", client).replace("{server}", server)
        if isinstance(value, list):
            return [substitute(item) for item in value]
        if isinstance(value, dict):
            return {key: substitute(item) for key, item in value.items()}
        return value

    return {"rules": substitute(profile["policy"]["rules"]),
            "tests": substitute(profile["policy"]["tests"]),
            "endpoints": []}


def port_list(ports):
    return ", ".join(str(port) for port in sorted(set(ports)))


def detect_line(profile):
    detect = profile.get("detect", {})
    parts = []
    for field, label in (("images", "image"), ("dependencies", "dependency"),
                         ("ports", "port")):
        values = detect.get(field) or []
        if values:
            noun = label if len(values) == 1 else (
                label[:-1] + "ies" if label.endswith("y") else label + "s"
            )
            parts.append(noun + " " + ", ".join("`" + str(value) + "`" for value in values))
    return "; ".join(parts)


def profiles_page(*, for_agents=False):
    """The reference page, generated from the profile files."""
    profiles = profile_files()
    if for_agents:
        parts = [
            "<!-- Generated from service profiles. -->\n",
            "# Service profiles\n\n",
            "A service profile is a starting point for the policy draft of a well-known "
            "service. It names the ports the service listens on and what each one is "
            "for, the ports that must not be published and why, and a policy fragment "
            "with one test per port. The fragment is a draft: a human still proposes "
            "it, reviews the reachability difference and applies it.\n\n",
            "In the Latchet Agent Skill, the profile tool replaces the placeholders "
            "{client} and {server} with the selectors you pass. Paths like "
            "`scripts/profile` are inside the Latchet Agent Skill folder "
            "(`agent-kit/skills/latchet/`).\n\n",
            "## Use a profile\n\n",
            "1. `scripts/detect-project` may report `suggested_profiles` for a project "
            "it recognises; the name in that output is the profile name.\n",
            "2. Render the fragment with the two selectors that name the client and "
            "the server in the network:\n\n",
            "   ```sh\n",
            "   scripts/profile render <profile> --client node:<client> --server node:<server>\n",
            "   ```\n\n",
            "   Selectors must be `node:<name>` or `tag:<tag>`; wildcards are refused.\n",
            "3. A fragment is already a complete `latchet-policy.json` for that one "
            "service, with `endpoints` empty. To merge several services into one draft, "
            "concatenate their `rules` and their `tests` and keep one `endpoints` list; "
            "add `routes` only when the deployment has a router. Keep every deny test.\n",
            "4. Submit the draft as a proposal on the hosted service "
            "(`https://app.latchet.dev`, see "
            "[Add Latchet to a project](workflow.md#5-hand-the-draft-to-the-human)) "
            "or hand `latchet-policy.json` to the human to review and approve in "
            "the panel's **Access** tab. On a self-hosted server, see the "
            "[Self-hosted](policy-guide.md#self-hosted) section of the policy guide "
            "to check and propose the draft with `latchet-server`.\n\n",
            "## Profiles\n\n",
            "| Service | Profile | Ports it publishes | Ports that must not be published |\n",
            "| --- | --- | --- | --- |\n",
        ]
    else:
        parts = [
            "<!-- Generated from service profiles. -->\n",
            "# Service profiles\n\n",
            "A service profile is a starting point for the policy of a well-known "
            "service. It names the ports the service listens on and what each one is "
            "for, the ports that must not be published and why, and a JSON policy "
            "fragment with one test per port. Review the reachability difference "
            "before applying it.\n\n",
            "## Use a profile\n\n",
            "1. Pick the service from the table below and copy its JSON policy fragment "
            "into `latchet-policy.json`.\n",
            "2. Replace `node:app` and `node:<service>` with the selectors "
            "(`node:<name>` or `tag:<tag>`) that name your client and server in the "
            "network.\n",
            "3. A fragment is already a complete `latchet-policy.json` for that one "
            "service, with `endpoints` empty. To merge several services into one "
            "document, concatenate their `rules` and their `tests` and keep one "
            "`endpoints` list; add `routes` only when the deployment has a router. "
            "Keep every deny test.\n",
            "4. Submit `latchet-policy.json` as a proposal under **Access** in the "
            "hosted panel (`https://app.latchet.dev`), review the reachability diff, "
            "and select **Approve and apply**. On a self-hosted server, see the "
            "[Self-hosted](policy-guide.md#self-hosted) section of the policy guide "
            "to check, propose, and apply the document with `latchet-server`.\n\n",
            "## Profiles\n\n",
            "| Service | Profile | Ports it publishes | Ports that must not be published |\n",
            "| --- | --- | --- | --- |\n",
        ]
    for slug, profile in profiles:
        listening = port_list([record["port"] for record in profile["listening_ports"]])
        must_not = port_list([record["port"] for record in profile["must_not_publish"]])
        parts.append("| " + profile["service"] + " | `" + slug + "` | " +
                     listening + " | " + must_not + " |\n")
    parts.append("\n")
    for index, (slug, profile) in enumerate(profiles):
        server = "node:" + slug
        fragment = render_fragment(profile, "node:app", server)
        parts.append("## " + profile["service"] + "\n\n")
        parts.append(profile["summary"] + "\n\n")
        parts.append("**Ports it listens on**\n\n")
        parts.append("| Port | Protocol | Purpose |\n| --- | --- | --- |\n")
        for record in profile["listening_ports"]:
            parts.append("| " + str(record["port"]) + " | " +
                         record.get("proto", "tcp") + " | " + record["purpose"] + " |\n")
        parts.append("\n**Ports that must not be published**\n\n")
        parts.append("| Port | Protocol | Why |\n| --- | --- | --- |\n")
        for record in profile["must_not_publish"]:
            parts.append("| " + str(record["port"]) + " | " +
                         record.get("proto", "tcp") + " | " + record["reason"] + " |\n")
        if for_agents:
            if index == 0:
                parts.append("\n**Policy fragment**, rendered with `scripts/profile render " + slug +
                             " --client node:app --server " + server + "`:\n\n")
                parts.append("```json\n" + json.dumps(fragment, indent=2) + "\n```\n\n")
            else:
                parts.append("\n**Policy fragment:** generate with `scripts/profile render " + slug +
                             " --client node:app --server " + server + "`.\n\n")
        else:
            parts.append("\n**Policy fragment** (replace `node:app` and `" + server + "` with your selectors):\n\n")
            parts.append("```json\n" + json.dumps(fragment, indent=2) + "\n```\n\n")
        notes = profile.get("notes") or []
        for note in notes:
            parts.append("- " + note + "\n")
        if notes:
            parts.append("\n")
    return "".join(parts)


def error_codes_page(*, for_agents=False):
    """Generate reference/error-codes.md directly from docs/spec/errors.md."""
    agent_hints = read_json("scripts/agent-error-hints.json") if for_agents else {}
    spec_text = read(ERRORS_SPEC)
    start = spec_text.find("## 2. The table")
    if start == -1:
        raise SystemExit(ERRORS_SPEC + ": the error code table is missing")
    end = spec_text.find("\n## 3.", start)
    section = spec_text[start:end if end != -1 else len(spec_text)]
    groups = []
    cur_heading = None
    cur_rows = []
    row_re = re.compile(r"^\|\s*`([a-z][a-z0-9_]{2,39})`\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|")
    for line in section.splitlines():
        if line.startswith("### "):
            if cur_heading and cur_rows:
                groups.append((cur_heading, cur_rows))
            # Strip section number prefix like "### 2.1 " -> "Protocol and request errors"
            cur_heading = re.sub(r"^###\s+\d+\.\d+\s+", "", line).strip()
            cur_rows = []
        else:
            m = row_re.match(line)
            if m:
                cur_rows.append((m.group(1), m.group(2).strip(), m.group(3).strip()))
    if cur_heading and cur_rows:
        groups.append((cur_heading, cur_rows))

    guardrails_tail = (
        " Follow\n[Guardrails](guardrails.md) when an access is denied.\n\n"
        if for_agents
        else "\n\n"
    )
    parts = [
        "<!-- Generated from docs/spec/errors.md. Do not edit directly. -->\n",
        "# Handling errors\n\n",
        "Branch on the stable `code`, not on `message` prose. Use `hint` to help the\n",
        "operator recover, and never log credentials when reporting a failure." + guardrails_tail,
        "For step-by-step diagnosis by code, see [troubleshooting](<DOCS_URL>/troubleshooting.md);\n",
        "for wire encoding and numeric mappings, see [Error codes](<DOCS_URL>/spec/errors.md).\n",
    ]
    for heading, rows in groups:
        parts.append(f"\n## {heading}\n\n")
        parts.append("| Code | Meaning | Action |\n|---|---|---|\n")
        for code, what, hint in rows:
            hint = agent_hints.get(code, hint)
            parts.append(f"| `{code}` | {what} | {hint} |\n")
    return "".join(parts)


AGENT_OPEN = "<!-- agent-only -->"
AGENT_CLOSE = "<!-- /agent-only -->"
# Also matches misspelled markers, which would otherwise publish their content.
AUDIENCE_MARKER = re.compile(r"<!--[\s/]*(?:agent|human)[\s_-]*only[^\n]*?(?:-->|$)", re.I | re.M)


def check_audience(text, source):
    """Stops on a marker that is misspelled, nested or unpaired."""
    expected = AGENT_OPEN
    for match in AUDIENCE_MARKER.finditer(text):
        if match[0] != expected:
            line = text.count("\n", 0, match.start()) + 1
            raise SystemExit(f"{source}:{line}: unexpected audience marker {match[0]!r}, expected {expected!r}")
        expected = AGENT_CLOSE if expected == AGENT_OPEN else AGENT_OPEN
    if expected == AGENT_CLOSE:
        raise SystemExit(f"{source}: unclosed {AGENT_OPEN}")


def filter_audience(text, source, *, for_agents=False):
    """Drop agent-only blocks for readers; drop only the markers for agents."""
    check_audience(text, source)
    if for_agents:
        for marker in (AGENT_OPEN, AGENT_CLOSE):
            text = text.replace(marker + "\n", "").replace(marker, "")
        return text
    block = AGENT_OPEN + "\n.*?" + AGENT_CLOSE + "\n"
    # A block between blank lines takes one of them with it.
    text = re.sub(r"(?ms)(?<=\n\n)^" + block + r"\n", "", text)
    text = re.sub(r"(?ms)^" + block, "", text)
    text = re.sub("(?s)" + AGENT_OPEN + ".*?" + AGENT_CLOSE, "", text)
    return text.rstrip("\n") + "\n"


def reference_content(name, ref_texts=None, *, for_agents=False):
    """The text of one reference page; profiles, error-codes and footprint blocks are generated."""
    if name == "profiles.md":
        return profiles_page(for_agents=for_agents)
    if name == "error-codes.md":
        return error_codes_page(for_agents=for_agents)
    if ref_texts is not None and name in ref_texts:
        return ref_texts[name]
    return read(REFERENCE_DIR + "/" + name)


def generated_pages(ref_texts=None, *, for_agents=False):
    """Remap links from the skill layout to the documentation layout.

    for_agents gives the reference pages as agents read them, for the full-text
    files: with agent-only blocks and without the wording changes for readers.
    """
    source_to_page = {
        AGENT: "AGENT.md",
        SKILL: "skill/SKILL.md",
        **{REFERENCE_DIR + "/" + name: "reference/" + name
           for name, _description in REFERENCES},
    }
    outputs = {}
    reader_wording = read_json("scripts/reader-wording.json")
    for source, page in source_to_page.items():
        if page.startswith("reference/"):
            text = reference_content(posixpath.basename(source), ref_texts, for_agents=for_agents)
            text = filter_audience(text, source, for_agents=for_agents)
        else:
            text = read(source)

        wordings = {} if for_agents else reader_wording.get(posixpath.basename(source), {})
        for instruction, wording in wordings.items():
            text = text.replace(instruction, wording)

        def link(match):
            target, separator, anchor = match[1].partition("#")
            if target.startswith("<DOCS_URL>/"):
                published = target.removeprefix("<DOCS_URL>/")
            else:
                resolved = posixpath.normpath(posixpath.join(posixpath.dirname(source), target))
                published = source_to_page.get(resolved)
            if published is None:
                return match[0]
            relative = posixpath.relpath(published, posixpath.dirname(page) or ".")
            return "](" + relative + separator + anchor + ")"

        text = re.sub(r"\]\(([^)]+)\)", link, text)
        # Agent Skill front matter must start on the first line.
        if source != SKILL:
            text = GENERATED_NOTE + text
        outputs[page_source(page)] = text
    return outputs


def index_entries(ref_texts=None):
    """The pages listed in llms.txt, in reading order.

    Each entry is (section, link path, title, description). The link path is
    relative to the documentation root.
    """
    entries = [
        ("Start here", "AGENT.md", "Add Latchet to a project",
         "The short page for an agent without skill support: the rules, the "
         "five commands that matter and an index of the reference pages."),
        ("Start here", "skill/SKILL.md", "Latchet agent skill",
         "The integration workflow as an Agent Skill, with references and tools."),
    ]
    for name, description in REFERENCES:
        entries.append(("Reference", "reference/" + name, title_of(reference_content(name, ref_texts)), description))
    entries.append(("Protocol specification", "spec/README.md", "Latchet protocol specification",
                    "Protocol terminology, encoding conventions and limits."))
    for source, page, title, description in spec_pages():
        entries.append(("Protocol specification", page, title_of(read(source)), description))
    for _source, page, title, description, section in EXTRA_PAGES:
        entries.append((section, page, title, description))
    return entries


def measured_versions(data):
    """The release the sizes were measured on and the one the memory was measured on.

    The two are measured separately, so after a release that only refreshed the
    sizes the pages have to name both versions instead of one.
    """
    tokens = data["version"].split()
    memory = tokens[1] if len(tokens) >= 2 and tokens[0] == "latchet" else tokens[-1]
    sizes = (data.get("size_impact") or {}).get("version") or memory
    return sizes, memory


def measured_tag(data):
    """`vX` when sizes and memory share a release, otherwise both, labelled."""
    sizes, memory = measured_versions(data)
    if sizes == memory:
        return f"`v{sizes}`"
    return f"`v{sizes}` sizes, `v{memory}` memory"


def build_llms_txt(full_files, data, ref_texts=None):
    si = data["size_impact"]
    smallest = min(data["sizes"], key=int)
    rows = data["sizes"][smallest]
    mobile = data["mobile"]
    sizes_version, memory_version = measured_versions(data)
    rust_mem = mebibytes(rows["rust"]["idle"] - rows["rust"].get("control_idle", 0))
    py_mem = mebibytes(rows["python"]["idle"] - rows["python"].get("control_idle", 0))
    node_mem = mebibytes(rows["node"]["idle"] - rows["node"].get("control_idle", 0))
    go_mem = mebibytes(rows["go"]["idle"] - rows["go"].get("control_idle", 0))
    swift_mem = mebibytes(rows["swift"]["idle"] - rows["swift"].get("control_idle", 0))
    mobile_versions = mobile.get("mobile_versions") or {}
    and_arm_ver = mobile_versions.get("android-arm64-v8a")
    and_arm_note = f" (v{and_arm_ver})" if and_arm_ver and and_arm_ver != memory_version else ""
    and_arm_mem = mebibytes(mobile["android-arm64-v8a"]["idle"]["pss"] - mobile["android-arm64-v8a"]["harness"]["pss"])
    ios_mem = mebibytes(mobile["ios-simulator"]["idle"]["footprint"] - mobile["ios-simulator"]["harness"]["footprint"])
    ios_ver = mobile_versions.get("ios-simulator", memory_version)
    ios_note = f" (v{ios_ver})" if ios_ver != memory_version else ""
    footprint_line = (
        "\nMeasured SDK footprint on `v" + sizes_version + "` (" +
        ("" if sizes_version == memory_version else "memory on `v" + memory_version + "`; ") +
        "minimal host integration delta): "
        "Rust adds " + mib_size(si["rust"]["x86_64-unknown-linux-gnu"]["default_increment_bytes"]) + " MiB binary by default (" + mib_size(si["rust"]["x86_64-unknown-linux-gnu"]["increment_bytes"]) + " MiB with the `Cargo.toml` settings in `reference/api-rust.md`) / " + rust_mem + " MiB idle `VmRSS` on Linux x86_64; "
        "Go adds " + mib_size(si["go"]["linux-amd64"]["increment_bytes"]) + " MiB by default (" + mib_size(si["go"]["linux-amd64"]["stripped_increment_bytes"]) + " MiB with `-ldflags=\"-s -w\"`) / " + go_mem + " MiB idle on Linux; "
        "Python ships a " + mib_size(si["python"]["manylinux_2_34_x86_64"]["native_lib_bytes"]) + " MiB native extension (" + mib_size(si["python"]["manylinux_2_34_x86_64"]["wheel_bytes"]) + " MiB wheel) / " + py_mem + " MiB idle; "
        "Node.js ships a " + mib_size(si["node"]["linux-x64-gnu"]["native_addon_bytes"]) + " MiB addon (" + mib_size(si["node"]["linux-x64-gnu"]["package_tgz_bytes"]) + " MiB tarball) / " + node_mem + " MiB idle; "
        "Android arm64-v8a adds " + mib_size(si["android"]["arm64-v8a"]["increment_bytes"]) + " MiB APK / " + and_arm_mem + " MiB idle PSS" + and_arm_note + "; "
        "Swift adds " + mib_size(si["swift"]["ios-arm64"]["increment_bytes"]) + " MiB on `ios-arm64` (" + ios_mem + " MiB iOS simulator `phys_footprint`" + ios_note + ", " + swift_mem + " MiB Linux `VmRSS`) — "
        "see [SDK size and memory](resource-usage.md).\n"
    )
    intro = (
        "# Latchet\n\n"
        "> Latchet gives an application or an AI agent a private network of its own. "
        "Import a library and the process joins an end-to-end encrypted network. "
        "A port that is not published is unreachable, and the network policy decides "
        "who can reach a published port. It needs no root, virtual network "
        "adapter, or public port.\n\n"
        "Start with the agent kit when the task is to add Latchet to a project; start "
        "with the protocol specification when the task is to implement or review an "
        "implementation.\n" + footprint_line
    )
    sections = {}
    for section, path, title, description in index_entries(ref_texts):
        sections.setdefault(section, []).append((path, title, description))
    parts = [intro]
    for section in ("Start here", "Reference", "Operate", "Protocol specification", "Background"):
        if section not in sections:
            continue
        parts.append("\n## " + section + "\n\n")
        for path, title, description in sections[section]:
            parts.append("- [" + title + "](" + path + "): " + description + "\n")
    parts.append(
        "\n## Full text\n\n"
        "Each file below holds several pages with their sources marked, for a reader "
        "that cannot follow links. Every file fits in one model context.\n\n"
    )
    for name, description in full_files:
        parts.append("- [" + name + "](" + name + "): " + description + "\n")
    return "".join(parts)


# A full-text file is read as one prompt: at most 30,000 tokens, estimated as
# bytes divided by four. Packing stops earlier so the header never tips a file over.
FULL_TOKEN_CAP = 30000
FULL_PACK_BYTES = 100000

# Topic slug, title, description, and the rule that puts a page in it. The first
# matching topic wins; a topic that outgrows one file is split into numbered parts.
FULL_TOPICS = [
    ("onboarding", "Add Latchet to a project",
     lambda p: p in ("AGENT.md", "skill/SKILL.md", "quickstart.md") or
     p in ("reference/workflow.md", "reference/guardrails.md", "reference/install-sdk.md")),
    ("sdk-cli", "SDK, CLI and C library reference",
     lambda p: p.startswith("reference/api-") or p in (
         "reference/cli.md", "reference/error-codes.md", "c-abi.md", "api-parity.md", "stability.md")),
    ("recipes", "Recipes",
     lambda p: p.startswith("reference/recipe-")),
    ("operations", "Operations, policy and security",
     lambda p: not p.startswith("spec/")),
    ("spec", "Protocol specification",
     lambda p: p.startswith("spec/")),
]


def full_text_parts(files, ref_texts=None):
    """Groups the indexed pages by topic into full-text files.

    Returns (outputs, listing): the file contents keyed by path and the
    (name, description) pairs llms.txt lists.
    """
    groups = {slug: [] for slug, _title, _rule in FULL_TOPICS}
    for _section, page, _title, _description in index_entries(ref_texts):
        for slug, _title2, rule in FULL_TOPICS:
            if rule(page):
                groups[slug].append(page)
                break
    outputs = {}
    listing = []
    for slug, title, _rule in FULL_TOPICS:
        chunks = []
        for page in groups[slug]:
            source = page_source(page)
            text = files[source] if source in files else read(source)

            def link(match, page=page):
                target, separator, anchor = match[1].partition("#")
                if ":" in target or target.startswith("/"):
                    return match[0]
                normalized = posixpath.normpath(posixpath.join(posixpath.dirname(page), target or page.split("/")[-1]))
                return "](" + normalized + separator + anchor + ")"

            text = re.sub(r"\]\(([^)]+)\)", link, text)
            chunks.append(("\n\n<!-- source: <DOCS_URL>/" + page + " -->\n\n" + text.rstrip() + "\n", page))
        packed = [[]]
        size = 0
        for chunk, page in chunks:
            if size and size + len(chunk.encode()) > FULL_PACK_BYTES:
                packed.append([])
                size = 0
            packed[-1].append((chunk, page))
            size += len(chunk.encode())
        for number, part in enumerate(packed, 1):
            if not part:
                continue
            suffix = "-" + str(number) if len(packed) > 1 else ""
            name = "llms-full-" + slug + suffix + ".txt"
            heading = "# Latchet: " + title + (" (part " + str(number) + " of " + str(len(packed)) + ")" if suffix else "") + "\n"
            text = heading + "".join(chunk for chunk, _page in part)
            if len(text.encode()) // 4 > FULL_TOKEN_CAP:
                raise SystemExit(name + ": a single page is larger than the full-text cap")
            outputs[page_source(name)] = text
            first, last = part[0][1], part[-1][1]
            listing.append((name, title + (" (part " + str(number) + ")" if suffix else "") +
                            ": " + first + (" to " + last if first != last else "")))
        if len(packed) > 1:
            # A topic that grew past one file keeps its unnumbered URL, which
            # agents and earlier llms.txt copies point at, as a list of the parts.
            outputs[page_source("llms-full-" + slug + ".txt")] = (
                "# Latchet: " + title + "\n\nThis topic is split into " + str(len(packed)) + " files:\n\n" +
                "".join("- <DOCS_URL>/llms-full-" + slug + "-" + str(n) + ".txt\n" for n in range(1, len(packed) + 1)))
    return outputs, listing


def check_resource_data(data, need_node=True):
    """Stops the generation when the measurements lack what the page prints."""

    def require(condition, message):
        if not condition:
            raise SystemExit(RESOURCE_DATA + ": " + message)

    require(isinstance(data, dict), "must be a JSON object")
    require(isinstance(data.get("version"), str) and data["version"], "needs a version")
    for field in ("platform", "method", "sizes"):
        require(isinstance(data.get(field), dict) and data[field], "needs " + field)
    for size, entries in data["sizes"].items():
        require(size.isdigit(), "network size " + size + " is not a number")
        for sdk, _label in RESOURCE_SDKS:
            require(sdk in entries, "size " + size + " has no " + sdk + " row")
            for moment in RESOURCE_MOMENTS:
                require(isinstance(entries[sdk].get(moment), int),
                        "size " + size + ", " + sdk + " has no " + moment + " reading")
            for moment in RESOURCE_REPEATS if sdk in RESOURCE_LIBRARIES else ():
                require(isinstance(entries[sdk].get(moment), int),
                        "size " + size + ", " + sdk + " has no " + moment + " reading")
            for moment in RESOURCE_HEAP_MOMENTS if sdk in RESOURCE_LIBRARIES else ():
                require(isinstance(entries[sdk].get(moment), int),
                        "size " + size + ", " + sdk + " has no " + moment + " reading")
            for moment in RESOURCE_MOMENTS:
                require(isinstance(entries[sdk].get("control_" + moment, 0), int),
                        "size " + size + ", " + sdk + " control " + moment + " must be a number")
    if need_node:
        check_budget_data(data.get("node"))
        check_builds_data(data.get("builds"))
        check_mobile_data(data)
        check_size_impact_data(data.get("size_impact"))


def check_size_impact_data(si):
    """Stops the generation when measured SDK size impact data is incomplete."""

    def require(condition, message):
        if not condition:
            raise SystemExit(RESOURCE_DATA + ": size_impact: " + message)

    require(isinstance(si, dict), "needs scripts/measure-sdk-impact.sh measurements")
    for target in (
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "aarch64-apple-darwin",
        "x86_64-pc-windows-msvc",
        "aarch64-pc-windows-msvc",
    ):
        entry = (si.get("rust") or {}).get(target)
        require(isinstance(entry, dict), f"rust[{target}] missing")
        for field in ("increment_bytes", "default_increment_bytes"):
            require(isinstance(entry.get(field), int), f"rust[{target}].{field} missing")
    py = (si.get("python") or {}).get("manylinux_2_34_x86_64")
    require(isinstance(py, dict) and isinstance(py.get("native_lib_bytes"), int) and isinstance(py.get("wheel_bytes"), int),
            "python[manylinux_2_34_x86_64] incomplete")
    for tag in ("linux-x64-gnu", "darwin-arm64"):
        node = (si.get("node") or {}).get(tag)
        require(isinstance(node, dict) and isinstance(node.get("native_addon_bytes"), int) and isinstance(node.get("package_tgz_bytes"), int),
                f"node[{tag}] incomplete")
    for plat in ("linux-amd64", "darwin-arm64"):
        go = (si.get("go") or {}).get(plat)
        require(isinstance(go, dict) and isinstance(go.get("stripped_increment_bytes"), int)
                and isinstance(go.get("increment_bytes"), int) and isinstance(go.get("archive_bytes"), int),
                f"go[{plat}] incomplete")
    for abi in ("arm64-v8a", "x86_64"):
        and_entry = (si.get("android") or {}).get(abi)
        require(isinstance(and_entry, dict) and isinstance(and_entry.get("increment_bytes"), int)
                and isinstance(and_entry.get("native_so_uncompressed_bytes"), int)
                and isinstance(and_entry.get("dex_increment_uncompressed_bytes"), int)
                and isinstance(and_entry.get("aar_bytes"), int),
                f"android[{abi}] incomplete")
    for sl in ("linux-x86_64", "macos-arm64", "ios-arm64"):
        sw = (si.get("swift") or {}).get(sl)
        require(isinstance(sw, dict) and isinstance(sw.get("increment_bytes"), int) and isinstance(sw.get("archive_bytes"), int),
                f"swift[{sl}] incomplete")
    for sl in ("ios-arm64-simulator", "x86_64-ios-simulator"):
        sw = (si.get("swift") or {}).get(sl)
        require(isinstance(sw, dict) and isinstance(sw.get("archive_bytes"), int), f"swift[{sl}] incomplete")


def check_mobile_data(data):
    """Stops the generation when the phone section lacks a number it prints."""

    def require(condition, message):
        if not condition:
            raise SystemExit(RESOURCE_DATA + ": mobile: " + message)

    mobile = data.get("mobile")
    require(isinstance(mobile, dict), "needs the phone measurements")
    android = data["sizes"][min(data["sizes"], key=int)].get("android", {})
    for kind in ("pss", "rss"):
        for moment in PHONE_MOMENTS:
            require(isinstance(android.get(kind + "_" + moment), int),
                    "the x86_64 emulator has no " + kind + " " + moment + " reading")
    for name, field in (("android-arm64-v8a", "pss"), ("ios-simulator", "footprint")):
        if name in mobile:
            for moment in PHONE_MOMENTS:
                require(isinstance(mobile[name].get(moment, {}).get(field), int),
                        name + " has no " + field + " " + moment + " reading")
    bench = mobile.get("memory_first_bench")
    require(isinstance(bench, dict) and all(isinstance(bench.get(f), (int, float))
                                            for f in ("direct_mbit", "bare_tcp_mbit")),
            "needs the memory-first bench")


BUILD_FIELDS = ("direct_mbit", "bare_tcp_mbit", "idle_rss_mb", "after_transfer_rss_mb", "cli_binary_mb")


def check_builds_data(builds):
    """Stops the generation when a build of the C library has no numbers."""
    for libc in RESOURCE_BENCH_RESULTS:
        entry = builds.get(libc) if isinstance(builds, dict) else None
        if not isinstance(entry, dict) or not isinstance(entry.get("build"), str):
            raise SystemExit(RESOURCE_DATA + ": builds: needs a " + libc + " entry")
        for field in BUILD_FIELDS:
            if not isinstance(entry.get(field), (int, float)):
                raise SystemExit(RESOURCE_DATA + ": builds: " + libc + " has no " + field)


def check_budget_data(node):
    """Stops the generation when the per-peer and per-stream numbers are incomplete."""

    def require(condition, message):
        if not condition:
            raise SystemExit(RESOURCE_DATA + ": node: " + message)

    require(isinstance(node, dict), "needs the lab/resource-budget.sh result")
    require(isinstance(node.get("build"), str) and node["build"], "needs the build")
    idle = node.get("idle_rss_kb")
    require(isinstance(idle, dict) and len(idle) >= 2, "needs idle readings at two sizes")
    for size, value in idle.items():
        require(size.isdigit() and isinstance(value, int), "idle reading " + size)
    require(isinstance(node.get("streams"), int) and node["streams"] > 0, "needs the stream count")
    require(isinstance(node.get("fill_bytes"), int), "needs the bytes per stream")
    for side in ("dialler", "acceptor"):
        for moment in ("before", "open", "filled"):
            require(isinstance(node.get(side + "_rss_kb", {}).get(moment), int),
                    side + " has no " + moment + " reading")


def mebibytes(kilobytes):
    return "{:.1f}".format(kilobytes / 1024)


def mib_size(byte_count):
    return "{:.1f}".format(byte_count / (1024 * 1024))


def kib_size(byte_count):
    return "{:.0f}".format(byte_count / 1024)


def sdk_footprint_line(lang, data):
    """Single-line measured SDK size and idle memory summary for reference pages."""
    si = data["size_impact"]
    smallest = min(data["sizes"], key=int)
    rows = data["sizes"][smallest]
    mobile = data["mobile"]
    tag = measured_tag(data)
    link = "[size and memory table](<DOCS_URL>/resource-usage.md)"

    if lang == "rust":
        r = si["rust"]["x86_64-unknown-linux-gnu"]
        mem = mebibytes(rows["rust"]["idle"] - rows["rust"].get("control_idle", 0))
        return (
            f"Measured footprint on Linux x86_64 ({tag}): "
            f"**{mib_size(r['default_increment_bytes'])} MiB** binary size increment by default "
            f"(**{mib_size(r['increment_bytes'])} MiB** after adding the settings below to `Cargo.toml`) "
            f"and **{mem} MiB** idle memory increment ({link}).\n\n"
            f"Cargo does not inherit `[profile.release]` from dependencies. "
            f"Adding this block to your application's `Cargo.toml` brings the Linux x86_64 increment down to "
            f"**{mib_size(r['increment_bytes'])} MiB**:\n\n"
            "```toml\n"
            "[profile.release]\n"
            'opt-level = "s"\n'
            'lto = "fat"\n'
            "codegen-units = 1\n"
            "strip = true\n\n"
            "[profile.release.package.ring]\n"
            "opt-level = 3\n\n"
            "[profile.release.package.quinn-proto]\n"
            "opt-level = 3\n\n"
            "[profile.release.package.quinn]\n"
            "opt-level = 3\n\n"
            "[profile.release.package.quinn-udp]\n"
            "opt-level = 3\n"
            "```"
        )
    if lang == "python":
        py = si["python"]["manylinux_2_34_x86_64"]
        mem = mebibytes(rows["python"]["idle"] - rows["python"].get("control_idle", 0))
        return (
            f"Measured footprint on Linux x86_64 ({tag}): "
            f"**{mib_size(py['native_lib_bytes'])} MiB** native extension "
            f"(**{mib_size(py['wheel_bytes'])} MiB** `.whl` archive) "
            f"and **{mem} MiB** idle memory increment ({link})."
        )
    if lang == "node":
        nx = si["node"]["linux-x64-gnu"]
        nm = si["node"]["darwin-arm64"]
        mem = mebibytes(rows["node"]["idle"] - rows["node"].get("control_idle", 0))
        return (
            f"Measured footprint on Linux x64 ({tag}): "
            f"**{mib_size(nx['native_addon_bytes'])} MiB** native `.node` addon "
            f"(**{mib_size(nx['package_tgz_bytes'])} MiB** `.tgz` tarball; "
            f"{mib_size(nm['native_addon_bytes'])} MiB addon on macOS arm64) "
            f"and **{mem} MiB** idle memory increment ({link})."
        )
    if lang == "go":
        gl = si["go"]["linux-amd64"]
        gm = si["go"]["darwin-arm64"]
        mem = mebibytes(rows["go"]["idle"] - rows["go"].get("control_idle", 0))
        return (
            f"Measured footprint on Linux amd64 ({tag}): "
            f"**{mib_size(gl['increment_bytes'])} MiB** binary increment by default "
            f"(**{mib_size(gl['stripped_increment_bytes'])} MiB** with `go build -ldflags=\"-s -w\"`; "
            f"{mib_size(gm['increment_bytes'])} MiB / {mib_size(gm['stripped_increment_bytes'])} MiB stripped on macOS arm64) "
            f"and **{mem} MiB** idle memory increment ({link})."
        )
    if lang == "kotlin":
        arm = si["android"]["arm64-v8a"]
        arm_pss = mebibytes(mobile["android-arm64-v8a"]["idle"]["pss"] - mobile["android-arm64-v8a"]["harness"]["pss"])
        jvm_mem = mebibytes(rows["kotlin"]["idle"] - rows["kotlin"].get("control_idle", 0))
        sizes_ver, mem_ver = measured_versions(data)
        arm_ver = (mobile.get("mobile_versions") or {}).get("android-arm64-v8a")
        arm_prefix = f"`v{arm_ver}`; " if arm_ver and arm_ver != mem_ver else ""
        kotlin_tag = (
            f"`v{sizes_ver}` sizes, `v{arm_ver}` Android memory, `v{mem_ver}` Linux JVM memory"
            if arm_ver and arm_ver != mem_ver
            else tag
        )
        return (
            f"Measured footprint on Android arm64-v8a ({kotlin_tag}): "
            f"**{mib_size(arm['increment_bytes'])} MiB** APK increment "
            f"(code and resource shrinking enabled; **{mib_size(arm['aar_bytes'])} MiB** multi-ABI AAR) "
            f"and **{arm_pss} MiB** idle PSS increment ({arm_prefix}{jvm_mem} MiB `VmRSS` on Linux JVM; {link})."
        )
    if lang == "swift":
        sw_ios = si["swift"]["ios-arm64"]
        sw_mac = si["swift"]["macos-arm64"]
        sw_lin = si["swift"]["linux-x86_64"]
        ios_mem = mebibytes(mobile["ios-simulator"]["idle"]["footprint"] - mobile["ios-simulator"]["harness"]["footprint"])
        lin_mem = mebibytes(rows["swift"]["idle"] - rows["swift"].get("control_idle", 0))
        return (
            f"Measured footprint ({tag}): "
            f"**{mib_size(sw_ios['increment_bytes'])} MiB** static app increment on `ios-arm64` "
            f"({mib_size(sw_mac['increment_bytes'])} MiB on `macos-arm64`, {mib_size(sw_lin['increment_bytes'])} MiB on Linux x86_64) "
            f"and **{ios_mem} MiB** idle `phys_footprint` increment in iOS simulator ({lin_mem} MiB `VmRSS` on Linux; {link})."
        )
    raise ValueError("unknown SDK footprint language: " + lang)


def sync_sdk_reference_text(name, data):
    """Update generated SDK footprint blocks inside a source reference Markdown file."""
    text = read(REFERENCE_DIR + "/" + name)

    def repl(match):
        lang = match.group(1)
        return f"<!-- sdk-footprint:{lang} -->\n{sdk_footprint_line(lang, data)}\n<!-- /sdk-footprint:{lang} -->"

    updated, count = re.subn(
        r"<!-- sdk-footprint:([a-z]+) -->\n.*?<!-- /sdk-footprint:\1 -->",
        repl,
        text,
        flags=re.S,
    )
    if count == 0:
        raise SystemExit(REFERENCE_DIR + "/" + name + ": missing <!-- sdk-footprint:... --> markers")
    return updated


def how_much_section(data):
    """Per-language, per-platform SDK size and memory increment table."""
    si = data["size_impact"]
    platform = data["platform"]
    smallest = min(data["sizes"], key=int)
    rows = data["sizes"][smallest]
    mobile = data["mobile"]
    pkgs = si.get("packages") or {}

    def sdk_mem(sdk, moment):
        e = rows[sdk]
        c = e.get("control_" + moment, 0)
        return mebibytes(e[moment] - c)

    def and_mem(abi, moment):
        if abi == "arm64-v8a":
            m = mobile["android-arm64-v8a"]
            _, mem_ver = measured_versions(data)
            arm_ver = (mobile.get("mobile_versions") or {}).get("android-arm64-v8a")
            ver_note = f" (v{arm_ver})" if arm_ver and arm_ver != mem_ver else ""
            return mebibytes(m[moment]["pss"] - m["harness"]["pss"]) + " PSS" + ver_note
        a = rows["android"]
        return mebibytes(a["pss_" + moment] - a["pss_harness"]) + " PSS"

    ios_idle = mebibytes(mobile["ios-simulator"]["idle"]["footprint"] - mobile["ios-simulator"]["harness"]["footprint"]) + " footprint"
    ios_conn = mebibytes(mobile["ios-simulator"]["connections"]["footprint"] - mobile["ios-simulator"]["harness"]["footprint"]) + " footprint"

    rust_src = f"{mib_size(pkgs['rust_targz_bytes'])} MiB src tarball" if "rust_targz_bytes" in pkgs else "source crate"
    go_src = f" ({mib_size(pkgs['go_targz_bytes'])} MiB src tarball)" if "go_targz_bytes" in pkgs else ""
    swift_src = f" ({kib_size(pkgs['swift_src_targz_bytes'])} KiB src tarball)" if "swift_src_targz_bytes" in pkgs else ""

    r_lin = si["rust"]["x86_64-unknown-linux-gnu"]
    r_arm = si["rust"]["aarch64-unknown-linux-gnu"]
    r_mac = si["rust"]["aarch64-apple-darwin"]
    r_w64 = si["rust"]["x86_64-pc-windows-msvc"]
    r_wa64 = si["rust"]["aarch64-pc-windows-msvc"]
    py_x64 = si["python"]["manylinux_2_34_x86_64"]
    nd_lin = si["node"]["linux-x64-gnu"]
    nd_mac = si["node"]["darwin-arm64"]
    go_lin = si["go"]["linux-amd64"]
    go_mac = si["go"]["darwin-arm64"]
    an_arm = si["android"]["arm64-v8a"]
    an_x64 = si["android"]["x86_64"]
    sw_ios = si["swift"]["ios-arm64"]
    sw_sim_arm = si["swift"]["ios-arm64-simulator"]
    sw_sim_x64 = si["swift"]["x86_64-ios-simulator"]
    sw_mac = si["swift"]["macos-arm64"]
    sw_lin = si["swift"]["linux-x86_64"]

    rust_profile_ref = "[Rust SDK](reference/api-rust.md)"
    table_rows = [
        ("Rust", "`x86_64-unknown-linux-gnu`", f"{mib_size(r_lin['default_increment_bytes'])} MiB ({mib_size(r_lin['increment_bytes'])} MiB with `Cargo.toml` settings)", f"Stripped `cargo build --release`; second figure adds the `[profile.release]` block from {rust_profile_ref}", rust_src, sdk_mem("rust", "idle"), sdk_mem("rust", "connections")),
        ("Rust", "`aarch64-unknown-linux-gnu`", f"{mib_size(r_arm['default_increment_bytes'])} MiB ({mib_size(r_arm['increment_bytes'])} MiB with `Cargo.toml` settings)", f"Stripped `cargo build --release`; second figure adds the `[profile.release]` block from {rust_profile_ref}", rust_src, "—", "—"),
        ("Rust", "`aarch64-apple-darwin`", f"{mib_size(r_mac['default_increment_bytes'])} MiB ({mib_size(r_mac['increment_bytes'])} MiB with `Cargo.toml` settings)", f"Stripped `cargo build --release`; second figure adds the `[profile.release]` block from {rust_profile_ref}", rust_src, "—", "—"),
        ("Rust", "`x86_64-pc-windows-msvc`", f"{mib_size(r_w64['default_increment_bytes'])} MiB ({mib_size(r_w64['increment_bytes'])} MiB with `Cargo.toml` settings)", f"`cargo build --release` (`+crt-static`); second figure adds the `[profile.release]` block from {rust_profile_ref}", rust_src, "—", "—"),
        ("Rust", "`aarch64-pc-windows-msvc`", f"{mib_size(r_wa64['default_increment_bytes'])} MiB ({mib_size(r_wa64['increment_bytes'])} MiB with `Cargo.toml` settings)", f"`cargo build --release` (`+crt-static`); second figure adds the `[profile.release]` block from {rust_profile_ref}", rust_src, "—", "—"),
        ("Python", "`manylinux_2_34_x86_64`", f"{mib_size(py_x64['native_lib_bytes'])} MiB (`_latchet.abi3.so`)", "Prebuilt wheel (`opt-level = \"s\"`, fat LTO, stripped)", f"{mib_size(py_x64['wheel_bytes'])} MiB `.whl`", sdk_mem("python", "idle"), sdk_mem("python", "connections")),
        ("Node.js", "`linux-x64-gnu`", f"{mib_size(nd_lin['native_addon_bytes'])} MiB (`.node` addon)", "Prebuilt tarball (`opt-level = \"s\"`, fat LTO, stripped)", f"{mib_size(nd_lin['package_tgz_bytes'])} MiB `.tgz`", sdk_mem("node", "idle"), sdk_mem("node", "connections")),
        ("Node.js", "`darwin-arm64`", f"{mib_size(nd_mac['native_addon_bytes'])} MiB (`.node` addon)", "Prebuilt tarball (`opt-level = \"s\"`, fat LTO, stripped)", f"{mib_size(nd_mac['package_tgz_bytes'])} MiB `.tgz`", "—", "—"),
        ("Go", "`linux-amd64`", f"{mib_size(go_lin['increment_bytes'])} MiB ({mib_size(go_lin['stripped_increment_bytes'])} MiB stripped)", "`go build` linking `liblatchet_ffi.a`; stripped uses `-ldflags=\"-s -w\"`", f"{mib_size(go_lin['archive_bytes'])} MiB `liblatchet_ffi.a`" + go_src, sdk_mem("go", "idle"), sdk_mem("go", "connections")),
        ("Go", "`darwin-arm64`", f"{mib_size(go_mac['increment_bytes'])} MiB ({mib_size(go_mac['stripped_increment_bytes'])} MiB stripped)", "`go build` linking `liblatchet_ffi.a`; stripped uses `-ldflags=\"-s -w\"`", f"{mib_size(go_mac['archive_bytes'])} MiB `liblatchet_ffi.a`" + go_src, "—", "—"),
        ("Kotlin (JVM)", "`linux-x86_64`", "— (`liblatchet_jni.so` in JAR)", "Release JAR (`opt-level = \"s\"`, fat LTO, stripped `.so`)", "—", sdk_mem("kotlin", "idle"), sdk_mem("kotlin", "connections")),
        ("Kotlin (Android)", "`arm64-v8a` ABI", f"{mib_size(an_arm['increment_bytes'])} MiB APK ({mib_size(an_arm['native_so_uncompressed_bytes'])} MiB `.so`, {kib_size(an_arm['dex_increment_uncompressed_bytes'])} KiB DEX)", "Release APK (`isMinifyEnabled`, `isShrinkResources`, per-ABI split)", f"{mib_size(an_arm['aar_bytes'])} MiB multi-ABI `.aar`", and_mem("arm64-v8a", "idle"), and_mem("arm64-v8a", "connections")),
        ("Kotlin (Android)", "`x86_64` ABI", f"{mib_size(an_x64['increment_bytes'])} MiB APK ({mib_size(an_x64['native_so_uncompressed_bytes'])} MiB `.so`, {kib_size(an_x64['dex_increment_uncompressed_bytes'])} KiB DEX)", "Release APK (`isMinifyEnabled`, `isShrinkResources`, per-ABI split)", f"{mib_size(an_x64['aar_bytes'])} MiB multi-ABI `.aar`", and_mem("x86_64", "idle"), and_mem("x86_64", "connections")),
        ("Swift (iOS)", "`ios-arm64` slice", f"{mib_size(sw_ios['increment_bytes'])} MiB static-linked binary", "Release build (`-dead_strip`, stripped) linking `liblatchet_ffi.a`", f"{mib_size(sw_ios['archive_bytes'])} MiB `liblatchet_ffi.a`", "—", "—"),
        ("Swift (iOS)", "`ios-arm64-simulator` slice", "—", "Simulator slice in `Latchet.xcframework`", f"{mib_size(sw_sim_arm['archive_bytes'])} MiB `liblatchet_ffi.a`", ios_idle, ios_conn),
        ("Swift (iOS)", "`x86_64-ios-simulator` slice", "—", "Simulator slice in `Latchet.xcframework`", f"{mib_size(sw_sim_x64['archive_bytes'])} MiB `liblatchet_ffi.a`", "—", "—"),
        ("Swift (macOS)", "`macos-arm64` slice", f"{mib_size(sw_mac['increment_bytes'])} MiB stripped binary", "`swift build -c release` (`-dead_strip`, stripped) linking `liblatchet_ffi.a`", f"{mib_size(sw_mac['archive_bytes'])} MiB `liblatchet_ffi.a`", "—", "—"),
        ("Swift (Linux)", "`linux-x86_64`", f"{mib_size(sw_lin['increment_bytes'])} MiB stripped binary", "`swift build -c release` (`--gc-sections`, stripped) linking `liblatchet_ffi.a`", f"{mib_size(sw_lin['archive_bytes'])} MiB `liblatchet_ffi.a`" + swift_src, sdk_mem("swift", "idle"), sdk_mem("swift", "connections")),
    ]

    parts = [
        "- **Size increment:** executable or APK increase (`with SDK - without SDK`) for Rust, Go, Android, and Swift; unpacked native extension size for Python and Node.js.\n",
        "- **Memory increments:** idle and 100-connection deltas in a 10-node network (`VmRSS` minus same-runtime control on Linux, PSS delta on Android, `phys_footprint` delta on iOS, in MiB). Dashes mark targets without separate runtime sampling.\n\n",
        "| SDK / language | Platform / ABI or slice | Size increment (`with - without`) | Build settings | Packaged artifact | Idle memory increment (MiB) | 100-connection memory increment (MiB) |\n",
        "| --- | --- | --- | --- | --- | ---: | ---: |\n",
    ]
    for sdk_lbl, plat_lbl, sz_col, cfg_col, pkg_col, idle_col, conn_col in table_rows:
        parts.append(f"| {sdk_lbl} | {plat_lbl} | {sz_col} | {cfg_col} | {pkg_col} | {idle_col} | {conn_col} |\n")
    parts.append("\n")
    return "".join(parts)


def resource_page(data):
    """The memory page, generated from the measurements."""
    sizes_version, memory_version = measured_versions(data)
    versions = (data.get("mobile") or {}).get("mobile_versions") or {}
    carried = [f"{label} on v{versions[target]}" for target, label in (
        ("android-arm64-v8a", "Android `arm64-v8a`"),
        ("android-x86_64", "Android `x86_64`"),
        ("ios-simulator", "iOS simulator"),
    ) if versions.get(target, memory_version) != memory_version]
    carry_note = " (" + ", ".join(carried) + ")" if carried else ""
    measured = ("Measured on v" + sizes_version + " by adding each SDK to a minimal app" + carry_note + ". "
                if sizes_version == memory_version else
                "Measured by adding each SDK to a minimal app: sizes on v" + sizes_version +
                ", memory on v" + memory_version + carry_note + ". ")
    parts = [
        "<!-- Generated from measurements. Do not edit. -->\n",
        "# SDK size and memory\n\n",
        measured +
        "Each row lists the build settings; the first figure is what you get by default.\n\n",
        how_much_section(data),
    ]
    parts.append(node_section(data["node"]))
    parts.append(
        "\n## Size budgets in CI\n\n"
        "SDK builds omit daemon-only functionality (local proxy, PROXY protocol v2, Unix socket forwarding, "
        "routed ICMP, firewall bypass marks, TUN state, and TLS 1.2 / non-Ed25519 signing code) through Cargo "
        "features and LTO dead-stripping. On every push and pull request, CI measures Linux x86_64 SDK size "
        "increments with `scripts/measure-sdk-impact.sh`, compares them against `main` with per-crate Rust "
        "symbol attribution, and fails the job if any measured target exceeds its ceiling in "
        "`scripts/size-budgets.json`.\n"
    )
    return "".join(parts)


def kibibytes(kilobytes):
    return "{:.0f}".format(kilobytes)


def node_section(node):
    """What one more peer and one more open stream cost a Rust SDK node."""
    sizes = sorted(node["idle_rss_kb"], key=int)
    small, large = sizes[0], sizes[-1]
    per_peer = (node["idle_rss_kb"][large] - node["idle_rss_kb"][small]) / (int(large) - int(small))
    streams = node["streams"]
    fill_kib = node["fill_bytes"] // 1024

    def per_stream(side, moment):
        readings = node[side + "_rss_kb"]
        return kibibytes((readings[moment] - readings["before"]) / streams)

    parts = [
        "## Per peer and per stream\n\n",
        "Rust SDK (`x86_64-unknown-linux-gnu` release):\n\n",
        "| Peers in the map | " + " | ".join(sizes) + " |\n",
        "| --- |" + " ---: |" * len(sizes) + "\n",
        "| Idle node, MiB | " + " | ".join(mebibytes(node["idle_rss_kb"][size]) for size in sizes) + " |\n\n",
        "Each peer in the map adds about **" + "{:.1f}".format(per_peer) + " KiB**.\n\n",
        "| One open stream, KiB | Opening side | Accepting side |\n",
        "| --- | ---: | ---: |\n",
        "| One byte each way | " + per_stream("dialler", "open") + " | " +
        per_stream("acceptor", "open") + " |\n",
        "| After " + str(fill_kib) + " KiB each way, still open | " +
        per_stream("dialler", "filled") + " | " + per_stream("acceptor", "filled") + " |\n\n",
        "An open stream retains up to 64 KiB of buffer per direction until closed.\n",
    ]
    return "".join(parts)


def adopt_lab_result():
    """Copies a fresh scenario result over the committed measurements."""
    path = os.path.join(ROOT, RESOURCE_LAB_RESULT)
    if not os.path.isfile(path):
        return
    fresh = read(RESOURCE_LAB_RESULT)
    try:
        check_resource_data(json.loads(fresh), need_node=False)
    except (ValueError, SystemExit) as error:
        raise SystemExit(RESOURCE_LAB_RESULT + " is not a complete sdk-memory result: " +
                         str(error))
    merge_resource_data(json.loads(fresh), keep_node=True)


def adopt_budget_result():
    """Copies a fresh resource-budget result into the "node" member."""
    path = os.path.join(ROOT, RESOURCE_BUDGET_RESULT)
    if not os.path.isfile(path):
        return
    fresh = read_json(RESOURCE_BUDGET_RESULT)
    try:
        check_budget_data(fresh)
    except SystemExit as error:
        raise SystemExit(RESOURCE_BUDGET_RESULT + " is not a complete resource-budget result: " +
                         str(error))
    data = read_json(RESOURCE_DATA)
    data["node"] = fresh
    merge_resource_data(data, keep_node=False)


def adopt_bench_result():
    """Copies fresh per-build bench numbers into the "builds" member."""
    paths = {libc: os.path.join(ROOT, path) for libc, path in RESOURCE_BENCH_RESULTS.items()}
    if not all(os.path.isfile(path) for path in paths.values()):
        return
    builds = {}
    for libc, path in paths.items():
        with open(path, "r", encoding="utf-8") as handle:
            report = json.load(handle)
        results = report["results"]
        # The record keeps the triple and profile, not the host the lab ran on.
        label = report["environment"]["build"].split(",")[1].strip() + " release"
        builds[libc] = {
            "build": label,
            "direct_mbit": results["direct"]["echo_mbit_per_sec_median"],
            "bare_tcp_mbit": results["bare_tcp_baseline"]["lan_mbit"],
            "idle_rss_mb": results["idle"]["rss_mb"],
            "after_transfer_rss_mb": results["direct"]["rss_mb"],
            "cli_binary_mb": results["sizes"]["latchet_binary_mb"],
        }
    try:
        check_builds_data(builds)
    except SystemExit as error:
        raise SystemExit("the bench results are incomplete: " + str(error))
    data = read_json(RESOURCE_DATA)
    data["builds"] = builds
    merge_resource_data(data, keep_node=False)


def parse_memory_lines(text):
    """The moments a phone memory test printed: {moment: {field: KiB}}."""
    moments = {}
    for line in text.splitlines():
        line = line.strip().split("latchet-memory: ")[-1]
        if not line.startswith("memory="):
            continue
        fields = dict(part.split("=", 1) for part in line.split() if "=" in part)
        moment = fields.pop("memory")
        if moment == "echo":
            continue
        moments[moment] = {key: int(value) for key, value in fields.items() if value.isdigit()}
    return moments


def adopt_mobile_results():
    """Copies fresh phone measurements and the memory-first bench into "mobile"."""
    data = read_json(RESOURCE_DATA)
    mobile = dict(data.get("mobile") or {})
    changed = False
    for name, relative in MOBILE_LOGS.items():
        if not os.path.isfile(os.path.join(ROOT, relative)):
            continue
        text = read(relative)
        abi = re.search(r"^abi=(\S+)", text, re.M)
        wanted = name.replace("android-", "") if name.startswith("android-") else None
        if wanted and abi and abi.group(1) != wanted:
            raise SystemExit(relative + " was measured on " + abi.group(1) + ", not " + wanted
                             + "; an emulator of another architecture is not a reading for this key")
        moments = parse_memory_lines(text)
        if not all(moment in moments for moment in PHONE_MOMENTS):
            raise SystemExit(relative + " lacks a moment; it needs " + ", ".join(PHONE_MOMENTS))
        mobile[name] = moments
        changed = True
    if os.path.isfile(os.path.join(ROOT, MOBILE_BENCH)):
        results = read_json(MOBILE_BENCH)["results"]
        mobile["memory_first_bench"] = {
            "direct_mbit": results["direct"]["echo_mbit_per_sec_median"],
            "bare_tcp_mbit": results["bare_tcp_baseline"]["lan_mbit"],
        }
        changed = True
    if changed:
        data["mobile"] = mobile
        merge_resource_data(data, keep_node=False)


def adopt_size_impact_result():
    """Copies a fresh scripts/measure-sdk-impact.sh result into "size_impact"."""
    path = os.path.join(ROOT, RESOURCE_SIZE_RESULT)
    if not os.path.isfile(path):
        return
    fresh = read_json(RESOURCE_SIZE_RESULT)
    try:
        check_size_impact_data(fresh)
    except SystemExit as error:
        raise SystemExit(RESOURCE_SIZE_RESULT + " is not a complete size-impact result: " +
                         str(error))
    data = read_json(RESOURCE_DATA)
    data["size_impact"] = fresh
    merge_resource_data(data, keep_node=False)


def merge_resource_data(data, keep_node):
    """Writes the measurements, keeping the committed node, builds, mobile, and size_impact members."""
    committed = read_json(RESOURCE_DATA) if os.path.isfile(os.path.join(ROOT, RESOURCE_DATA)) else {}
    if keep_node:
        for member in ("node", "builds", "mobile", "size_impact"):
            if member in committed:
                data[member] = committed[member]
        for size, entries in data.get("sizes", {}).items():
            if "android" not in entries and "android" in committed.get("sizes", {}).get(size, {}):
                entries["android"] = committed["sizes"][size]["android"]
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if not committed or text != read(RESOURCE_DATA):
        with open(os.path.join(ROOT, RESOURCE_DATA), "w", encoding="utf-8") as handle:
            handle.write(text)
        print("wrote " + RESOURCE_DATA)


def outputs(staging=False):
    data = read_json(RESOURCE_DATA)
    check_resource_data(data)
    ref_texts = {name: sync_sdk_reference_text(name, data) for name in SDK_FOOTPRINT_REF_FILES}
    files = generated_pages(ref_texts)
    files[page_source(RESOURCE_PAGE)] = resource_page(data)
    # The profiles page is generated into the reference directory, so the page
    # and the files the render tool reads stay one source.
    files[PROFILES_PAGE] = profiles_page(for_agents=True)
    files[REFERENCE_DIR + "/error-codes.md"] = error_codes_page(for_agents=True)
    agent_pages = generated_pages(ref_texts, for_agents=True)
    full_outputs, listing = full_text_parts({**files, **agent_pages}, ref_texts)
    files[page_source("llms.txt")] = build_llms_txt(listing, data, ref_texts)
    files.update(full_outputs)
    if not staging:
        for name, content in ref_texts.items():
            files[REFERENCE_DIR + "/" + name] = content
    docs_url = re.search(r'^\| `DOCS_URL` \| (https://[^ ]+) \|', read("NAMING.md"), re.M)[1]
    alt_tag = "st" + "aging"
    if staging:
        docs_url = f"https://docs.{alt_tag}.latchet.dev"
    out = {}
    for path, content in files.items():
        if path.startswith("agent-kit/"):
            out[path] = content
            continue
        rendered = content.replace("<DOCS_URL>", docs_url)
        if staging:
            rendered = rendered.replace("https://docs.latchet.dev", f"https://docs.{alt_tag}.latchet.dev")
            rendered = rendered.replace("https://get.latchet.dev", f"https://get.{alt_tag}.latchet.dev")
        out[path] = rendered
    return out


def main(argv):
    check = "--check" in argv[1:]
    staging = "--staging" in argv[1:] or os.environ.get("LATCHET_STAGING_SITE") == "1"
    if any(arg in ("--help", "-h") for arg in argv[1:]):
        print(__doc__.strip())
        return 0
    check_troubleshooting()
    if not check:
        adopt_lab_result()
        adopt_budget_result()
        adopt_bench_result()
        adopt_mobile_results()
        adopt_size_impact_result()
    stale = []
    produced = outputs(staging=staging)
    docs_directory = os.path.join(ROOT, DOCS)
    for name in sorted(os.listdir(docs_directory)):
        relative = page_source(name)
        if name.startswith("llms-full") and name.endswith(".txt") and relative not in produced:
            if check:
                stale.append(relative)
            else:
                os.remove(os.path.join(ROOT, relative))
                print("removed " + relative)
    for relative, content in sorted(produced.items()):
        path = os.path.join(ROOT, relative)
        current = None
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8") as handle:
                current = handle.read()
        if current == content:
            continue
        if check:
            stale.append(relative)
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        print("wrote " + relative)
    if stale:
        for relative in stale:
            print("stale: " + relative)
        print("run scripts/gen-docs.py to regenerate")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
