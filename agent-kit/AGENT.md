# Add Latchet to a project

For agents without Agent Skills support. If yours supports skills, load
[Latchet agent skill](skills/latchet/SKILL.md) instead.

Latchet puts a process on a private network, with no root and no public port.
The process publishes the ports it serves and reaches the ports other nodes
publish. It joins with the join key in `LATCHET_JOIN`.

## Rules

- A port that is not published is unreachable. The policy decides who can reach
  a published port.
- To make something reachable: publish the port on its node, then write a policy
  draft that allows it. Keep the app on `127.0.0.1`, never `0.0.0.0`.
- Keys, join keys and API tokens never go into code, logs, commits or reports.
- Never approve or apply a live policy. Write drafts (and, on the hosted
  service, submit them as proposals with a `propose`-scoped API token) and hand
  them to the human; only a person approves and applies policy.
- When access is denied (`policy_denied`, or `not_found` for a node that exists), submit a node-side request with
  `latchet request <target>:<port> --reason "<why>" --json` and attach the
  reason; check status with `latchet request --list --json`.

## Commands

```sh
latchet login                                  # hosted service: the human confirms this machine in the browser
latchet up --name api                          # join with LATCHET_JOIN and run the node
latchet status --json                          # is this node online, who are its peers
latchet expose add 8000 --target 127.0.0.1:8000 --json   # publish a local service
latchet forward add 15432 db:5432 --json           # reach a peer port on 127.0.0.1:15432
latchet forward add 47984,47998-48000 gamepc       # several ports at once; see cli.md
latchet request db:5432 --reason "Read metrics" --json   # ask an admin for access
```

Write the policy draft to `latchet-policy.json` (rules, tests with at least one
`deny`, `endpoints: []`). Validate it offline with `latchet policy draft-check --offline latchet-policy.json --json`
(add `--nodes <file>` to run self tests against fixture nodes) before handing it off. On the hosted service (`https://app.latchet.dev`),
submit the draft as a proposal via the REST API or hand it to the human to
review in the panel's **Access** tab (see [Add Latchet to a project](skills/latchet/reference/workflow.md#5-hand-the-draft-to-the-human);
self-hosted commands are in its [Self-hosted](skills/latchet/reference/workflow.md#self-hosted) section).
Any command accepts `--help`; every command has `--json`.

## Choose the setup

Before editing or running commands, decide from the project files and the user's
request which applies (ask one concrete question only if it is still unclear):

- **Publish a service:** expose the port on this node (`latchet expose add`,
  `LATCHET_EXPOSE`, or SDK serve) and keep the app on `127.0.0.1`.
- **Reach other nodes:** forward a peer port (`latchet forward add`,
  `LATCHET_FORWARD`) or dial through the SDK.
- **Whole machine or container access:** use TUN or the local proxy (see the
  table below).
- **Both:** combine publishing and reaching on the same node.

## Where to read next

Read [Guardrails](skills/latchet/reference/guardrails.md) before changing anything. Its limits apply to every
task below.

Read only the file the task needs.

| Task | Read |
|---|---|
| Add Latchet to a project, step by step | [Add Latchet to a project](skills/latchet/reference/workflow.md) |
| Let a whole machine or container reach the private network (TUN, local proxy) | [Three ways to connect](<DOCS_URL>/operator/install.md#three-ways-to-connect), [TUN mode in Docker](<DOCS_URL>/operator/install.md#tun-mode-in-docker), [Local proxy](<DOCS_URL>/operator/local-proxy.md) |
| Every CLI command and its JSON output | [Command line reference](skills/latchet/reference/cli.md) |
| Write or review a policy, explain a denial | [Policy guide](skills/latchet/reference/policy-guide.md) |
| Policy for a well-known service | [Service profiles](skills/latchet/reference/profiles.md) |
| Use an SDK | [Python SDK quick reference](skills/latchet/reference/api-python.md), [Node.js SDK quick reference](skills/latchet/reference/api-node.md), [Rust SDK quick reference](skills/latchet/reference/api-rust.md), [Go SDK quick reference](skills/latchet/reference/api-go.md), [Kotlin SDK quick reference](skills/latchet/reference/api-kotlin.md), [Swift SDK quick reference](skills/latchet/reference/api-swift.md) |
| Install the SDKs | [Installing an SDK](skills/latchet/reference/install-sdk.md) |
| Integration recipes (web services, MCP, models, databases, containers, CI) | [Add Latchet to a project](skills/latchet/reference/workflow.md#2-choose-the-integration) |
| Put a private TCP or UDP service behind your own public reverse proxy | [Recipe: publish a private TCP or UDP service with your own nginx](<DOCS_URL>/reference/recipe-public-tcp-udp.md) |
| Open a private service in the user's browser or proxy app | [Use private DNS in the user's browser or proxy app](skills/latchet/reference/browser-access.md) |
| Sub-agent identities | [Recipe: mint an identity for a sub-agent](skills/latchet/reference/recipe-delegation.md) |
| Handle an error code | [Handling errors](skills/latchet/reference/error-codes.md) |
| All safety limits | [Guardrails](skills/latchet/reference/guardrails.md) |
