# Add Latchet to a project

For coding agents without Agent Skills support. If yours supports skills, load
[Latchet agent skill](skills/latchet/SKILL.md) instead.

Latchet gives a process a private, end-to-end encrypted network. It joins with a
token (`LATCHET_JOIN`), publishes the ports it serves and reaches the ports other
nodes publish; no root and no public port.

## Rules

- A port that is not published is unreachable. Who can reach a published port
  is set by the policy. The first network the hosted panel creates starts with
  a rule that lets every node reach every other node, while networks created
  through the hosted API start with no rule. A self-hosted network from
  `latchet-server init` also starts open.
- To make something reachable: publish the port on its node, then write a policy
  draft that allows it. Keep the app on `127.0.0.1`, never `0.0.0.0`.
- Keys, join keys and API tokens never go into code, logs, commits or reports.
- Never approve or apply a live policy. Write drafts (and, on the hosted
  service, submit them as proposals with a `propose`-scoped API token) and hand
  them to the human; only a person approves and applies policy.

## Commands

```sh
latchet login                                  # hosted service: the human confirms this machine in the browser
latchet up --name api                          # join with LATCHET_JOIN and run the daemon
latchet status --json                          # is this node registered, who are its peers
latchet expose add 8000 --target 127.0.0.1:8000 --json   # publish a local service
latchet forward add 15432 db:5432 --json           # reach a peer port on 127.0.0.1:15432
latchet forward add 47984,47998-48000 gamepc       # several ports at once; see cli.md
```

Write the policy draft to `latchet-policy.json` (rules, tests with at least one
`deny`, `endpoints: []`). On the hosted service (`https://app.latchet.dev`),
submit the draft as a proposal via the REST API or hand it to the human to
review in the panel's **Access** tab (see [Add Latchet to a project](skills/latchet/reference/workflow.md#5-hand-the-draft-to-the-human);
self-hosted commands are in its [Self-hosted](skills/latchet/reference/workflow.md#self-hosted) section).
Any command accepts `--help`; every command has `--json`.

## Where to read next

Read only the file the task needs.

| Task | Read |
|---|---|
| Add Latchet to a project, step by step | [Add Latchet to a project](skills/latchet/reference/workflow.md) |
| Every CLI command and its JSON output | [Command line reference](skills/latchet/reference/cli.md) |
| Write or review a policy, explain a denial | [Policy guide](skills/latchet/reference/policy-guide.md) |
| Policy for a well-known service | [Service profiles](skills/latchet/reference/profiles.md) |
| Use an SDK | [Python SDK quick reference](skills/latchet/reference/api-python.md), [Node.js SDK quick reference](skills/latchet/reference/api-node.md), [Rust SDK quick reference](skills/latchet/reference/api-rust.md), [Go SDK quick reference](skills/latchet/reference/api-go.md), [Kotlin SDK quick reference](skills/latchet/reference/api-kotlin.md), [Swift SDK quick reference](skills/latchet/reference/api-swift.md) |
| Install the SDKs | [Installing an SDK](skills/latchet/reference/install-sdk.md) |
| Integration recipes (web services, MCP, models, databases, containers, CI) | [Add Latchet to a project](skills/latchet/reference/workflow.md#2-choose-the-integration) |
| Put a private TCP or UDP service behind your own public reverse proxy | [Recipe: publish a private TCP or UDP service with your own nginx](skills/latchet/reference/recipe-public-tcp-udp.md) |
| Open a private service in the user's browser or proxy app | [Use private DNS in the user's browser or proxy app](skills/latchet/reference/browser-access.md) |
| Sub-agent identities | [Recipe: mint an identity for a sub-agent](skills/latchet/reference/recipe-delegation.md) |
| Handle an error code | [Handling errors](skills/latchet/reference/error-codes.md) |
| All safety limits | [Guardrails](skills/latchet/reference/guardrails.md) |
