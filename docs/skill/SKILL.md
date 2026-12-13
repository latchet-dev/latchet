---
name: latchet
description: Put a service or agent on a private Latchet network, publish or reach an in-network port, or draft a least-privilege Latchet policy for a human to approve.
---

# Latchet

Latchet gives a process a private, end-to-end encrypted network. It joins with a
token (`LATCHET_JOIN`), publishes the ports it serves and reaches the ports other
nodes publish; no root and no public port.

## Rules

- A port that is not published is unreachable. Who can reach a published port
  is set by the policy. A network from `latchet-server init`, and the first
  network the hosted panel creates, start with a rule that lets every node reach
  every other node. A network created through the hosted API starts with no
  rule.
- To make something reachable: publish the port on its node, then write a policy
  draft that allows it. Keep the app on `127.0.0.1`, never `0.0.0.0`.

## Commands

```sh
latchet up --name api                          # join and run the daemon (reads LATCHET_JOIN)
latchet login                                  # hosted service: the human confirms this machine in the browser
latchet status --json                          # is this node registered, who are its peers
latchet expose add 8000 --target 127.0.0.1:8000 --json   # publish a local service
latchet forward add 15432 db:5432 --json           # reach a peer port on 127.0.0.1:15432
latchet-server admin policy check latchet-policy.json  # the human runs this on the admin machine
```

Write the policy draft to `latchet-policy.json` (rules, tests with at least one
`deny`, `endpoints: []`). Any command accepts `--help`; every command has `--json`.

## Where to read next

| Task | Read |
|---|---|
| Add Latchet to a project, step by step | [Add Latchet to a project](../reference/workflow.md) |
| Every CLI command and its JSON output | [Command line reference](../reference/cli.md) |
| Write or review a policy, explain a denial | [Policy guide](../reference/policy-guide.md) |
| Policy for a well-known service (Postgres, Redis, ...) | [Service profiles](../reference/profiles.md) |
| Use an SDK | [Python SDK quick reference](../reference/api-python.md), [Node.js SDK quick reference](../reference/api-node.md), [Rust SDK quick reference](../reference/api-rust.md), [Go SDK quick reference](../reference/api-go.md), [Kotlin SDK quick reference](../reference/api-kotlin.md), [Swift SDK quick reference](../reference/api-swift.md) |
| Install the SDKs | [Installing an SDK](../reference/install-sdk.md) |
| FastAPI, Express or Go service | [Recipe: a FastAPI or ASGI service on the network](../reference/recipe-fastapi.md), [Recipe: an Express or Node.js HTTP service on the network](../reference/recipe-express.md), [Recipe: a Go service on the network](../reference/recipe-go.md) |
| Publish or call an MCP server over the network | [Recipe: publish an MCP server inside the network](../reference/recipe-mcp-server.md), [Recipe: reach an in-network MCP server from an MCP client](../reference/recipe-mcp-client.md) |
| Model endpoint, agent framework, database | [Recipe: call an OpenAI-compatible endpoint through the network](../reference/recipe-openai-proxy.md), [Recipe: agent frameworks behind the loopback proxy](../reference/recipe-agent-framework.md), [Recipe: reach a database through the network](../reference/recipe-database.md) |
| Containers, CI | [Recipe: a service in Docker Compose](../reference/recipe-docker-compose.md), [Recipe: an ephemeral node in CI](../reference/recipe-ci-ephemeral.md) |
| One domain that is public outside and private inside; a name that follows a service | [Recipe: the same domain on the public internet and in the private network](../reference/recipe-split-domain.md) |
| Router, customer connector, cross-organization access | [Recipe: deploy a router node](../reference/recipe-router.md), [Recipe: a customer-side connector](../reference/recipe-customer-connector.md), [Recipe: cross-organization access through a connector](../reference/recipe-cross-org.md) |
| Sub-agent identities | [Recipe: mint an identity for a sub-agent](../reference/recipe-delegation.md), [Recipe: scope and expire sub-agent identities](../reference/recipe-sub-agents.md) |
| Pass the caller's identity to a backend | [Recipe: pass Latchet identity to an HTTP proxy](../reference/recipe-proxy-protocol.md) |
| Put a private TCP or UDP service behind your own public reverse proxy | [Recipe: publish a private TCP or UDP service with your own nginx](../reference/recipe-public-tcp-udp.md) |
| Open a private service in the user's browser or proxy app | [Use private DNS in the user's browser or proxy app](../reference/browser-access.md) |
| Handle an error code | [Handling errors](../reference/error-codes.md) |
| Standby control plane (for the network operator) | [Running a standby control plane](../reference/cold-standby.md) |
| All safety limits | [Guardrails](../reference/guardrails.md) |

## Safety

1. Keys and join keys never go into code, logs, commits or reports; use the
   environment.
2. Never change the live policy. Write drafts and hand them to the human; only
   they check, propose and apply.

More: [Guardrails](../reference/guardrails.md), `latchet <command> --help`.
