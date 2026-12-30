---
name: latchet
description: Put a service or agent on a private Latchet network, publish or reach an in-network port, or draft a least-privilege Latchet policy for a human to approve.
---

# Latchet

Latchet puts a process on a private network, with no root and no public port.
The process publishes the ports it serves and reaches the ports other nodes
publish. It joins with the join key in `LATCHET_JOIN`.

## Rules

- A port that is not published is unreachable. The policy decides who can reach
  a published port.
- To make something reachable: publish the port on its node, then write a policy
  draft that allows it. Keep the app on `127.0.0.1`, never `0.0.0.0`.
- When access is denied (`policy_denied`, or `not_found` for a node that exists), submit an access request from the
  node with `latchet request <target>:<port> --reason "<why>" --json` instead of
  only asking verbally. A request never changes policy on its own; wait for a
  person to approve the resulting policy proposal, or check status with
  `latchet request --list --json`.

## Commands

```sh
latchet login                                  # hosted service: the human confirms this machine in the browser
latchet up --name api                          # join with LATCHET_JOIN and run the node
latchet status --json                          # is this node online, who are its peers
latchet expose add 8000 --target 127.0.0.1:8000 --json   # publish a local service
latchet forward add 15432 db:5432 --json           # reach a peer port on 127.0.0.1:15432
latchet request db:5432 --reason "Read metrics" --json   # ask an admin for access
latchet request --list --json                      # check request status and admin notes
```

Write the policy draft to `latchet-policy.json` (rules, tests with at least one
`deny`, `endpoints: []`). On the hosted service (`https://app.latchet.dev`),
submit it as a proposal via the REST API or hand it to the human to review in
the panel's **Access** tab (see [Add Latchet to a project](../reference/workflow.md#5-hand-the-draft-to-the-human);
self-hosted commands are in its [Self-hosted](../reference/workflow.md#self-hosted) section).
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

Read [Guardrails](../reference/guardrails.md) before changing anything. Its limits apply to every
task below.

| Task | Read |
|---|---|
| Add Latchet to a project, step by step | [Add Latchet to a project](../reference/workflow.md) |
| Let a whole machine or container reach the private network (TUN, local proxy) | [Three ways to connect](../operator/install.md#three-ways-to-connect), [TUN mode in Docker](../operator/install.md#tun-mode-in-docker), [Local proxy](../operator/local-proxy.md) |
| Every CLI command and its JSON output | [Command line reference](../reference/cli.md) |
| Write or review a policy, explain a denial | [Policy guide](../reference/policy-guide.md) |
| Policy for a well-known service (Postgres, Redis, ...) | [Service profiles](../reference/profiles.md) |
| Use an SDK | [Python SDK quick reference](../reference/api-python.md), [Node.js SDK quick reference](../reference/api-node.md), [Rust SDK quick reference](../reference/api-rust.md), [Go SDK quick reference](../reference/api-go.md), [Kotlin SDK quick reference](../reference/api-kotlin.md), [Swift SDK quick reference](../reference/api-swift.md) |
| Install the SDKs | [Installing an SDK](../reference/install-sdk.md) |
| FastAPI, Express or Go service | [Recipe: a FastAPI or ASGI service on the network](../reference/recipe-fastapi.md), [Recipe: an Express or Node.js HTTP service on the network](../reference/recipe-express.md), [Recipe: a Go service on the network](../reference/recipe-go.md) |
| Publish or call an MCP server over the network | [Recipe: publish an MCP server inside the network](../reference/recipe-mcp-server.md), [Recipe: reach an in-network MCP server from an MCP client](../reference/recipe-mcp-client.md) |
| Model endpoint, agent framework, database | [Recipe: call an OpenAI-compatible endpoint through the network](../reference/recipe-openai-proxy.md), [Recipe: agent frameworks behind the loopback proxy](../reference/recipe-agent-framework.md), [Recipe: reach a database through the network](../reference/recipe-database.md) |
| Pi Roam from another machine | [Recipe: use Pi Roam from another machine](../reference/recipe-pi-roam.md) |
| Containers, CI | [Recipe: a service in Docker Compose](../reference/recipe-docker-compose.md), [Recipe: an ephemeral node in CI](../reference/recipe-ci-ephemeral.md) |
| One domain that is public outside and private inside; a name that follows a service | [Recipe: the same domain on the public internet and in the private network](../reference/recipe-split-domain.md) |
| Router, customer connector, cross-organization access | [Recipe: deploy a router node](../reference/recipe-router.md), [Recipe: a customer-side connector](../reference/recipe-customer-connector.md), [Recipe: cross-organization access through a connector](../reference/recipe-cross-org.md) |
| Sub-agent identities | [Recipe: mint an identity for a sub-agent](../reference/recipe-delegation.md), [Recipe: scope and expire sub-agent identities](../reference/recipe-sub-agents.md) |
| Pass the caller's identity to a backend | [Recipe: pass Latchet identity to an HTTP proxy](../reference/recipe-proxy-protocol.md) |
| Put a private TCP or UDP service behind your own public reverse proxy | [Recipe: publish a private TCP or UDP service with your own nginx](../reference/recipe-public-tcp-udp.md) |
| Open a private service in the user's browser or proxy app | [Use private DNS in the user's browser or proxy app](../reference/browser-access.md) |
| Handle an error code | [Handling errors](../reference/error-codes.md) |
| Standby control plane (self-hosted server) | [Running a standby control plane](../reference/cold-standby.md) |
| All safety limits | [Guardrails](../reference/guardrails.md) |

## Safety

1. Keys, join keys and API tokens never go into code, logs, commits or reports;
   use the environment.
2. Never approve or apply a live policy. Write drafts (or submit proposals with
   a `propose`-scoped token) and hand them to the human; only a person approves
   and applies policy.

More: [Guardrails](../reference/guardrails.md), `latchet <command> --help`.
