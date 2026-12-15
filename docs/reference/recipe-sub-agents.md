<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: scope and expire sub-agent identities

Use this pattern when an orchestrator mints short-lived identities for worker
sub-agents and needs out-of-scope requests refused and workers expire when their
lifetime ends. See [Recipe: mint an identity for a sub-agent](recipe-delegation.md) for the full
setup and credential handling rules.

## 1. Set the limits

In the panel (`https://app.latchet.dev`), open **API tokens** and create a token
for the orchestrator with the `keys:create` scope, restricted to the network,
and set these limits:

- `key_allowed_tags`: `["subagent"]`
- `key_max_ttl_seconds`: `600`
- `key_max_uses`: `1`
- `key_ephemeral_only`: on

Any key request outside these limits fails with `token_limit`.

## 2. Create scoped keys from the orchestrator

Create one ephemeral join key per worker. Set `ttl_seconds` to bound how long
the key can be used, and set `node_ttl_seconds` to bound how long the worker
node stays active after registering:

```sh
curl -X POST -H "Authorization: Bearer $LATCHET_API_TOKEN" \
  -H 'content-type: application/json' \
  https://app.latchet.dev/api/v1/orgs/<org>/networks/<network>/join-keys \
  -d '{"name":"worker-1","tags":["subagent"],"ttl_seconds":500,"node_ttl_seconds":500,"max_uses":1,"ephemeral_only":true}'
```

The response `key` is the worker's `LATCHET_JOIN`. Requesting a tag outside
`key_allowed_tags` (such as `db`) fails with `token_limit`. Pass each key to
its worker through the environment or a secret store. On `token_limit`, adjust
the request to stay inside the token limits.

## 3. Run and retire workers

Each worker starts as an ephemeral node with its join key and dials only the
ports policy allows for `tag:subagent`. When `node_ttl_seconds` expires, the
control plane removes the worker and subsequent dials fail with `node_expired`.
Check active workers under **Nodes** in the panel.

## Self-hosted

On a self-hosted server, restrict the orchestrator's join key with a delegation
scope on the administration machine (see
[Operate a Latchet server](../operator/server.md)):

```sh
latchet-server admin key create --tags orchestrator --reusable --ttl 1h \
    --delegable-tags subagent --delegable-max-ttl 10m \
    --delegable-max-children 10 --yes-delegable
```

The orchestrator then mints child tokens in-process with the SDK:

```rust
use std::time::Duration;

// Requesting a tag outside the scope fails with delegation_tag_denied.
let denied = node.mint_join_token(&["db"], Duration::from_secs(60), 1).await;

// Mint a worker token within the scope.
let worker_token = node.mint_join_token(&["subagent"], Duration::from_secs(500), 1).await?;
```

Requests outside the scope are rejected with `delegation_tag_denied`,
`delegation_ttl_denied` or `delegation_limit`. Removing the orchestrator stops
it and removes all of its children. Inspect active workers on the server with
`latchet-server admin node list`.
