<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: scope and expire sub-agent identities

An orchestrator mints short-lived identities for worker sub-agents. Requests
outside the limits are refused, and workers expire when their lifetime ends. See
[Recipe: mint an identity for a sub-agent](recipe-delegation.md) for the full
setup and the rules for handling keys.

The administrator provisions the orchestrator. Only the orchestrator requests
worker keys. An agent receives its own key through `LATCHET_JOIN`.

## 1. Set the limits

The network administrator opens **API tokens** in the panel and creates a token
for the orchestrator with the `keys:create` scope, restricted to the network,
and sets these limits:

- `key_allowed_tags`: `["subagent"]`
- `key_max_ttl_seconds`: `600`
- `key_max_uses`: `1`
- `key_ephemeral_only`: on

Any key request outside these limits fails with `token_limit`.

## 2. Create scoped keys from the orchestrator

The orchestrator requests one ephemeral join key per worker. Set `ttl_seconds` to bound how long
the key can be used, and set `node_ttl_seconds` to bound how long the worker
node stays active after registering. Set `ORG` and `NETWORK` to the organization and network IDs.

```sh
response=$(printf 'Authorization: Bearer %s\n' "$LATCHET_API_TOKEN" |
  curl -fsS -X POST -H @- \
  -H 'content-type: application/json' \
  "https://app.latchet.dev/api/v1/orgs/${ORG}/networks/${NETWORK}/join-keys" \
  -d '{"name":"worker-1","tags":["subagent"],"ttl_seconds":500,"node_ttl_seconds":500,"max_uses":1,"ephemeral_only":true}')
```

The `key` in `response` is the worker's `LATCHET_JOIN` value. Requesting a tag outside
`key_allowed_tags` (such as `db`) fails with `token_limit`. Pass each key to
its worker through the environment or a secret store. On `token_limit`, adjust
the request to stay inside the token limits.

## 3. Run and retire workers

Each worker starts as an ephemeral node with its join key and can dial only the
ports that policy allows for `tag:subagent`. When `node_ttl_seconds` runs out,
the hosted service removes the worker and later dials fail with `node_expired`.
Check active workers under **Nodes** in the panel.

## Self-hosted

On a self-hosted server, the administrator restricts the orchestrator's join key with a delegation
scope on the administration machine (see
[Operate a Latchet server](../operator/server.md)):

```sh
latchet-server --data /var/lib/latchet admin key create --tags orchestrator --reusable --ttl 1h \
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
it and removes all of its children. The administrator can inspect active workers on the server with
`latchet-server --data /var/lib/latchet admin node list`.
