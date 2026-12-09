<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: scope and expire sub-agent identities

Use this pattern when an orchestrator mints short-lived identities for worker
sub-agents and needs out-of-scope requests refused and workers expire when their
lifetime ends. See [Recipe: mint an identity for a sub-agent](recipe-delegation.md) for the full
setup and credential handling rules.

## 1. Set the limits

### Hosted service

In the panel, open **API tokens** and create a token for the orchestrator with
the `keys:create` scope and these limits: `key_allowed_tags` `["subagent"]`,
`key_max_ttl_seconds` 600, `key_max_uses` 1 and `key_ephemeral_only` on.
A key request outside the limits fails with `token_limit`.

### Self-hosted server

On the administration machine, restrict the orchestrator's key to the worker
tag, maximum lifetime, and maximum live children:

```sh
latchet-server admin key create --tags orchestrator --reusable --ttl 1h \
    --delegable-tags subagent --delegable-max-ttl 10m \
    --delegable-max-children 10 --yes-delegable
```

Requests outside the scope fail with `delegation_tag_denied`,
`delegation_ttl_denied`, or `delegation_limit` instead of being trimmed.
Removing the orchestrator node stops it and removes all of its children.

## 2. Create scoped keys from the orchestrator

### Hosted service

```sh
curl -X POST -H "Authorization: Bearer $LATCHET_API_TOKEN" \
  -H 'content-type: application/json' \
  https://app.latchet.dev/api/v1/orgs/<org>/networks/<network>/join-keys \
  -d '{"name":"worker-1","tags":["subagent"],"ttl_seconds":500,"max_uses":1,"ephemeral_only":true}'
```

The response `key` is the worker's `LATCHET_JOIN`. Requesting the tag `db`
fails with `token_limit`.

### Self-hosted server

```rust
use std::time::Duration;

// Requesting a tag outside the scope fails with delegation_tag_denied.
let denied = node.mint_join_token(&["db"], Duration::from_secs(60), 1).await;

// Mint a worker token within the scope.
let worker_token = node.mint_join_token(&["subagent"], Duration::from_secs(500), 1).await?;
```

Pass each minted token or key to its worker via the environment or a secret store.
Handle refusal error codes (`token_limit`, `delegation_tag_denied`,
`delegation_ttl_denied`, `delegation_limit`) by fixing the request rather than widening the key scope.

## 3. Run and retire workers

Each worker starts as an ephemeral node with its minted token and dials only
the ports policy allows for `tag:subagent`. When a worker's lifetime expires,
the control plane removes it and subsequent dials fail with `node_expired`.
Check active workers under **Nodes** in the panel, or on a self-hosted server with
`latchet-server admin node list`.
