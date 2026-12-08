<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: scope and expire sub-agent identities

Use this pattern when an orchestrator mints short-lived identities for worker
sub-agents and needs out-of-scope requests refused and workers expire when their
lifetime ends. See [Recipe: mint an identity for a sub-agent](recipe-delegation.md) for the full
delegation setup and credential handling rules.

## 1. Create a scoped delegable key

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

## 2. Mint scoped tokens from the orchestrator

```rust
use std::time::Duration;

// Requesting a tag outside the scope fails with delegation_tag_denied.
let denied = node.mint_join_token(&["db"], Duration::from_secs(60), 1).await;

// Mint a worker token within the scope.
let worker_token = node.mint_join_token(&["subagent"], Duration::from_secs(500), 1).await?;
```

Pass each minted token to its worker via the environment or a secret store.
Handle refusal error codes (`delegation_tag_denied`, `delegation_ttl_denied`,
`delegation_limit`) by fixing the request rather than widening the key scope.

## 3. Run and retire workers

Each worker starts as an ephemeral node with its minted token and dials only
the ports policy allows for `tag:subagent`. When a worker's lifetime expires,
the control plane removes it and subsequent dials fail with `node_expired`.
Check active workers with `latchet-server admin node list`.
