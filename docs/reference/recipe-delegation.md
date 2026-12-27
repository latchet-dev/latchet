<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: mint an identity for a sub-agent

Give each short-lived worker (a sandbox per task, a sub-agent per session) its
own identity. A worker's identity is a join key. The orchestrator joins the
network with a delegable join key and mints short-lived worker keys in-process
through the SDK, without holding a REST API token. Treat every join key as a
credential (see the handling rules below).

```text
admin (human, once)
   |  creates a delegable join key scoped to tag:agent
   v
orchestrator (tags: orchestrator, holds a delegable key)
   |  mint_join_token(["agent"], 300s, 1)      <- in-process, no API token
   v
sandbox-1 (tags: agent, ephemeral, cannot delegate)
```

The administrator provisions the orchestrator once. Only the orchestrator mints
worker keys. An agent receives its own key through `LATCHET_JOIN`.

## 1. Create a delegable join key

Both Latchet Cloud and self-hosted servers enforce the same delegation scope
bounds on the orchestrator's join key:

- `delegable_tags`: non-empty list of tags a child key may carry;
- `delegable_max_ttl_seconds` (`--delegable-max-ttl`): maximum child lifetime;
- `delegable_max_children` (`--delegable-max-children`): maximum combined live
  children and unused child join keys.

### Latchet Cloud

Open **Join keys** in the panel and create a new join key for the orchestrator.
Under **Advanced: node lifetime and options**, enable **Allow sub-credentials**
and set **Sub-credential tags** (for example `agent`), **Maximum sub-credential
lifetime**, and **Maximum sub-nodes**. The panel asks the administrator to
confirm their identity before issuing the key.

To automate creating delegable join keys over the REST API instead, authenticate
with an API token that has `keys:create`, `key_allow_delegation: true`, and
`key_allowed_tags` covering the tags (the panel does not offer
`key_allow_delegation` when creating a token, so that token must be created via
the API). Set `ORG` and `NETWORK` to the organization and network IDs:

```sh
response=$(printf 'Authorization: Bearer %s\n' "$LATCHET_API_TOKEN" |
  curl -fsS -X POST -H @- \
  -H 'content-type: application/json' \
  "https://app.latchet.dev/api/v1/orgs/${ORG}/networks/${NETWORK}/join-keys" \
  -d '{"name":"orchestrator","tags":["orchestrator"],"ttl_seconds":3600,"allow_delegation":true,"delegable_tags":["agent"],"delegable_max_ttl_seconds":600,"delegable_max_children":4}')
```

Setting `allow_delegation: true` without explicit bounds fails with `400
invalid_delegation_scope`. API tokens without `key_allow_delegation: true` fail
with `403 token_limit`.

### Self-hosted

The administrator creates the delegable key on the administration machine (see
[Operate a Latchet server](../operator/server.md)):

```sh
latchet-server --data /var/lib/latchet admin key create --tags orchestrator --reusable --ttl 1h \
    --delegable-tags agent --delegable-max-ttl 10m --delegable-max-children 4 \
    --yes-delegable
```

The administrator reviews the scope before passing `--yes-delegable`. Without
that flag the command prompts on a terminal and rejects non-interactive runs.

## 2. Mint worker keys in-process

Supply the delegable join key to the orchestrator as `LATCHET_JOIN`. Once
connected, the orchestrator mints child join tokens directly through the SDK:

```rust
use std::time::Duration;

let node = latchet::Node::builder()
    .join_from_env()
    .state_dir("/var/lib/latchet/orchestrator")
    .build()
    .await?;

// A child that may carry the agent tag, live five minutes, and join once.
let token = node.mint_join_token(&["agent"], Duration::from_secs(300), 1).await?;
```

```python
token = await node.mint_join_token(["agent"], 300, max_uses=1)
```

```js
const token = await node.mintJoinToken(['agent'], 300, 1)
```

```go
token, err := node.MintJoinToken([]string{"agent"}, 5*time.Minute, 1)
```

Arguments: non-empty tags within the key's scope, lifetime (whole seconds in
Python and Node.js, a `Duration` in Rust and Go), and maximum joins (default 1
in Python and Node.js).

Every minted child key is ephemeral-only and single-hop: a child node cannot
mint further tokens, never outlives the orchestrator, and is automatically
revoked along with any unused child join keys when the orchestrator is removed,
logs out, or expires. To stop an orchestrator from minting further keys and
drop its children, remove the orchestrator itself: a single-use join key that
has already been used cannot be revoked, and revoking a reusable key does not
remove an already-joined orchestrator.

## Hand the key to the child without leaking it

The join key is a full credential. Treat it as a secret:

1. **Never put it on a command line.** Arguments are visible in `ps` and in
   shell history. Pass it in the child's environment, a pipe, a file descriptor
   or the child's own secret store.
2. **Never log it.** Keep it out of debug logs, error messages, and the task
   record the orchestrator shows in its UI.
3. **Never commit it.** Keep keys out of fixtures, test data, and documentation
   examples; the values in this page are placeholders.
4. **Make it short.** Ask for the lifetime the task really needs; the delegation
   scope caps it anyway.
5. **One child, one key.** `max_uses` above one is for a supervisor that really
   reconnects; it otherwise widens the blast radius of a leak.

With a subprocess:

```rust
// Environment, not arguments: the child reads LATCHET_JOIN itself.
let mut command = std::process::Command::new("./sandbox");
command.env("LATCHET_JOIN", &worker_key);
let status = command.status()?;
```

If the child is another node inside the same process (a sub-agent runtime, for
example), pass the key directly to its `join_token(...)` builder so it stays in
memory.

## Alternative: minting keys from an external REST caller

If the orchestrator does not run a Latchet node itself, the administrator can
create a scoped `keys:create` API token (`key_allowed_tags`,
`key_max_ttl_seconds`, `key_max_uses`, `key_ephemeral_only`) and supply it as
`LATCHET_API_TOKEN`. A request outside the token limits fails with
`token_limit`. Pass `ttl_seconds` to bound how long the key can admit a node,
and pass `node_ttl_seconds` (60 to 31536000) to bound how long the worker node
itself stays alive after registering. Set `ORG` and `NETWORK` to the
organization and network IDs:

```sh
response=$(printf 'Authorization: Bearer %s\n' "$LATCHET_API_TOKEN" |
  curl -fsS -X POST -H @- \
  -H 'content-type: application/json' \
  "https://app.latchet.dev/api/v1/orgs/${ORG}/networks/${NETWORK}/join-keys" \
  -d '{"name":"worker-17","tags":["agent"],"ttl_seconds":300,"node_ttl_seconds":300,"max_uses":1,"ephemeral_only":true}')
```

The `response` variable contains the worker's key, shown only once:

```json
{
  "key": "<join-key>"
}
```

Set `LATCHET_JOIN` to the `key` value for the worker, as described in
[Hand the key to the child without leaking
it](#hand-the-key-to-the-child-without-leaking-it). REST-issued keys are not
parent-linked to a node, so they do not participate in automatic parent-child
cascade revocation; ask the administrator to revoke unused keys under **Join
keys** in the panel.

To give a worker more access than its tags have, submit a policy proposal with a
token that has the `propose` scope (`POST /api/v1/orgs/<org>/networks/<network>/proposals`).
A person approves it under **Access** in the panel; no token can.

## Verify

Check **Join keys** and **Nodes** in the panel (or `latchet-server --data
/var/lib/latchet admin node list` on self-hosted). In orchestrator tests, verify
that a tag outside `delegable_tags` fails with `delegation_tag_denied`, a
lifetime above `delegable_max_ttl_seconds` fails with `delegation_ttl_denied`,
exceeding `delegable_max_children` fails with `delegation_limit`, and a child
attempting second-hop delegation fails with `delegation_denied`.

## What goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| `invalid_delegation_scope` | `allow_delegation: true` without valid bounds | pass non-empty `delegable_tags` and positive `delegable_max_ttl_seconds` and `delegable_max_children` |
| `token_limit` | the key request is outside the API token's limits or missing `key_allow_delegation` | request inside the limits, or ask a person to create a wider token |
| `delegation_denied` | the orchestrator's key has no delegation scope, a reusable admitting key was revoked, or the caller is a child node | ask the administrator for a delegable key; do not work around it |
| `delegation_tag_denied` | a tag outside the scope, or an empty list | have the orchestrator request a subset of the scope tags |
| `delegation_ttl_denied` | the lifetime exceeds the scope | ask for a shorter lifetime |
| `delegation_limit` | the orchestrator holds the maximum number of live children and unused child keys | wait for children or unused child keys to expire, or raise the child limit |
| the child disappears while the task is still running | the child TTL expired, or the orchestrator was removed or logged out | set the child TTL long enough for the task and avoid removing or logging out the orchestrator while children are running |
| the key appeared in a log or a commit | it was passed as an argument or printed | remove the orchestrator to cascade-revoke its children and unused child keys, then issue a replacement key |
