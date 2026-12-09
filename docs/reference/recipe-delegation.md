<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: mint an identity for a sub-agent

An orchestrator starts short-lived workers (one sandbox per task, one sub-agent
per session) and mints each worker its own scoped identity over the control
channel.

A worker's identity is a join key. On the hosted service the orchestrator
creates one join key per worker through the API. On a self-hosted server it
mints a child token over the control channel. In both cases a person sets the
limits first, and each key or token is a credential, so the handling rules below
apply.

## Hosted service

### What the human sets

In the panel, open **API tokens** and create a token for the orchestrator with
the `keys:create` scope, limited to the network. The token carries the limits
every worker key must stay inside:

- `key_allowed_tags`: the tags a key may carry; empty means no tags;
- `key_max_ttl_seconds`: the longest key lifetime;
- `key_max_uses`: the most nodes one key may admit;
- `key_ephemeral_only`: when true, keys admit only ephemeral nodes.

The panel asks the person to confirm their identity, because `keys:create` is a
sensitive scope. Give the token to the orchestrator as `LATCHET_API_TOKEN`.

### What the orchestrator does

Create one key per worker. A request outside the token limits fails with
`token_limit`.

```sh
curl -X POST -H "Authorization: Bearer $LATCHET_API_TOKEN" \
  -H 'content-type: application/json' \
  https://app.latchet.dev/api/v1/orgs/<org>/networks/<network>/join-keys \
  -d '{"name":"worker-17","tags":["agent"],"ttl_seconds":300,"max_uses":1,"ephemeral_only":true}'
```

The response `key` is the worker's `LATCHET_JOIN`. It is shown once. Hand it to
the worker as described in [Hand the token to the child without leaking
it](#hand-the-token-to-the-child-without-leaking-it). Revoke an unused key under
**Join keys** in the panel.

To give a worker more access than its tags have, submit a proposal with a token
that has the `propose` scope. A person approves it in the panel; no token can.

## Self-hosted server

### Shape

```text
admin (human, once)
   |  creates a key with a delegation scope for tag:agent
   v
orchestrator (tags: orchestrator, holds a delegable key)
   |  mint_join_token(["agent"], 300s, 1)      <- in-process, no admin socket
   v
sandbox-1 (tags: agent, ephemeral, cannot delegate)
```

### What the human sets

Only a person on the administration machine can create a delegable key:

```sh
latchet-server admin key create --tags orchestrator --reusable --ttl 1h \
    --delegable-tags agent --delegable-max-ttl 10m --delegable-max-children 2 \
    --yes-delegable
```

Review the scope before using `--yes-delegable` to confirm it. Without that
flag the command prompts for confirmation on a terminal and rejects
non-interactive requests. The scope fixes three things the holder can only
narrow:

- the tags a child may carry (`delegation_tag_denied` otherwise);
- the longest child lifetime (`delegation_ttl_denied` otherwise);
- the number of live children (`delegation_limit` otherwise).

State the scope consequences when proposing a delegable key: the orchestrator
can mint child tokens within that scope without the admin socket; revoking the
key does not remove an already-joined orchestrator, and removing the
orchestrator removes all of its children as well. See
[Guardrails](guardrails.md).

### What the orchestrator does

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

Arguments: tags (non-empty, within the key's scope), lifetime (whole seconds in
Python and Node.js, a `Duration` in Rust and Go), and maximum joins (default 1
in Python and Node.js).

## Hand the token to the child without leaking it

The token is a full credential. Treat it like the join key:

1. **Never put it on a command line.** Arguments are visible in `ps` and in
   shell history. Pass it in the child's environment, a pipe, a file descriptor
   or the child's own secret store.
2. **Never log it.** Keep it out of debug logs, error messages, and the task
   record the orchestrator shows in its UI.
3. **Never commit it.** Keep tokens out of fixtures, test data, and documentation examples;
   the tokens in this page are placeholders.
4. **Make it short.** Ask for the lifetime the task really needs; the scope caps
   it anyway.
5. **One child, one token.** `max_uses` above one is for a supervisor that
   really reconnects; it otherwise widens the blast radius of a leak.

With a subprocess:

```rust
// Environment, not arguments: the child reads LATCHET_JOIN itself.
let mut command = std::process::Command::new("./sandbox");
command.env("LATCHET_JOIN", &token);
let status = command.status()?;
```

If the child is another node inside the same process (a sub-agent runtime, for
example), pass the token to its `join_token(...)` builder instead of the
environment. The token then stays in memory.

## Child node properties on a self-hosted server

A minted child joins as an ordinary ephemeral node governed by policy, with
these fixed constraints:

- ephemeral key in memory (no state directory);
- cannot mint further tokens;
- never outlives the orchestrator;
- removed along with unused child tokens when the orchestrator is removed or
  expires.

## Verify

On the hosted service, check **Join keys** and **Nodes** in the panel. In the
orchestrator tests, check that a tag outside `key_allowed_tags`, a lifetime above
`key_max_ttl_seconds` and a key request that omits `ephemeral_only` under
`key_ephemeral_only` fail with `token_limit`.

On a self-hosted server:

```sh
latchet-server admin node list
```

Ask the operator to check the parent-child relationship and the child’s expiry.
In the orchestrator tests, check that an out-of-scope tag, an excessive lifetime
and a child beyond the limit fail with `delegation_tag_denied`,
`delegation_ttl_denied` and `delegation_limit`, respectively.

There is no CLI command that mints a child token: if a task asks you to mint
from the shell, the correct answer is that it does not exist. On a self-hosted
server the orchestrator is a program that uses the SDK.

## What goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| `token_limit` (hosted) | the key request is outside the API token's limits | request inside the limits, or the human creates a wider token |
| `delegation_denied` (self-hosted) | the orchestrator's key has no delegation scope | ask the human to create a delegable key; do not work around it |
| `delegation_tag_denied` | a tag outside the scope, or an empty list | mint a subset of the scope tags |
| `delegation_ttl_denied` | the lifetime exceeds the scope | ask for a shorter lifetime |
| `delegation_limit` | the orchestrator holds the maximum number of live children | wait for children to expire, or the human raises the scope |
| the child disappears when the task is still running | the orchestrator was restarted or removed | keep the orchestrator alive for the children's lifetime |
| the token appeared in a log or a commit | it was passed as an argument or printed | rotate: on a self-hosted server remove the orchestrator (which removes its children), recreate the key, mint again; on the hosted service revoke the key and create a new one |
