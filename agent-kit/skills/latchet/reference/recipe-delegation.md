# Recipe: mint an identity for a sub-agent

Give each short-lived worker (a sandbox per task, a sub-agent per session) its
own identity. A worker's identity is a join key. The orchestrator creates one
join key per worker through the REST API, with an API token whose limits a
person set first. Treat every join key as a credential (see the handling rules
below). For self-hosted servers, see [Self-hosted](#self-hosted).

The administrator provisions the orchestrator. Only the orchestrator requests
worker keys. An agent receives its own key through `LATCHET_JOIN`.

## 1. Set the token limits

The network administrator opens **API tokens** in the panel and creates a token
for the orchestrator with the `keys:create` scope, limited to the network. The
token carries the limits every worker key must stay inside:

- `key_allowed_tags`: the tags a key may carry; empty means no tags;
- `key_max_ttl_seconds`: the longest key lifetime (`ttl_seconds`);
- `key_max_uses`: the most nodes one key may admit;
- `key_ephemeral_only`: when true, keys admit only ephemeral nodes.

The panel asks the person to confirm their identity, because `keys:create` is a
sensitive scope. The administrator supplies the token to the orchestrator as `LATCHET_API_TOKEN`.

## 2. How the orchestrator requests a worker key

A request outside the token limits fails with `token_limit`. Pass `ttl_seconds`
to bound how long the key can admit a node, and pass `node_ttl_seconds` (60 to
31536000) to bound how long the worker node itself stays alive after registering. Set `ORG` and `NETWORK` to the organization and network IDs.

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
it](#hand-the-key-to-the-child-without-leaking-it). Ask the administrator to revoke unused keys under
**Join keys** in the panel.

To give a worker more access than its tags have, submit a policy proposal with a
token that has the `propose` scope (`POST /api/v1/orgs/<org>/networks/<network>/proposals`).
A person approves it under **Access** in the panel; no token can.

## Hand the key to the child without leaking it

The join key is a full credential. Treat it as a secret:

1. **Never put it on a command line.** Arguments are visible in `ps` and in
   shell history. Pass it in the child's environment, a pipe, a file descriptor
   or the child's own secret store.
2. **Never log it.** Keep it out of debug logs, error messages, and the task
   record the orchestrator shows in its UI.
3. **Never commit it.** Keep keys out of fixtures, test data, and documentation
   examples; the values in this page are placeholders.
4. **Make it short.** Ask for the lifetime the task really needs; the token
   limits cap it anyway.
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

## Verify

Check **Join keys** and **Nodes** in the panel. In the orchestrator tests,
verify that a tag outside `key_allowed_tags`, a lifetime
above `key_max_ttl_seconds` and a request that omits `ephemeral_only` under
`key_ephemeral_only` fail with `token_limit`.

## What goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| `token_limit` | the key request is outside the API token's limits | request inside the limits, or ask a person to create a wider token |
| `delegation_denied` (self-hosted) | the orchestrator's key has no delegation scope | <!-- agent-only -->ask the human to create a delegable key; do not work around it<!-- /agent-only --><!-- human-only create a delegable key on the server --> |
| `delegation_tag_denied` (self-hosted) | a tag outside the scope, or an empty list | have the orchestrator request a subset of the scope tags |
| `delegation_ttl_denied` (self-hosted) | the lifetime exceeds the scope | ask for a shorter lifetime |
| `delegation_limit` (self-hosted) | the orchestrator holds the maximum number of live children | wait for children to expire, or <!-- agent-only -->ask the human to raise the scope<!-- /agent-only --><!-- human-only raise the delegation scope on the server --> |
| the child disappears while the task is still running | `node_ttl_seconds` expired, or a self-hosted orchestrator stopped | set `node_ttl_seconds` long enough for the task, and keep a self-hosted orchestrator alive |
| the key appeared in a log or a commit | it was passed as an argument or printed | ask the administrator to revoke and replace the key. On a self-hosted server, the administrator removes the orchestrator to drop its children before replacing the key |

## Self-hosted

On a self-hosted server, an orchestrator mints child join tokens itself, using
a delegable join key (see
[Operate a Latchet server](<DOCS_URL>/operator/server.md)):

```text
admin (human, once)
   |  creates a key with a delegation scope for tag:agent
   v
orchestrator (tags: orchestrator, holds a delegable key)
   |  mint_join_token(["agent"], 300s, 1)      <- in-process, no admin socket
   v
sandbox-1 (tags: agent, ephemeral, cannot delegate)
```

The administrator creates the delegable key on the administration machine:

```sh
latchet-server --data /var/lib/latchet admin key create --tags orchestrator --reusable --ttl 1h \
    --delegable-tags agent --delegable-max-ttl 10m --delegable-max-children 2 \
    --yes-delegable
```

The administrator reviews the scope before passing `--yes-delegable`. Without that flag the command
prompts on a terminal and rejects non-interactive runs. The holder can only
narrow three limits: tags (`delegation_tag_denied`), child lifetime
(`delegation_ttl_denied`) and live children (`delegation_limit`). State the
consequences when proposing a delegable key: revoking the key does not remove an
already-joined orchestrator, and removing the orchestrator removes all of its
children.<!-- agent-only --> See [Guardrails](guardrails.md).<!-- /agent-only -->

The orchestrator mints a child token through the SDK:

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
Python and Node.js, a `Duration` in Rust and Go) and maximum joins (default 1 in
Python and Node.js). A minted child keeps its key in memory (ephemeral), cannot
mint further tokens, never outlives the orchestrator and is removed with any
unused tokens when the orchestrator is removed or expires. The administrator can inspect parent-child
nodes on the server with `latchet-server --data /var/lib/latchet admin node list`.
