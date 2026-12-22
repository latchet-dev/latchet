# Agent sandbox

An orchestrator gives every short lived worker it starts its own identity: a
narrower tag set, a shorter lifetime and no way to create further identities.
The token comes from the orchestrator's own process through the control channel;
nobody touches the administration socket for each sandbox.

```
                 admin (human, once)
                      |  key create --tags orchestrator --delegable-tags agent --delegable-max-ttl 10m
                      |             --delegable-max-children 2 --yes-delegable
                      v
orchestrator  (tags: orchestrator, holds a delegable key)
   |  mint_join_token(["agent"], 300s, 1)      <- in-process, no admin socket
   v
sandbox-1  (tags: agent, ephemeral, no delegation)
   |  dial orchestrator:9000
   v
```

## What the scope fixes

The delegation scope is set by a human on the orchestrator's join key and cannot
be changed by the orchestrator: allowed tags, the longest lifetime and the largest
number of live children. The server checks every mint request against it, so the
orchestrator can hand out `agent` but not `db`, cannot ask for an hour when the
scope allows ten minutes and cannot exceed its child limit. A minted child is
always ephemeral, has no delegation scope of its own, never expires after the
orchestrator and is removed together with it. Unused child tokens are revoked when
the orchestrator is removed.

A compromised orchestrator can mint and leak child tokens within its scope until
it is removed; see the [threat model](../../docs/threat-model.md).

## Run it

From a clone of the repository:

```sh
lab/build-image.sh
lab/build-binaries.sh
examples/agent-sandbox/build.sh
examples/agent-sandbox/verify.sh
```

These scripts run everything in Docker on a Linux x86_64 host. The first run
compiles the workspace in release mode, which takes a while.

`verify.sh` starts a control plane, creates the delegable key as a human would,
runs the orchestrator and one sandbox in separate containers, and checks that:

- the orchestrator's token was minted in-network (its container has no
  administration socket) and the sandbox joined with it;
- the sandbox reached the orchestrator's service and could not delegate further;
- a tag outside the scope, a lifetime above the limit and the token beyond the
  child limit were all refused with their own error codes;
- the administration view shows the parent-child relation, the child's
  ephemerality and an expiry no later than the orchestrator's;
- removing the orchestrator removed the sandbox within five seconds, and an
  unused child token no longer admits a node afterwards.

It removes every container and network it created when it finishes.

## The two programs

`src/bin/orchestrator.rs` is an ordinary SDK program:

```rust
let node = Node::builder().join_from_env().state_dir("/tmp/orchestrator").build().await?;
let token = node.mint_join_token(&["agent"], Duration::from_secs(300), 1).await?;
let mut listener = node.listen(9000).await?;
```

`src/bin/sandbox.rs` joins with that token as an ephemeral node and dials the
orchestrator by name. Nothing about delegation changes the data path: the child
is an ordinary node with fewer tags and a shorter life.

The command line cannot mint tokens; only a program that uses the SDK can.
