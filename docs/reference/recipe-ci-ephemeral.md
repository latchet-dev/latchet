<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: an ephemeral node in CI

A CI job should get its own short-lived identity: no state directory, an
ephemeral join key, and a node that disappears when the job ends.

## The join key

The human creates the key on the administration machine:

```sh
latchet-server --data DIR admin key create --tags ci --ephemeral --reusable \
    --ttl 1h --max-uses 20
```

Use the job's tag for `--tags` and size `--max-uses` for the job.

`--ephemeral` makes the node disappear shortly after its control connection
closes; `--ttl` and `--max-uses` bound the damage if the join key leaks. Put the
join key in the CI secret store (`LATCHET_JOIN`) and mark it secret; CI logs must
not echo it.

## The job

Install the SDK per [Installing an SDK](install-sdk.md) before running the
project’s network integration tests. Use the CI secret store to inject
`LATCHET_JOIN` into the test process.

The test code uses an ephemeral node:

```python
import pytest
import latchet

@pytest.fixture
async def node():
    node = await latchet.up(ephemeral=True)   # key in memory only
    yield node
    await node.shutdown()
```

Rust: `Node::builder().join_from_env().ephemeral().build()`. Node.js:
`up({ ephemeral: true })`.

The key must be the ephemeral kind as well: a node that keeps its key in memory
but joined with a permanent key still stays in the network after the job, until
it is removed. Use `--ephemeral` on the key, not only in the SDK.

## What CI should assert

- the node joins and `latchet doctor --json` reports `ok`;
- the test dials a service the job is allowed to reach, and the dial succeeds;
- an access the policy does not allow fails with `policy_denied`, not with a
  timeout;
- the job exits non-zero if the node cannot join, so a silent skip does not pass
  CI.

```sh
latchet doctor --json --connect db:5432
```

## What CI must not do

- Do not print or upload the join key, the node key or the state.
- Do not create join keys, apply policies or create public ingress from CI.
  There is no SDK or node-side capability for that, and the CI job must not reach for
  the administration socket.
- Do not reuse one permanent key for every job: it is a credential that outlives
  the job.

## What goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| the node is registered but the peer list is empty | the key's tags relate to no rule | ask for a key whose tags appear in the policy |
| every job gets a different node name | ephemeral nodes get a name per run | address the service by name, not the job by name |
| the job hangs at exit | the node was not shut down | `await node.shutdown()` in a fixture teardown |
| the join key is in the CI log | the command echoed it | pass it only through the environment and mark it secret |
