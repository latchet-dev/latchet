# Agent sub-agents: delegation with three outcomes

An orchestrator holds a delegable join key and demonstrates the three
outcomes of delegation: a mint request outside the scope is refused with the
exact protocol code, a deliberately short-lived worker expires and loses
access, and a worker inside the scope keeps working.

```text
admin (human, once)
   |  a join key with the tag orchestrator that may delegate: tag subagent,
   |  at most 10 minutes, at most 10 sub-nodes
   v
orchestrator (tags: orchestrator)
   |-- mint(["db"], 60s)        -> refused: delegation_tag_denied
   |-- mint(["subagent"], 500s) -> worker-ok.token      (keeps working)
   |-- mint(["subagent"], 12s)  -> worker-expiry.token  (expires)
   v
worker-ok    dials the orchestrator and keeps its access
worker-expiry joins, works, then its access is refused after expiry
```

The runnable version of this is this directory; the lab scenario
`lab/scenarios/subagent-delegation.sh` runs it end to end against a real control
plane.

## Programs

- `subagent-orchestrator`: joins with the delegable key, asserts the
  overreach refusal, mints both tokens, and serves a ping/pong port.
- `subagent-worker`: joins ephemeral with a minted token, proves it cannot
  delegate, proves it reaches the orchestrator, and with `--hold SECONDS`
  proves its access is refused after its token expires.

## Run

You need Rust 1.91 or newer and a network at <https://app.latchet.dev>. From a
clone of the repository, build the two programs:

```sh
cd examples/agent-subagents
cargo build --release
```

In the panel, on the **Access** tab, allow `tag:subagent` to reach
`tag:orchestrator` on TCP port 9500. Then, on the **Join keys** tab, create a
key with the tag `orchestrator`. Under **Advanced: node lifetime and options**,
turn on **Allow sub-credentials** and set the sub-credential tag to `subagent`,
the maximum lifetime to 10 minutes and the maximum sub-nodes to 10.

Start the orchestrator with that key. It writes the two worker tokens into
`./tokens` and keeps running:

```sh
read -rs LATCHET_JOIN && export LATCHET_JOIN    # paste the delegable key
mkdir -m 700 tokens
./target/release/subagent-orchestrator --state ./orchestrator-state \
    --out-dir ./tokens --short-ttl 60
```

Start each worker in its own terminal, in the same directory, with its token.
The first keeps its access. Start the second within 60 seconds of the
orchestrator: after 75 seconds it dials again and is refused.

```sh
LATCHET_JOIN="$(cat tokens/worker-ok.token)" ./target/release/subagent-worker \
    --orchestrator orchestrator --name worker-ok
LATCHET_JOIN="$(cat tokens/worker-expiry.token)" ./target/release/subagent-worker \
    --orchestrator orchestrator --name worker-expiry --hold 75
```

Each program prints one JSON line per step. Stop them with Ctrl+C.

The same sequence runs as an automated check, in Docker on a Linux x86_64 host:

```sh
lab/build-image.sh
lab/run-all.sh subagent-delegation
```

## Self-hosted

On your own server, create the delegable key with:

```sh
latchet-server --data /var/lib/latchet admin key create --tags orchestrator \
    --delegable-tags subagent --delegable-max-ttl 10m \
    --delegable-max-children 10 --yes-delegable
```
