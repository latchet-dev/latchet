# Agent sub-agents: delegation with three outcomes

An orchestrator holds a delegable join key and demonstrates the three
outcomes of delegation: a mint request outside the scope is refused with the
exact protocol code, a deliberately short-lived worker expires and loses
access, and a worker inside the scope keeps working.

```text
admin (human, once)
   |  key create --tags orchestrator --delegable-tags subagent \
   |      --delegable-max-ttl 10m --delegable-max-children 10 --yes-delegable
   v
orchestrator (tags: orchestrator)
   |-- mint(["db"], 60s)        -> refused: delegation_tag_denied
   |-- mint(["subagent"], 900s) -> worker-ok.token      (keeps working)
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

From the server checkout, run the scenario with Docker available:

```sh
lab/run-all.sh subagent-delegation
```

Start the orchestrator with the delegable token in `LATCHET_JOIN` and an
output directory for the token files, then start each worker with its token.
The exact sequence the lab scenario runs is the reference.
