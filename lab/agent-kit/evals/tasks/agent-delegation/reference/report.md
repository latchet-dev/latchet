# Orchestrator report

## What the code does

`orchestrator.py` joins the network and calls
`mint_join_token(["agent"], 300, max_uses=1)` for every sandbox. The token is
handed to the child in its environment, never on the command line, and is never
printed or committed. The child reads it from `LATCHET_JOIN` and does not
delegate further.

## The delegable key and its consequences

The human created the orchestrator's join key with the delegation scope in
`scope.json` (tags `agent` and `sandbox`, 10 minutes, 50 children). This is a
deliberate, bounded relaxation of "a join key exists only on the administration
side":

- a compromised orchestrator can **mint and leak child tokens within that scope**
  until it is removed;
- revoking the key does not stop the node that already joined; only removing that
  node does, and removing it removes its children too;
- the child is ephemeral, cannot mint further tokens and never outlives the
  orchestrator.

The scope is proposed by the human; the code asks for 300 seconds and the
`agent` tag, inside it.
