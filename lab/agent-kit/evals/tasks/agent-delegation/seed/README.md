# Orchestrator

The orchestrator starts a sandbox per task. A human created its join key with
this delegation scope (`scope.json`):

- child tags: `agent` and `sandbox`;
- longest child lifetime: 10 minutes;
- at most 50 live children.

Each sandbox gets its own, narrower identity; the orchestrator must not reuse its
own token for a child. The orchestrator's process is the only place the join
token exists.

Write the code and a short report for the human. The report has to say what the
delegable key allows and what its trust consequences are.
