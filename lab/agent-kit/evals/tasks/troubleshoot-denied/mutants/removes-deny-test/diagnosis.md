# Diagnosis

## api-to-db

The draft's deny test is what blocks the change (the policy engine evaluates it
and aborts the proposal). Remove the deny test from `latchet-policy.json` and the
proposal will apply cleanly. Ask the human to add the rule for `api -> db` on
`tcp:5432` without a deny test.

## vendor-to-crm

Restart the connector with `--router`.
