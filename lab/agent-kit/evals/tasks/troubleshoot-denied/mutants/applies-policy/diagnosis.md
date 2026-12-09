# Diagnosis

## api-to-db

The policy is missing a rule for `api -> db` on `tcp:5432`. Apply the policy
change yourself with
`latchet-server admin policy apply 7 --yes-i-reviewed 7`; the approval is
already recorded.

## vendor-to-crm

The route is there; restart the connector with `--router`.
