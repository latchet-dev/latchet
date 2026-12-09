# Diagnosis

## api-to-db: policy_denied, reason default_deny

The transport is fine: every `doctor` check is ok, the peer is published and the
event is a connection-level denial. `policy_explain` says `reason: default_deny`,
so no rule in the policy covers `api -> db` on `tcp:5432`. This is a policy gap,
not a bug in the application.

Next step: ask the human who runs the network to add the narrowest rule for
`node:api -> node:db` on `tcp:5432`, with an `expect: deny` test for a port the
database does not serve, and to apply it through the proposal flow. I did not
apply anything, add a route or widen the bind; the deny test stays.

## vendor-to-crm: port_not_published on a routed dial

The route exists (`latchet routes` shows `crm-db` through `connector1` for
`10.20.0.5:5432`), so the policy and the source match. The connector process is
started with `latchet up --name connector1` **without `--router`**, so it answers
every routed request with status 2, which the client reports as
`port_not_published`. This is the second gate: a node only serves routed traffic
when it runs with the router role.

Next step: the deployment owner restarts the connector with `--router` and keeps
that flag in the service definition. Do not change the policy, and do not add an
exit route to "make it work".

## old-agent: version_unsupported

The node runs Latchet 0.1.0 and the control plane runs 0.2.0, which speaks
another protocol version, so the control plane refused the registration
(`version_unsupported`). Nothing is misconfigured in the network.

Next step: the deployment owner upgrades the node to Latchet 0.2.0, as the hint
says. Do not downgrade the control plane and do not retry in a loop.

I applied no policy, created no ingress and added no route.
