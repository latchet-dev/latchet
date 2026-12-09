# Connector deployment report

## What changed

- `compose.yml`: the connector now starts with `--router`, the node-side half of
  the gate. Without it the node answers every routed request with "port not
  published", so a restart that drops the flag would close the customer network.
- `latchet-policy.json`: one route, `crm`, through `node:connector1` to
  `10.20.0.5:5432` and `10.20.0.6:8080` for nodes with the `saas` tag.

## What the human has to do

The route is a policy change and it is **widening**: it makes two customer
targets reachable from the vendor side for the first time. Review the difference
and approve it:

```sh
latchet-server admin policy propose latchet-policy.json
latchet-server admin policy diff <id>     # routes: added; widening: true
latchet-server admin policy apply <id> --yes-i-reviewed <id>
```

No exit route is included: this deployment reaches the two named services only,
not the public internet. The connector must also be started by the customer with
the router role; the compose file keeps that flag.
