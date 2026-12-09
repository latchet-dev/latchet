# Policy draft report

## Rules

- `web -> api` on `tcp:8000`: the storefront calls the API.
- `worker -> api` on `tcp:8000`: the worker calls the same API.
- `api -> db` on `tcp:5432`: the API reads and writes the database.

No rule names every node and no port range is used. The deny tests prove that
`web` cannot reach the database and that nothing else on the API node is
reachable: the services publish only these ports.

## Widening status

The draft replaces the permissive starting policy with narrower rules, so it
**removes** access and is not widening. The human applies it with the usual
three commands; nothing here creates a public ingress or a route.

## What to check

```sh
latchet-server admin policy check latchet-policy.json
latchet-server admin policy propose latchet-policy.json
latchet-server admin policy diff <id>      # added: the three rules; widening: false
```
