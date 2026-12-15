<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: reach a database through the network

Most database clients cannot import the SDK. Bridge the peer port to a local
loopback port and give the client an ordinary connection string.

## Python

```python
import asyncio
import asyncpg
import latchet

async def main() -> None:
    node = await latchet.up(name="app", state_dir="./latchet-state")
    # 127.0.0.1:15432 reaches db:5432 inside the network while `forward` lives.
    forward = await node.forward(15432, "db", 5432)

    conn = await asyncpg.connect("postgresql://app@127.0.0.1:15432/app")
    print(await conn.fetchval("select 1"))
    await conn.close()

    forward.close()
    await node.shutdown()

asyncio.run(main())
```

## Shell tools

With a daemon running, one command gives the same bridge for any client:

```sh
latchet forward add 15432 db:5432
```

Point PostgreSQL at `127.0.0.1:15432`. MySQL and Redis work the same way:
forward the port the database publishes.

The client speaks plain TCP to loopback; Latchet encrypts the tunnel end to end
to the database node.

## Repeatable connection strings

The forward port is local to this process. Start the forward before the client
connects, and keep the port in one variable such as `LATCHET_DB_PORT`.

## Policy

Draft the smallest rule: application node → database node on the database port,
plus a deny test for a port the database does not serve.

```json
{"rules":[{"src":["node:app"],"dst":["node:db"],"ports":["tcp:5432"]}],
 "tests":[{"src":"node:app","dst":"node:db","port":"tcp:5432","expect":"allow"},
          {"src":"node:app","dst":"node:db","port":"tcp:22","expect":"deny"}],
 "endpoints":[]}
```

Submit the draft as a proposal under **Access** in the panel
(`https://app.latchet.dev`) or through the API so a person can approve it.

## What goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| `policy_denied` | no rule for app → db on the port | ask for a rule; do not retry with another port |
| `port_not_published` | the database node has not published the port | the database node must publish it; do not move the database |
| connection refused on loopback | the forward handle was dropped, or the daemon stopped | keep the handle, or start the daemon before the client |
| the client tries to resolve the database name directly | a forwarded port does not configure DNS for the client | point the client at `127.0.0.1:<forward port>` (or use `--local-proxy` or `--tun --dns` for private DNS names) |
