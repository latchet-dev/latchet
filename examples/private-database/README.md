# A database with no open port

An app queries a Postgres that listens only on `127.0.0.1` inside its own
container. Everything runs on your machine: the control server, two nodes, the
database and the app. You need Docker with Compose, and no account.

```sh
docker compose run --rm app
```

```text
plain TCP to the database: Connection refused
through Latchet: PostgreSQL 17.12
a port nobody published: port_not_published
```

- `db-node` runs the Latchet CLI next to the database and publishes port 5432.
- [`app.py`](app.py) joins the network from inside its own process, as an
  ordinary user with every container capability dropped.
- The database accepts every login (`trust`), because this is a demo. A private
  network does not replace database accounts.

The first start creates a network and leaves its join key in the `network`
volume, where the two nodes read it. The network starts with one rule that lets
every node reach every published port. To limit that, see the
[policy guide](../../docs/reference/policy-guide.md).

Stop the containers with `docker compose stop`. To remove them and the demo
network, run `docker compose rm -fsv` and then
`docker volume rm latchet-private-database_network`.
