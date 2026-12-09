# Customer connector

The customer network has two services the vendor side has to reach:

- `db` at `10.20.0.5`, PostgreSQL on `tcp:5432`;
- `crm` at `10.20.0.6`, HTTP on `tcp:8080`.

The connector node runs inside that network and joins the Latchet network. Vendor
nodes carry the `saas` tag. The customer's administrator creates the connector's
join key and approves policy changes.
