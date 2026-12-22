# Customer connector

A product that runs on the vendor side often has to reach a service inside a
customer's network: a database, an internal API, a message queue. The service
cannot be changed, cannot install an agent, and the customer does not want a
public port open.

This example runs that setup end to end. The customer network contains an
unmodified PostgreSQL and an internal HTTP service. A connector node joins that
network and the Latchet network. A vendor-side node reaches both of them through
one route, with no change to the services and no inbound port at the customer.

```
customer network 10.20.0.0/24 (no route to the host)
  db    10.20.0.5   unmodified PostgreSQL
  http  10.20.0.6   internal HTTP service
  udp   10.20.0.7   UDP echo service
  dns   10.20.0.3   answers names under corp.internal
        ^
        |  the connector's second interface
  connector1 (Latchet node started with --router)
        ^
        |  an ordinary end-to-end encrypted Latchet session
  vendor1 (saas tag)  node.dial_via("connector1", ...)
```

## The cross-organization mode

Without an authorization, the route above is the only gate. The connector can
add a second one: the cross-organization mode judges every routed request
against signed authorization objects before the policy route is consulted.
`customer-connector` is the launcher in `connector/`. Build it with
`examples/customer-connector/connector/build.sh`, which writes
`connector/target/release/customer-connector`. It needs the `latchet` CLI on
`PATH`, or `--latchet <path>`. With the connector's join key for the vendor
network in the file `vendor.token`, start it with

```sh
customer-connector --join vendor.token --cross-org-dir /etc/latchet/cross-org
```

and it runs the latchet daemon with `up --router --cross-org-dir`. The
directory holds the deployment:

```
cross-org.json                       {"customer_network": "...", "vendor_network": "..."}
cross-org-customer-key.pub           the customer authorization key's public half, 64 hex characters
cross-org-vendor-key.pub             the vendor authorization key's public half
*.coa                                signed authorizations (both sides' signatures)
customer/*.corev                     revocation lists the customer signed
vendor/*.corev                       revocation lists the vendor signed
cross-org-state.json                 the connector's accepted-version watermarks (managed)
```

The offline tooling that creates and signs the objects is `latchet cross-org
keygen` and `latchet cross-org sign`; the control planes record approvals with
`latchet-server admin cross-org record`. The connector watches the directory
and every change takes effect within the specification's five second budget.

## The route

`connector/policy.json` is the whole policy: no rules (the default is deny),
and one route through the connector for nodes with the `saas` tag:

```json
{"name": "crm-db", "via": "node:connector1",
 "targets": ["10.20.0.5", "10.20.0.0/24", "*.corp.internal"],
 "ports": ["tcp:5432", "tcp:8080", "udp:9300"], "src": ["tag:saas"]}
```

A route is a proposal like any other policy change, and a new route is always
marked `widening`: someone has to approve it before it can be used.

## Both gates

The route has to exist in the policy *and* the connector node has to be started
with `latchet up --router`. A connector without that flag answers every routed
request with status 2, so an accidental restart without the flag closes the
customer network instead of silently leaving it reachable.

The connector also refuses targets the route does not name, addresses in the
loopback, link-local, multicast, unspecified and shared-address (`100.64.0.0/10`) ranges, and private
addresses under a catch-all exit route. A host name is resolved once and the
connection uses that address, so a name cannot be re-bound to another address
between the check and the connection.

## Run it

From a clone of the repository:

```sh
lab/build-image.sh
lab/build-binaries.sh
examples/customer-connector/vendor/build.sh
docker pull postgres:16-alpine && docker pull python:3.12-slim
examples/customer-connector/verify.sh
```

These scripts run everything in Docker on a Linux x86_64 host. The first run
compiles the workspace in release mode, which takes a while.
`verify.sh` starts the customer network, a control plane, the connector and the
vendor node, then checks that:

- the vendor node sees the route the control plane compiled for it;
- the PostgreSQL protocol answers through the route (a PostgreSQL SSLRequest and
  its single-byte reply), which needs no client library;
- the internal HTTP service answers by its customer-internal name; and
- a plain HTTP client reaches the same service through the node's loopback
  proxy.

It removes every container and network it created when it finishes.

## What the vendor application does

`vendor/src/main.rs` is an ordinary Rust program using the SDK:

```rust
let node = Node::builder().join_from_env().state_dir("/tmp/vendor").build().await?;
let db = node.dial_via("connector1", "10.20.0.5", 5432).await?;
```

A host name target works the same way (`"db.corp.internal"`), and
`node.proxy()` returns a loopback proxy URL that an ordinary HTTP client can use
without knowing anything about Latchet. A target that no route covers is refused
locally: the proxy never falls back to the host's own network stack.

UDP works the same way: `node.dial_udp_via("connector1", "10.20.0.7", 9300)`
returns a datagram association to the echo service, so a routed UDP path can be
checked as well.
