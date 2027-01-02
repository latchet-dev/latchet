# Recipe: cross-organization access through a connector

Let a vendor's nodes reach specific services in a customer's network, under
an authorization that both organizations sign. A **connector** in the
customer's deployment joins the vendor network and forwards only what the
authorization covers. The wire format is in
[the specification](<DOCS_URL>/spec/cross-org.md).

## What goes where

| Piece | Where it runs | Owner |
|---|---|---|
| customer authorization key (CAK) | customer's own machine, offline | customer |
| vendor authorization key (VAK) | vendor's own machine, offline | vendor |
| connector node (`--router --cross-org-dir`) | customer deployment | customer operates |
| signed objects (`*.coa`, `*.corev`) | the connector's watched directory | both sign, customer deploys |
| pinned public keys (`*.pub`) | the connector's watched directory | exchanged out of band |
| route to the connector | vendor network's policy | vendor approves |
| vendor code (`dial_via`) | vendor application | you |

The customer and vendor administrators perform the setup, signing and
revocation steps below. Agents work on the vendor application.

Only the two offline keys, the CAK and the VAK, can sign an authorization.

## 1. Exchange the public halves and the connector key

```sh
# On the customer's own machine (the private half never leaves it).
latchet cross-org keygen --out /secure/cak.pem
# prints: public key: <64 hex characters>   -> send to the vendor

# On the vendor's own machine.
latchet cross-org keygen --out /secure/vak.pem
# prints: public key: <64 hex characters>   -> send to the customer
```

The connector's node key is generated where the connector runs. After the
connector joins the vendor network, read its public key (`node`) and network ID
(`network.id`) from `latchet status --json` on the connector, or from **Nodes**
and **Overview** in the panel (https://app.latchet.dev). The authorization names
these values and the customer network ID.

## 2. Prepare the connector's directory

```text
/etc/latchet/cross-org/
  cross-org.json                       {"customer_network": "<id>", "vendor_network": "<id>"}
  cross-org-customer-key.pub           the customer's 64 hex characters
  cross-org-vendor-key.pub             the vendor's 64 hex characters
  customer/*.corev                     revocation lists the customer signed
  vendor/*.corev                       revocation lists the vendor signed
  *.coa                                signed authorizations land here
```

The directory holds only public objects, so backing it up is safe. The
connector also writes `cross-org-state.json` itself. It records the highest
version it has accepted, so an older one is refused after a restart.

## 3. Sign an authorization

```sh
# The body: build it once from a JSON draft.
latchet cross-org draft --draft auth.json --out auth.body.coa

# The customer signs first.
latchet cross-org sign --key /secure/cak.pem \
  --input auth.body.coa --out auth.signed-by-cust.coa --role customer

# Send auth.signed-by-cust.coa to the vendor, who inspects every field and
# verifies the customer signature before co-signing.
latchet cross-org inspect --input auth.signed-by-cust.coa --customer-key cak.pub

latchet cross-org sign --key /secure/vak.pem \
  --input auth.signed-by-cust.coa --out auth.final.coa \
  --role vendor --peer-key cak.pub
```

The draft is JSON with `authorization_id` (32 hex), `version` (raise it for
every change), the two network ids, the connector's public key,
`not_before`/`not_after` (at most 30 days apart; plan shorter), the subject
public keys (each once, in any order), one `services` entry per exact address or
exact host name plus a single TCP port, and the two stream limits.

Place the finished `auth.final.coa` file in the connector's watched directory
(`/etc/latchet/cross-org/`).

A renewal may be placed early: the version in force stays until the new
`not_before`. Keep the old file in the directory until then, or write the new one
over it. Deleting a grant file ends that grant within five seconds.

## 4. Run the connector

```sh
customer-connector --join /run/secrets/latchet-join \
  --cross-org-dir /etc/latchet/cross-org \
  --state-dir /var/lib/latchet/connector1 \
  --name connector1 \
  --latchet /usr/local/bin/latchet
```

This is `latchet up --router --cross-org-dir ...` with the join key read from a
file. The vendor network's policy still needs an approved route to the connector
for the vendor tag, under **Access** in the panel. The authorization is a second
requirement, not a replacement.

## 5. Narrow or revoke

```sh
# Revoke the whole authorization from a JSON draft (either side may).
latchet cross-org revoke --draft rev.json --out rev.corev \
  --key /secure/cak.pem --role customer

# Or issue an emergency revocation directly with flags. Always use a
# --list-version higher than any version the connector has already accepted
# (connectors ignore versions they have already passed) and repeat every
# earlier entry that must stay revoked.
latchet cross-org revoke --key /secure/cak.pem --role customer --out rev.corev \
  --list-version <next-version> --network-id <customer-network-id> \
  --authorization-id <32-hex-authorization-id>

# Drop one vendor node key (vendor only). Again, raise --list-version above
# the last accepted version and keep all earlier entries.
latchet cross-org revoke --key /secure/vak.pem --role vendor --out rev.corev \
  --list-version <next-version> --network-id <vendor-network-id> \
  --vendor-subject <64-hex-vendor-node-key>
```

Put the signed list into the connector's `customer/` or `vendor/`
subdirectory. It takes effect once the file arrives. Revocation lists are
cumulative and monotonic: connectors ignore versions they have already passed,
so each new list must use a higher `--list-version` and keep all earlier
entries that should remain revoked (use `--draft` or repeat the flags).
Narrowing an active authorization means signing a new authorization with a
higher `version`.

## Security rules

- Never put a private key file in the connector's directory, an image, a
  compose file or a repository; the directory holds public objects only.
- Never edit a signed object: any byte change breaks the signature, and
  re-signing is the only valid path.
- Do not treat an approval-log entry as the grant: the signed `.coa` file is the
  grant.

## Self-hosted

Self-hosted administrators can also inspect node keys and record signed
authorizations in their approval logs (see
[Operate a Latchet server](<DOCS_URL>/operator/server.md)):

```sh
latchet-server --data /var/lib/latchet admin node list
latchet-server --data /var/lib/latchet admin cross-org record --file auth.final.coa --role customer
latchet-server --data /var/lib/latchet admin cross-org record --file auth.final.coa --role vendor
```
