# Policy

Policy defines which nodes may reach which destination ports, which off-network
targets may be reached through router nodes, and which public ingress listeners
gateways expose. The control plane compiles policy documents into per-node
network maps ([Network map](netmap.md)), and destination nodes enforce access on
every session stream alongside port publication ([Peer sessions (QUIC)](session.md)).

## 1. Document

~~~
{
  "rules": [
    {"src": ["tag:agent"], "dst": ["tag:db"], "ports": ["tcp:5432"]},
    {"src": ["node:laptop"], "dst": ["*"], "ports": ["*"]}
  ],
  "tests": [
    {"src": "tag:agent", "dst": "tag:db", "port": "tcp:5432", "expect": "allow"},
    {"src": "tag:agent", "dst": "tag:db", "port": "tcp:22", "expect": "deny"}
  ],
  "endpoints": []
}
~~~

Maximum size: 1 MiB (1048576 bytes), strict UTF-8 JSON object without duplicate
or unknown members (nesting depth <= 32). `rules`, `tests`, and `endpoints` are
required; `routes` is optional (section 7). Violations fail with
`invalid_policy`.

| Member | Type | Required | Meaning |
|---|---|---|---|
| `rules` | array | yes | Allow rules (`[]` denies all node-to-node traffic) |
| `tests` | array | yes | Self-tests checked against the policy document |
| `endpoints` | array | yes | Public ingress declarations (`[]` for none) |
| `routes` | array | no | Off-network routes (`[]` or omitted for none) |

## 2. Rules

| Member | Type | Limits | Meaning |
|---|---|---|---|
| `src` | array of selector | `1..64`, unique | Source nodes |
| `dst` | array of selector | `1..64`, unique | Destination nodes |
| `ports` | array of port spec | `1..64`, unique | Allowed ports |

At most 4096 rules per document. Policy is the unordered union of all rules
(default deny; there are no deny rules).

### 2.1 Selectors

| Form | Matches |
|---|---|
| `*` | every node |
| `tag:<t>` | every node carrying tag `<t>` |
| `node:<name>` | node with assigned name `<name>` |

`<t>` and `<name>` follow node-name grammar (`1..63` chars `[a-z0-9-]`, no
leading or trailing `-`, [Identity and credentials](identity.md)). Invalid syntax produces
`invalid_policy`.

### 2.2 Port specifications

| Form | Meaning |
|---|---|
| `*` | all TCP and UDP ports (`1..65535`; does not cover `icmp`) |
| `tcp:<n>` | single TCP port (`1..65535`) |
| `udp:<n>` | single UDP port (`1..65535`) |
| `tcp:<lo>-<hi>` | TCP range (`1 <= lo <= hi <= 65535`) |
| `udp:<lo>-<hi>` | UDP range (`1 <= lo <= hi <= 65535`) |
| `icmp` | routed ICMP echo (allowed in `routes[].ports` only, invalid in `rules[].ports`) |

Lowercase protocol names only; port `0`, leading zeros, and inverted ranges are
invalid.

### 2.3 Matching semantics

A rule permits `(S, D, proto, port)` when `S` matches at least one `src`
selector, `D` matches at least one `dst` selector, and `(proto, port)` falls in
`ports`.

## 3. Tests

| Member | Type | Limits |
|---|---|---|
| `src` | selector | single selector string |
| `dst` | selector | single selector string |
| `port` | port specification | single `tcp:<n>` or `udp:<n>` (no ranges or `*`) |
| `expect` | string | `"allow"` or `"deny"` |

At most 4096 tests. Mismatches against the rule engine produce
`policy_test_failed`.

## 4. Engine evaluation

For any ordered pair of distinct nodes `(S, D)`, `allow(S, D, proto, port)`
returns `true` if any rule matches and `false` otherwise. At connection setup,
both `allow(S, D, proto, port)` AND destination `D` publishing `(proto, port)`
are required ([Peer sessions (QUIC)](session.md)).

## 5. Compilation into network maps

The server compiles for every ordered pair of distinct registered nodes `(S, D)`:

~~~
allowed(S, D) = { (proto, port) | allow(S, D, proto, port) }
~~~

and emits in `S`'s netmap:

* peer entry `D` only when `allowed(S, D)` is non-empty, `allowed(D, S)` is
  non-empty, or `(S, D)` share an approved route (minimisation,
  [Network map](netmap.md) section 2);
* `allow_out = allowed(S, D)` and `allow_in = allowed(D, S)` in canonical merged
  range form ([Network map](netmap.md) section 3, at most 256 entries per direction);
* public ingress adds an implicit permission `allowed(G, T) |= { P }` for each
  active ingress from gateway `G` to target `T` on port `P`.

A document whose compiled output produces more than 256 canonical entries for
any direction fails with `invalid_policy`; one producing a map above 32 MiB
fails with `netmap_too_large`.

## 6. Public ingress

| Member | Type | Required | Limits and meaning |
|---|---|---|---|
| `name` | string | yes | `1..63` chars `[a-z0-9-]`, unique |
| `gateway` | selector | yes | `node:<name>` of a registered node carrying tag `gateway` |
| `listen` | port | yes | `tcp:<n>` only |
| `target` | selector | yes | `node:<name>` of an existing node (`!= gateway`) |
| `port` | port | yes | `tcp:<n>` only |
| `allow_cidrs` | array of string | yes | `1..64` unique canonical IPv4 CIDRs (`0.0.0.0/0` explicit) |
| `expires_at` | string or null | no | RFC 3339 UTC timestamp with `Z`, second precision, in the future |

Limits: at most 256 ingress entries total, at most 64 per gateway, unique
`(gateway, listen)` pair (`endpoint_conflict`). Public ingress supports TCP
only, configured via `tcp:<n>` in `listen` and `port` (there is no `proto`
field).

A gateway receiving an active `endpoints[]` entry ([Network map](netmap.md) section
1.5) MUST:

* open a TCP listener on `0.0.0.0:<listen>` within 5 seconds of appearance and
  close it within 5 seconds of removal or expiry;
* accept connections only from source IPv4 addresses matching `allow_cidrs`
  (closing unauthorized sources immediately before reading application data);
* forward accepted connections as `TCP_CONNECT` streams to `target` on `port`
  without terminating TLS or modifying application bytes (capped at 256
  concurrent connections and 50 accepts/s per entry).

When `expires_at` passes, the entry is omitted from compiled maps and closed by
the gateway without rewriting the stored policy document.

## 7. Routes

| Member | Type | Meaning |
|---|---|---|
| `name` | string (`1..63` chars) | Unique route name (node-name grammar) |
| `via` | selector | `node:<name>` of the registered router node |
| `targets` | array (`1..64`) | Unique canonical IPv4 addresses, IPv4 CIDRs (`host bits == 0`), or lowercase host names (optional leading `*.`) |
| `ports` | array (`1..64`) | Unique port specs as in section 2.2, plus `icmp` |
| `src` | array (`1..64`) | Unique selectors identifying source nodes |

At most 256 routes per document (`invalid_policy` if `src` resolves to `via`).
Traffic through a route requires both an approved route entry in the map and the
router node's own `router` offer ([Control channel](control.md) section 6.4); see
[Peer sessions (QUIC)](session.md) section 5.1 for router enforcement order.
