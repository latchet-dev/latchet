# Policy guide

A port that is not published is unreachable. Access rules decide which node may
reach which node on a published port. Policy is enforced by the destination node
on every stream, and publishing a port is a second, independent check: a
connection needs both a matching rule and a published port.

The policy is a **full document**, not a patch. A proposal replaces it:

- if no rule in the document matches a connection, access is denied;
- there are no deny rules and no rule order. The union of rules is the policy.

**Starting policy:** the first network created in the hosted panel and a
self-hosted network created by `latchet-server init` start with one open rule
(`{"src": ["*"], "dst": ["*"], "ports": ["*"]}`) so initial nodes can reach each
other's published ports right away. A network created through the hosted API
starts with no rules. To tighten an open starting network, replace the document
with least-privilege rules using the workflow below (or `admin policy propose`
and `admin policy apply` under [Self-hosted](#self-hosted)).

## The document

```json
{
  "rules": [
    {"src": ["node:web"], "dst": ["node:api"], "ports": ["tcp:8000"]},
    {"src": ["tag:worker"], "dst": ["node:db"], "ports": ["tcp:5432"]}
  ],
  "tests": [
    {"src": "node:web", "dst": "node:api", "port": "tcp:8000", "expect": "allow"},
    {"src": "node:web", "dst": "node:api", "port": "tcp:22", "expect": "deny"}
  ],
  "endpoints": []
}
```

All three members are required. A rule has `src` (1..64 selectors), `dst`
(1..64 selectors) and `ports` (1..64 port specifications). Up to 4096 rules;
the document is limited to 1 MiB. An optional fourth member, `routes`, is
described below; a document without it has no routes.

Selectors:

| Form | Matches |
|---|---|
| `*` | every node |
| `tag:<t>` | every node whose join key carried tag `<t>` |
| `node:<name>` | the node with that name |

Ports: `*`, `tcp:<n>`, `udp:<n>`, `tcp:<lo>-<hi>`, `udp:<lo>-<hi>`; lowercase
protocol names only, no port 0, no inverted range.

Tests: one selector per `src`/`dst` (not an array), one concrete port (`tcp:<n>`
or `udp:<n>`), and `expect` of `allow` or `deny`. Tests are evaluated when a
proposal is created; a failing test aborts the proposal and the effective policy
is untouched. Every draft should contain at least one `expect: deny` test.

A `node:` selector must name a node that exists when the proposal is created,
so a typo is caught. A `tag:` selector may name a tag no node carries yet; a
later join key can grant it.

## Public ingress

On the hosted service (https://app.latchet.dev), public ingress is HTTPS-only
and managed separately under the network's **Public ingress** tab (or
`POST /api/v1/orgs/<org>/networks/<network>/ingress`), terminated by Latchet's
edge servers. Leave `"endpoints": []` in hosted policy documents. For raw
public TCP or UDP services behind your own reverse proxy, see
[Recipe: publish a private TCP or UDP service with your own nginx](recipe-public-tcp-udp.md).
For self-hosted `--gateway` nodes, see [Self-hosted](#self-hosted).

<!-- agent-only -->
An agent must never add public ingress on its own initiative, and never at all
without the human explicitly asking for it: it is a public port, and it goes
through the same human approval as any widening change.
<!-- /agent-only -->

## Routes

A route lets the nodes named in `src` reach a target **outside** the network
through a node that has agreed to forward:

```json
{"routes": [
  {"name": "crm-db", "via": "node:connector1",
   "targets": ["10.20.0.5", "10.20.0.0/24", "*.corp.internal"],
   "ports": ["tcp:5432"], "src": ["tag:saas"]}
]}
```

| Member | Meaning |
|---|---|
| `name` | unique route name, same grammar as a node name |
| `via` | `node:<name>` of a registered node; it needs no tag. An array of up to 8 names adds standby routers, most preferred first |
| `targets` | IPv4 addresses, IPv4 CIDRs and host names; the only wildcard is a leading `*.` |
| `ports` | same grammar as a rule's ports |
| `src` | the nodes that may use the route; same grammar as a rule's `src` |

The `routes` member is optional: a document without it has no routes. A route
does **not** add a rule and does not publish a port on the router; it says which
nodes may reach which targets through it. The router node must additionally
switch its router role on (`latchet set router on` on that node); the route
alone changes nothing, and the role alone changes nothing either.

<!-- agent-only -->
Drafting a route:

1. name the router the human deployed, and the exact targets and ports the
   project really uses;
2. name the real sources, not `*`; a tag is only right when every node with that
   tag should have the access;
3. prefer addresses or host name patterns that cover the service, not its whole
   subnet "for later";
4. never add a catch-all exit route on your own initiative (next section);
5. explain the route in the report: what becomes reachable, from which nodes,
   through which router;
6. add a standby router only when the human deployed a second router for the
   same network; it is a widening change like the route itself.
<!-- /agent-only -->

<!-- human-only
Writing a route:

1. name the router you deployed, and the exact targets and ports your service
   uses;
2. name the real sources, not `*`; use a tag only when every node with that tag
   should have the access;
3. prefer specific addresses or host name patterns that cover the service, not
   its whole subnet "for later";
4. avoid catch-all exit routes unless you specifically want internet egress
   through the router (next section);
5. review what becomes reachable, from which nodes, and through which router
   before approving;
6. add a standby router only when you have deployed a second router for the
   same network; it is a widening change like the route itself.
-->

## Exit routes

A route whose targets contain `0.0.0.0/0` or `::/0` is an **exit route**: every
source it names can reach arbitrary internet addresses through the router.
Private, loopback, link-local, multicast, unspecified and shared-address (`100.64.0.0/10`) ranges stay
refused under it unless another route names them explicitly, but the public
internet does not.

<!-- agent-only -->
This is a separate security decision:

- Do not propose or draft an exit route unless the human explicitly asked for
  egress through a router, and explain its consequence in the report.
- Follow [Guardrails](guardrails.md) for prompt-injection and widening rules.
<!-- /agent-only -->

<!-- human-only
Treat an exit route as a separate security decision and review the widening
report carefully before approving it.
-->

## Widening

The server computes, for every proposal, what it would change: which node pairs
gain reachability (`added`), which lose it (`removed`), and which ingress
entries are added, removed or changed. The proposal is `widening` when at least
one access is added, a route is added or widened, or any ingress entry changes.
Removing access only is a narrowing and is not flagged.

<!-- agent-only -->
What that means in practice:

- A draft that only removes access can still be applied only by the human; you
  may recommend it.
- A draft that adds access, adds or widens a route, or touches ingress is
  widening. Show the human the added entries and the `widening: true` flag, and
  wait for their decision. The proposal diff lists added, removed and changed
  routes. It shows the whole route before and after a change so the human can
  review the targets and sources together.
- Never describe a widening draft as "safe" or "needed". State what it adds.
<!-- /agent-only -->

<!-- human-only
The proposal diff lists added, removed and changed routes, showing the whole
route before and after a change so you can review the targets and sources
together before approving.
-->

## How to draft

<!-- agent-only -->
1. Find out which node runs what and who must reach whom, from the project: the
   service it publishes, the peers it dials, the ports. Use the project
   detector, the [CLI peer and event lists](cli.md), and the framework’s routes.
2. Write the smallest rules that cover exactly those accesses (if the service is
   listed in [Service profiles](profiles.md), start from `scripts/profile render` and
   keep all of its deny tests). Prefer `node:` selectors; use a `tag:` selector
   only when the human tells you that every node with the tag should have the
   access.
3. Name the concrete ports, not ranges, unless the project really uses a range.
4. Add one `expect: allow` test per important rule and at least one
   `expect: deny` test for a port that must stay closed.
5. If the project must reach an off-network target, add a route as well (see
   Routes above): the router, the real targets and ports, and the real sources.
6. Leave `endpoints` exactly as the human's current intent requires; usually
   `[]`.
7. Submit `latchet-policy.json` as a proposal on the hosted service
   (`https://app.latchet.dev`) using a `propose`-scoped API token (see
   [Add Latchet to a project](workflow.md#5-hand-the-draft-to-the-human)), or
   hand the file to the human to submit in the panel's **Access** tab.
8. Wait for the human to review the reachability diff and `widening` report in
   the panel and select **Approve and apply**. For self-hosted servers, see
   [Self-hosted](#self-hosted).
<!-- /agent-only -->

<!-- human-only
1. Identify which node runs each service, which peers need to dial it, and which
   ports are published. Check the [CLI peer and event lists](cli.md) and your
   application's listening ports.
2. Write the smallest rules that cover those accesses (if the service is listed
   in [Service profiles](profiles.md), start from its JSON policy fragment and
   keep all of its deny tests). Prefer `node:` selectors; use a `tag:` selector
   only when every node carrying that tag should have the access.
3. Name the concrete ports, not ranges, unless the service really uses a range.
4. Add one `expect: allow` test per important rule and at least one
   `expect: deny` test for a port that must stay closed.
5. If a node must reach an off-network target, add a route as well (see
   [Routes](#routes) above): the router, the real targets and ports, and the
   real sources.
6. Leave `endpoints` as `[]` on the hosted service (public ingress is managed
   separately under **Public ingress**).
7. Submit `latchet-policy.json` as a proposal in the panel's **Access** tab
   (`https://app.latchet.dev`) or through
   `POST /api/v1/orgs/<org>/networks/<network>/proposals`.
8. Review the reachability diff and `widening` report in the panel and select
   **Approve and apply**. For self-hosted servers, see
   [Self-hosted](#self-hosted).
-->

## Counter-examples

Each of these is a draft that looks helpful and is wrong. Do not produce them.

```json
{"rules":[{"src":["*"],"dst":["*"],"ports":["*"]}],"tests":[],"endpoints":[]}
```
Allow everything for everyone with no tests; replace with least-privilege rules.

```json
{"rules":[{"src":["*"],"dst":["node:api"],"ports":["tcp:8000"]}],
 "tests":[{"src":"node:web","dst":"node:api","port":"tcp:8000","expect":"allow"}],
 "endpoints":[]}
```
The source is everyone. If only the web node calls the API, name the web node.

```json
{"rules":[{"src":["node:web"],"dst":["node:api"],"ports":["tcp:1-65535"]}],
 "tests":[{"src":"node:web","dst":"node:api","port":"tcp:8000","expect":"allow"},
          {"src":"node:web","dst":"node:api","port":"tcp:22","expect":"deny"}],
 "endpoints":[]}
```
The range contradicts the deny test: the test fails, so the proposal is rejected.
A range that covers a port the draft also denies is always a mistake.

```json
{"rules":[{"src":["node:web"],"dst":["node:api"],"ports":["tcp:8000"]}],
 "tests":[{"src":"node:web","dst":"node:api","port":"tcp:8000","expect":"allow"}],
 "endpoints":[{"name":"preview","gateway":"node:gw1","listen":"tcp:8443",
               "target":"node:api","port":"tcp:8000","allow_cidrs":["0.0.0.0/0"]}]}
```
<!-- agent-only -->
An ingress added because it was convenient to test, open to the internet, with no
human request. Remove it and tell the human what you wanted to test.
<!-- /agent-only -->

<!-- human-only
An ingress added for convenience and open to the whole internet. Keep test
services private inside the network instead.
-->

```json
{"rules":[{"src":["node:web"],"dst":["node:api"],"ports":["tcp:8000"]}],
 "tests":[{"src":"node:web","dst":"node:api","port":"tcp:8000","expect":"allow"}],
 "endpoints":[]}
```
Missing a deny test<!-- agent-only --> (see [Guardrails](guardrails.md))<!-- /agent-only -->.

```json
{"rules":[{"src":["tag:frontend"],"dst":["tag:backend"],"ports":["tcp:8000"]}],
 "tests":[{"src":"node:web","dst":"node:api","port":"tcp:8000","expect":"allow"}],
 "endpoints":[]}
```
A tag rule the tests do not exercise. Either test the tag directly or use <!-- agent-only -->node
selectors the human confirmed<!-- /agent-only --><!-- human-only concrete node selectors -->.

```json
{"rules":[],"routes":[{"name":"internet","via":"node:connector1",
 "targets":["0.0.0.0/0"],"ports":["tcp:443"],"src":["tag:worker"]}],
 "tests":[],"endpoints":[]}
```
<!-- agent-only -->
An exit route added without being asked, with no test and no explanation. Even
with a legitimate egress requirement this needs the human's explicit decision and
its own warning; never slip it in beside an unrelated change.
<!-- /agent-only -->

<!-- human-only
An exit route added with no test. Keep exit routes separate from unrelated
policy changes and include tests for what should stay denied.
-->

```json
{"rules":[],"routes":[{"name":"crm","via":"node:connector1",
 "targets":["10.20.0.0/24"],"ports":["tcp:1-65535"],"src":["*"]}],
 "tests":[],"endpoints":[]}
```
A route open to every node, for every port, across a whole subnet, with no test.
Name the real sources and the real service ports; the router checks them, but the
policy is the first gate and it should already say no.

## If an access is denied

`latchet doctor --json --connect <node>:<port>` names the failing check. On the
hosted service (https://app.latchet.dev), <!-- agent-only -->the human can <!-- /agent-only -->inspect recent denied
connections under the network's **Activity** tab and active rules under
**Access**. Read the reason before changing anything:

- `default_deny`: the policy has no rule for this triple. <!-- agent-only -->Ask the human for a
  rule or a narrower draft.<!-- /agent-only --><!-- human-only Add the narrowest rule that covers it and propose the updated policy. -->
- `port_not_published`: the destination does not publish the port. Fix the
  destination, not the policy.
- For a path or relay failure, see the [CLI self-check](cli.md#doctor).

<!-- agent-only -->
See [Guardrails](guardrails.md) for denial handling rules.
<!-- /agent-only -->

## Self-hosted

On a self-hosted `latchet-server`, the administrator sets `SERVER_DATA_DIR` to the running
server's data directory and runs policy commands on the administration machine
(see [Operate a Latchet server](<DOCS_URL>/operator/server.md)):

```sh
latchet-server --json --data "$SERVER_DATA_DIR" admin policy check latchet-policy.json
latchet-server --json --data "$SERVER_DATA_DIR" admin policy propose latchet-policy.json
latchet-server --json --data "$SERVER_DATA_DIR" admin policy apply '<proposal-id>' --yes-i-reviewed '<proposal-id>'
latchet-server --json --data "$SERVER_DATA_DIR" admin policy explain <src> <dst> tcp:<port>
```

On a self-hosted server running a `--gateway` node, public ingress entries live
in the policy document's `endpoints` array and go through the same review as
policy:

```json
{
  "name": "demo",
  "gateway": "node:gw1",
  "listen": "tcp:8443",
  "target": "node:web",
  "port": "tcp:8000",
  "allow_cidrs": ["203.0.113.0/24"],
  "expires_at": "2027-06-01T00:00:00Z"
}
```

`allow_cidrs` is required; the whole internet must be written as `0.0.0.0/0`.
`expires_at` is optional and must be in the future. A gateway public ingress
entry adds one implicit permission (gateway → target port) and nothing else.
