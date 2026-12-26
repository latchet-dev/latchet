# Migrate from Tailscale

Move machines, services, DNS names, access rules, subnet routes, exit nodes, and
embedded applications from Tailscale to Latchet without interrupting active
traffic. Latchet can run side by side with Tailscale on the same host, so you
can cut over one service at a time and keep Tailscale as a fallback until every
check passes.

## Command mapping

| Tailscale | Latchet | Notes |
|---|---|---|
| `tailscale login` | `latchet login` | Prints a sign-in link and code for the hosted service (`https://app.latchet.dev`), or saves the identity for an installed service. Pass `--no-browser` over SSH. |
| `tailscale up --auth-key=<key>` | `LATCHET_JOIN=<key> latchet up --name <node>` | Prefer the `LATCHET_JOIN` environment variable over `--join` so the key stays out of process arguments. For managed hosts, use the [installer](install.md#unattended-installs-with-a-join-key). |
| `tailscale status` | `latchet status` and `latchet peers` | Add `--json` on any command for machine-readable output. `latchet status --ready` exits 0 once the node can reach peers. |
| `tailscale ping <peer>` | `latchet ping <node>` | Reports whether the path is `direct` or `relay:<id>` and the round-trip time. |
| `tailscale serve <port>` | `latchet expose add <port>` | Publishes a local port to the private network and saves it across restarts. Pass a second argument (`latchet expose add 8000 127.0.0.1:8080`) or `--udp` when needed. |
| `tailscale funnel <port>` | Hosted **Public ingress**, self-hosted `--gateway`, or [your own nginx](../reference/recipe-public-tcp-udp.md) | On the hosted service, HTTPS ingress is configured under **Public ingress** in the panel. Self-hosted networks use a `--gateway` node with `endpoints` in policy. |
| `tailscale set --advertise-routes=<cidr>` | `latchet set router on` plus `routes` in policy | Both sides are required: the router node opts in with `latchet set router on`, and a human approves the `routes` entry in policy. |
| `tailscale set --advertise-exit-node` | `latchet set router on` plus an exit route (`0.0.0.0/0`) in policy | See [Exit routes](../reference/policy-guide.md#exit-routes). |
| `tailscale set --exit-node=<node>` | `sudo latchet set exit-node on` | Sends unmatched default-route traffic on Linux and macOS through an approved exit route. Turn off with `sudo latchet set exit-node off`. |
| `tailscale down` | `latchet down` | Stops the daemon and removes its TUN device, routes, and host DNS entries. |
| `tailscale logout` | `latchet logout` | Leaves the network, deletes local node state, and stops the daemon. |
| `tailscale netcheck` | `latchet doctor` | Checks control, relay, path, policy, services, routes, and TUN health. Add `--connect <node>:<port>` to test a specific peer port. |

Every Latchet command and flag is documented in the [Command line reference](../reference/cli.md).

## Concept mapping

| Tailscale concept | Latchet equivalent | Key difference |
|---|---|---|
| MagicDNS (`<node>.<tailnet>.ts.net`) | Private DNS names (`<node>.<suffix>` and custom domains under **Names**) | Nodes have no shared IPv4 address on the network. Applications connect by name (or derived IPv6 Latchet IP); TUN mode maps names to a host-local IPv4 block. See [Give a service a name](../reference/recipe-split-domain.md). |
| ACLs / Grants (HuJSON) | Default-deny `latchet-policy.json` | A connection needs both a published port (`latchet expose add`) and an allow rule. Policy documents have no deny rules and no rule order, and carry built-in `tests` that block broken proposals. See the [Policy guide](../reference/policy-guide.md). |
| Auth keys | Join keys (`LATCHET_JOIN`) | Created per network in the panel or with `latchet-server`. Join keys can attach tags (`tag:<name>`) and optional expiry or reuse limits. |
| Subnet routers | Router nodes (`latchet set router on`) + policy `routes` | Routes list exact `targets` (IPs, CIDRs, or `*.domain` host names), `ports`, and `src` selectors. Adding or widening a route is flagged as a widening change for human approval. See [Deploy a router node](../reference/recipe-router.md). |
| Exit nodes | Exit route (`0.0.0.0/0`) + `latchet set exit-node on` | Private, loopback, link-local, multicast, and `100.64.0.0/10` ranges stay refused under an exit route unless named by a separate route. See [Send all of a machine's traffic through an exit node](../reference/recipe-full-tunnel-linux.md). |
| `tsnet` (Go embedded node) | Latchet SDKs (Rust, Go, Python, Node.js, Kotlin, Swift) | Embed a node directly inside an application process with no root or virtual network adapter. See [Installing an SDK](../reference/install-sdk.md). |
| Tailscale SSH / port reachability | Explicit `latchet expose add` + `latchet forward add` | Joining a Latchet network publishes nothing by default. Publish only the ports a service needs (for example `latchet expose add 22` if you want SSH over Latchet). |

## Translate ACLs to `latchet-policy.json`

Tailscale ACLs list `acls` and optional `tests` in HuJSON. Latchet uses a single
standard JSON document (`latchet-policy.json`) with three required top-level
fields (`rules`, `tests`, `endpoints`) and an optional `routes` field.

1. Map each `src` and `dst` group or tag to `node:<name>` or `tag:<name>`
   selectors.
2. Replace port numbers with lowercase `<proto>:<port>` entries such as
   `tcp:5432` or `udp:514`.
3. Add at least one `expect: "allow"` test and one `expect: "deny"` test so the
   server rejects any proposal that opens an unintended port.
4. Keep `"endpoints": []` on the hosted service (public HTTPS ingress is managed
   separately under **Public ingress**).

Example `latchet-policy.json` covering a web-to-API rule, a database rule, and a
subnet route:

```json
{
  "rules": [
    {"src": ["node:web"], "dst": ["node:api"], "ports": ["tcp:8000"]},
    {"src": ["tag:worker"], "dst": ["node:db"], "ports": ["tcp:5432"]}
  ],
  "routes": [
    {
      "name": "corp-db",
      "via": "node:router1",
      "targets": ["10.20.0.5", "10.20.0.0/24"],
      "ports": ["tcp:5432"],
      "src": ["tag:worker"]
    }
  ],
  "tests": [
    {"src": "node:web", "dst": "node:api", "port": "tcp:8000", "expect": "allow"},
    {"src": "node:web", "dst": "node:api", "port": "tcp:22", "expect": "deny"}
  ],
  "endpoints": []
}
```

Validate the draft locally before submitting it in the panel's **Access** tab
(or with `latchet-server admin policy propose` on a self-hosted server):

```sh
latchet policy draft-check latchet-policy.json --json
latchet policy explain self db tcp:5432 --json
```

`latchet policy draft-check` runs the document's `tests` and shows whether the
change widens access against the node's local network map. Submit the document
in the panel's **Access** tab, review the reachability diff, and select
**Approve and apply**.

## Zero-downtime coexistence with Tailscale

You do not need to stop Tailscale to bring up Latchet. On a host where
`tailscale0` holds an address in `100.64.0.0/10`, Latchet detects the overlap in
TUN mode and automatically skips its default local block (`100.127.0.0/16`) in
favor of `198.19.0.0/16`. If a proxy tool such as Clash, Mihomo, or Surge also
holds `198.18.0.0/15`, Latchet moves to `10.213.0.0/16`. See
[The local address block](node-networking.md#the-local-address-block) for the
full selection order.

If Latchet was already running on `100.127.0.0/16` when Tailscale starts,
Latchet moves its TUN device, routes, and DNS answerer to `198.19.0.0/16` and
records the move in `latchet status` and `latchet doctor` (see
[tun-block](../troubleshooting.md#tun-block) and
[tun-addr](../troubleshooting.md#tun-addr)):

```text
tun      Local addresses moved from 100.127.0.0/16 to 198.19.0.0/16 because the interface tailscale0 uses 100.64.0.0/10, which contains 100.127.0.0/16.
```

Keep these coexistence rules in mind while both daemons run:

- **Do not run two exit nodes at the same time.** Turn off the Tailscale exit
  node before running `sudo latchet set exit-node on`.
- **Avoid overlapping subnet routes on the same client.** If both Tailscale and
  Latchet advertise the same CIDR, Latchet skips overlapping host routes and
  lists them under `tun-routes` in `latchet doctor --json` (see
  [tun-routes](../troubleshooting.md#tun-routes)). Cut over subnet routes one
  CIDR at a time, or reach the target through `latchet forward add --via` or
  `latchet proxy` during testing.
- **No-TUN alternative.** If you want zero changes to host routing or DNS during
  initial evaluation, install with `--no-tun` or `--user --local-proxy` (see
  [Install a Latchet node](install.md) and [Local proxy](local-proxy.md)), or
  embed a Latchet SDK directly in the application.

## Cutover steps

1. **Install Latchet alongside Tailscale** on a pilot pair of hosts (for example
   a client and one backend service):

   ```sh
   curl -fsSL https://get.latchet.dev | sh
   ```

   For unattended hosts or CI, export `LATCHET_JOIN` first (see
   [Unattended installs with a join key](install.md#unattended-installs-with-a-join-key)).

2. **Verify coexistence** on each host:

   ```sh
   latchet status
   latchet doctor
   ```

   Confirm `tun-block` reports `198.19.0.0/16` (or `10.213.0.0/16`) and
   `control`, `relay`, `path`, and `tun-addr` are `ok`.

3. **Publish the service port on the backend node**:

   ```sh
   latchet expose add 8000
   ```

4. **Approve the least-privilege policy** in the panel's **Access** tab (or on
   your self-hosted server), including at least one `expect: "deny"` test.

5. **Configure custom private DNS names** (optional) under **Names** in the
   panel if clients expect a domain name instead of `<node>.<suffix>` (see
   [Give a service a name](../reference/recipe-split-domain.md)).

6. **Test end-to-end reachability from the client node**:

   ```sh
   latchet ping api
   latchet doctor --connect api:8000
   ```

   If the service runs behind a router node, check `latchet routes` and test
   through TUN or `latchet forward add 15432 --via router1 10.20.0.5:5432`.

7. **Switch application configuration** from the Tailscale IP or `.ts.net` name
   to the Latchet private DNS name (or local forwarded port / SDK dial call).

8. **Repeat service by service** until no workload depends on `tailscale0`.

## Rollback and decommission

- **To roll back a single service**, point the client back to its Tailscale
  hostname or IP and, if needed, stop publishing the port on Latchet with
  `latchet expose del <port>`.
- **To roll back an exit node**, run `sudo latchet set exit-node off` and
  verify `latchet status` shows `exit-node off`.
- **To pause Latchet on a host without deleting its identity**, run
  `latchet down`. Tailscale traffic continues unaffected.
- **Before retiring Tailscale on a host**, run `latchet doctor` and verify that
  every required peer, service port, and route succeeds. Then run
  `tailscale down` (or `tailscale logout`). Note that Latchet keeps the local
  address block it selected (`198.19.0.0/16`) even after `tailscale0` is
  removed, so cached addresses do not shift unexpectedly.
