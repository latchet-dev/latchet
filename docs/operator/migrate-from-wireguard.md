# Migrate from WireGuard

Replace static `wg0.conf` peer files, manual key distribution, and root-only TUN
interfaces with Latchet join keys, automatic peer maps, default-deny JSON
policies, and direct QUIC NAT traversal with automatic relay fallback. You can
run Latchet alongside existing WireGuard interfaces and retire `wg0.conf` host
by host after verifying connectivity.

## Configuration and command mapping

| WireGuard (`wg` / `wg-quick`) | Latchet | Notes |
|---|---|---|
| `wg genkey` and `wg pubkey` | Automatic Ed25519 identity on join | Each node generates its own keypair on first join and stores it in its state directory (`node.key`). No manual public-key copy between peers. |
| `[Peer]` `PublicKey = ...` in every `wg0.conf` | Join key (`LATCHET_JOIN`) + automatic network map | The control plane distributes the current peer list to each node automatically. Adding or removing a host does not require editing peer configs across the fleet. |
| Manual key rotation (edit every peer's `wg0.conf`) | Revoke/remove node or re-join with a fresh join key | Removing a node from the network revokes its access across all peers on the next network map update. |
| `AllowedIPs = 10.0.0.2/32` (peer identity + access) | Default-deny `latchet-policy.json` + `latchet expose add` | WireGuard couples routing and access in `AllowedIPs`. Latchet separates them: a peer can reach a port only when the destination publishes it and policy allows the `src`, `dst`, and `ports` triple. |
| `AllowedIPs = 10.20.0.0/24` (subnet forwarding + `iptables`) | `latchet set router on` + policy `routes` | No manual `ip_forward` or `PostUp`/`PostDown` NAT rules on clients. Policy names the exact `targets`, `ports`, and allowed `src` nodes. |
| `Endpoint = 203.0.113.10:51820` + `ListenPort = 51820` | Automatic QUIC NAT traversal + relay fallback | Nodes open outbound connections only; no inbound UDP port needs to be opened on firewalls. Direct paths are established when NAT allows, with end-to-end encrypted relay fallback otherwise. |
| `PersistentKeepalive = 25` | Automatic QUIC session and path keepalive | Latchet maintains control and peer path liveness without per-peer keepalive tuning. |
| `wg-quick up wg0` / `wg-quick down wg0` | `latchet up` / `latchet down` (or installed systemd/launchd service) | Installed hosts run as a managed service. See [Install a Latchet node](install.md). |
| `wg show` | `latchet status` and `latchet peers` | Shows peer online status, `direct` vs `relay:<id>` path, RTT, key exchange (`X25519MLKEM768`), and published ports. Add `--json` for scripts. |
| Root `wg0` TUN interface required | Optional TUN, `--local-proxy`, `latchet forward`, or SDKs | Use TUN mode when host applications expect system routing, or run without root via `--user --local-proxy`, `latchet forward add`, or an embedded SDK. |

Every Latchet command and flag is documented in the [Command line reference](../reference/cli.md).

## Concept mapping

| WireGuard concept | Latchet equivalent | Why it changes operations |
|---|---|---|
| Static mesh or hub-and-spoke `wg0.conf` files | Control plane + per-node minimized network map | Each node only receives peers and routes that policy allows it to talk to. You manage membership in one place instead of synchronizing config files. |
| Static IPv4 addresses per peer (`Address = 10.x.x.x/24`) | Private DNS names (`<node>.<suffix>` and custom **Names**) | Nodes connect by name instead of hard-coded WireGuard IPs. In TUN mode, Latchet maps each name to a host-local IPv4 block (never copied between machines). See [Node networking](node-networking.md). |
| Packet-level L3 tunnel (`iptables` for port filtering) | Port-level default-deny policy + explicit publication | Joining a network exposes zero ports. You do not maintain host firewall scripts to block SSH or admin ports over the tunnel. |
| Root kernel/TUN device on every host | User-space SDKs, `--local-proxy`, `latchet forward`, or `--tun` | Containers, CI runners, and developer laptops can join without `CAP_NET_ADMIN` or root privileges. See [Installing an SDK](../reference/install-sdk.md) and [Local proxy](local-proxy.md). |
| Publicly reachable hub/bounce server | Direct QUIC + stateless encrypted relays | Traffic goes peer-to-peer whenever UDP hole punching succeeds and falls back to relays without exposing plaintext. See [Threat model](../threat-model.md). |

## Replace `AllowedIPs` with policy rules and routes

In WireGuard, `AllowedIPs` grants IP-level reachability to every listening port
on a peer or subnet unless you layer `iptables` or `nftables` rules on top. In
Latchet, write one `latchet-policy.json` document that declares exact services
and includes built-in allow and deny tests:

```json
{
  "rules": [
    {"src": ["tag:app"], "dst": ["node:db"], "ports": ["tcp:5432"]},
    {"src": ["tag:ops"], "dst": ["tag:app"], "ports": ["tcp:22"]}
  ],
  "routes": [
    {
      "name": "vpc-internal",
      "via": "node:gw1",
      "targets": ["10.20.0.0/24"],
      "ports": ["tcp:443", "tcp:5432"],
      "src": ["tag:app"]
    }
  ],
  "tests": [
    {"src": "tag:app", "dst": "node:db", "port": "tcp:5432", "expect": "allow"},
    {"src": "tag:app", "dst": "node:db", "port": "tcp:22", "expect": "deny"}
  ],
  "endpoints": []
}
```

Check the draft locally before submitting it in the panel's **Access** tab (or
with `latchet-server admin policy propose` on a self-hosted server):

```sh
latchet policy draft-check latchet-policy.json --json
```

See the [Policy guide](../reference/policy-guide.md) and
[Deploy a router node](../reference/recipe-router.md) for full details.

## Choose a mode for each host

You do not need TUN mode on every machine that previously ran `wg0`:

- **Linux, macOS, or Windows servers with existing tools that resolve hostnames**:
  use the default system install (`curl -fsSL https://get.latchet.dev | sh`)
  with TUN and DNS enabled.
- **Unprivileged containers, CI jobs, or developer laptops without root**:
  install with `--user --local-proxy` (or `--no-tun`) and use
  `latchet forward add` or `eval "$(latchet local-proxy --env)"`.
- **Services you own in Rust, Go, Python, Node.js, Kotlin, or Swift**:
  link a Latchet SDK so the process joins the network directly with no sidecar
  and no root TUN device (see [Quick start](../quickstart.md) and
  [Installing an SDK](../reference/install-sdk.md)).

## Coexistence and cutover steps

Latchet can run in parallel with `wg0` on the same host while you migrate
services one at a time.

1. **Check for address or route overlaps.**
   Latchet TUN mode uses `100.127.0.0/16` by default and automatically skips any
   local block already used by a host interface or route (falling back to
   `198.19.0.0/16`, `198.18.0.0/16`, or `10.213.0.0/16`; see
   [The local address block](node-networking.md#the-local-address-block)). If
   your `wg0.conf` routes a subnet that you also plan to serve through a Latchet
   router node, keep that CIDR on WireGuard until you are ready to flip it, or
   test it first with `latchet forward add --via`.

2. **Create a join key** in the panel (`https://app.latchet.dev`) or on your
   self-hosted server (`latchet-server admin key create`), with the tags your
   policy expects (for example `tag:app`).

3. **Install Latchet on the server and client hosts**:

   ```sh
   read -rs LATCHET_JOIN && export LATCHET_JOIN
   curl -fsSL https://get.latchet.dev | sh -s -- --name db
   ```

   For hosts where you do not want a TUN device yet, add `--no-tun` or
   `--user --local-proxy`.

4. **Publish the target service port on the server node**:

   ```sh
   latchet expose add 5432
   ```

   If the server also forwards traffic to a private subnet that `wg0` used to
   route, enable the router role on that node:

   ```sh
   latchet set router on
   ```

5. **Approve the policy** in the panel's **Access** tab (or via
   `latchet-server admin policy propose` and `apply`).

6. **Verify connectivity before changing clients**:

   ```sh
   latchet status
   latchet peers
   latchet ping db
   latchet doctor --connect db:5432
   ```

   Check that `latchet peers` shows `path: direct` (or `relay:<id>` behind
   strict NAT) and `latchet doctor` reports `ok` for `control`, `relay`, `path`,
   `policy`, and `connect:db:5432`. If `tun-routes` lists a skipped route because
   `wg0` still holds the same CIDR, that is expected until you remove that CIDR
   from `wg0.conf` (see [tun-routes](../troubleshooting.md#tun-routes)).

7. **Switch clients** from the WireGuard IP (for example `10.0.0.2:5432`) to the
   Latchet private DNS name (`db.<suffix>:5432`, a custom name from **Names**,
   or a local forward created with `latchet forward add 15432 db:5432`).

8. **Retire `wg0.conf`** on each host once all services on that host pass
   verification over Latchet:

   ```sh
   sudo wg-quick down wg0
   sudo systemctl disable wg-quick@wg0
   ```

   Remove the old firewall rule for UDP `ListenPort` (such as `51820`) once
   `wg0` is no longer needed.

## Rollback checks

- **Keep `wg0.conf` intact during cutover.** Bringing up Latchet does not modify
  WireGuard interfaces or `wg0.conf`.
- **To roll back a service**, switch the client back to the WireGuard IP.
- **To stop Latchet on a host**, run `latchet down` (keeps node identity and
  settings) or `latchet logout` (removes the node from the network).
- **If you already stopped `wg0`**, bring it back with `sudo wg-quick up wg0`
  and verify `wg show` before stopping Latchet with `latchet down`.
