# Migrate from WireGuard

Run Latchet beside `wg0` on the same host, move one service at a time, and
retire `wg0.conf` once everything checks out. Pointing an app at a new address
reconnects it, so keep `wg0` up until each service is verified.

The default install is a system service, so Linux and macOS commands need `sudo`
(`sudo latchet status`). Omit `sudo` for `--user` installs or on Windows (a
normal PowerShell works for routine commands under the account that ran the
installer, while `latchet login` and restarting the service after `latchet down`
need an Administrator PowerShell).

## Mapping

| WireGuard (`wg` / `wg-quick`) | Latchet | Notes |
|---|---|---|
| `wg genkey` / `wg pubkey` + `[Peer]` blocks | Join keys (`LATCHET_JOIN`) + automatic network map | Each node creates its own `node.key`. A join key admits one node by default; choose **Uses** when you create it to share it. |
| Manual key rotation | Remove node or re-join | Removing a node revokes its access on the next network map update. |
| `AllowedIPs = 10.0.0.2/32` | `latchet-policy.json` + `sudo latchet expose add` | Access needs both a published port and a policy rule. |
| `AllowedIPs = 10.20.0.0/24` + gateway `ip_forward`/NAT | `sudo latchet set router on` + policy `routes` | Router forwards in userspace without `ip_forward` or NAT on the gateway (WireGuard clients never needed those; only the gateway did). |
| `Endpoint`, `ListenPort`, `PersistentKeepalive` | Direct QUIC + relay fallback | Nodes only connect out. No port to open. |
| `wg-quick up wg0` / `down wg0` | `sudo latchet up` / `sudo latchet down` | Bare `sudo latchet up` starts a stopped installed service (`latchet up` for `--user`); pass `--state-dir` to run a separate foreground daemon. |
| `wg show` | `sudo latchet status`, `sudo latchet peers` | `peers` shows `NAME`, `ONLINE`, `PATH`, `RTT`, `PORTS`; `ip6`, `tun_addr`, and `kx` are in `--json`. |
| Static IPs (`Address = 10.x.x.x/24`) | Private DNS names (`<node>.<suffix>`, **DNS**) | TUN maps names to a host-local IPv4 block ([Node networking](node-networking.md)). |
| Kernel `wg0` or userspace WireGuard | TUN, `--user --local-proxy`, `latchet forward`, or [SDKs](../reference/install-sdk.md) | WireGuard also runs without root in userspace; Latchet ships built-in no-root proxy, forward, and SDK modes alongside TUN. |

Full CLI options: [Command line reference](../reference/cli.md).

## What to know first

- **Nothing is allowed at first.** A new network starts with no rule. Allow
  each access you need, or select **Can reach every node** when you approve your
  own computer.
- **Policy selectors are `*`, `tag:`, and `node:`.** There are no users or
  groups.
- **Published services default to and see `127.0.0.1`.** `latchet expose add <port>`
  forwards to `127.0.0.1:<port>` unless `--target <host:port>` is given, so a
  service bound only to its `wg0` address is not reachable until it also listens
  on `127.0.0.1` or you pass `--target`. A `--target` pointing at the `wg0`
  address stops working when `wg0` is retired: before retiring it, make the
  service listen on `127.0.0.1`, then run `sudo latchet expose del <port>` and
  `sudo latchet expose add <port>`. Incoming connections arrive from
  `127.0.0.1`, which affects `pg_hba.conf`, address allowlists, and logs; pass
  `--proxy-protocol` where supported
  ([PROXY protocol example](../reference/recipe-proxy-protocol.md)).
- **TCP, UDP, and ping only.** Full site-to-site is not supported. To let
  machines behind a router reach one service, open a forward on the router:
  `latchet forward add 10.0.1.10:5432 db:5432`, where `10.0.1.10` is the
  router's address on that network.
- **Exit nodes carry IPv4 only, on Linux, macOS and Windows.**

## Policy

Replace `AllowedIPs` with one `latchet-policy.json` naming exact ports and at
least one `expect: "deny"` test:

```json
{
  "rules": [{"src": ["tag:app"], "dst": ["node:db"], "ports": ["tcp:5432"]}],
  "tests": [
    {"src": "tag:app", "dst": "node:db", "port": "tcp:5432", "expect": "allow"},
    {"src": "tag:app", "dst": "node:db", "port": "tcp:22", "expect": "deny"}
  ],
  "endpoints": []
}
```

If you also migrate routed subnets, add a `"routes"` entry naming an installed
router node (see [Deploy a router node](../reference/recipe-router.md)). Check a
draft locally with `sudo latchet policy draft-check latchet-policy.json` — it
sees only what this node can see, so submit it in **Access** for a network-wide
check. To inspect the **policy in force** (not a draft), run
`sudo latchet policy explain self db tcp:5432` on `app`. See the
[Policy guide](../reference/policy-guide.md).

## Install modes

- **Linux / macOS system install (TUN):** `curl -fsSL https://get.latchet.dev | sh` (add `--no-tun` for a system install without TUN).
- **Windows (PowerShell):** `& ([scriptblock]::Create((irm https://get.latchet.dev/windows)))` (add `-NoTun` to skip TUN, or `-User -LocalProxy` without Administrator rights).
- **Without root on Linux / macOS:** `curl -fsSL https://get.latchet.dev | sh -s -- --user --local-proxy` (or `--user` with `latchet forward add`). `--no-tun` alone is still a system install; without root means `--user`.
- **Inside your app:** link a [Latchet SDK](../reference/install-sdk.md) (Rust, Go, Python, Node.js, Kotlin, Swift).

## Cutover

1. **Check overlaps.** TUN picks `100.127.0.0/16` by default and skips blocks
   already in use ([The local address block](node-networking.md#the-local-address-block)).
   Keep any overlapping routed subnet on `wg0` until ready to switch.

2. **Create one join key per host** on the **Join keys** tab at
   <https://app.latchet.dev>. Give client keys the tag `app`. To share a key
   between hosts with the same tags, raise **Uses**.

3. **Install on `db` and `app`** with their own keys and names:

   ```sh
   # On the database host (paste db's join key)
   read -rs LATCHET_JOIN && export LATCHET_JOIN
   curl -fsSL https://get.latchet.dev | sh -s -- --name db
   unset LATCHET_JOIN

   # On the client host (paste app's join key)
   read -rs LATCHET_JOIN && export LATCHET_JOIN
   curl -fsSL https://get.latchet.dev | sh -s -- --name app
   unset LATCHET_JOIN
   ```

4. **Apply the policy above.** It replaces the whole current policy. Do this before publishing ports: submit it in **Access**, review it and select **Approve and apply**.
5. **Publish on `db`:** `sudo latchet expose add 5432`.
6. **Verify from `app`:**

   ```sh
   sudo latchet status
   sudo latchet peers
   sudo latchet ping db
   sudo latchet doctor --connect db:5432
   ```

7. **Switch clients** from the WireGuard IP to `db.<suffix>:5432`, a custom
   name under **DNS**, or `sudo latchet forward add 15432 db:5432`. To test a
   host on an overlapping routed subnet through a router before cutting the
   subnet over, run `sudo latchet forward add 15432 <host>:5432 --via <router>`.
8. **SSH over `wg0`:** If you use SSH over the old network, first allow
   `tcp:22` from your node (replace the `tcp:22` deny test), run
   `sudo latchet expose add 22`, and log in over Latchet. Retire the old network
   from that session.
9. **Retire `wg0.conf`:** `sudo wg-quick down wg0 && sudo systemctl disable wg-quick@wg0`, then close UDP `ListenPort` if no longer needed.

## Rollback

- **Keep `wg0.conf` intact** during cutover; Latchet does not modify it.
- **Service:** point the client back to the WireGuard IP.
- **Stop and restart Latchet:** `sudo latchet down` keeps state (`sudo latchet logout` removes it). Start a stopped system install again with `sudo latchet up` (Linux and macOS) or `latchet up` in an Administrator PowerShell (Windows). For `--user` installs, run `latchet up` (Linux and macOS); on Windows with `-User` there is no scheduled task, so run the installer again with `-User`.
- **Restore `wg0` if stopped:** `sudo systemctl enable --now wg-quick@wg0`, reopen UDP `ListenPort` if you closed it, and check `sudo wg show` before running `sudo latchet down`.

## Self-hosted

The steps are the same on your own [server](server.md), with these differences:

- The server needs TCP 7300 and UDP/TCP 7301 open.
- A new network starts with one rule that allows everything. Apply your policy
  before you publish a port.
- There is no sign-in page. Create a join key for each host with
  `latchet-server --data /var/lib/latchet admin key create` (`--tags app` sets
  a tag, `--reusable` admits several hosts).
- Submit and apply the policy on the server:

  ```sh
  latchet-server --data /var/lib/latchet admin policy propose latchet-policy.json
  latchet-server --data /var/lib/latchet admin policy apply <id>
  ```
