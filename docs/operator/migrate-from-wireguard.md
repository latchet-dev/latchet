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
| `wg genkey` / `wg pubkey` + `[Peer]` blocks | Join keys (`LATCHET_JOIN`) + automatic network map | Each node creates its own `node.key`. A join key admits one node by default (`--reusable` to share). |
| Manual key rotation | Remove node or re-join | Removing a node revokes its access on the next network map update. |
| `AllowedIPs = 10.0.0.2/32` | `latchet-policy.json` + `sudo latchet expose add` | Access needs both a published port and a policy rule. |
| `AllowedIPs = 10.20.0.0/24` + gateway `ip_forward`/NAT | `sudo latchet set router on` + policy `routes` | Router forwards in userspace without `ip_forward` or NAT on the gateway (WireGuard clients never needed those; only the gateway did). |
| `Endpoint`, `ListenPort`, `PersistentKeepalive` | Direct QUIC + relay fallback | Nodes are outbound-only. A self-hosted `latchet-server` needs TCP 7300 and UDP/TCP 7301 open ([server guide](server.md)). |
| `wg-quick up wg0` / `down wg0` | Installed service / `sudo latchet down` | `latchet up` runs in the foreground and refuses to start next to an installed service unless `--state-dir` is explicit. See [Rollback](#rollback) to restart the service. |
| `wg show` | `sudo latchet status`, `sudo latchet peers` | `peers` shows `NAME`, `ONLINE`, `PATH`, `RTT`, `PORTS`; `ip6`, `tun_addr`, and `kx` are in `--json`. |
| Static IPs (`Address = 10.x.x.x/24`) | Private DNS names (`<node>.<suffix>`, **Names**) | TUN maps names to a host-local IPv4 block ([Node networking](node-networking.md)). |
| Kernel `wg0` or userspace WireGuard | TUN, `--user --local-proxy`, `latchet forward`, or [SDKs](../reference/install-sdk.md) | WireGuard also runs without root in userspace; Latchet ships built-in no-root proxy, forward, and SDK modes alongside TUN. |

Full CLI options: [Command line reference](../reference/cli.md).

## What to know first

- **The first network starts open.** The first network created in the panel, and
  a network created with `latchet-server init`, start with one allow-all rule
  (`*` to `*` on `*`). Replace it before publishing a port.
- **Policy selectors are `*`, `tag:`, and `node:`.** There are no users or
  groups.
- **Published services default to and see `127.0.0.1`.** `latchet expose add <port>`
  forwards to `127.0.0.1:<port>` unless `--target <host:port>` is given, so a
  service bound only to its `wg0` address is not reachable until it also listens
  on `127.0.0.1` or you pass `--target`. Incoming connections arrive from
  `127.0.0.1`, which affects `pg_hba.conf`, address allowlists, and logs; pass
  `--proxy-protocol` where supported
  ([PROXY protocol example](../reference/recipe-proxy-protocol.md)).
- **TCP, UDP, and ping only; no site-to-site.** Machines behind a router cannot
  open connections back into Latchet.
- **Exit nodes carry IPv4 only, on Linux and macOS.**
- **Self-hosted servers need TCP 7300 and UDP/TCP 7301 open.**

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
sees only what this node can see, so submit in **Access** (or
`latchet-server --data /var/lib/latchet admin policy propose`) for a
network-wide check. To inspect the **policy in force** (not a draft), run
`sudo latchet policy explain self db tcp:5432`. See the
[Policy guide](../reference/policy-guide.md).

## Install modes

- **Linux / macOS system install (TUN):** `curl -fsSL https://get.latchet.dev | sh` (add `--no-tun` for a system install without TUN).
- **Windows (PowerShell):** `& ([scriptblock]::Create((irm https://get.latchet.dev/windows)))` (add `-NoTun` to skip TUN, or `-User -LocalProxy` without Administrator rights).
- **Without root on Linux / macOS:** `curl -fsSL https://get.latchet.dev | sh -s -- --user --local-proxy` (or `--user` with `latchet forward add`). `--no-tun` alone is still a system install; without root means `--user`.
- **Inside your app:** link a [Latchet SDK](../reference/install-sdk.md) (Rust, Go, Python, Node.js, Kotlin, Swift).

## Cutover

1. **Check overlaps.** TUN picks `100.127.0.0/16` by default and skips blocks
   already in use ([The local address block](node-networking.md#the-local-address-block)).
   Keep any overlapping routed subnet on `wg0` until ready to switch, or test
   with `sudo latchet forward add --via`.

2. **Create one join key per host** in `https://app.latchet.dev` or with
   `latchet-server --data /var/lib/latchet admin key create` (pass `--tags app`
   for client keys, or `--reusable` if several hosts share the same tags).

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

4. **Replace the open starting policy** (if present) in **Access** (or `latchet-server --data /var/lib/latchet admin policy propose` and `apply`) before publishing ports.
5. **Publish on `db`:** `sudo latchet expose add 5432`.
6. **Verify from `app`:**

   ```sh
   sudo latchet status
   sudo latchet peers
   sudo latchet ping db
   sudo latchet doctor --connect db:5432
   ```

7. **Switch clients** from the WireGuard IP to `db.<suffix>:5432`, a custom
   name under **Names**, or `sudo latchet forward add 15432 db:5432`.
8. **Retire `wg0.conf`:** `sudo wg-quick down wg0 && sudo systemctl disable wg-quick@wg0`, then close UDP `ListenPort` if no longer needed.

## Rollback

- **Keep `wg0.conf` intact** during cutover; Latchet does not modify it.
- **Service:** point the client back to the WireGuard IP.
- **Stop and restart Latchet:** `sudo latchet down` keeps state (`sudo latchet logout` removes it). Start a system install again with `sudo systemctl start latchet` (Linux), `sudo launchctl kickstart system/com.latchet.daemon` (macOS), or `Start-ScheduledTask -TaskName Latchet` (Windows, in an Administrator PowerShell). For `--user` installs, use `systemctl --user start latchet` (Linux) or `launchctl kickstart gui/$(id -u)/com.latchet.agent` (macOS).
- **Restore `wg0` if stopped:** `sudo wg-quick up wg0` and check `wg show` before running `sudo latchet down`.
