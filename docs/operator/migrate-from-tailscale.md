# Migrate from Tailscale

Run Latchet beside Tailscale on the same host and move one service at a time.
Pointing an app at a new address reconnects it, so keep Tailscale up until each
service checks out.

The default install is a system service, so Linux and macOS commands need `sudo`
(`sudo latchet status`). Omit `sudo` for `--user` installs or on Windows (the
account that ran the installer uses a normal PowerShell).

## Mapping

| Tailscale | Latchet | Notes |
|---|---|---|
| `tailscale login` | `sudo latchet login` | Browser sign-in for `https://app.latchet.dev`; `--no-browser` over SSH. |
| `tailscale up --auth-key=<key>` | `LATCHET_JOIN=<key>` + [installer](install.md#unattended-installs-with-a-join-key) | One node per key by default (`--reusable` to share). `latchet up` runs in the foreground and refuses to start next to an installed service unless `--state-dir` is explicit. |
| `tailscale status` | `sudo latchet status`, `sudo latchet peers` | `peers` shows `NAME`, `ONLINE`, `PATH`, `RTT`, `PORTS`; `ip6`, `tun_addr`, and `kx` are in `--json`. |
| `tailscale ping <peer>` | `sudo latchet ping <node>` | Shows `direct` or `relay:<id>` and RTT. |
| `tailscale serve <port>` | `sudo latchet expose add <port>` | `tailscale serve` is an HTTPS proxy with certificates; `latchet expose` forwards raw TCP or UDP. |
| `tailscale funnel <port>` | **Public ingress**, `--gateway`, or [nginx](../reference/recipe-public-tcp-udp.md) | Hosted ingress is HTTPS-only under **Public ingress**; self-hosted uses `--gateway` and `endpoints`. |
| `--advertise-routes=<cidr>` | `sudo latchet set router on` + `routes` | Needs both the router role and an approved policy route. |
| Exit node | `sudo latchet set router on` + `0.0.0.0/0` route, then `sudo latchet set exit-node on` | IPv4 only, on Linux and macOS. |
| `tailscale down` / `logout` | `sudo latchet down` / `sudo latchet logout` | `down` pauses without deleting state; see [Rollback](#rollback) to restart the service. |
| `tailscale netcheck` | `sudo latchet doctor` | Add `--connect <node>:<port>` to test a peer port. |
| MagicDNS | Private DNS names (`<node>.<suffix>`, **Names**) | No shared IPv4; TUN maps names to a host-local block. See [Give a service a name](../reference/recipe-split-domain.md). |
| `tsnet` | [Latchet SDKs](../reference/install-sdk.md) | Rust, Go, Python, Node.js, Kotlin, Swift. |
| Tailscale SSH | No equivalent | Tailscale SSH signs users in by identity. `sudo latchet expose add 22` forwards SSH, but normal SSH keys or certificates still apply. |

Full CLI options: [Command line reference](../reference/cli.md).

## What to know first

- **A new network starts open.** Panel and `latchet-server init` networks start
  with one allow-all rule (`*` to `*` on `*`). Replace it before publishing a
  port.
- **No users or groups in policy.** Like Tailscale, Latchet is default-deny, has
  no deny rules, and supports policy tests. Selectors are only `*`, `tag:<name>`,
  and `node:<name>`, and access requires both a rule and `latchet expose add`.
- **Published services see `127.0.0.1`.** This affects `pg_hba.conf`, address
  allowlists, and logs. Pass `--proxy-protocol` to `latchet expose add` where
  supported ([PROXY protocol example](../reference/recipe-proxy-protocol.md)).
- **TCP, UDP, and ping only; no site-to-site.** Machines behind a router cannot
  open connections back into Latchet.
- **Exit nodes carry IPv4 only, on Linux and macOS.**
- **Self-hosted servers need their own ports open.** Nodes are outbound-only,
  but `latchet-server` needs TCP 7300 and UDP/TCP 7301 open
  ([Operating the control server](server.md)).

## Policy

Map Tailscale users, groups, and tags to `node:`, `tag:`, or `*`, keep
`"endpoints": []` on the hosted service, and include an `expect: "deny"` test:

```json
{
  "rules": [{"src": ["node:web"], "dst": ["node:api"], "ports": ["tcp:8000"]}],
  "routes": [{"name": "corp-db", "via": "node:router1", "targets": ["10.20.0.0/24"], "ports": ["tcp:5432"], "src": ["node:web"]}],
  "tests": [
    {"src": "node:web", "dst": "node:api", "port": "tcp:8000", "expect": "allow"},
    {"src": "node:web", "dst": "node:api", "port": "tcp:22", "expect": "deny"}
  ],
  "endpoints": []
}
```

Check a draft locally with `sudo latchet policy draft-check latchet-policy.json`
— it sees only what this node can see, so submit in **Access** (or
`latchet-server admin policy propose`) for a network-wide check. To inspect the
**policy in force** (not a draft), run
`sudo latchet policy explain self api tcp:8000`. See the
[Policy guide](../reference/policy-guide.md).

## Running alongside Tailscale

When `tailscale0` uses `100.64.0.0/10`, Latchet TUN mode skips `100.127.0.0/16`
and picks `198.19.0.0/16` (or `10.213.0.0/16` if `198.18.0.0/15` is taken; see
[The local address block](node-networking.md#the-local-address-block)).

- Do not run two exit nodes at once; turn off Tailscale's first.
- Do not advertise the same subnet CIDR from both at once. On Linux, Tailscale
  keeps its routes in table 52, which is consulted first. Cut over one CIDR at a
  time, or test with `sudo latchet forward add --via` or `sudo latchet proxy`.
- To skip TUN: `--no-tun` (still a system install) or `--user --local-proxy`
  (without root). Windows uses the PowerShell installer:
  `& ([scriptblock]::Create((irm https://get.latchet.dev/windows)))` (add
  `-User -LocalProxy` without Administrator rights).

## Cutover

1. **Install and sign in on two hosts**, naming each node:

   ```sh
   curl -fsSL https://get.latchet.dev | sh -s -- --name api   # backend host
   curl -fsSL https://get.latchet.dev | sh -s -- --name web   # client host
   ```

   Confirm each sign-in link and code in a browser (`https://app.latchet.dev`),
   or export a separate `LATCHET_JOIN` key per host first (or a `--reusable`
   key).

2. **Verify both nodes:** `sudo latchet status` and `sudo latchet doctor`.
3. **Replace the open starting policy** in **Access** (or `latchet-server admin policy propose` and `apply`) before publishing ports.
4. **Publish the port on `api`:** `sudo latchet expose add 8000`.
5. **Test from `web`:** `sudo latchet ping api` and `sudo latchet doctor --connect api:8000` (for routed targets, `sudo latchet routes` or `sudo latchet forward add 15432 --via router1 10.20.0.5:5432`).
6. **Point the app** at the Latchet private DNS name (or local forward / SDK), then repeat service by service.

## Rollback

- **Service:** switch the client back to Tailscale and run `sudo latchet expose del <port>` if needed.
- **Exit node:** `sudo latchet set exit-node off`.
- **Pause and restart Latchet:** `sudo latchet down` stops the daemon while
  keeping state. Start the installed service again with
  `sudo systemctl start latchet` (Linux),
  `sudo launchctl bootstrap system /Library/LaunchDaemons/com.latchet.daemon.plist`
  (macOS), or `Start-ScheduledTask -TaskName Latchet` (Windows).
- **Retire Tailscale:** once `sudo latchet doctor` passes, run `tailscale down`
  or `tailscale logout`. Latchet keeps its chosen local block after `tailscale0`
  is removed.
