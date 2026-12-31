# Migrate from Tailscale

Run Latchet beside Tailscale on the same host and move one service at a time.
Pointing an app at a new address reconnects it, so keep Tailscale up until each
service checks out.

The default install is a system service, so Linux and macOS commands need `sudo`
(`sudo latchet status`). Omit `sudo` for `--user` installs or on Windows (a
normal PowerShell works for routine commands under the account that ran the
installer, while `latchet login` and restarting the service after `latchet down`
need an Administrator PowerShell).

## Mapping

| Tailscale | Latchet | Notes |
|---|---|---|
| `tailscale login` | `sudo latchet login` | Prints a browser sign-in link and code for `https://app.latchet.dev` (Administrator PowerShell on Windows). |
| `tailscale up --auth-key=<key>` | `LATCHET_JOIN=<key>` + [installer](install.md#unattended-installs-with-a-join-key) | A key admits one node by default; choose **Uses** when you create it to share it. Bare `latchet up` starts a stopped installed service; pass `--state-dir` to run a separate foreground daemon. |
| `tailscale status` | `sudo latchet status`, `sudo latchet peers` | `peers` shows `NAME`, `ONLINE`, `PATH`, `RTT`, `PORTS`; `ip6`, `tun_addr`, and `kx` are in `--json`. |
| `tailscale ping <peer>` | `sudo latchet ping <node>` | Shows `direct` or `relay:<id>` and RTT. |
| `tailscale serve <port>` | `sudo latchet expose add <port>` | `tailscale serve` is an HTTPS proxy with certificates; `latchet expose` forwards raw TCP or UDP. |
| `tailscale funnel <port>` | **Public ingress**, or [your own nginx](../reference/recipe-public-tcp-udp.md) | **Public ingress** in the panel is HTTPS-only. For raw TCP or UDP, use your own nginx. |
| `--advertise-routes=<cidr>` | `sudo latchet set router on` + `routes` | Needs both the router role and an approved policy route. |
| Exit node | `sudo latchet set router on` on the exit node + `0.0.0.0/0` route, then `sudo latchet set exit-node on` (or `<peer>` from `sudo latchet exit-node list`) on the client | IPv4 only, on Linux, macOS and Windows. Choosing a specific `<peer>` blocks public traffic if that router goes offline. |
| `tailscale down` / `logout` | `sudo latchet down` / `sudo latchet logout` | `down` pauses without deleting state; run `sudo latchet up` (or see [Rollback](#rollback)) to start the service again. |
| MagicDNS | Private DNS names (`<node>.<suffix>`, **DNS**) | No shared IPv4; TUN maps names to a host-local block. See [Give a service a name](../reference/recipe-split-domain.md). |
| `tsnet` | [Latchet SDKs](../reference/install-sdk.md) | Rust, Go, Python, Node.js, Kotlin, Swift. |
| Tailscale SSH | No equivalent | Tailscale SSH signs users in by identity. `sudo latchet expose add 22` forwards SSH, but normal SSH keys or certificates still apply. |

Full CLI options: [Command line reference](../reference/cli.md).

## What to know first

- **Nothing is allowed at first.** A new network starts with no rule. Allow
  each access you need, or select **Can reach every node** when you approve your
  own computer.
- **No users or groups in policy.** Like Tailscale, Latchet is default-deny, has
  no deny rules, and supports policy tests. Selectors are only `*`, `tag:<name>`,
  and `node:<name>`, and access requires both a rule and `latchet expose add`.
- **Published services default to and see `127.0.0.1`.** `latchet expose add <port>`
  forwards to `127.0.0.1:<port>` unless `--target <host:port>` is given, so a
  service bound only to its Tailscale address is not reachable until it also
  listens on `127.0.0.1` or you pass `--target`. A `--target` pointing at the
  Tailscale address stops working when Tailscale is retired: before retiring it,
  make the service listen on `127.0.0.1`, then run
  `sudo latchet expose del <port>` and `sudo latchet expose add <port>`.
  Incoming connections arrive from `127.0.0.1`, which affects `pg_hba.conf`,
  address allowlists, and logs; pass `--proxy-protocol` where supported
  ([PROXY protocol example](../reference/recipe-proxy-protocol.md)).
- **TCP, UDP, and ping only.** Full site-to-site is not supported. To let
  machines behind a router reach one service, open a forward on the router:
  `latchet forward add 10.0.1.10:5432 db:5432`, where `10.0.1.10` is the
  router's address on that network.
- **Exit nodes carry IPv4 only, on Linux, macOS and Windows.**

## Policy

Map Tailscale users, groups, and tags to `node:`, `tag:`, or `*`, keep
`"endpoints": []`, and include an `expect: "deny"` test:

```json
{
  "rules": [{"src": ["node:web"], "dst": ["node:api"], "ports": ["tcp:8000"]}],
  "tests": [
    {"src": "node:web", "dst": "node:api", "port": "tcp:8000", "expect": "allow"},
    {"src": "node:web", "dst": "node:api", "port": "tcp:22", "expect": "deny"}
  ],
  "endpoints": []
}
```

If you also migrate subnet routes, add a `"routes"` entry naming an installed
router node (see [Deploy a router node](../reference/recipe-router.md)). Check a
draft locally with `sudo latchet policy draft-check latchet-policy.json` — it
is a local single-node or offline syntax check and sees only what this node can
see. Run **Check draft** in **Access** (or `POST .../policy/draft-check`) for a
network-wide check that also reports recently observed traffic a narrowing draft
would block. To inspect the **policy in force** (not a draft), run
`sudo latchet policy explain self api tcp:8000` on `web`. See the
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
  `& ([scriptblock]::Create((irm https://get.latchet.dev/windows))) -NoTun`
  (or `-User -LocalProxy` without Administrator rights).

## Cutover

1. **Install and sign in on two hosts**, naming each node:

   ```sh
   curl -fsSL https://get.latchet.dev | sh -s -- --name api   # backend host
   curl -fsSL https://get.latchet.dev | sh -s -- --name web   # client host
   ```

   Confirm each sign-in link and code in a browser (`https://app.latchet.dev`).
   For unattended installs, create a key for each host on the **Join keys** tab
   and export it as `LATCHET_JOIN` first.

2. **Verify both nodes:** `sudo latchet status` and `sudo latchet doctor`.
3. **Apply the policy above.** It replaces the whole current policy. Do this before publishing ports: submit it in **Access**, review it and select **Approve and apply**.
4. **Publish the port on `api`:** `sudo latchet expose add 8000`.
5. **Test from `web`:** `sudo latchet ping api` and `sudo latchet doctor --connect api:8000`.
6. **Point the app** at the Latchet private DNS name (or local forward / SDK), then repeat service by service.

## Rollback

- **Service:** switch the client back to Tailscale and run `sudo latchet expose del <port>` if needed.
- **Exit node:** `sudo latchet set exit-node off`.
- **Pause and restart Latchet:** `sudo latchet down` stops the daemon while
  keeping state. Start a stopped system install again with `sudo latchet up`
  (Linux and macOS) or `latchet up` in an Administrator PowerShell (Windows).
  For `--user` installs, run `latchet up` (Linux and macOS); on Windows with
  `-User` there is no scheduled task, so run the installer again with `-User`.
- **SSH over Tailscale:** If you use SSH over the old network, first allow
  `tcp:22` from your node (replace the `tcp:22` deny test), run
  `sudo latchet expose add 22`, and log in over Latchet. Retire the old network
  from that session.
- **Retire Tailscale:** once `sudo latchet doctor` passes, run
  `sudo tailscale down` (wait to run `sudo tailscale logout` until everything
  works). To go back, run `sudo tailscale up`. Latchet keeps its chosen local
  block after `tailscale0` is removed.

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
- `tailscale funnel` for raw TCP: a node started with `--gateway` serves the
  policy's `endpoints` (see
  [Policy guide](../reference/policy-guide.md#self-hosted)).
