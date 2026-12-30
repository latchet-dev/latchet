<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Command line reference

The `latchet` binary is both the command line tool and the daemon. Every command
accepts these global flags:

| Flag | Meaning |
|---|---|
| `--json` | Print one JSON object instead of human text. Every value below is the JSON form. |
| `--state-dir <dir>` | State directory for the daemon socket and node identity (also read from `LATCHET_STATE_DIR`). `latchet up` defaults to the platform user state directory, and refuses to start a second daemon when a system (`/var/lib/latchet` on Linux/macOS, `%ProgramData%\Latchet\state` on Windows) or per-user (`~/.latchet`, `%LOCALAPPDATA%\Latchet\state`) installation is already present unless `--state-dir` is explicit. Client commands (`status`, `login`, `down`, `logout`, and others) prefer a running daemon and otherwise default to an installed per-user or system service directory (even when empty or deleted) when `--state-dir` is omitted. |
| `--join <key>` | Join key, in the full form or the short `latchet1_` form. Prefer the `LATCHET_JOIN` environment variable; the flag reads it by default. `--join -` reads the key as one line from standard input, so it is not on the command line. |

With `--json`, an error is one object printed on standard output, with exit
status 1. That includes command-line argument and subcommand parse errors, which
report `invalid_argument`. Without `--json`, an error goes to standard error with
exit status 1, except that a parse error prints the usage text and exits with 2.

```json
{
  "code": "not_running",
  "message": "...",
  "hint": "...",
  "docs_url": "..."
}
```

`docs_url` is the troubleshooting section for that code. Without `--json` the
same link is the last line, `docs: URL`. Branch on `code`, never on the message.

At startup, `latchet up` exits with status 78 for `join_secret_required`,
`state_old`, `state_corrupt`, `node_removed` or `node_expired`. The systemd
unit leaves the service stopped.

## Daemon

Sign in with your Latchet account from the browser:

```sh
latchet login --state-dir /tmp/state-api            # prints a link and a code on stderr
latchet login --no-browser --json                   # pending, approved, then saved for an installed service
```

`latchet login` asks the hosted service for a link and a code. It opens the
link in the browser when the session has one (never over SSH) and waits until
the person signs in, picks the network and confirms. Then it starts the node
with TUN by default for a fresh, persistent login as root or Administrator
unless you request a local proxy. When a system or per-user service is
installed and `--state-dir` is omitted, it saves the node identity in that
service's state directory and starts the service if permitted (otherwise
printing the start command). Login passes the name and saves `--tun` (with
automatic DNS), `--local-proxy`, `--router`, `--gateway` and `--relay` across
service restarts. Put other startup options in the service command or use
a separate `--state-dir` to run in the foreground. The join key is used
once and is never printed.

Foreground login takes the options of `latchet up`. Both modes accept

* `--server <url>` (`LATCHET_LOGIN_SERVER`, default `https://app.latchet.dev`).
* `--no-browser`: print the link and code instead of opening the browser.
* `--network <network-id>`: the network the person copied the command from. The
  confirmation page selects it and the person still confirms. A network the
  person cannot use is ignored and the page lets them choose.

Without `--name` the node gets the name chosen in the browser. `latchet login`
takes no `--join`, except to
[add another network](#several-networks).

With `--json` the first line has `"login":"pending"`, `verification_uri`,
`verification_uri_complete`, `user_code` and `expires_in`. The second has
`"login":"approved"`, `network` and `node`. This confirms browser approval.

When login saves the identity for an installed service, a third line reports
`"login":"saved"`, `network`, `node`, `state_dir` and `service_started`.
If `service_started` is false, login still exits successfully and the line
includes `start_command`. Run that command to start the service.

It stops with an error when:

* the person refuses (`forbidden`);
* the code runs out (`timeout`; run it again);
* the service is rate limiting (`rate_limited`);
* the server is self-hosted (`unsupported`; self-hosted servers use join keys).

For unattended hosts, containers, CI or self-hosted servers, set `LATCHET_JOIN`
and run `latchet up`:

```sh
latchet up --name api --state-dir /tmp/state-api
```

`latchet up` runs the daemon in the foreground. `--name` is a requested name on
the first registration: in an unlocked network, if another node already holds
that name, the control plane assigns a numbered suffix (such as `api-2`) and
logs a warning; in a locked network, a collision fails with `name_taken`. Once
connected, it prints the network it joined. If the daemon is waiting for
`--join-file`, write the join key to that file. To sign in with a browser,
stop the daemon with `latchet down` first. Run `latchet login` in the same
state directory.
When `--state-dir` and `LATCHET_STATE_DIR` are omitted and a registered system
or per-user service is installed and stopped, bare `latchet up` starts that
service and waits for the node to start (noting if the service is disabled at
boot). If the installed service is already running, not logged in, or passed
foreground-only flags (such as `--ephemeral`, `--config`, `--expose`,
`--forward`, or `--join`), `latchet up` exits non-zero instead of starting a
second daemon; pass `--state-dir` explicitly if you want a separate foreground
daemon.

From another terminal, use the same state directory to inspect or stop a CLI
daemon (embedded SDK nodes run inside their host application without a
`daemon.sock`, so CLI commands pointed at an SDK state directory report
`not_running` and name the running SDK process instead of inspecting or stopping
it):

```sh
latchet status --json --state-dir /tmp/state-api
latchet status --live --state-dir /tmp/state-api    # exit 0 while daemon is healthy
latchet status --ready --state-dir /tmp/state-api   # exit 0 when the node can reach peers
latchet version --json                              # print version and commit (same as --version --json)
latchet completion bash                             # print bash completion script (eval "$(latchet completion bash)")
latchet completion zsh                              # print zsh completion script (eval "$(latchet completion zsh)")
latchet completion fish                             # print fish completion script (latchet completion fish | source)
latchet completion powershell                       # print PowerShell completion script (latchet completion powershell | Out-String | Invoke-Expression)
latchet peers --json --state-dir /tmp/state-api
latchet services --json --state-dir /tmp/state-api
latchet down --state-dir /tmp/state-api
latchet logout --state-dir /tmp/state-api           # leave the network, then stop
latchet update                                      # move this machine to the latest release
latchet update --dry-run                            # preview the target release without updating
latchet uninstall                                   # remove service and binary, keep state
latchet uninstall --purge --yes --json              # also log out and delete state/config
```

In containers and Kubernetes, declare these at startup:

* `--config <file>` (`LATCHET_CONFIG`): line-based config (`expose ...`,
  `forward ...`, `router on|off`, `relay on|off`, `local-proxy [<address>:<port>]`) or JSON (`"local_proxy"`, `"relay"`),
  watched for live reloads (including Kubernetes ConfigMap updates) without
  restarting. The `local-proxy` address is read once, at start.
* `--expose <spec>` (`LATCHET_EXPOSE`) and `--forward <spec>` (`LATCHET_FORWARD`):
  repeatable CLI flags or semicolon/newline-separated environment variables with
  the arguments of `latchet expose add` and `latchet forward add`.
* `LATCHET_ROUTER`: `on`/`off` (`true`/`false`, `1`/`0`).
* `--relay <on|off>` (`LATCHET_RELAY`): enable or disable peer-relay hosting at
  start (default `on` for daemons). This option overrides `relay` in the config
  file, including after a reload.
* `--join-file <file>` (`LATCHET_JOIN_FILE`): on the first start, wait for a
  mounted Secret file to become non-empty.
* `--state-secret <secret>` (`LATCHET_STATE_SECRET`, optional
  `--state-secret-namespace` / `LATCHET_STATE_SECRET_NAMESPACE`): persist node
  state in a Kubernetes Secret instead of a volume.

### Several networks

One device can be in up to 8 networks at once. Run `latchet login` again while
the node runs, or join with a key:

```sh
latchet login                                       # sign in and add another network
latchet login --join -                              # add one: paste the join key
latchet status                                      # one section per network
latchet ping db.beta-owl                            # the full name says which network
latchet expose add 5432 --network beta-owl
latchet logout --network beta-owl                   # leave only this one
latchet logout --all                                # leave every network and stop
```

`--network` takes the network's suffix, or its ID when two networks have the
same suffix. `status`, `peers`, `services`, `routes`, `admin stats`, and
`request --list` show one section per network without it (`--json` keeps the
first network's fields at the top level and includes every network under
`networks`). `events` prefixes each line with `[<suffix>]` on a multi-network
host and accepts `--network` to filter by one network before `--count` is
applied. `policy explain` and `policy draft-check` accept `--network` and print
`network: <suffix>` on a multi-network host; without `--network`, `policy
explain` infers the network from a qualified `src` or `dst` name. `ping` and
`nc` take the network from a full name; a short one is looked up in the network
that was joined first unless `--network` names another. Adding or
removing with `expose` and `forward`, submitting with `request`, and `set
exit-node` use the network that was joined first unless `--network` or a full
target name picks another. The same goes for ports, forwards and
the router role from a config file, the environment or the flags of `up`: once
the device has left that network they are not used, and the log says so. `logout` asks for `--network` or `--all`. A program that already sends UDP to
a subnet of a network goes on sending when you leave it, and then in clear over
the ordinary network: close it first. Joining or leaving
a network does not interrupt the others. On Windows, adding one to the system
service needs an administrator.

A name or an address belongs to one network. When two networks claim the same,
the one joined first has it:

* a short name such as `db` always means the first network;
* a subnet route that overlaps a route of an earlier network is not used;
* what this device serves as a router or an exit node is not routed into another
  network;
* a public address of a control server or a relay of a later network goes there
  directly once the server has proved its key, also when a route of an earlier
  network covers it. Until then the connection goes through that route;
* the outbound proxy in `LATCHET_PROXY` or `HTTPS_PROXY` is not routed into a
  network;
* while an exit node carries the traffic, only its network gives routes to
  public addresses;
* a network whose suffix equals or contains that of an earlier one has no names
  on this device. Use node keys there.

When a server has another key than before, `latchet status` says so and the node
keeps trying. If its administrator set up a new server, run
`latchet logout --network NAME --force`, then join again with a new key. This
also works while the node is stopped. A Wi-Fi or company network that inspects
connections causes the same message: try another network before you leave.

`latchet status` and `latchet doctor` list what does not work and which network
has it. A network whose server is away keeps what it has. If its exit node was in
use, public addresses stay unreachable until the network is back or you run
`latchet set exit-node off`. When you leave the network of the exit node, no
other exit node takes over until you choose one. To change the order,
leave a network and join it again.

With the outbound proxy on this machine, also in a container or a virtual
machine, the exit node carries what the proxy sends:

- After a restart, public addresses go the ordinary way until the network of the
  exit node is connected. The proxy needs that to connect.
- When the connection is lost later, public addresses stay unreachable, and the
  proxy may not get through either. If `latchet status` says so for more than a
  minute, run `latchet set exit-node off`, wait until the network is connected,
  then run `latchet set exit-node on`.

An exit node carries what no network has a name or a route for. While it
does, no other network gives routes to public addresses, but their names still
lead to them, also names under public domains. When its network stops offering
it, those routes are used again, and other public addresses go the ordinary way.

Nodes of one network cannot reach another network through this device. Each
network has its own node key and its own list of published ports. The operators
of two networks can still see the same public IP address.

Only the network joined first can use this device as a router or a gateway.
`--ephemeral`, `--state-secret` and `--cross-org-dir` work with one network.

With `--json`, the fields are those of the first network, and `networks` has one
entry per network with its `id` and `suffix`. `networks` is only there when the
device is in several. `expose list` and `forward list` stay one list: each entry
names its network, and one that is away has an entry with an `error`.

### Settings

Change a setting of a node with `latchet set <setting> <value>`:

```sh
latchet set router on --state-dir /tmp/connector1     # no restart needed
latchet set router off --state-dir /tmp/connector1    # refuses from the next request
latchet set relay off                                 # stop peer-relay hosting immediately
latchet set relay on                                  # re-enable peer-relay hosting
latchet set tun on
latchet set exit-node on                              # this machine's traffic through an exit node
latchet set exit-node <peer>                          # pin this machine's traffic to one exit node
latchet set exit-node auto                            # return to automatic exit node selection
latchet set exit-node <peer> --network <suffix>       # use an exit node from another joined network
latchet exit-node list                                # list approved exit nodes and their status
latchet exit-node list --network <suffix>             # list approved exit nodes in another joined network
latchet set gateway on
latchet set local-proxy on                            # or off, or 127.0.0.1:<port>
```

The six settings are `router`, `relay`, `tun`, `exit-node`, `gateway` and `local-proxy`. A persistent node
saves them in its state directory and keeps them across restarts. `router`, `relay` and `exit-node` switch at once
without restarting the daemon (`relay` defaults to `on` for eligible daemons; setting `relay off`
tears down hosted peer-relay sessions immediately and cannot be overridden by an administrator).
The other three make the daemon start the node again inside its own process, which
takes a few seconds and keeps the identity of the node. If the new setting cannot
start, for example because there is no permission for TUN, the node goes back to
the previous settings and `latchet set` prints why. `tun` and `gateway` need the
permission the installer grants with `--tun` and `--gateway`. A setting that the
start command (`latchet up --tun`, `--exit-node`, `--gateway`, `--router`, `--relay`, `--local-proxy`,
`LATCHET_ROUTER`, `LATCHET_RELAY`, `LATCHET_LOCAL_PROXY`) or the `--config` file declares wins at
every start, and `latchet set` refuses to change it; change it where the node is
started. With no daemon running, `latchet set` saves the setting for the next start.

`exit-node` sends the traffic of this machine that no more specific route claims
through the router of an approved route to `0.0.0.0/0`. It is off until you turn
it on, needs TUN mode, and works on Linux, macOS and Windows. Pass `on` or `auto` for
automatic selection (following policy order across approved exit routes), or pass
a peer name or node ID to pin a specific exit node. When the device is in
several networks, pass `--network <suffix>` (or network ID) to choose or list
exit nodes from that network; the machine still uses at most one exit at a time.
Run `latchet exit-node list` to see the approved exit nodes, whether each is
online and forwarding, and which one is active or pinned. When a specific exit
node is chosen, the daemon keeps the exit rules installed if that router goes
offline, stops forwarding, or loses its route so public traffic is blocked
instead of failing over or leaving directly (if TUN mode or socket marking
fails at start, traffic goes out directly). `latchet
proxy` also honors the chosen exit node. While `exit-node` is on, `latchet
status` shows an `exit` line that names the router, or says why the exit node
does not work. While it is off and such a route exists, `latchet routes` prints
the command that turns it on. See
[Recipe: send all of a machine's traffic through an exit node](recipe-full-tunnel-linux.md).

On a node started with `--ephemeral`, `latchet set` can change `router`,
`exit-node` and `relay` until the node stops. Pass `--tun`, `--gateway` or `--local-proxy` at
startup.

`latchet status` prints one line with the current values, for example
`settings router off, tun off, exit-node off, gateway off, local-proxy off, relay on`, plus a
`relay` line. Both `excluded_admin` and `ineligible` in JSON appear as
`relay    ineligible`. The server checks settings and network conditions.
Sessions share spare bandwidth without a fixed cap. The daemon
prioritizes its own traffic and counts congestion drops in `dropped_congestion`.
A setting declared at
start shows ` (start option)` after its value. In `status --json` they are under
`settings`, with `declared` listing the declared ones and `error` saying why the
last change could not be applied, and aggregate peer-relay counters are under
`peer_relay`.

To start with a setting instead, pass the flag:

```sh
latchet up --name connector1 --state-dir /tmp/connector1 --router
```

Use `--gateway` to serve assigned public ingress entries on a self-hosted
network, or `--ephemeral` to keep the node key in memory.

`up` runs in the foreground (run it under systemd, launchd, or a process
manager). Non-TUN mode needs no root; `--tun` requires root on Linux and macOS
and an Administrator PowerShell on Windows. When TUN mode cannot start, for
example for lack of permission or of a free address block, the node stays online
and opens the local proxy instead; `latchet status` says why. Pass `--dns` with `--tun` to connect the
DNS answerer to the system, so every program resolves the network's names (`--dns=resolv-conf` where split DNS is unavailable,
`--dns-listen <address>:<port>` for containers on the host; neither on Windows),
`--tun-userspace` for the userspace packet stack (always used on Windows), and
`--exit-node[=<peer>]` (Linux, macOS and Windows) to send the traffic no more specific route claims
through an approved exit route, either automatically or pinned to `<peer>` (see
[TUN, DNS and declarative node config](../operator/node-networking.md) and
[Recipe: send all of a machine's traffic through an exit node](recipe-full-tunnel-linux.md)).

Output of `latchet status --json`, trimmed to the fields explained below:

```json
{
  "version": "0.2.7",
  "node": "<node-id>",
  "name": "api",
  "ip6": "fd66:7ced:345f:fe6f:c4bb:5270:641a:4b75",
  "network": {"id": "<network-id>", "suffix": "<suffix>"},
  "control": {"state": "registered"},
  "control_kx": "X25519MLKEM768",
  "ready": true,
  "peers": 2,
  "shared_peers": 0,
  "published": 1,
  "router": false,
  "routes_waiting": ["crm-db"],
  "tun": {
    "device": "latchet0",
    "local_block": "100.127.0.0/16",
    "dns_address": "100.127.255.53"
  },
  "access": {"mode": "tun", "wanted": "tun"},
  "exit_node": {"enabled": true, "state": "active", "router": "gateway1"},
  "settings": {
    "router": false,
    "relay": true,
    "tun": true,
    "exit_node": true,
    "gateway": false,
    "local_proxy": "127.0.0.1:7378"
  },
  "peer_relay": {
    "state": "standby",
    "local_enabled": true,
    "admin_allowed": true,
    "active_sessions": 0,
    "max_sessions": 64,
    "rate_bps": 0,
    "forwarded_bytes_in": 0,
    "forwarded_bytes_out": 0,
    "forwarded_packets": 0,
    "dropped_congestion": 0
  },
  "saved": {
    "expose": [{"proto": "tcp", "overlay_port": 8000, "local": "127.0.0.1:8080"}],
    "forward": [{"local": "127.0.0.1:18000", "node": "api", "port": 8000}]
  }
}
```

Output of `latchet peers --json`, one peer shown:

```json
{
  "peers": [
    {
      "key": "<node-id>",
      "name": "db",
      "ip6": "fd66:7ced:345f:79e4:ca67:f502:90aa:a342",
      "tun_addr": "100.127.86.240",
      "shared": false,
      "online": true,
      "path": "direct",
      "rtt_ms": 3,
      "kx": "X25519MLKEM768",
      "services": [{"proto": "tcp", "port": 5432}]
    }
  ]
}
```

`control.state` is the state of the node's connection to the control service:
`waiting`, `connecting`, `registered`, `reconnecting`, `paused`, `failed` or
`stopped`. `latchet status` prints the same word.
`control_kx` and each peer's `kx` name the key exchange group of the control
connection and of the live session with that peer: `X25519MLKEM768` is the
post-quantum hybrid, `X25519` is the classical group a node or peer without
the hybrid falls back to. `kx` is absent while there is no session.
A peer with `shared` set is a node of another network that this node is shared
with. `shared_peers` counts them. `latchet peers` marks them `(from another
network)`.
`notice` is a message for the person running the node, for example that the
node's protocol version will stop being supported. `latchet status` prints it as
a `notice` line. It is absent when there is nothing to say.

`exit_node.enabled` is the `exit-node` setting and `exit_node.state` what happens:
`off`; `active` when this machine's traffic goes through `router`; `partial` when
another VPN or proxy app takes some of it; `no_route` when no approved exit route
names this node; `not_working` otherwise. `reason` says why for the last three.
`exit_node.mode` is `"off"`, `"auto"`, or `"pinned"`, and when pinned,
`exit_node.pinned_key` carries the pinned router's node ID while `exit_node.router`
names it. With `off`, `router` names the exit node this machine could use, if
there is one.

`ready` is `true` once the node is registered and has the network's list of
peers, which is when it can reach them. Check it instead of the state word.
`status --ready` exits 0 under the same condition.

`down` returns once the daemon has removed its device, routes and names. On a
daemon that is already stopped it succeeds too, and prints
`{"stopped": true, "already_stopped": true}`. After a logout, or after an
administrator removed the node, `status` and the other commands say how to join
again. A removed node that joins the same network again keeps its saved ports,
forwards and settings. If it joins another network, the saved ports and forwards
are gone and the router, gateway and exit node settings are off, unless you
switched them on after the removal. A node that was in a network with a network
lock joins again only from a new state directory.

`services` shows the local proxy by its address only. `latchet proxy` prints the
URLs that hold its token.

`routes_waiting` names routes whose router has not enabled the role (omitted
when empty). `saved` lists the ports and forwards that commands saved (see
[Saved ports and forwards](#saved-ports-and-forwards); omitted when empty). A
command against a stopped daemon fails with `not_running`.

Nodes have no IPv4 address on the network: a node is known by its name, its
node ID and `ip6`. `tun` is present while TUN mode runs. `tun.local_block` is the
block of local IPv4 addresses this machine uses for peer names, `tun.dns_address`
is the DNS answerer inside it, `tun.moves` lists the times this run moved to
another block and why, and `tun.checks.notes` lists name resolution problems
(each with `place`, `did`, `todo` and a `level` of `hint` or `error`). A peer's
`tun_addr` is the address in that block that stands for it on this machine only;
it is absent without TUN mode and not stable across machines or blocks. `access`
says how apps reach the network: `mode` is `tun`, `local-proxy` or `none`,
`wanted` is what was asked for, and when they differ `reason_code`
(`no_free_block`, `no_permission` or `device_failed`), `reason` and `hint` say
why. `access.local_proxy` is the address of the local proxy whenever it runs,
also when it runs because TUN mode is off; status has no other proxy field, and
`latchet local-proxy --json` gives its URLs and DNS. See
[TUN, DNS and declarative node config](../operator/node-networking.md#the-local-address-block).

## Publish, forward, proxy

These examples use the default state directory; pass `--state-dir` if needed.

```sh
latchet expose add 8000                          # the service on 127.0.0.1:8000
latchet expose add 8000 127.0.0.1:8080 --json    # a service on another port
latchet expose add 9000 --udp --json
latchet expose add 8000 --target 127.0.0.1:8080 --proxy-protocol --json
```

Without a target the service is `127.0.0.1` on the same port. The target is the
second argument or `--target`; `--target` accepts `<host>:<port>` (DNS names are resolved per new TCP connection;
UDP requires an IP address). `--proxy-protocol` (TCP only, incompatible with
`--udp`) sends a PROXY protocol v2 header carrying the peer's `ip6`, node name and tags; see
[Recipe: pass Latchet identity to an HTTP proxy](recipe-proxy-protocol.md).

On a client node:

```sh
latchet forward add 18000 api:8000 --json
latchet forward add --unix /tmp/latchet-api.sock api:8000 --json
latchet forward add 15432 --via connector1 10.20.0.5:5432
latchet routes --json
latchet proxy --json
```

`--unix <path>` creates a mode-`0600` Unix stream socket (single target, no
`--via`, not supported on Windows). Treat the URLs from `latchet proxy` as
credentials; see [The proxy address](#the-proxy-address).

When `api` names several replicas, each TCP connection picks an online,
permitted publisher of the requested port. A failed open can try up to three
replicas in total. UDP keeps the same replica while it remains eligible.
Check `replicas` in `latchet status --json` for the last successful choice.
A node name takes precedence over a service name. Only an administrator
can bind a name on a self-hosted server.

### Forwards for other machines on the local network

A printer, or a program on a machine where Latchet cannot be installed, can use
one service of the network through a node on its local network. Put an address of
that node before the port:

```sh
latchet forward add 10.0.1.10:5432 db:5432
latchet forward add 10.0.1.10:53 dns:53 --udp --from 10.0.1.20/32
latchet forward add '[fd00::5]:5432' db:5432
latchet forward del 10.0.1.10:5432
```

Machines that connect to `10.0.1.10:5432` use this node's access: the policy
is checked for the node, and the other end sees the node, not the machine.

- Without `--from`, only the subnet of the address can connect. `--from` replaces
  that with the ranges given (repeatable, at most 16, of the same family as the
  address). It is required for an address that is not private, or whose subnet is
  that one address (`/32`, `/128`).
- A member of the network with a route to the address through another router
  counts as a machine of that local network and can use the forward, whatever the
  policy lets it reach. Use `--from`, or keep the address out of the route.
- The address must be one this machine has. `0.0.0.0`, `::`, link-local IPv6
  (`fe80::/10`) and the node's own address inside the network are refused.
- One source address can hold at most a quarter of a forward's connections or
  UDP flows. A source that is not allowed is refused and logged.
- If the address goes away (a new DHCP lease, another Wi-Fi), the daemon keeps
  running, `forward list` says why the forward is not running, and it starts
  again when the address is back. The default subnet follows the address.
- `forward del`, an address that goes away and a subnet that no longer holds a
  source also end the TCP connections and UDP flows that machine has open.
  Forwards without an address keep open connections after `del`.
- The same works in `--forward`, `LATCHET_FORWARD` and the config file (in
  JSON, the `address` and `from` members). It cannot be combined with `--unix`.

`--forward-bind` is different: it moves every forward without an address and
limits no source. Use it only behind a firewall rule that does, as the
Kubernetes operator does with a NetworkPolicy.

### Direct TCP stream (`nc`)

`latchet nc <host> <port>` pipes `stdin` and `stdout` directly to a peer's
published TCP port over the running daemon without opening a local listening
port, saving a forward, or enabling TUN mode. Errors always go to `stderr` so
`stdout` carries only remote peer bytes. A `--user` service needs no root; with
a system service, the control socket belongs to root (`0600`), so use
`sudo latchet nc`.

```sh
# With a --user service
ssh -o ProxyCommand='latchet nc %h %p' api

# With a system service
ssh -o ProxyCommand='sudo latchet nc %h %p' api
```

Or in `~/.ssh/config` (use `sudo latchet nc %h %p` with a system service):

```text
Host api
    ProxyCommand latchet nc %h %p
```

### Saved ports and forwards

On a node that keeps its state, `latchet expose add` and `latchet forward add` save what
they started in the state directory (`published.json`) and the next start brings
it back, the way it brings back the settings of `latchet set`. After a reboot, an
upgrade or a service restart nothing has to be run again. To stop one and forget
it:

```sh
latchet expose del 8000            # also: latchet expose del 9000 --udp, 47998-48000
latchet forward del 18000          # also: --udp, a list or range, --unix /tmp/latchet-api.sock
latchet expose                     # list the ports this node publishes
latchet forward                    # list the forwards of this node
```

`del` is also `rm` or `remove`, and the lists are also `latchet expose ls` (or
`list`) and `latchet forward ls`. To change the target of an existing published
port or local forward, delete it first and add the new one (for example
`latchet expose del 8000 && latchet expose add 8000 --target 127.0.0.1:9000`, or
`latchet forward del 18000 && latchet forward add 18000 api:8080`).

A node started with `--ephemeral` saves nothing: its ports and forwards last
until the daemon stops. `latchet logout` deletes them with the rest of
the node's state. With `--state-secret` only the files of the Secret survive a
restart, so declare ports there instead.

Ports and forwards declared with `--expose`, `--forward`, `LATCHET_EXPOSE`,
`LATCHET_FORWARD` or `--config` are not saved. They apply from the declaration
at every start, and the declaration is the only place to change them:
`expose del` and `forward del` refuse them. When a saved port or forward uses the
same overlay port or local endpoint as a declared one, `latchet up` stops with
an error that names it and does not pick one. Remove the entry from the
declaration, or start without it and run `expose del` or `forward del`.

`latchet status` prints one `saved` line for each saved entry, and `status --json`
has the same entries under `saved`. A saved forward whose peer is not visible
yet is retried until it starts; a saved port or forward that cannot
start for another reason is logged and kept.

### Every TCP port at once

```sh
latchet expose add all
latchet expose del all
```

`expose add all` publishes every TCP port of the machine, each forwarded to the
same port of `127.0.0.1`. That includes services started later and services that
listen only on `127.0.0.1` because they trust local users, such as a database
without a password. The network policy still decides who may connect, and a new
network's policy allows every node, so check the policy first.

- Nothing is published until you run it. It is saved like any other port and
  comes back at the next start; `expose del all` ends it.
- A port published on its own keeps its own target, and stays published after
  `expose del all`.
- A port nothing listens on is refused as `port_not_published`. So are the ports
  that this node's own `forward`, `proxy` and local proxy listen on.
- Other nodes connect by port number. `latchet peers` and the dashboard list only
  ports published on their own, and only those can be opened to the internet.
- UDP ports, `--target`, `--as` and `--proxy-protocol` are not available with
  `all`; publish those ports one by one.

`'*'` in quotes means the same as `all`. In `expose list --json` it is the entry
`{"proto": "tcp", "all": true, "local": "127.0.0.1"}`, and `services --json` and
`status --json` have `"all_tcp": true`.

### Several ports at once

`expose add` and `forward add` accept comma-separated ports and ascending ranges (up to
64 ports, TCP or UDP per command, all-or-nothing):

- `latchet expose add <ports> [--udp]` (`--target <host>` without port; no `--as`)
- `latchet forward add <ports> <node> [--udp]`
- `latchet forward add <ports> <node>:<ports> [--udp]` (equal lengths; no `--unix`/`--via`)
- `latchet expose del <ports> [--udp]` and `latchet forward del <ports> [--udp]`

```sh
# on gamepc
latchet expose add 47984,47989,48010 --json
latchet expose add 47998-48000 --udp --json
# on the client
latchet forward add 47984,47989,48010 gamepc --json
latchet forward add 47998-48000 gamepc --udp --json
```

`expose add --json` and `forward add --json` print the entry they started. Adding
exactly the same entry again succeeds and adds `"already_exists": true`. With a
list of ports they print an array of entries. `expose --json` and
`forward --json` (the lists) and both `del` commands print an array too:

```json
{"proto": "tcp", "overlay_port": 8000, "local": "127.0.0.1:8080"}
```

```json
{"local": "127.0.0.1:15432", "node": "db", "port": 5432}
```

`expose add --proxy-protocol` adds `"proxy_protocol": true`. `forward add --unix`
adds `"unix": true` and puts the socket path in `local`. `forward add --via`
adds `"via"` and `"target"`:

```json
{
  "local": "127.0.0.1:15432",
  "node": "connector1",
  "port": 5432,
  "via": "connector1",
  "target": "10.20.0.5"
}
```

`latchet routes --json`:

```json
{
  "routes": [
    {
      "name": "crm-db",
      "via": "connector1",
      "targets": ["10.20.0.5", "10.20.0.0/24", "*.corp.internal"],
      "ports": ["tcp:5432"],
      "router_enabled": true,
      "routers": [
        {"name": "connector1", "state": "in_use"},
        {"name": "connector2", "state": "standby"}
      ]
    }
  ]
}
```

`via` is the router the next request goes to first. `routers` lists every
router of the route in the policy's order; `state` is `in_use`, `standby`,
`down` (offline, paused, or a recent request through it failed) or
`router_off` (its router role is off).

`latchet proxy --json`:

```json
{
  "http_url": "http://<token>:<token>@127.0.0.1:41001",
  "socks5_url": "socks5h://<token>:<token>@127.0.0.1:41001",
  "port": 41001
}
```

Use the returned URL directly so the client sends the credentials and uses the correct DNS mode.

### The proxy address

`latchet proxy` prints a loopback proxy URL (HTTP CONNECT and SOCKS5) whose user
name and password are a token. The proxy reaches every destination this node can
reach, including the ones behind a router, so it works as the way to use a
subnet or an exit that another node offers. Programs that store the URL, such as
a proxy app, keep working because the address does not change:

- The port and the token are saved in the state directory (`proxy.json`, readable
  only by its owner, like `node.key`) and come back at every start: a restart, a
  reboot or an upgrade keeps the same URL, and the proxy is already listening
  before `latchet proxy` is run again.
- `latchet proxy --new` gives the proxy a new token on the same port. The old URL
  stops working at once, so run it when the URL may have leaked.
- If the saved port is taken when the daemon starts, the start fails with an
  error that names the port. The address is never moved to another port without
  you knowing; stop the program that holds the port, or delete `proxy.json` to
  get a new address.
- `latchet logout` deletes the file. A node started with `--ephemeral` saves
  nothing: its proxy gets a new address every start.

This is not the `--local-proxy` proxy below. `latchet proxy` needs the token and
carries every destination the node can reach. `--local-proxy` has no password,
sends only private DNS names and networks through Latchet and connects everything
else directly, so it can stay on for all traffic.

## Local proxy for browsers and proxy apps

`latchet set local-proxy on|off|<address>:<port>` (shorthand: `latchet local-proxy on|off|<address>:<port>`), or `latchet up --local-proxy[=<address>:<port>]` (`LATCHET_LOCAL_PROXY`, default
`127.0.0.1:7378`, loopback addresses only) serves HTTP and SOCKS5 on one port
with no password, plus DNS over UDP on the same address. Private DNS names and
networks go through Latchet; every other destination is connected directly from
this machine, so the setting can stay on for all traffic. The same port serves a
proxy auto-configuration script and name lists for Clash, Mihomo, sing-box and
Surge. Every program on the machine can use it, as with `--tun`. In user mode
(non-root, non-ephemeral), when no other system proxy is active, Latchet points
the automatic proxy setting (PAC) at it (per-user on Windows and Linux
GNOME/KDE; machine-wide on macOS) and restores the previous setting on stop; an
existing system proxy is left unchanged. System services, root runs, and
`--ephemeral` nodes do not change system proxy settings.

`latchet local-proxy --env` prints `HTTP_PROXY`, `HTTPS_PROXY`,
`ALL_PROXY=socks5h://...`, `NO_PROXY=localhost,127.0.0.1` and the lower case
names as `export` lines (PowerShell `$env:` lines on Windows):
`eval "$(latchet local-proxy --env)"`. With `--json` it prints
`{"env":{"HTTP_PROXY":"...",...}}`.

```sh
latchet local-proxy --json
```

```json
{
  "enabled": true,
  "address": "127.0.0.1:7378",
  "http_url": "http://127.0.0.1:7378",
  "socks5_url": "socks5h://127.0.0.1:7378",
  "endpoints": {
    "pac": "http://127.0.0.1:7378/latchet/proxy.pac",
    "rules_clash": "http://127.0.0.1:7378/latchet/rules/clash.yaml"
  },
  "dns": {"address": "127.0.0.1:7378", "answers": "placeholder"},
  "system_proxy": {"state": "applied", "backend": "macos"},
  "detected": {
    "system_proxy_is_latchet": true,
    "default_route": {"interface": "en0", "other_tun": false},
    "proxy_apps": [{"app": "mihomo", "config": "/home/me/.config/mihomo/config.yaml"}]
  }
}
```

`endpoints` also lists the name lists for sing-box and Surge and the DNS
settings for Clash, sing-box and Surge. `enabled` is `false` (with a `hint`) when the daemon runs without the option.
`dns.answers` is `mapped` when TUN mode with `--dns` serves the answer. `detected`
only reads the machine. To connect a browser or a proxy app, see
[Use private DNS in the user's browser or proxy app](browser-access.md).

## Request access

Submit a node-side access request for an administrator to review, or check the
status of requests this node already sent:

```sh
latchet request db:5432 --reason "Read-only migration check" --json
latchet request db:5432 --network beta-owl --reason "Read-only migration check" --json
latchet request api.internal:443 --reason "Call billing API" --json
latchet request syslog:514 --udp --reason "Ship audit logs" --json
latchet request --list --json
latchet request --list --network beta-owl --json
latchet request --id <request-id> --json
```

Pass `--network <network>` (by suffix or ID) when the device is in several
networks to target a specific network when submitting or listing requests.
Without `--network` on a multi-network host, `latchet request --list` prints
one `network <suffix>` section per network (and in `--json` puts the first
network's `requests` at the top level with every network under `networks`), and
`latchet request --id <request-id>` labels the matching network in text and JSON
output.

A request never changes the active policy on its own. When an administrator
approves a request, the server creates a policy proposal that still goes through
human review and approval. When an administrator denies a request, the node
receives an `access_request` event and `latchet request --list --json` reports
`status: "denied"` along with any administrator `note`.

`latchet request db:5432 --reason "Read-only migration check" --json`:

```json
{
  "id": "ar_01j9x7k2m4p8q3r6s5t1v0w2yz",
  "target": "db",
  "proto": "tcp",
  "port": 5432,
  "reason": "Read-only migration check",
  "status": "pending",
  "deduplicated": false,
  "created_at": 1760000000,
  "expires_at": 1760604800
}
```

`latchet request --list --json` returns `{"requests": [...]}` with each entry's
`id`, `target`, `proto`, `port`, `reason`, `status` (`pending`, `approved`,
`denied`, or `expired`), optional `note`, `created_at`, `expires_at`, and
optional `decided_at`.

## Observe

```sh
latchet ping api --json
latchet ping api -c 5
latchet ping api --until-direct
latchet ping api --timeout 2s
latchet events --json
latchet events --count 50 --json
latchet events --network beta-owl --count 20
latchet events --follow
latchet doctor --json
latchet doctor --json --connect api:8000
latchet doctor --report
latchet doctor --report /tmp/latchet-diag.json
latchet doctor --report -
```

`ping` sends one request by default; pass `-c N` (`--count N`) to repeat it `N`
times, one second apart. Pass `--until-direct` to stop as soon as a reply
arrives over a `direct` path; `--until-direct` defaults to 10 pings when `-c` is
omitted and exits 1 with `timeout` if none of the pings is direct (Ctrl-C exits
0). Pass `--timeout <DURATION>` (`ms`, `s`, or `m` suffix, such as `500ms`,
`5s`, or `1m`) to bound each ping. In human output, when more than one ping
runs, `ping` prints a trailing summary line
(`N replies, rtt min/avg/max = min/avg/max ms`). With `--json`, the default
single ping prints one JSON object and multi-ping runs print one JSON object per
line with no summary line. Multi-ping runs stop at the first request that fails.
`ping` of a node that is offline fails with `peer_unreachable`, and `ping` of
this node itself fails with `invalid_argument`.

In `events`, a connection has `direction`: `outbound` when this node opened it
and `inbound` when the peer did. On a multi-network host, text output prefixes
each event line with `[<suffix>]`, and `--network <network>` filters events on
the daemon before applying `--count` while keeping `--follow` synchronized with
the event stream.

`latchet ping db --json`:

```json
{"node": "<node-id>", "name": "db", "path": "relay:r1", "rtt_ms": 21, "elapsed_ms": 34}
```

`latchet events --json`:

```json
{
  "events": [
    {
      "seq": 7,
      "ts": 1760000000,
      "kind": "connection",
      "node": "<node-id>",
      "name": "db",
      "proto": "tcp",
      "port": 8000,
      "result": "allowed",
      "direction": "inbound"
    }
  ],
  "last_seq": 7
}
```

Additional commands: `latchet admin stats [--network <network>] --json` reads
local daemon UDP drop counters (on a multi-network host without `--network`, it
prints one `network <suffix>` section per network, and `--json` includes every
network under `networks`); `latchet cross-org keygen`, `draft`, `inspect`, `sign`, and `revoke`
manage offline cross-organization authorization keys, bodies, signatures, and
revocation lists. `keygen` never replaces an existing
file (see
[Recipe: cross-organization access through a connector](recipe-cross-org.md));
`latchet audit verify` verifies an exported self-hosted approval log offline
(see [Verify an approval log](../audit.md)).

## Doctor

`doctor` runs `token`, `control`, `proxy`, `relay`, `path`, `policy`,
`services`, and optional `connect:<node>:<port>` checks, plus `routes`/`router`,
`exit-node`, `tun-*`, and `local-proxy`/`proxy-app` checks when those features are active
(exit status 1 on failure; see [The checks](../troubleshooting.md#the-checks-latchet-doctor---json-runs)).
When relays are configured in the network map, `doctor` probes every relay
concurrently and prints a `Relays:` list (one line per relay with reachability
and round trip, fastest reachable first) alongside the `relays` array in
`--json` and `--report` (each entry has `id`, `reachable`, and `rtt_ms` when
reachable; omitted when no relays were probed):

```json
{
  "ok": true,
  "mode": "daemon",
  "relays": [
    {"id": "r1", "reachable": true, "rtt_ms": 14},
    {"id": "r2", "reachable": false}
  ],
  "checks": [
    {"name": "token", "verdict": "ok", "message": "...", "hint": ""},
    {"name": "control", "verdict": "ok", "message": "...", "hint": ""}
  ]
}
```

`--connect <node>:<port>` tests reaching another peer across the network (not this node itself; run `latchet services` to verify a local port). It automatically probes UDP when the peer publishes only UDP on that port; pass `udp:<node>:<port>` or `tcp:<node>:<port>` to force a transport protocol.

Pass `--report [<path>]` to print the normal human summary and write a redacted
diagnostic JSON file (default `latchet-doctor-report.json`, mode `0600`
owner-only, capped at 256 KiB; never sent over the network). Pass `--report -`
to write the diagnostic JSON directly to stdout without creating a file (for a
system install, `sudo latchet doctor --report - > latchet-doctor-report.json`).

## Policy diagnostics

Inspect policy decisions and validate drafts locally against the running daemon's network map:

```sh
latchet policy explain <src> <dst> tcp:<port>          # human summary of verdict, publication, and reason
latchet policy explain self db tcp:5432 --network beta-owl
latchet policy explain self db tcp:5432 --json         # structured ExplainView JSON
latchet policy draft-check latchet-policy.json --json  # validate draft, run self tests, and diff locally
latchet policy draft-check latchet-policy.json --network beta-owl
cat latchet-policy.json | latchet policy draft-check - --json
latchet policy draft-check --offline latchet-policy.json --json                   # validate syntax and schema without a daemon
latchet policy draft-check --offline --nodes nodes.json latchet-policy.json --json # also run self tests against fixture nodes
```

On a multi-network host, pass `--network <network>` to select which network's
map to evaluate; both `policy explain` and `policy draft-check` print
`network: <suffix>` in text output and include a `network` object in `--json`.
Without `--network`, `policy explain` infers the network from a qualified `src`
or `dst` name (such as `db.beta-owl`) before falling back to the first network.

Both commands are strictly read-only and advisory: they evaluate only what this node can observe from its local network map (peers and routes visible to this node). `latchet policy draft-check` exits 0 when `valid` is `true` and 1 when `valid` is `false`. Pass `--offline` to validate raw policy bytes without a running daemon; offline mode runs `latchet-policy` validation (including duplicate JSON keys, expired endpoints, and route self-routing, assuming the default endpoint listen port range `1024..=65535`), skips live netmap diffing, and reports `widening: unknown`. Add `--nodes <file>` (a JSON array of `{"name": "...", "tags": [...]}` objects) to also check `node:` selector existence, gateway `gateway` tags, compiled per-pair limits, and embedded self tests against the fixture nodes (without `--nodes`, those node-dependent checks are skipped; `shared:` destinations are treated as inactive shares since fixtures cannot describe shares). When connected to a daemon, it prints `widening: yes` only when it observes added local access, or a declared route or public ingress that affects this node and is not already in force. A declared route or public ingress that does not affect this node, or is already in force, prints `widening: unknown`. For an authoritative network-wide check, submit a proposal on the hosted service or run `latchet-server --data <dir> admin policy explain` on a self-hosted control host.

## Update

```sh
latchet update                                      # to the latest release
latchet update --version 0.2.7                      # to a given release
latchet update --dry-run                            # preview without updating or restarting
latchet update --dry-run --json                     # structured preview for scripts
```

It checks the signature of the release against the release keys in the program,
then runs the installer of that release, which restarts the node. If the
signature does not verify, nothing changes. The node keeps its identity, settings and published ports. When the latest
release is already installed, nothing changes and the node keeps running. A
system install needs root, so `sudo` may ask for your password; in a script, run
the command as root.

Pass `--dry-run` to preview the current version, target version, install scope,
and whether an update would run. `--dry-run` skips root elevation, installer
downloads, and node restarts, and exits 0.

Connections through the node end when it restarts. On Linux and macOS the update
goes on even if your SSH session is one of them; connect again after a few
seconds.

When the control plane knows a newer release, `latchet status` names it and
prints the command (`update_available` in `--json`, absent when there is none).

Releases before 0.2.7 cannot be installed this way; use the installer for them.

Only an installation made by the installer can update itself. Anything else,
such as a container, answers `unsupported`; pull the new image there.

Output of `latchet update --json`:

```json
{"from": "0.2.7", "to": "0.2.8", "updated": true}
```

`updated` is `false` when the latest release already runs, or when the installer
failed; the command then exits with a non-zero status. What the installer prints
goes to standard error.

Output of `latchet update --dry-run --json`:

```json
{"from": "0.2.7", "to": "0.2.8", "updated": false, "dry_run": true, "would_update": true, "scope": "system"}
```

`scope` is `"system"` or `"user"`, `would_update` is `false` when the target
version already runs, and `updated` is always `false`.

## Uninstall

`latchet uninstall` removes a Latchet installation on Linux, macOS, or Windows:

```sh
sudo latchet uninstall                              # system install (keeps state directory)
latchet uninstall                                   # auto-detects per-user or system install
latchet uninstall --user --purge --yes --json       # non-interactive purge with JSON output
```

Options:

* `--user` / `--system`: pick the per-user or system-wide installation explicitly
  instead of auto-detecting.
* `--purge`: log out of the network and also delete the state directory and
  installer configuration (such as `/etc/latchet`). Without `--purge`, the state
  directory (node identity and settings) is kept and its path is printed.
* `--yes` (`-y`): skip the interactive confirmation prompt (required with
  `--json` and in non-interactive shells).
* `--state-dir <dir>`: override the state directory (validated against system,
  home, and non-Latchet directories).

It stops and removes the background service (systemd unit, launchd plist, or
Windows scheduled task), disconnects the node, restores any system proxy setting
Latchet changed, cleans up TUN DNS and routing leftovers, and deletes the
`latchet` binary. Symbolic links and files not installed by Latchet are left
untouched and listed under `skipped`. When a system-wide uninstall lacks root or
administrator privileges, it exits with `permission_denied` and prints how to
run with `sudo` or an Administrator PowerShell without escalating privileges
itself.

Output of `latchet uninstall --yes --json`:

```json
{
  "scope": "user",
  "purge": false,
  "uninstalled": true,
  "nothing_to_do": false,
  "daemon_stopped": true,
  "logged_out": false,
  "service_removed": true,
  "system_proxy": "restored",
  "tun_cleaned": false,
  "binary_removed": true,
  "binary_deferred": false,
  "state_dir": "/home/me/.latchet",
  "state_dir_kept": true,
  "state_dir_removed": false,
  "config_dir_removed": false,
  "removed": ["/home/me/.config/systemd/user/latchet.service", "/home/me/.local/bin/latchet"],
  "skipped": [],
  "warnings": []
}
```
