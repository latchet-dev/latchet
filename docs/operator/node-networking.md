# Node networking and declarative configuration

## TUN routes

Nodes have no IPv4 address on the network. In TUN mode this machine gives each
peer name an IPv4 address of its own, taken from one block of addresses it
keeps for the purpose (the [local address block](#the-local-address-block)).
Applications use the name; the address only has meaning on this machine.

With `--tun`, the device (`latchet0` on Linux and Windows, the next free `utun`
on macOS) gets the address `.1.1` of that block as a host address (`/32`), and
the whole block, a `/16`, is routed through the device. Peers that join or leave
add or remove no route. The block is the only IPv4 range Latchet routes into the
device by itself. IPv6 uses the network's own derived `/48`.

TUN mode only carries traffic of the machine it runs on; install Latchet on every
other machine that needs the network.

Routes for approved route targets are separate system routes. On Linux and Windows
every route Latchet adds has metric 1024, so a route the host already has for
exactly the same destination keeps priority; macOS routes have no metric, so
there the check below is what keeps it. On every platform Latchet does not
add a route that would change the path of something the host already uses: a
route target that overlaps a local network or route, or any route that holds
the default gateway, a name server, the control server or a relay.
`latchet status` and
`latchet doctor` list these as skipped.

### Windows

On Windows the device is a [Wintun](https://www.wintun.net) adapter, the
driver WireGuard uses. TUN mode needs `wintun.dll` in the folder of
`latchet.exe`; the installer's `-Tun` option puts it there (see
[Install](install.md#windows)). Latchet loads it from that folder only, and only
if it is the exact file of the Wintun release the installer downloads; run the
installer again if it reports another file. Start
the daemon from a PowerShell opened as Administrator, or let the installer's
scheduled task run it.

The adapter, its address and its routes exist only while the daemon runs: the
address and routes are set for the running system only, and Windows removes
the adapter when the daemon exits, even when it is killed. Windows TUN mode
always uses the userspace packet stack; `--dns-listen`, `--dns=resolv-conf` and
the exit node are not available.

To send all other traffic through an exit node, run `latchet set exit-node on`
(or `latchet set exit-node <peer>` to pin a specific router from
`latchet exit-node list`); see
[Send all of a machine's traffic through an exit node](../reference/recipe-full-tunnel-linux.md).

## The local address block

The block is a `/16` of IPv4 addresses that exist only on this machine. Latchet
takes the first of these four that nothing else on the host uses:

| Order | Block | Usually taken by |
|---|---|---|
| 1 | `100.127.0.0/16` | Tailscale, carrier-grade NAT addresses, any other route in `100.64.0.0/10` |
| 2 | `198.19.0.0/16` | Clash, mihomo and Surge, which use `198.18.0.0/15` for their fake addresses, on this machine or on the router |
| 3 | `198.18.0.0/16` | the same tools |
| 4 | `10.213.0.0/16` | a company VPN or a local network that covers it |

A block is skipped when a route that does not belong to the TUN device overlaps
it, when an interface address of the host is inside it, or, for the first block,
when Tailscale or another program holds addresses in `100.64.0.0/10`. A block
that contains the default gateway, a system name server, the control server or a
relay is skipped too. When the system's DNS server answers `example.com` with
an address in `198.18.0.0/15`, as a router running a proxy app in fake-ip mode
does, both blocks in that range are skipped. Latchet asks this when TUN mode
starts, and again only after the system's name servers or default gateway
change.

Inside the block:

| Part | Used for |
|---|---|
| `.0.0/24` | the relay hop in `traceroute` |
| `.1.1` | the TUN device itself |
| `.64.0/18` | one address per peer name |
| `.128.0/18` | custom names, service names and the host names of routes |
| `.192.0/18` | connection bookkeeping |
| `.255.53` | the DNS answerer |

The first start picks the block and the node remembers it, together with a
random seed, in its state directory. Each peer name keeps its address across
restarts. A node without a state directory picks again every start.

The addresses are not part of the network and not known to other nodes. Another
machine gives the same peer a different address. Do not copy an address to
another machine, into a configuration file or into a message. Use the name.

`latchet peers --json` shows the address of each peer in this block as
`tun_addr`. `latchet status --json` shows the block as `tun.local_block`.

### When the block is taken

Latchet checks the block again about once a minute while TUN mode runs. If
something now uses it, Latchet waits 2 seconds, checks once more, and moves to
the next free block. It rebuilds the device address, the route, the name table and
the DNS answerer for the new block, and rewrites the hosts block. A peer name
keeps its position inside the block, so the last two parts of its address stay
the same. Running connections drop.

Applications that cached the old address can fail to connect for up to 60
seconds, the DNS lifetime of the answers, and recover on their own after that.

`latchet status` says what happened, and `tun.moves` in `--json` holds the same
sentence. A node that never ran before has no block to leave, so it says "Local
addresses use 198.19.0.0/16 because ..." instead of "moved from". The event stream
of `latchet up --json` has `local_block_moved` for a move and `local_block_chosen`
for that first choice.

```text
tun      Local addresses moved from 100.127.0.0/16 to 198.19.0.0/16 because the interface tailscale0 uses 100.64.0.0/10, which contains 100.127.0.0/16.
```

Examples:

- **Tailscale** is running, so `tailscale0` holds an address in `100.64.0.0/10`.
  Latchet skips `100.127.0.0/16` and takes `198.19.0.0/16`.
- **Clash or mihomo** with fake-ip send `198.18.0.0/15` into their own device.
  Latchet leaves that range alone and takes `100.127.0.0/16`. With Tailscale
  running as well, the first three blocks are taken and Latchet takes
  `10.213.0.0/16`.
- **Docker** has a network whose subnet covers a block, for example one created
  with `docker network create --subnet 100.127.0.0/16 net1`. The containers keep
  their route and Latchet takes the next block.

Latchet does not move back to a block it left, even when that block is free again.

If the machine also has an IPv6 prefix that clashes, Latchet removes the IPv6
address from the TUN device and the names answer with IPv4 only. `latchet status`
says so.

On Linux, the IPv6 addresses of the nodes stay unreachable after the daemon has
stopped, so that programs with open connections do not send to them through
another interface. `latchet uninstall` or a restart of the machine ends that.

### When TUN mode cannot run

If no block is free, the process may not create a TUN device, or the device
cannot be created (no `/dev/net/tun`, no Wintun driver), the node stays online and
opens the [local proxy](local-proxy.md) on `127.0.0.1:7378` instead. If that port
is taken it uses another loopback port. The same happens when the last block is
lost while the node runs.

`latchet up` still exits with 0. `latchet status` says why and where the proxy
is:

```text
tun      TUN is off: this process may not create a TUN device. Apps reach the network through the local proxy at 127.0.0.1:7378.
```

In `--json` the `access` object has `mode` (`tun`, `local-proxy` or `none`),
`wanted`, `reason_code` (`no_free_block`, `no_permission` or `device_failed`),
`reason`, `local_proxy`, `hint` and, for `no_free_block`, `blocked`: each block
and what holds it. The `tun` setting stays on, so the next start tries TUN
mode again. Policy applies to the proxy in the same way as to TUN mode.

## TUN ping and traceroute

With `--tun` or `--tun-userspace`, ICMP and ICMPv6 echo requests to a peer's name
or to its `tun_addr` or `ip6` address work normally; off-network IPv4 destinations
work when covered by a route whose `ports` list includes `icmp`.

`traceroute -n` (or `traceroute -6 -n`) shows 1 hop when direct and 2 hops
(relay, then peer) when relayed. The relay hop shows an address from `.0.0/24` of
the block (IPv4) or `fd81:a0f3:8d5a:3::/64` (IPv6). A connection to an address
inside the block that no name was given is refused at once.

## TUN DNS integration

While TUN mode runs, the node answers DNS queries for the network on the `.255.53`
address of the local address block, routed into the TUN device. `latchet status`
shows the address as `tun.dns_address` in `--json`. `--dns` decides whether the
answerer is also connected to the system resolver; without it, only the hosts file
names the peers, and the answerer can be asked directly (see below).

### Query answers

| Question | Answer |
|---|---|
| `A` for a node name under the network suffix | The address `.64.0/18` of the local block that names this peer |
| `AAAA` for a node name under the network suffix | The peer's `ip6` address |
| `A` for a custom name, service name under the suffix, or routed host name | An address in `.128.0/18` of the local block |
| `AAAA` for a custom name, service name under the suffix, or routed host name | An address in `fd81:a0f3:8d5a:1::/64` when IPv6 is active in TUN mode |
| Any other record type for an existing name | `NOERROR` with empty answer |
| Unknown name under the network suffix | `NXDOMAIN` |
| `PTR` for a local address of a peer, a custom name or the node itself | The full domain name |
| `PTR` for another address in the local block | `NXDOMAIN` |
| Any other name or class | `REFUSED` |

Answers live for 60 seconds. The local addresses belong to the machine that
queried them; do not pass them to another host or embed them in application
payloads.

### Which programs see the names

The daemon writes every peer name, short and full, into a block of the hosts
file (`# latchet[<id>]:` markers), and also connects the answerer to the system
resolver when the machine has a per-domain one. Programs that use the system
(`getaddrinfo`, `getent hosts`, `ping`, `curl`, browsers without their own
resolver) see the names.

Tools that send DNS packets themselves do not read the hosts file and may not use
the per-domain resolver: `dig`, `nslookup`, `host`, and Node.js `dns.resolve4`
(Node's `dns.lookup` is fine). They can report `NXDOMAIN` for a name that works
everywhere else. Query the answerer directly to check it:

```sh
dig @100.127.255.53 db.<suffix> +short
```

Use the `tun.dns_address` shown by `latchet status --json` in place of
`100.127.255.53`. A hosts line that someone else wrote is never changed: the daemon
reports it in `latchet doctor` with the file and the line number. On Linux and macOS,
several nodes on one machine each manage their own marked block in the hosts file
and their own resolver entry. Windows runs one TUN node per machine; a second one
exits before it changes anything.

If the daemon cannot write the DNS configuration, TUN mode keeps running and
`latchet doctor` says what to do.

### Linux resolver integration

The daemon configures the first available host resolver:

1. **systemd-resolved:** configures `resolvectl dns`, `resolvectl domain`, and
   `resolvectl dnssec <device> no` on the TUN device, and runs
   `resolvectl revert` on exit.
2. **NetworkManager (dnsmasq mode):** when `NetworkManager --print-config` shows
   `dns=dnsmasq`, sets `ipv4.dns` and `ipv4.dns-search` via `nmcli device modify`
   and clears them on exit.
3. **dnsmasq on OpenWrt:** adds `uci add_list dhcp.@dnsmasq[0].server=/<domain>/<address>`
   entries, commits and reloads dnsmasq, and removes them on exit.
4. **Fallback:** if none of the above is present, the managed hosts block
   provides node names and exact custom names, but not wildcards or routed host
   names.

Pass `--dns=resolv-conf` to register the answerer directly in `/etc/resolv.conf`
when split DNS is unavailable.

### macOS resolver integration

macOS reads one file per domain from `/etc/resolver`. The daemon writes
`/etc/resolver/<domain>` for the network suffix and every other private domain,
each naming the answerer as its only name server, and deletes the files on exit.
The network suffix's file also lists the suffix as a search domain, so a bare
node name such as `db` resolves to `db.<suffix>`, as it does on Linux.
Every other name keeps using your normal resolver. The files start with a
`# latchet[<id>]:` line, where `<id>` tells the node apart from other nodes on
the machine; a file without it belongs to another program and is left alone, and files a
killed daemon left behind are removed at the next start.
Check with `scutil --dns` or `dscacheutil -q host -a name <node>`.

Browsers configured to use their own DNS-over-HTTPS server bypass the system
resolver and will not see private DNS names unless disabled for those domains.

### Windows resolver integration

The daemon adds one rule to the Windows Name Resolution Policy Table (NRPT)
that sends the network suffix and every other private domain to the answerer,
and sets the network suffix as the DNS suffix of the TUN adapter, so Windows
completes a bare node name such as `db` to `db.<suffix>`. Every other name
keeps using your normal resolver. The adapter does not register its address in
DNS. On exit the daemon removes the rule; the suffix goes with the adapter. The
rule's comment starts with `latchet[<id>]:`, and a rule a killed daemon left behind
is removed at the next TUN start. Check with `Get-DnsClientNrptRule` or
`Resolve-DnsName <node>`. A rule set by Group Policy takes precedence over local
rules; on such a machine the managed hosts block still names the nodes.

### Containers on the same host

Pass `--dns-listen <address>:<port>` (requires system-stack TUN mode) to expose the
same DNS answerer over UDP on a local interface such as a container bridge.
Containers pointing at that address resolve private DNS names and reach the
local addresses it returns through the host's TUN device. Point a container at
that address, not at the `.255.53` address of the block: the block can change,
and the address in `--dns-listen` does not. Give a container only this address as
its DNS server (for Docker, `{"dns": ["172.17.0.1"]}` in `daemon.json`). A name the
network does not own is passed on to the name servers in the host's
`/etc/resolv.conf` (never the address itself), so public names keep working, also in
containers whose resolver asks only the first answer (musl). At most 64 such
queries are in flight, each upstream gets 1.5 seconds, and only sources in private
address ranges are served. `latchet status --json`
shows the address in use as `tun.dns_listen`.

The host has to masquerade what the containers send, as Docker, Podman and
Kubernetes do by default. Without it, the TUN device drops their traffic.

To run Latchet TUN itself inside Docker instead of installing the CLI on the
host, see [TUN mode in Docker](install.md#tun-mode-in-docker) for both host-wide
access (`network_mode: host`) and container-only access
(`network_mode: service:latchet`).

## Declarative node configuration

`latchet up` accepts exposed ports, local forwards, router consent, and
peer-relay hosting preference declaratively through a config file
(`--config <path>` / `LATCHET_CONFIG`), flags (`--expose`, `--forward`,
`--router`, `--relay=on|off`), or environment variables (`LATCHET_EXPOSE`,
`LATCHET_FORWARD`, `LATCHET_ROUTER`, `LATCHET_RELAY`). The same file can also
turn on the [local proxy](local-proxy.md) (`local-proxy`, `LATCHET_LOCAL_PROXY`).

### File and environment formats

A config file is at most 64 KiB (`65,536` bytes) of UTF-8 text in either format:

* **Line format** (default): blank lines and `#` comments are ignored. Each line
  takes the same arguments as the matching CLI command:
  * `expose <ports> [--as <port>] [--target <host>[:<port>]] [--udp] [--proxy-protocol]`
  * `forward <local-port> <target> [--udp] [--via <node>]`
  * `forward --unix <path> <node>:<port>`
  * `router on|off`
  * `relay on|off`
  * `local-proxy [<address>:<port>]`
* **JSON format** (when the first non-whitespace byte is `{`): an object with
  optional keys `expose`, `forward`, `router`, `relay`, and `local_proxy`
  (`true` or an address). Unknown fields are rejected.

In `LATCHET_EXPOSE` and `LATCHET_FORWARD`, separate multiple entries with `;` or
newlines so commas remain available for port lists (`8080,8081`).
`LATCHET_ROUTER` accepts `on`/`off`, `true`/`false`, or `1`/`0`; `LATCHET_RELAY`
accepts `on` or `off`.

### Validation and live reload

The daemon validates initial configuration before registering and exits non-zero
on syntax or conflict errors. While running, `--config` updates (including
Kubernetes ConfigMap mounts) reload automatically without restarting:

* Valid edits add newly declared exposures and forwards, withdraw removed ones,
  and update the router role. The `local-proxy` address is read at start only.
* Exposures and forwards added with `latchet expose add` or `latchet forward add`
  are left untouched.
* Malformed live edits are logged and ignored while active publications keep
  running.

## Health probes and Kubernetes Secret state

* `latchet status --live` exits `0` when the local daemon socket responds and
  the control state is neither `failed` nor `stopped`.
* `latchet status --ready` exits `0` only when the node is registered and has
  received its peer list.

Both commands run directly without a shell for Kubernetes `exec` probes and
Docker `HEALTHCHECK`.

Pass `--state-secret <secret>` (`LATCHET_STATE_SECRET`) in a Kubernetes pod to
persist `node.key`, `state.json`, `node-config.json`, and `server-key-next.json`
in a Kubernetes Secret instead of a PVC.
