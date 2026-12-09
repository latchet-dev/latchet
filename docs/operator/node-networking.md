# Node networking and declarative configuration

## TUN routes

With `--tun`, the device (`latchet0` on Linux and Windows, the next free `utun`
on macOS) gets this node's Latchet IP as a host address (`/32`), and each peer's Latchet
IP gets its own host route through the device. Peers that join or leave add or
remove their route. No range is routed for the overlay, so the rest of
`100.64.0.0/10` (or of the range your network uses) keeps the path it had. The only ranges Latchet routes into
the device by itself are its reserved ones in `100.127.0.0/16` (below). IPv6
uses the network's own derived `/48`.

Routes for approved route targets are added the same way. On Linux and Windows
every route Latchet adds has metric 1024, so a route the host already has for
exactly the same destination keeps priority; macOS routes have no metric, so
there the check below is what keeps it. On Linux and macOS, Latchet does not
add a route that would change the path of something the host already uses: a
peer address the host already has a host route or address for, a route target
that overlaps a local network or route, or any route that holds the default
gateway, a name server, the control server or a relay. `latchet status` and
`latchet doctor` list these as skipped. Windows does not run this check, and
`latchet doctor` says so.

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
`--exit-node` are not available.

To send all other traffic through an exit node, see
[Recipe: send all of a machine's traffic through an exit node](../reference/recipe-full-tunnel-linux.md).

## TUN ping and traceroute

With `--tun` or `--tun-userspace`, ICMP and ICMPv6 echo requests to overlay
IPv4/IPv6 addresses work normally; off-network IPv4 destinations work when
covered by a route whose `ports` list includes `icmp`.

`traceroute -n` (or `traceroute -6 -n`) shows 1 hop when direct and 2 hops
(relay, then peer) when relayed. Representative relay addresses come from
`100.127.0.0/24` (IPv4) and `fd81:a0f3:8d5a:3::/64` (IPv6); `100.127.0.0/24`
and the top half of `100.127.0.0/16` (`100.127.128.0/17`, which holds the
mapped addresses, the connection addresses TUN mode uses internally and
`100.127.255.53`) are reserved and never assigned to nodes. Nothing Latchet
installs uses `198.18.0.0/15`, the range Clash, Surge and sing-box use for their
own fake addresses, so those tools and `--tun` can run together.

## TUN DNS integration

With `--tun --dns`, the node answers DNS queries for the network on
`100.127.255.53`, routed into the TUN device.

### Query answers

| Question | Answer |
|---|---|
| `A` for a node name under the network suffix | Node's IPv4 Latchet IP |
| `AAAA` for a node name under the network suffix | Node's derived IPv6 Latchet IP (`fd00::/8`) when the map carries `ip6` |
| `A` for a custom name, service name under the suffix, or routed host name | Local mapped address in `100.127.128.0/18` |
| `AAAA` for a custom name, service name under the suffix, or routed host name | Local mapped address in `fd81:a0f3:8d5a:1::/64` when IPv6 overlay is active |
| Any other record type for an existing name | `NOERROR` with empty answer |
| Unknown name under the network suffix | `NXDOMAIN` |
| `PTR` for a visible node's Latchet IP | Node's full domain name |
| `PTR` for a mapped address | Mapped name |
| `PTR` for another address in the overlay or mapping range | `NXDOMAIN` |
| Any other name or class | `REFUSED` |

Mapped addresses (`100.127.128.0/18`, `fd81:a0f3:8d5a:1::/64`) are local to the
host that queried them; do not pass them to another host or embed them in
application payloads.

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
`# latchet:` line; a file without it belongs to another program and is left
alone, and files a killed daemon left behind are removed at the next start.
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
rule's comment starts with `latchet:`, and a rule a killed daemon left behind
is removed at the next TUN start. Check with `Get-DnsClientNrptRule` or
`Resolve-DnsName <node>`. A rule set by Group Policy takes precedence over local
rules; on such a machine the managed hosts block still names the nodes.

### Containers on the same host

Pass `--dns-listen ADDRESS:PORT` (requires system-stack TUN mode) to expose the
same DNS answerer over UDP on a local interface such as a container bridge.
Containers pointing at that address resolve private DNS names and reach mapped
addresses through the host's TUN device.

## Declarative node configuration

`latchet up` accepts exposed ports, local forwards, and router consent
declaratively through a config file (`--config PATH` / `LATCHET_CONFIG`), flags
(`--expose`, `--forward`, `--router`), or environment variables
(`LATCHET_EXPOSE`, `LATCHET_FORWARD`, `LATCHET_ROUTER`). The same file can also
turn on the [local proxy](local-proxy.md) (`local-proxy`, `LATCHET_LOCAL_PROXY`).

### File and environment formats

A config file is at most 64 KiB (`65,536` bytes) of UTF-8 text in either format:

* **Line format** (default): blank lines and `#` comments are ignored. Each line
  takes the same arguments as the matching CLI command:
  * `expose PORTS [--as PORT] [--target HOST[:PORT]] [--udp] [--proxy-protocol]`
  * `forward LOCAL_PORT TARGET [--udp] [--via NODE]`
  * `forward --unix PATH NODE:PORT`
  * `router on|off`
  * `local-proxy [ADDRESS:PORT]`
* **JSON format** (when the first non-whitespace byte is `{`): an object with
  optional keys `expose`, `forward`, `router`, and `local_proxy` (`true` or an
  address). Unknown fields are rejected.

In `LATCHET_EXPOSE` and `LATCHET_FORWARD`, separate multiple entries with `;` or
newlines so commas remain available for port lists (`8080,8081`).
`LATCHET_ROUTER` accepts `on`/`off`, `true`/`false`, or `1`/`0`.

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
* `latchet status --ready` exits `0` only when the node is registered and holds
  a network map (`map_version > 0`).

Both commands run directly without a shell for Kubernetes `exec` probes and
Docker `HEALTHCHECK`.

Pass `--state-secret NAME` (`LATCHET_STATE_SECRET`) in a Kubernetes pod to
persist `node.key`, `state.json`, `node-config.json`, and `server-key-next.json`
in a Kubernetes Secret instead of a PVC.
