<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: send all of a machine's traffic through an exit node (Linux, macOS and Windows)

This sends the IPv4 traffic of a Linux, macOS or Windows machine through a router node,
so remote hosts see the router's address instead of yours. Your local network
and other VPNs keep working; only traffic that would use the default route goes
to the exit node.

If only some programs need the router, give them the URL of `latchet proxy`
instead (see [The proxy address](cli.md#the-proxy-address)).

## What you need

- A router node started with `--router` (see [Recipe: deploy a router node](recipe-router.md)).
- A policy route to it whose targets contain `0.0.0.0/0`, whose `ports` list the
  ports you want (for example `tcp:80`, `tcp:443`, `udp:53`) and whose `src`
  names this machine. An exit route widens access, so a person must approve it
  under **Access** in the panel (https://app.latchet.dev). Private, loopback,
  link-local, multicast and shared-address (`100.64.0.0/10`) ranges stay refused
  under an exit route.
- Root on this machine, for TUN mode.

## Steps

An approved exit route alone changes nothing. To see which exit nodes are
available, run:

```sh
sudo latchet exit-node list
```

Turn the exit node on, on the machine whose traffic should use it:

```sh
sudo latchet set exit-node on         # automatic: pick an available exit in policy order
sudo latchet set exit-node gateway1   # pin to a specific exit node by name or node ID
sudo latchet set exit-node auto       # return to automatic selection
```

When the device is in several networks, pass `--network <suffix>` (or network
ID) to `latchet exit-node list` or `latchet set exit-node` to inspect or select
an exit node from that network; the machine uses at most one exit at a time.

It takes effect at once, without closing the daemon's connections, and is saved
for the next start. Turn it off with `sudo latchet set exit-node off`; the
machine then uses its own connection again. If the node is started with
`--exit-node`, for example by a service you set up that way earlier, remove the
option from the start command first: `latchet set` does not change a setting the
start command holds.

The exit node needs TUN mode. If the command says that TUN mode is off, run
`sudo latchet set tun on` first.

To turn it on while signing in, run
`sudo latchet login --tun --exit-node --name laptop` (or `--exit-node=gateway1`
to choose a specific router). Without a service,
`sudo latchet up --tun --exit-node --name laptop` (or `--exit-node=gateway1`)
does the same as the setting and saves it.

**Automatic mode vs. choosing a specific exit node.**

- In automatic mode (`on` or `auto`), more specific routes still win over
  `0.0.0.0/0`, multiple approved `0.0.0.0/0` routes fail over in policy order,
  and overlapping narrower routes remain ambiguous. If no exit route is
  approved, the daemon removes the exit rules and traffic uses the machine's
  normal default route.
- When you choose a specific exit node (`<peer>`), only that router is used for
  `0.0.0.0/0` traffic (more specific routes to other routers still work, and
  `latchet proxy` honors the chosen exit too). If the chosen router goes
  offline, stops forwarding, or loses its approved exit route, the daemon keeps
  the exit rules installed so public traffic is blocked instead of failing over
  to another exit or leaving directly. If TUN
  mode or socket marking fails at start, the exit rules cannot be installed,
  traffic goes out directly, and `latchet status` says so.

Check it with `latchet status`:

```text
exit     this machine's traffic goes through gateway1
```

If the exit node is on and does not work, the same line says why: there is no
approved exit route for this machine, the router is not reachable or does not
forward, TUN mode is off, or another VPN takes the traffic. `latchet doctor`
shows it as `exit-node`.

## On Linux

While the exit node is on and the exit route is approved (or while a specific
exit node is chosen), the daemon adds these
policy routing rules for IPv4, plus matching `ip -6` rules when IPv6 is enabled.
It removes them when you turn the exit node off, when the daemon stops, or (in
automatic mode) when no exit route is approved:

```text
32700:  from all lookup main suppress_prefixlength 0
32705:  from 198.51.100.7 lookup main
32710:  from all not fwmark 0x4c54 lookup 19540
```

The first rule uses the normal routing table but skips its default route, so
every more specific route (the LAN, another VPN, Latchet IPs in `fd00::/8`,
a container network) wins. The second keeps traffic from this machine's own
addresses on the normal default route; there is one for each address on the
interface of that route. The last sends everything else without the daemon's
mark to table `19540`, which holds the IPv4 and IPv6 default routes through
`latchet0`. Non-Latchet IPv6 packets entering `latchet0` are rejected with
ICMPv6 administratively prohibited, so dual-stack apps fall back to IPv4 instead
of leaking or timing out. The daemon marks its own
sockets with `0x4c54`, so its connections to the control server, the relays and
its peers skip the last rule and leave through your normal default route. It
starts to mark them when the exit node is turned on, which needs
`CAP_NET_ADMIN`; without it, `latchet set exit-node on` fails and nothing
changes. Start the daemon with `--bypass-mark MARK` to use a different mark.

**Connections from outside.** Someone connected to this machine's own address,
for example over SSH to a cloud server, stays connected when you turn the exit
node on, and new connections to it work too. Their replies leave through your
normal default route. So do connections that were already open. The daemon
follows address changes within about 10 seconds and adds rules for at most 64
addresses.

A few cases differ:

- A program that binds one of these addresses itself sends its traffic outside
  the exit node.
- A UDP service that does not answer from the address it was asked on, and a
  container port published through NAT, such as with Docker, send their replies
  through the exit node. Clients on the internet get no usable answer from them.

Check it:

```sh
ip rule                               # the IPv4 rules above
ip -6 rule                            # the matching IPv6 rules
ip route get 203.0.113.9              # dev latchet0
ip route get 203.0.113.9 mark 0x4c54  # the original interface
ip -6 route get 2606:4700:4700::1111  # dev latchet0
curl https://example.com/             # the router's address, not yours
```

`latchet peers` shows the path to the router.

## Other VPNs and proxy apps

Routes are chosen by the longest prefix, so a VPN that adds routes for its own
networks keeps them: those routes are more specific than the default route the
exit node takes over.

Run one full tunnel at a time. When another VPN or a proxy app in TUN mode also
sends all traffic through its own tunnel:

- If it uses policy rules, the rule with the smaller preference number wins
  (`ip rule` lists them in order). Latchet's are at 32700 to 32710, just before
  the main table's rule at 32766, so most other tools' rules come first.
- If it only replaces the default route in the main table, Latchet wins while
  the exit route is active, because the first rule skips every default route of
  the main table.

`latchet status` checks where this machine's traffic goes. When another program
takes all of it, or some of it, the `exit` line says so and names the network
interface. Latchet does not remove or replace the routes of another program: turn
off full tunnel or TUN mode in one of the two.

A proxy app in TUN mode also captures the UDP that Latchet uses to reach other
nodes. Add the rule that sends the Latchet process around the app, as described
in [Browser access](browser-access.md).

## Names (DNS)

While the exit node is on, it looks up the names that programs on this machine
ask for, with its own DNS servers. The local network does not see which sites
you open, and the addresses fit the way the traffic leaves. It works with any
exit route, also one that allows only `tcp:443`. The owner of the exit node and
its internet provider can see the names.

This needs an exit node on Latchet 0.2.9 or later, and on this machine Linux
with systemd-resolved as its DNS service, with Latchet connected to it: TUN mode
saved with `latchet set tun on` or by the installer does that, and `latchet up
--tun` needs `--dns` as well. The apps for Android and iOS do it
too. `latchet status` says on the `names` line who looks names up, and with
`--json` in `exit_node.dns`:

- `exit`: the exit node.
- `partial`: the exit node, but another network interface or the settings of
  systemd-resolved get some names too.
- `local`: this machine's own DNS servers, for example because the exit node is
  older. Run `latchet update` on it. Update every exit node you use: when this
  machine moves on to an older one, names go to its own DNS servers again.
- `failing`: no name can be looked up. The line says what to do.

The exit node only finds IPv4 addresses. While it looks names up:

- Queries for other records, such as MX, TXT and SRV, fail. Programs that
  deliver mail themselves and `mongodb+srv` addresses do not work.
- A public name that points at a private or local address is not found, unless
  an approved subnet route leads to that address through the same exit node.
- There is no DNSSEC validation and no ECH.
- A program that has its own DNS settings, or asks a server directly, is not
  affected. Containers often are such programs.

Names of your local network that your router announces keep going to it.

When this machine's own DNS servers do the lookups, what happens depends on
where they are. A server on your local network keeps being asked directly. A
public one is reached through the exit node, so allow `udp:53` in the route. A
resolver on this machine, such as systemd-resolved, passes queries on; what
counts is the server it uses, which `resolvectl status` shows. If a proxy on your
router answers with fake-ip addresses (`198.18.0.0/15`), only that proxy can
reach them: set this machine's DNS server to a public one, such as `1.1.1.1`.
If its only DNS server has a public IPv6 address, configure an IPv4 one.

## What you must handle yourself

**IPv6.** Exit routes cover IPv4 only; on Linux, default IPv6 egress is blocked
automatically as above. Do not set `net.ipv6.conf.*.disable_ipv6=1`, as that
disables Latchet IPs in `fd00::/8`. If another rule still sends public IPv6 out
a physical interface, `latchet status` reports `partial` and names it.

**When the tunnel is down.** When the daemon stops, the rules go away and
traffic uses the normal default route again. If the daemon is killed, the rules
stay until the next start, but table `19540` is empty without the device, so
traffic still falls back to the normal default route. To block traffic instead,
add an `unreachable` rule after the tunnel rule yourself:

```sh
ip rule add pref 32720 not fwmark 0x4c54 unreachable
```

## macOS

The command is the same. macOS has no
socket marks or policy rules, so the daemon works with routes alone:

- It routes `0.0.0.0/1` and `128.0.0.0/1` into the `utun` device. Together they
  cover everything, and each is more specific than the default route, so the
  default route stays in place and every more specific route (the LAN, another
  VPN) still wins.
- Its own connections to control servers, relays and peers are bound to the network interface of
  the default route, so the tunnel never carries itself. For them it adds
  `0.0.0.0/1` and `128.0.0.0/1` through your original gateway as well, with the
  `I` flag in `netstat`: other programs do not use those. A peer behind another
  interface or another VPN is reached through a relay while the exit node is on.

Replies to connections that someone on the internet opened to this machine's
public address go through the exit node too, so those connections do not work
while it is on. Connections from the same local network and over Latchet do.

Another VPN may already hold one of those two routes. Latchet then leaves it
alone and does not turn the exit node on; `latchet status` names the interface,
and the daemon tries again every few seconds until that VPN is off.

Check it:

```sh
netstat -rn -f inet | grep utun   # 0/1, 128.0/1 and one entry per peer
route -n get 203.0.113.9          # interface: utunN
curl https://example.com/         # the router's address, not yours
```

When you turn the exit node off, when the daemon stops, or (in automatic mode)
when the route goes away, it
removes these routes. If the daemon is killed, the ones into the device go with it, and the
next start removes the others, which it recorded in `/var/run/latchet-exit-routes`.
When you move to another network, the daemon follows to the new
interface and gateway within a few seconds.

When IPv6 is active on the `utun` device, the daemon also routes `::/1` and
`8000::/1` into `utun` (with matching interface-scoped routes on your original
IPv6 gateway for the daemon's own connections) so public IPv6 packets are
rejected immediately and do not leak outside. If IPv6 cannot be taken into the
tunnel and public IPv6 traffic still leaves through another interface,
`latchet status` reports `partial` and names it.

The exit node cannot be turned on in a network that has IPv6 only, because the
daemon needs an IPv4 default route to start with. `latchet status` then says so,
and traffic goes out directly.

## Windows

The command is the same (run from an Administrator PowerShell with TUN mode on).
Windows uses `netsh` active routes (`store=active`) so nothing persists across a
reboot:

- Before installing the split default routes, the daemon binds its own transport
  sockets (`IP_UNICAST_IF` and `IPV6_UNICAST_IF`) to the physical interface of
  the lowest-metric default route (route metric plus interface metric), so the
  tunnel never carries itself. Other programs' traffic to the addresses of the
  control server, relays and peers still goes through the exit node, and local
  LAN routes and other VPN routes keep their path.
- Windows ignores that binding on a network card that allows weak host sends or
  forwards packets. Latchet switches weak host sends off on the cards it uses and
  on again when the exit node goes off, or at the latest when Windows restarts.
  Forwarding belongs to internet sharing and the mobile hotspot, so with it the
  exit node is not used: `latchet status` names the card and how to turn it off.
  If it is switched on while the exit node is in use, nothing gets out until
  forwarding is off again.
- It installs `0.0.0.0/1` and `128.0.0.0/1` onto `latchet0`. If another VPN or
  proxy app already holds either half, Latchet leaves it alone, reports the
  conflict in `latchet status`, and retries every few seconds until it clears.
- When IPv6 is active on `latchet0`, it also installs `::/1` and `8000::/1` onto
  `latchet0` so the userspace TUN stack rejects public IPv6 packets immediately
  and prevents dual-stack leaks. If IPv6 cannot be taken into the tunnel and
  public IPv6 traffic still leaves through another interface, `latchet status`
  reports `partial` and names it.

When you turn the exit node off, the route goes away or the daemon stops,
Latchet removes the `/1` routes first and then unbinds its sockets. If the
daemon is killed, Wintun removes the adapter and its active `/1` routes
automatically. When you switch networks, the daemon detects the new default
interface within a few seconds and rebinds its sockets while keeping `0.0.0.0/1`
and `128.0.0.0/1` in place.

You can also use `latchet proxy` through the router for individual apps; see
[The proxy address](cli.md#the-proxy-address).
