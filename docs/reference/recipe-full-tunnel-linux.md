<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: send all of a machine's traffic through an exit node (Linux and macOS)

This sends the IPv4 traffic of a Linux or macOS machine through a router node,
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

An approved exit route alone changes nothing. Turn the exit node on, on the
machine whose traffic should use it:

```sh
sudo latchet set exit-node on
```

It takes effect at once, without closing the daemon's connections, and is saved
for the next start. Turn it off with `sudo latchet set exit-node off`; the
machine then uses its own connection again. If the node is started with
`--exit-node`, for example by a service you set up that way earlier, remove the
option from the start command first: `latchet set` does not change a setting the
start command holds.

The exit node needs TUN mode. If the command says that TUN mode is off, run
`sudo latchet set tun on` first.

To turn it on while signing in, run
`sudo latchet login --tun --exit-node --name laptop`. Without a service,
`sudo latchet up --tun --exit-node --name laptop` does the same as the setting
and saves it.

Check it with `latchet status`:

```text
exit     this machine's traffic goes through gateway1
```

If the exit node is on and does not work, the same line says why: there is no
approved exit route for this machine, the router is not reachable or does not
forward, TUN mode is off, or another VPN takes the traffic. `latchet doctor`
shows it as `exit-node`.

## On Linux

While the exit node is on and the exit route is approved, the daemon adds these
policy routing rules for IPv4, plus matching IPv6 rules that blackhole public
IPv6 (`2000::/3`) while leaving local ULA (`fd00::/8`, used by Latchet peer
addresses) and link-local (`fe80::/10`) intact. It removes all of them when you
turn the exit node off, the route goes away or the daemon stops:

```text
32700:  from all lookup main suppress_prefixlength 0
32705:  from 198.51.100.7 lookup main
32710:  from all not fwmark 0x4c54 lookup 19540
```

IPv6 policy rules (`ip -6 rule`):

```text
32700:  from all to fd00::/8 lookup main
32701:  from all to fe80::/10 lookup main
32710:  from all to 2000::/3 not fwmark 0x4c54 lookup 19540
```

Table `19540` holds the IPv4 default route through `latchet0` and an IPv6
`blackhole 2000::/3` route. The daemon's own marked sockets (`0x4c54`) skip the
blackhole rule so control-plane, relay and peer connections over IPv6 keep
working.

The first IPv4 rule uses the normal routing table but skips its default route, so
every more specific route (the LAN, another VPN, a container network) wins. The
second keeps traffic from this machine's own address on the normal default
route; there is one for each address on the interface of that route. The
last sends everything else into the TUN device (table `19540` holds one
default route through `latchet0`). The daemon marks its own sockets with
`0x4c54`, so its connections to the control server, the relays and its peers
skip the last rule and leave through your normal default route. It starts to
mark them when the exit node is turned on, which needs `CAP_NET_ADMIN`; without
it, `latchet set exit-node on` fails and nothing changes. Start the daemon with
`--bypass-mark MARK` to use a different mark.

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
ip -6 rule                            # the IPv6 block rules above
ip route get 203.0.113.9              # dev latchet0
ip route get 203.0.113.9 mark 0x4c54  # the original interface
ip -6 route get 2606:4700:4700::1111  # RTNETLINK answers: Invalid argument / blackhole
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

## DNS, IPv6, and fail-closed behavior

**DNS and LAN DNS leak detection.** By default, turning on `exit-node` does not
overwrite `/etc/resolv.conf` or your system DNS settings. Queries to a resolver
on your LAN keep going there, because its LAN route is more specific than the
default route. When `exit-node` is active, `latchet status` and `latchet doctor`
inspect the host's effective DNS resolvers (including `systemd-resolved`
upstreams when `/etc/resolv.conf` points to `127.0.0.53`). If any active
resolver routes outside the TUN device, `exit-node` reports `partial` and names
the resolver and interface.

To force host DNS queries through the exit tunnel to a public IPv4 resolver,
opt in with:

```sh
sudo latchet set exit-dns 1.1.1.1
```

Your exit route policy must explicitly allow `udp:53` (and `tcp:53` if needed)
for DNS queries to succeed; Latchet never opens DNS ports implicitly. While
`exit-node` is active, the daemon configures the system resolver to use that
public IPv4 address (and restores the previous DNS configuration when
`exit-node` or `exit-dns` is turned off, or on the next start after a crash).
Turn it off with `sudo latchet set exit-dns off`.

If a proxy on your router answers DNS with fake-ip addresses (`198.18.0.0/15`),
only that proxy can reach them. Sites opened by name then do not load through
the exit node, and `latchet status` says so. Configure a public resolver with
`latchet set exit-dns 1.1.1.1` (or in your OS network settings).

**IPv6.** The exit route carries IPv4 only. To prevent dual-stack applications
from leaking public IPv6 traffic outside the tunnel, Latchet automatically
blocks public IPv6 egress (`2000::/3`) while `exit-node` is active, without
disabling IPv6 on interfaces or affecting `fd00::/8` (Latchet peer addresses)
or `fe80::/10` (link-local). Do not set `net.ipv6.conf.*.disable_ipv6=1`, as
that also breaks Latchet's `fd00::/8` peer addresses. If another routing rule
still sends `2000::/3` out a physical interface, `latchet status` and
`latchet doctor` report `partial` and name the leaking interface.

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
- It installs a reject route for public IPv6 (`2000::/3`) so dual-stack traffic
  does not leak outside the tunnel while `fd00::/8` and `fe80::/10` keep
  working.
- Before that, every address its own connections use (the control server, the
  relays, the public addresses of peers) that the default route would carry
  gets a host route through your original gateway, so the tunnel never carries
  itself. Addresses on your LAN or behind another VPN keep their path and get
  no host route.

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
route -n get -inet6 2606:4700:4700::1111  # REJECT / lo0
route -n get <relay address>      # your original gateway
curl https://example.com/         # the router's address, not yours
```

When you turn the exit node off, the route goes away or the daemon stops, it
removes the two halves, the IPv6 reject route, and the host routes. If the
daemon is killed, the halves go with the device, and the next start removes the
host routes and IPv6 reject route it recorded in `/var/run/latchet-exit-routes`.
When you move to another network, the daemon sets the host routes again through the
new gateway within a few seconds.

On Windows `latchet set exit-node on` and `--exit-node` are refused; use `latchet proxy` through the router
there. The proxy address stays the same across restarts, so you can store it in the
proxy app; see [The proxy address](cli.md#the-proxy-address).
