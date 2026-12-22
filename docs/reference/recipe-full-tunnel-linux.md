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

For an installed service, add `--tun --exit-node` to its start command.
Sign in with `sudo latchet login --name laptop` or restart the service if
already signed in.

Without a service, `sudo latchet login --tun --exit-node --name laptop`
signs in and runs the node. On later starts, or with a join key in
`LATCHET_JOIN`, run

```sh
sudo latchet up --tun --exit-node --name laptop
```

While the approved exit route is active, the daemon adds two policy routing
rules. It removes them when the route goes away or the daemon stops:

```text
32700:  from all lookup main suppress_prefixlength 0
32710:  from all not fwmark 0x4c54 lookup 19540
```

The first rule uses the normal routing table but skips its default route, so
every more specific route (the LAN, another VPN, a container network) wins. The
second sends everything else into the TUN device (table `19540` holds one
default route through `latchet0`). The daemon marks its own sockets with
`0x4c54`, so its connections to the control server, the relays and its peers
skip the second rule and leave through your normal default route. Pass
`--bypass-mark MARK` to use a different mark.

Check it:

```sh
ip rule                               # the two rules above
ip route get 203.0.113.9              # dev latchet0
ip route get 203.0.113.9 mark 0x4c54  # the original interface
curl https://example.com/             # the router's address, not yours
```

`latchet status` shows the path to the router, and `latchet doctor` checks that
traffic to the network enters the TUN device.

## Other VPNs and proxy apps

Routes are chosen by the longest prefix, so a VPN that adds routes for its own
networks keeps them: those routes are more specific than the default route the
exit node takes over.

Run one full tunnel at a time. When another VPN or a proxy app in TUN mode also
sends all traffic through its own tunnel:

- If it uses policy rules, the rule with the smaller preference number wins
  (`ip rule` lists them in order). Latchet's are at 32700 and 32710, just before
  the main table's rule at 32766, so most other tools' rules come first.
- If it only replaces the default route in the main table, Latchet wins while
  the exit route is active, because the first rule skips every default route of
  the main table.

A proxy app in TUN mode also captures the UDP that Latchet uses to reach other
nodes. Add the rule that sends the Latchet process around the app, as described
in [Browser access](browser-access.md).

## What you must handle yourself

**DNS.** Queries to a resolver on your LAN keep going there, since its route is
more specific than the default route. Queries to a public resolver go through
the exit node, so allow `udp:53` in the route. A resolver on this machine, such
as systemd-resolved, passes queries on; what counts is the server it uses, which
`resolvectl status` shows.

**IPv6.** The exit route covers IPv4 only. IPv6 traffic leaves through the
normal network, outside the tunnel. Turn it off while the tunnel is up:

```sh
sysctl -w net.ipv6.conf.all.disable_ipv6=1
sysctl -w net.ipv6.conf.default.disable_ipv6=1
```

**When the tunnel is down.** When the daemon stops, the rules go away and
traffic uses the normal default route again. If the daemon is killed, the rules
stay until the next start, but table `19540` is empty without the device, so
traffic still falls back to the normal default route. To block traffic instead,
add an `unreachable` rule after the tunnel rule yourself:

```sh
ip rule add pref 32720 not fwmark 0x4c54 unreachable
```

## macOS

The command is the same (`sudo latchet up --tun --exit-node`). macOS has no
socket marks or policy rules, so the daemon works with routes alone:

- It routes `0.0.0.0/1` and `128.0.0.0/1` into the `utun` device. Together they
  cover everything, and each is more specific than the default route, so the
  default route stays in place and every more specific route (the LAN, another
  VPN) still wins.
- Before that, every address its own connections use (the control server, the
  relays, the public addresses of peers) that the default route would carry
  gets a host route through your original gateway, so the tunnel never carries
  itself. Addresses on your LAN or behind another VPN keep their path and get
  no host route.

Check it:

```sh
netstat -rn -f inet | grep utun   # 0/1, 128.0/1 and one entry per peer
route -n get 203.0.113.9          # interface: utunN
route -n get <relay address>      # your original gateway
curl https://example.com/         # the router's address, not yours
```

When the route goes away or the daemon stops, it removes the two halves and the
host routes. If the daemon is killed, the halves go with the device, and the
next start removes the host routes it recorded in `/var/run/latchet-exit-routes`.
When you move to another network, restart the daemon so the host routes use the
new gateway.

IPv6 is not covered on macOS either; turn it off for the network service while
the tunnel is up (`networksetup -setv6off Wi-Fi`) if it must not leave outside.

On Windows `--exit-node` is refused; use `latchet proxy` through the router
there. The proxy address stays the same across restarts, so you can store it in the
proxy app; see [The proxy address](cli.md#the-proxy-address).
