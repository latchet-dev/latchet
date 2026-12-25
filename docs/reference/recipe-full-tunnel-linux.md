<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: send all of a machine's traffic through an exit node (Linux and macOS)

This sends a Linux or macOS machine's IPv4 traffic through a router node, so
remote hosts see the router's address. Your local network and other VPNs keep
working; only default-route traffic uses the exit node.

If only some programs need the router, use `latchet proxy` instead (see
[The proxy address](cli.md#the-proxy-address)).

## What you need

- A router node started with `--router` (see [Recipe: deploy a router node](recipe-router.md)).
- An approved policy route to it with `0.0.0.0/0` in `targets`, the ports you
  want in `ports` (e.g. `tcp:80`, `tcp:443`, `udp:53`), and this machine in
  `src`. Approve it under **Access** in the panel (https://app.latchet.dev).
  Private, loopback, link-local, multicast and `100.64.0.0/10` ranges stay
  refused.
- Root on this machine, for TUN mode.

## Steps

An approved exit route alone changes nothing. Enable it on the client:

```sh
sudo latchet set exit-node on
```

This takes effect at once without closing the daemon's connections and persists
across restarts. Disable it with `sudo latchet set exit-node off`. If a service
starts the node with `--exit-node`, remove that flag first (`latchet set` does
not override a start flag).

Exit-node mode requires TUN mode (`sudo latchet set tun on`). You can also pass
`--tun --exit-node` to `sudo latchet login` or `sudo latchet up`.

Check with `latchet status`:

```text
exit     this machine's traffic goes through gateway1
```

If it does not work, that line explains why (no approved route, unreachable
router, TUN off, or another VPN). `latchet doctor` reports it as `exit-node`.

## On Linux

While active, the daemon adds these IPv4 policy rules (plus matching `ip -6`
rules when IPv6 is enabled) and removes them when turned off or stopped:

```text
32700:  from all lookup main suppress_prefixlength 0
32705:  from 198.51.100.7 lookup main
32710:  from all not fwmark 0x4c54 lookup 19540
```

Rule `32700` keeps every more specific route (LAN, other VPNs, Latchet IPs in
`fd00::/8`, container networks) in `main`. Rule `32705` keeps traffic from each
address on the default-route interface on the normal default route. Rule
`32710` sends unmarked default traffic to table `19540` (`default dev
latchet0` for IPv4 and IPv6). Non-Latchet IPv6 packets entering `latchet0` are
rejected with ICMPv6 administratively prohibited, so dual-stack apps fall back
to IPv4 instead of leaking or timing out. The daemon marks its own sockets with
`0x4c54` (override with `--bypass-mark MARK`), requiring `CAP_NET_ADMIN`;
without it, `latchet set exit-node on` fails and changes nothing.

**Connections from outside.** Existing and new incoming connections to this
machine's own addresses (such as SSH) keep working; their replies use the
normal default route. Address changes are tracked within ~10 seconds (up to 64
addresses). Exceptions: a program binding one of those addresses bypasses the
exit node; a UDP service answering from another address or a NAT-published
container port (e.g. Docker) sends replies through the exit node and breaks.

Check it:

```sh
ip rule                               # IPv4 rules above
ip -6 rule                            # matching IPv6 rules
ip route get 203.0.113.9              # dev latchet0
ip route get 203.0.113.9 mark 0x4c54  # original interface
ip -6 route get 2606:4700:4700::1111  # dev latchet0
curl https://example.com/             # router's address
```

`latchet peers` shows the path to the router.

## Other VPNs and proxy apps

Longest-prefix matching keeps routes for another VPN's own networks working.
Run only one full tunnel at a time:

- Policy-rule VPNs with a preference lower than `32700` take priority over
  Latchet's `32700`–`32710` rules.
- Tools that only replace the `main` default route lose to Latchet because rule
  `32700` skips `main` default routes.

When another tool takes all or part of the traffic, `latchet status` names its
interface; turn off full tunnel or TUN mode in one of the two. For a proxy app
in TUN mode, bypass the Latchet process as in [Browser access](browser-access.md).

## What you must handle yourself

**DNS.** LAN resolvers keep their more specific route. Public resolvers go
through the exit node, so allow `udp:53`. Local stub resolvers (e.g.
systemd-resolved) forward to their upstream (`resolvectl status`). If a router
proxy returns fake-ip addresses (`198.18.0.0/15`), `latchet status` warns; set
a public DNS server such as `1.1.1.1`. If your only DNS server has a public
IPv6 address, queries are rejected on `latchet0`; configure an IPv4 DNS server
(with `udp:53` allowed) or a LAN resolver.

**IPv6.** Exit routes carry IPv4 only; Linux blocks default IPv6 egress
automatically. Do not set `net.ipv6.conf.*.disable_ipv6=1`, which breaks
Latchet IPs in `fd00::/8`. If another rule still leaks public IPv6, `latchet
status` reports `partial` and names the interface.

**When the tunnel is down.** Stopping the daemon removes the rules; if killed,
`latchet0` disappears so table `19540` empties and traffic falls back to the
normal default route. For a kill switch instead, add:

```sh
ip rule add pref 32720 not fwmark 0x4c54 unreachable
```

## macOS

macOS has no socket marks or policy rules, so the daemon uses routes:

- `0.0.0.0/1` and `128.0.0.0/1` into `utun` cover default traffic while keeping
  more specific routes (LAN, other VPNs).
- Each transport address (control plane, relays, peer endpoints) that would use
  the default route gets a host route via the original gateway.

Replies to incoming public connections go through the exit node and will not
work; LAN and Latchet connections still work. If another VPN holds `0.0.0.0/1`
or `128.0.0.0/1`, Latchet leaves it alone, `latchet status` names it, and the
daemon retries every few seconds.

Check it:

```sh
netstat -rn -f inet | grep utun   # 0/1, 128.0/1 and peer host routes
route -n get 203.0.113.9          # interface: utunN
route -n get <relay address>      # original gateway
curl https://example.com/         # router's address
```

Turning exit-node off or stopping removes all routes. If killed, the `/1`
routes vanish with `utun` and the next start cleans host routes listed in
`/var/run/latchet-exit-routes`. Network changes update host routes within a few
seconds.

macOS does not block IPv6; disable it on the service while active
(`networksetup -setv6off Wi-Fi`) if needed.

On Windows, exit-node mode is refused; use `latchet proxy` instead (see
[The proxy address](cli.md#the-proxy-address)).
