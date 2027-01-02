# C ABI

The C ABI is the shared native library used by the Go, Kotlin, and Swift SDKs
and by direct C callers. `latchet.h` defines the base API; `latchet_packet.h`
defines optional packet-mode symbols.

## The rules every call follows

**Version.** Call `latchet_abi_version()` and compare it with
`LATCHET_ABI_VERSION` from `latchet.h` before any other call.

**Handles.** A node, listener, stream, service, UDP listener, and UDP
association are each a 64-bit handle. Zero is never valid, and freed handles
are never reused. Release each handle with its matching `_close` (reporting
internal failures through `out_error`) or `_free` function.

**Options.** Zero `latchet_options`, set `size` to `sizeof(latchet_options)`,
and fill in the needed fields. Trailing bytes beyond what the loaded library
knows must be zero (`LATCHET_UNSUPPORTED` otherwise).

Pass either `state_dir` (persistent identity) or `LATCHET_FLAG_EPHEMERAL`
(in-memory key). Setting neither or both returns an error.

**Errors.** Every fallible function returns a status code and accepts
`char **out_error` (may be null). On failure, `*out_error` is set to a JSON
object `{"code","message","hint"}` that you release with
`latchet_string_free()`.

**Out parameters.** Required out parameters must not be null.

**Strings.** Release every returned `char *` with `latchet_string_free()`,
except the static strings from `latchet_version()` and `latchet_commit()`.

## Streams

`latchet_dial()`, `latchet_dial_via()`, and `latchet_accept()` return:

- a file descriptor for reading, writing, deadlines, half-close, and close;
- an optional `latchet_stream` handle (pass null if unused) for
  `latchet_stream_wait_closed()` and `latchet_stream_end()`, released with
  `latchet_stream_free()` without closing the descriptor.

A socket pair cannot carry a reset, so a connection that broke off reads as end
of file too. After reading end of file, call `latchet_stream_end()`: it returns
`LATCHET_OK` when the peer ended the stream in order, and otherwise an error with
the code `peer_unreachable`, or `policy_denied` when the permission was
withdrawn. It never blocks.

## Shutdown

`latchet_shutdown()` initiates shutdown and waits up to the supplied timeout
(`LATCHET_TIMEOUT` if still draining; repeat calls join the same shutdown).
`latchet_node_close()` (and `latchet_node_free()`) waits up to 10 seconds for
shutdown and releases the handle.

## Packet mode

The optional packet build (`--features packet`, header `latchet_packet.h`)
adds `latchet_packet_attach()`, `latchet_packet_input()`,
`latchet_packet_detach()`, and `latchet_packet_config_json()` for hosts that
manage their own virtual network interface. A node allows one attached packet
interface at a time, and the callback must not call `latchet_packet_detach()`.
To put several networks on one interface, see
[Several networks](#several-networks).

`latchet_packet_config_json()` returns what the host configures on its
interface:

- `address`: the interface's own address, with prefix length `prefix_len` 32.
- `mtu`, `dns` and `dns_port`, and `suffix`.
- `domains` (only with `packet-extension`): the split DNS zones served by the IPv4 packet resolver.
- `mapping` and `flow_identities`: reserved ranges inside the address block.
- `routes`: the one local /16 block followed by the network's routed targets.
  A peer adds no route, and a catch-all target is never listed.
- `exit`: `{"via": ["name"]}` when an approved exit route is available to this
  node, with its routers preferred first, else `null`. It does not say whether
  they are online.
- `address_v6` and `overlay_v6` (when the node has a network map with an
  overlay IPv6 address): the node's `/128` overlay IPv6 address and the `/48`
  overlay IPv6 CIDR; omitted otherwise.

An approved exit route captures nothing by itself. A host that wants it adds
`0.0.0.0/0` to its interface, normally after asking the user, and then:

- keeps the library's own sockets outside the tunnel. There is no socket protect
  hook and the descriptors are not exposed. On Android, call
  `addDisallowedApplication` for the app that runs the library, which also keeps
  that app's own traffic out of the tunnel. On iOS, run the node inside the
  packet tunnel provider; that the system keeps the provider's own sockets out
  of its tunnel has not been verified on a device with this library.
- decides about IPv6. An exit route covers IPv4 only, so IPv6 uses the physical
  network unless the host captures `::/0` too, where it is dropped.
- leaves the local network's ranges outside the tunnel, because a router refuses
  private addresses under an exit route. Every entry of `routes` stays inside.
- arranges DNS. The resolver at `dns` refuses public names. Queries sent to a
  public resolver address through the interface go through the exit router, which
  needs `udp:53` and `tcp:53` in the route; queries forwarded from a socket
  outside the tunnel do not.

With several exit routers and none chosen with `latchet_packet_set_exit`, each new
connection tries them in the order `exit` lists, starting with those that are online.

TCP to an address and port no route allows is accepted and then reset, and UDP
is dropped. An echo request to an address outside the network is answered only
when the target answered through a router whose route allows `icmp`.

No address comes from the network. The library picks one local /16 block from a
short list of candidates and skips any that collides with an address already on
the device. A cellular address in `100.64.0.0/10`, for example, moves it off the
first candidate. It keeps the block for the node in the state directory and
answers every peer name with an address from that block. A connection to an
address inside the block that the resolver did not hand out is refused.

Before sending a refused DNS question to the system resolver, pass the DNS
query to `latchet_packet_can_forward()`. Only 1 permits forwarding. A new
network map may have claimed the name while the reply was queued.

Call `latchet_packet_wait()` on a worker thread with the last map version.
When it returns, check status and read the configuration again if the map
changed. The `packet-extension` build applies DNS updates as the host reads
the configuration, so the host must follow changes while connected. While an interface is attached,
the call does not choose a block again, even after the device switches networks.
To move to another block, detach and attach again, then configure the interface
from a fresh call.

The `packet-extension` build is for a system extension with little memory. It
takes a network map of up to 1 MiB, which is about 2,000 devices with three
addresses and three published ports each. Several networks share that room
equally. A node whose map is larger fails with
`netmap_too_large`; other networks on the interface go on.

Each peer name keeps its address across restarts when the node has a state
directory: the library keeps a random seed in `node-config.json` and the
address of every name in `local-names.txt`.

### Several networks

A mobile system allows one VPN, so a device in several networks has one
interface that carries all of them. Each network has its own node and its own
state directory.

1. `latchet_packet_open()` starts an interface without any network. Give it the
   state directory of the network the device joined first.
2. `latchet_packet_reserve()` keeps the place of a network the device joined,
   from its state directory. Call it for every joined network, in the order they
   were joined, before the first node starts.
3. `latchet_packet_add()` adds the node of a network, and
   `latchet_packet_remove()` takes it off. The other networks keep their
   connections. The interface stays open until `latchet_packet_detach()`, also
   without any network.
4. `latchet_packet_describe()` returns the configuration for the interface as a
   whole. It has the fields above and `networks`, with the `id`, `suffix`,
   `exit`, `address_v6`, `overlay_v6` and `refused` of each. Configure the IPv6
   address and range of every network that has them. A network that cannot be
   reached can have `overlay_v6` alone: route that range to the interface too,
   so that traffic for the network does not leave outside of it.
5. `latchet_packet_changed()` waits on a worker thread until the configuration
   may have changed.

When two networks ask for the same name or address, the one reserved or added
first has it. `refused` lists what a network did not get and the `owner` that
has it.

A reserved network whose node is not running, or has no map yet, keeps the names
and routes it had last. Traffic for them fails on the device, so it does not
reach another network or the internet. The node takes the place when it is
added and gives it back when it is removed, so a node can be started again
without losing anything. Call `latchet_packet_release()` when the user leaves
the network or its server ended the membership.

The default route belongs to one network: the first one, or the one chosen with
`latchet_packet_choose_exit()`. Call it with the state directory of the network
when the user turns an exit node on, and with null when they turn it off. While
an exit node is on, no other network gets a route to public addresses. If the
exit network is taken off, nothing leaves through the default route until you
call it again.

Use `latchet_packet_may_forward()` instead of `latchet_packet_can_forward()`. It
also keeps the names of a network that cannot be reached at the moment from
being looked up in public.

## Base symbols

Every build exports these symbols for a given `LATCHET_ABI_VERSION`:

- `latchet_abi_version`
- `latchet_version`
- `latchet_commit`
- `latchet_string_free`
- `latchet_up`
- `latchet_shutdown`
- `latchet_node_close`
- `latchet_node_free`
- `latchet_listen`
- `latchet_listener_close`
- `latchet_listener_free`
- `latchet_accept`
- `latchet_dial`
- `latchet_dial_via`
- `latchet_stream_wait_closed`
- `latchet_stream_end`
- `latchet_stream_close`
- `latchet_stream_free`
- `latchet_expose`
- `latchet_forward`
- `latchet_proxy`
- `latchet_service_close`
- `latchet_service_free`
- `latchet_bind_udp`
- `latchet_udp_listener_close`
- `latchet_udp_listener_free`
- `latchet_udp_recv_from`
- `latchet_udp_send_to`
- `latchet_dial_udp`
- `latchet_dial_udp_via`
- `latchet_udp_socket_close`
- `latchet_udp_socket_free`
- `latchet_udp_send`
- `latchet_udp_recv`
- `latchet_whois`
- `latchet_status_json`
- `latchet_routes_json`
- `latchet_events_subscribe`
- `latchet_events_next`
- `latchet_events_close`
- `latchet_events_free`
- `latchet_set_power_mode`
- `latchet_network_changed`
- `latchet_ping`
- `latchet_mint_child_key`
- `latchet_revoke_child_key`
- `latchet_mint_join_token`

## Packet symbols (experimental)

- `latchet_packet_attach`
- `latchet_packet_open`
- `latchet_packet_reserve`
- `latchet_packet_release`
- `latchet_packet_add`
- `latchet_packet_remove`
- `latchet_packet_describe`
- `latchet_packet_changed`
- `latchet_packet_may_forward`
- `latchet_packet_choose_exit`
- `latchet_packet_input`
- `latchet_packet_detach`
- `latchet_packet_reset_routes`
- `latchet_packet_reset_all`
- `latchet_packet_wait`
- `latchet_packet_can_forward`
- `latchet_packet_set_exit`
- `latchet_packet_config_json`
