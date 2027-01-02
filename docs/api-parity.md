# SDK and CLI features

Use this table when choosing an interface. See the [Rust](reference/api-rust.md),
[Python](reference/api-python.md), [Node.js](reference/api-node.md),
[Go](reference/api-go.md), [Kotlin](reference/api-kotlin.md), and
[Swift](reference/api-swift.md) references for call signatures, or the
[CLI reference](reference/cli.md) for daemon commands. [What is stable](stability.md)
says which of these interfaces are stable.

| Feature | Rust | Python | Node.js | Go and C ABI | Kotlin | Swift | CLI |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Publish or reach a member over TCP | Yes | Yes | Yes | Yes | Yes | Yes | Yes, through local port helpers |
| UDP to a member | Yes | Yes | Yes | Yes | Yes | Yes | Yes, through local port helpers |
| TCP through a router | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| UDP through a router | Yes | Yes | Yes | Yes | Yes | Yes | Through the SOCKS5 proxy |
| Serve as a router | Yes | Yes | Yes | No | No | No | Yes |
| Switch the router role while running | Yes, `set_router` | Yes, `set_router` | Yes, `setRouter` | No | No | No | Yes, `latchet set router` |
| Foreground, background and silent power modes | Yes | No | No | Yes | Yes | Yes | No |
| Report a host network change | Yes | No | No | C ABI only | Yes | No | No |
| Mint and revoke a child join key within a delegated scope | Yes | Yes | Yes | Yes | Yes | Yes | No |
| Stream connection events | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| Several ports in one command | No | No | No | No | No | No | Yes |
| Unix socket forwards | No | No | No | No | No | No | Yes, except on Windows |
| PROXY protocol headers | No | No | No | No | No | No | Yes |
| Daemon, TUN mode and doctor | No | No | No | No | No | No | Yes |
| Local proxy for browsers and proxy apps | No | No | No | No | No | No | Yes, `latchet set local-proxy on` |

## Names

The SDKs use the same words for the same things. Each language writes them in
its own style, so `dial_via` is `dialVia` in Node.js, Kotlin and Swift and `DialVia` in Go.

| What it does | Rust | Python | Node.js | Go | Kotlin | Swift | C ABI |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Join a network | `Node::builder()...build()` | `up()` | `up()` | `Up()` | `Latchet.up()` | `Latchet.up()` | `latchet_up` |
| Stop the node | `shutdown` | `shutdown` | `shutdown` | `Close`, `Shutdown` | `close`, `shutdown` | `shutdown`, `close` | `latchet_shutdown`, `latchet_node_free` |
| Publish a TCP port | `listen` | `listen` | `listen` | `Listen` | `listen` | `listen` | `latchet_listen` |
| Reach a member over TCP | `dial` | `dial` | `dial` | `Dial` | `dial` | `dial` | `latchet_dial` |
| Reach a target through a router | `dial_via` | `dial_via` | `dialVia` | `DialVia` | `dialVia` | `dialVia` | `latchet_dial_via` |
| Publish a local service | `expose` | `expose` | `expose` | `Expose` | `expose` | `expose` | `latchet_expose` |
| Forward a local port | `forward` | `forward` | `forward` | `Forward` | `forward` | `forward` | `latchet_forward` |
| Start the loopback proxy | `proxy` | `proxy`, `socks5_proxy` | `proxy`, `socks5Proxy` | `Proxy`, `ProxyURLs` | `proxy` | `proxy` | `latchet_proxy` |
| Publish a UDP port | `bind_udp` | `bind_udp` | `bindUdp` | `BindUDP` | `bindUdp` | `bindUdp` | `latchet_bind_udp` |
| Open a UDP association | `dial_udp` | `dial_udp` | `dialUdp` | `DialUDP` | `dialUdp` | `dialUdp` | `latchet_dial_udp` |
| UDP through a router | `dial_udp_via` | `dial_udp_via` | `dialUdpVia` | `DialUDPVia` | `dialUdpVia` | `dialUdpVia` | `latchet_dial_udp_via` |
| Wait until the peer has the data | `wait_closed` | `wait_closed` | `waitClosed` | `WaitClosed` | `waitClosed` | `waitClosed` | `latchet_stream_wait_closed` |
| Who is behind a local address | `whois` | `whois` | `whois` | `Whois` | `whois` | `whois` | `latchet_whois` |
| Node snapshot | `status` | `status` | `status` | `Status` | `status` | `status` | `latchet_status_json` |
| Assigned node name | `name` | `name` | `name` | `Name` | `name` | `name` | in `latchet_status_json` |
| Visible members | `peers` | `peers` | `peers` | `Peers` | `peers` | `peers` | in `latchet_status_json` |
| Routes this node may use | `routes` | `routes` | `routes` | `Routes` | `routes` | `routes` | `latchet_routes_json` |
| Switch the router role | `set_router` | `set_router` | `setRouter` | not available | not available | not available | not available |
| Check router role | `is_router` | `is_router` | `isRouter` | not available | not available | not available | not available |
| Mint a child join key (structured) | `mint_child_key` | `mint_child_key` | `mintChildKey` | `MintChildKey` | `mintChildKey` | `mintChildKey` | `latchet_mint_child_key` |
| Mint a child join key (token only) | `mint_join_token` | `mint_join_token` | `mintJoinToken` | `MintJoinToken` | `mintJoinToken` | `mintJoinToken` | `latchet_mint_join_token` |
| Revoke an unused child join key | `revoke_child_key` | `revoke_child_key` | `revokeChildKey` | `RevokeChildKey` | `revokeChildKey` | `revokeChildKey` | `latchet_revoke_child_key` |
| Set power mode | `set_power_mode` | not available | not available | `SetPowerMode` | `setPowerMode` | `setPowerMode` | `latchet_set_power_mode` |
| Report a network change | `network_changed` | not available | not available | not available | `networkChanged` | not available | `latchet_network_changed` |
| Check that a member answers | `ping` | `ping` | `ping` | `Ping` | `ping` | `ping` | `latchet_ping` |
| Ports a member published | `PeerStatus::services` | `PeerStatus.services` | `PeerStatus.services` | `PeerStatus.Services` | `PeerStatus.services` | `PeerStatus.services` | in `latchet_status_json` |
| Event stream | `events` | `events` | `events` | `Events` | `events`, `nativeEvents` | `events`, `nativeEvents` | `latchet_events_subscribe`, `latchet_events_next`, `latchet_events_close` |

The options that start a node also share their names: the join key (`join_token`
in Rust and C, `join` in Python and Node.js, `JoinToken` in Go, `joinKey` in Kotlin and Swift), `name`,
`state_dir` (`stateDirectory` in Swift), `ephemeral`, `router` (Rust, Python, and Node.js; off by default), and the shutdown timeout.

## Behaviour that is the same everywhere

**Where the key lives.** Pass a state directory to keep the node's key and
identity across restarts, or choose ephemeral mode to keep the key in memory.
The C ABI and every SDK refuse to start with `invalid_argument` when given
neither or both. The Swift SDK checks both cases itself, before calling the C
ABI, with the same message and hint.

**Shutdown.** The node runs its own shutdown. If the caller stops waiting (a
cancelled future in Rust, Python or Node.js, a timeout in C), the shutdown
carries on. Calling shutdown again waits for that same shutdown and returns
success only once the node has stopped.

**Events.** The event stream is bounded. A receiver that falls behind loses the
oldest events and receives `NodeEvent::Lagged` (Rust) or a `lagged` event with
the missed count (Python, Node.js, Go, C ABI, and Kotlin/Swift `nativeEvents`);
read node status to catch up. In Kotlin and Swift, `events` remains a lifecycle
stream (`StateChanged`, `Reconnecting`, `Reconnected`, `Resumed`, `PeerChanged`)
backed by the native event stream so exhaustive `when`/`switch` callers stay
source-compatible.

**UDP size.** Maximum payload is 65,507 bytes; larger payloads fail with
`frame_too_large`.

**Node names.** `name` is a requested name on the first registration. In an
unlocked network, if another node already holds that name, the control plane
assigns the first free numbered suffix (such as `api-2`) instead of failing;
read the assigned name from the node handle. In a locked network, a collision
fails with `name_taken`.

**Write acknowledgement.** `wait_closed` / `waitClosed` / `WaitClosed` waits
only for the peer's transport to acknowledge every byte you wrote and closed on
the send side. It does not wait for the peer's reply to arrive on the read side.

**Errors.** Every failure returns a stable `code`, a `message`, and a `hint`.
Branch on `code`; see [Handling errors](reference/error-codes.md).

**Power modes.** Rust, Kotlin, Swift, Go, and the C ABI support `foreground`,
`background`, and `silent` power modes. `silent` pauses the control connection,
closes active sessions, and stops all network traffic until switched back to
`foreground` or `background`.

**Dial timeout.** A dial waits at most 10 seconds before failing with `timeout`
or `peer_unreachable`; use a caller deadline (such as a Go context) to time out
sooner.

**Child key revocation.** `revoke_child_key` / `revokeChildKey` / `RevokeChildKey`
is parent-scoped and idempotent: a node may only revoke child keys it minted,
and calling it twice for the same `key_id` succeeds. Revoking a key blocks
further joins with that key and immediately frees its unused `max_children`
slot; child nodes that already joined remain connected. Invalid key identifiers
fail locally with `invalid_argument` before sending an RPC.
