<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Rust SDK quick reference

Crate: `latchet` (Apache-2.0), Rust 1.91 or newer. Install per [Installing an SDK](install-sdk.md).

## Join

```rust
let node = latchet::Node::builder()
    .join_from_env()          // or .join_token(token) from a secret store
    .state_dir("./latchet-state") // keeps the key and name across runs
    .name("api")              // requested on the first registration only
    .build()
    .await?;
```

Pass either `.state_dir(...)` or `.ephemeral()` (`invalid_argument` otherwise).
Never commit a state directory (`node.key`, mode `0600`).

`.name(...)` is a requested name on the first registration. In an unlocked
network, if another node already holds that name, the control plane assigns a
numbered suffix (such as `api-2`), logs a `tracing` warning, and returns the
assigned name from `node.name()`. In a locked network, a collision fails with
`name_taken`. An SDK node runs in-process without a CLI daemon socket, so
inspect and stop it through `node.status()`, `node.peers()`, and
`node.shutdown()` rather than the CLI.

A node that joined with a join key carrying the `gateway` tag can serve public ingress with `.gateway(true)`.

## Serve and connect

```rust
// Publish a port and accept streams in the process.
let mut listener = node.listen(8000).await?;
let (mut stream, peer) = listener.accept().await?; // TcpStream: AsyncRead+AsyncWrite
println!("{}", peer.name);

// Publish an existing loopback service; the application is not changed.
let exposed = node.expose(8000, "127.0.0.1:8080").await?;
exposed.port();  // 8000
exposed.local(); // 127.0.0.1:8080

// Reach a published port: name, name.suffix, NodeId or `ip6`.
let mut db = node.dial("db", 5432).await?;
```

Dropping an `ExposeHandle` or `TcpListener` unpublishes the port. Await
`stream.wait_closed()` after `AsyncWrite::shutdown` to confirm the peer's
transport acknowledged all bytes you wrote. `wait_closed()` covers only the
write direction; read the stream to EOF to receive the peer's reply before
calling `node.shutdown()`.

## Shut down

```rust
node.shutdown().await?;
```

`shutdown()` stops accepting new streams, waits up to the shutdown timeout
(default 2 s; `.shutdown_timeout(Duration)` on the builder) for in-flight bytes
to flush, and closes connections. If unacknowledged bytes remain at the
deadline, the node emits `NodeEvent::ShutdownIncomplete`.

## Bridge local clients

```rust
// 127.0.0.1:15432 now reaches db:5432 inside the network.
let forward = node.forward("127.0.0.1:15432", "db", 5432).await?;
forward.local_addr();

// A loopback HTTP CONNECT + SOCKS5 proxy for clients that only speak proxies.
let proxy = node.proxy().await?;
let http_url = proxy.http_url();     // HTTP CONNECT, use for https://
let socks5_url = proxy.socks5_url(); // SOCKS5, use for plain http://
```

Treat the proxy URL as a credential and do not log it.

## UDP

```rust
let udp = node.bind_udp(5353).await?;
let mut socket = node.dial_udp("dns", 53).await?;
socket.send(b"ping")?;
```

Payloads above `latchet::MAX_UDP_PAYLOAD` (65,507 bytes) fail with
`frame_too_large`.

## Observe

```rust
node.node_id();               // NodeId
node.name();                  // Option<String>
node.network();               // Option<NetworkInfo>
node.peers();                 // Vec<PeerInfo> { key, name, tags, ip6, shared }
node.status();                // Status { state, node_id, name, ip6, network, map_version, peers }
node.status().peers[0].services.clone(); // PeerStatus::services: the ports it published
node.whois(source_addr)?;     // peer behind a local address of an exposed stream
// with both addresses the answer is for exactly this connection
node.whois_on(source_addr, local_addr)?;
latchet::version();           // product version string
latchet::commit();            // short build commit
node.ping("db").await?;       // session round trip
let mut events = node.events(); // netmap, control, path, connection, ingress events
while let Some(event) = events.recv().await {
    match event {
        latchet::NodeEvent::Lagged { missed, .. } => {
            // The receiver fell behind and lost `missed` events:
            // read node.status() to catch up.
        }
        _ => {}
    }
}
node.shutdown().await?;
```

Call `node.set_power_mode(latchet::PowerMode::Background)`,
`PowerMode::Silent`, or `PowerMode::Foreground` to reduce idle probing or pause
control and data traffic until resumed (`Silent` pauses control and emits zero
packets until switched back).

On a host that reports network changes only to the application, call
`node.network_changed()` so the node connects again at once.

The SDK's structs and enums are `#[non_exhaustive]`: match with a wildcard arm.

## Routes

```rust
let db = node.dial_via("connector1", "10.20.0.5", 5432).await?;
let dns = node.dial_udp_via("connector1", "10.20.0.7", 9300).await?;
for route in node.routes() {
    // name, via, standby, targets, ports of one route this node may use
}
node.is_router();         // true when this node has its router role on
node.set_router(true)?;   // switch the role on or off while the node runs
```

A routed target is an IPv4 address or a host name, resolved once by the router.
Build a router node with `.router(true)`. With a state directory, `.router(true)`
is saved across restarts: a later start without `.router(true)` or with
`.router(false)` keeps the role on; call `node.set_router(false)` to turn it off.
See [Recipe: deploy a router node](recipe-router.md).

## Delegation

```rust
use std::time::Duration;

let key = node.mint_child_key(&["agent"], Duration::from_secs(300), 1).await?;
// Store key.key_id (non-secret) to revoke the unused key if the child fails to boot.
if let Some(key_id) = key.key_id.as_deref() {
    node.revoke_child_key(key_id).await?;
}
// Token-only convenience wrapper (delegates to mint_child_key):
let token = node.mint_join_token(&["agent"], Duration::from_secs(300), 1).await?;
```

Pass the minted token in the child's environment or secret store; never log or
commit it. `Debug` on `ChildKey` redacts `token`. Revoking a key blocks further
joins and immediately frees its unused `max_children` slot without disconnecting
child nodes that already joined.

## Errors

Every failure is `latchet::Error` with `code: ErrorCode`, `message: String`,
and `hint: String`. Match on `code` (`code.as_str()`); see
[Handling errors](error-codes.md).

## Size and memory

<!-- sdk-footprint:rust -->
Measured footprint on Linux x86_64 (`v0.2.0` sizes, `v0.2.8` memory): **6.7 MiB** binary size increment by default (**3.7 MiB** after adding the settings below to `Cargo.toml`) and **4.4 MiB** idle memory increment ([size and memory table](../resource-usage.md)).

Cargo does not inherit `[profile.release]` from dependencies. Adding this block to your application's `Cargo.toml` brings the Linux x86_64 increment down to **3.7 MiB**:

```toml
[profile.release]
opt-level = "s"
lto = "fat"
codegen-units = 1
strip = true

[profile.release.package.ring]
opt-level = 3

[profile.release.package.quinn-proto]
opt-level = 3

[profile.release.package.quinn]
opt-level = 3

[profile.release.package.quinn-udp]
opt-level = 3
```
<!-- /sdk-footprint:rust -->
