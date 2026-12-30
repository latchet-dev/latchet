<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Swift SDK quick reference

Package: `Latchet` (Apache-2.0), a Swift Package for iOS 15+, macOS 12+, and
Linux x86_64 (Swift 6.0+). Install per [Installing an SDK](install-sdk.md).

Network calls are `async`; connections use `DispatchIO` (`AsyncSequence` reads,
`async` writes). Timeouts are in seconds (`TimeInterval`).

## Join

```swift
let node = try await Latchet.up(
    joinKey: joinKey,                    // or nil to read LATCHET_JOIN
    stateDirectory: stateDirectory,      // keeps the key and identity across runs
    name: "phone-app",                   // requested on the first registration
    timeout: 30                          // default deadline for control calls
)
```

A node has to be told where its key lives: pass `stateDirectory`, or pass
`ephemeral: true` to keep the key in memory. Neither, or both, fails with
`invalid_argument`. Keep the join key out of source control and logs. Call
`await node.shutdown()` when stopping.

`name` is a requested name on the first registration. In an unlocked network, if
another node already holds that name, the control plane assigns a numbered
suffix (such as `phone-app-2`) instead of failing; call `try await node.name()`
(or `try await node.status().name`) to read the assigned name. In a locked
network, a collision fails with `name_taken`. An SDK node runs inside your app
process without a CLI daemon socket.

## Publish and serve

```swift
let listener = try await node.listen(port: 8000)    // publishes tcp:8000 inside the network
let socket = try await listener.accept()            // suspends until a member connects
socket.peer.name                                    // who connected
for try await socket in listener.connections { ... }   // or as a sequence, until the listener closes

try await node.expose(overlayPort: 8000, localAddress: "127.0.0.1:8080")   // publish a loopback service
```

Closing the listener unpublishes the port and fails a waiting `accept` with
`closed`. `expose` is released by `shutdown()`.

## Dial, forward, proxy

```swift
let socket = try await node.dial("db", port: 5432)    // or node.dial("db:5432")
let routed = try await node.dialVia(router: "connector1", target: "10.20.0.5", port: 5432)

try await socket.write(request)
try socket.shutdownWrite()                            // half-close: the peer reads end of stream
for try await chunk in socket.chunks { ... }          // Data chunks until the peer half-closes
let reply = try await socket.readToEnd()              // or all of it at once
try await socket.waitClosed(timeout: 10)              // the peer's transport has every byte
socket.close()

let port = try await node.forward(localPort: 0, to: "db", port: 5432)   // 127.0.0.1:<port> -> db:5432
let proxy = try await node.proxy()                    // HTTP CONNECT and SOCKS5 on 127.0.0.1
```

Only one read may wait on a socket at a time; close the socket to interrupt a
read in flight. `waitClosed` confirms only that the peer's transport
acknowledged every byte you wrote; read to EOF (`readToEnd()` or `chunks`) for
the peer's reply.

### URLSession and other HTTP clients

`proxy()` returns a `LoopbackProxy` requiring its credential. On iOS 17+ and
macOS 14+, pass it to `URLSession` as a `ProxyConfiguration`:

```swift
import Network

let proxy = try await node.proxy()
let configuration = ProxyConfiguration(
    httpCONNECTProxy: .hostPort(host: .init(proxy.host), port: .init(integerLiteral: UInt16(proxy.port)))
)
configuration.applyCredential(username: proxy.username, password: proxy.password)
let sessionConfiguration = URLSessionConfiguration.default
sessionConfiguration.proxyConfigurations = [configuration]
let session = URLSession(configuration: sessionConfiguration)
let (data, _) = try await session.data(from: URL(string: "https://db.latchet.internal:8080/health")!)
```

On older systems or clients without proxy support, use `forward` and connect to
`http://127.0.0.1:<port>`.

## UDP

```swift
let listener = try await node.bindUdp(port: 5353)       // publishes udp:5353 inside the network
let datagram = try await listener.recvFrom()            // suspends; datagram.data, datagram.peer
try listener.sendTo(datagram.peer, datagram.data)       // reply to that member

let socket = try await node.dialUdp("dns", port: 53)
let routedUdp = try await node.dialUdpVia(router: "connector1", target: "10.20.0.7", port: 9300)
try socket.send(query)
let reply = try await socket.recv(timeout: 5)           // nil once the association ended
```

Payloads above `maxUdpPayload` (65,507 bytes) fail with `frame_too_large`;
unpublished ports fail with `port_not_published`.

## Delegation

```swift
let key = try await node.mintChildKey(tags: ["agent"], ttl: 300)
if let keyId = key.keyId {
    try await node.revokeChildKey(keyId)
}

// Token-only convenience wrapper (delegates to mintChildKey):
let token = try await node.mintJoinToken(tags: ["agent"], ttl: 300)
```

Pass the minted token to the child through its environment; never log or commit it.
`ChildKey.description` redacts `token`. Revoking a key blocks further joins and
immediately frees its unused `max_children` slot without disconnecting child nodes
that already joined.

## Observe

```swift
let name = try await node.name()       // assigned node name (may carry a -2 suffix on collision)
let status = try await node.status()   // state, node id, name, ip6, peers with path and rtt
try await node.peers()
let routes = try await node.routes()   // [RouteInfo] { name, via, targets, ports, standby }
status.peers.map(\.services)           // PeerStatus.services: the ports each peer published
try await node.ping("db")              // session round trip, needs no published port
try await node.whois("127.0.0.1:51234")   // the member behind a connection an exposed service saw
// with both addresses the answer is for exactly this connection
try await node.whois("127.0.0.1:51234", local: "127.0.0.1:8000")
Latchet.version
Latchet.commit

for try await event in node.events() {
    switch event {
    case .stateChanged: ...      // connecting, registered, reconnecting, paused, failed, stopped
    case .reconnecting: ...
    case .reconnected: ...
    case .resumed: ...           // the process was frozen and has just resumed
    case .peerChanged: ...
    }
}

for try await event in node.nativeEvents() {
    if event.kind == "lagged" {
        let snapshot = try await node.status()   // events were dropped
    }
}
```

`events()` ends with the node; `interval` (default `1` second) sets the clock
jump reported as `.resumed(pausedMs:)`. `nativeEvents()` emits every native
event; after `"lagged"`, read `try await node.status()`.

## Mobile

Services published with `listen`, `expose`, or `bindUdp` are reachable only
while the app runs. No Network Extension entitlement is needed. Update the
power mode from `scenePhase`:

```swift
.onChange(of: scenePhase) { phase in
    switch phase {
    case .active: try? node.setPowerMode(.foreground)
    case .background: try? node.setPowerMode(.background)
    default: break
    }
}
```

`.foreground` and `.background` probe only active peers and match relay
keepalives to NAT lifetime; `.background` also closes idle connections.
`.silent` pauses control registration, closes sessions, and stops all timers
(peers dialing it receive `peer_paused`); call `try? node.setPowerMode(.foreground)`
on foreground return or APNs wake to reconnect immediately.

## Errors

Every failure is a `LatchetError` with `code`, `detail`, and `hint`
(`isTimeout`, `isRetryable`). See [Handling errors](error-codes.md).

## Platforms

iOS 15+, macOS 12+ (via `Latchet.xcframework`), and Linux x86_64 are supported.
Windows and watchOS are not supported.

## Size and memory

<!-- sdk-footprint:swift -->
Measured footprint (`v0.2.0` sizes, `v0.2.7` memory): **3.7 MiB** static app increment on `ios-arm64` (4.2 MiB on `macos-arm64`, 4.8 MiB on Linux x86_64) and **0.3 MiB** idle `phys_footprint` increment in iOS simulator (6.8 MiB `VmRSS` on Linux; [size and memory table](../resource-usage.md)).
<!-- /sdk-footprint:swift -->
