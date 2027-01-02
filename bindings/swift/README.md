# Latchet for Swift

An iOS or macOS app joins a private network by calling one function. The
library runs inside your process without a Network Extension, VPN permission,
virtual network card, or open port on the phone.

It is a thin layer over the project's C ABI, imported through a module map. It
has no dependencies besides the system's Foundation and Dispatch.

```swift
import Latchet

// joinKey is a credential: keep it out of source control. stateDirectory keeps the node's key.
let node = try await Latchet.up(joinKey: joinKey, stateDirectory: stateDirectory)

// Reach a service another member published.
let socket = try await node.dial("api:8000")
try await socket.write(Data("GET /health HTTP/1.0\r\n\r\n".utf8))
let reply = try await socket.readToEnd()
socket.close()

// Publish a port and answer whoever connects.
let listener = try await node.listen(port: 8000)
for try await socket in listener.connections { /* ... */ }

// UDP, a local port for tools that know nothing about Latchet, and a proxy.
let udp = try await node.dialUdp("dns", port: 53)
let port = try await node.forward(localPort: 0, to: "db", port: 5432)
let proxy = try await node.proxy()
```

A node has to be told where its key lives. `stateDirectory:` keeps the key and
the identity across runs; on iOS use a folder inside the app's Application
Support directory. Give the node a folder of its own: it is left out of iCloud
and computer backups, because a key restored to another device would make two
devices one node. A new device joins again. `ephemeral: true` keeps the key in
memory and gives a new identity on every start. Passing neither, or both, fails with
`invalid_argument`.

The call signatures are in the [Swift reference](../../docs/reference/api-swift.md).

## Use it with URLSession

`node.proxy()` starts a proxy on `127.0.0.1` that only your app can use. On iOS
17, macOS 14 and later, point `URLSession` at it with a `ProxyConfiguration`,
and every request to a member name goes through the private network:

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

let (data, _) = try await session.data(from: URL(string: "https://api.latchet.internal:8000/health")!)
```

On older systems, and for any library that cannot use a proxy, ask for a local
port and talk to it as if it were the service:

```swift
let port = try await node.forward(localPort: 0, to: "api", port: 8000)
let (data, _) = try await URLSession.shared.data(from: URL(string: "http://127.0.0.1:\(port)/health")!)
```

## What a phone does to your app

Mobile systems limit what a background app can do, and a node inside the app
lives by the same rules.

- **Background and silent modes.** Tell the node about lifecycle transitions
  with `node.setPowerMode(.background)` and `.foreground`; it then wakes the
  radio less. Pass `.silent` when holding zero background traffic matters more
  than keeping connections open: the node pauses on control, disconnects
  cleanly and emits zero packets until `.foreground` is called (for example
  on an APNs wake notification); Latchet does not embed push notification
  delivery itself. When the system freezes the app without `.silent`, the node
  neither sends nor receives, then reconnects on its own; `node.events()`
  reports `.resumed`, then `.reconnecting` and `.reconnected`.
- **Inbound.** A port published with `listen`, `expose` or `bindUdp` is
  reachable only while the app is running. Nothing can connect to a suspended
  app. If you need something always reachable, run a node on a server and have
  the app dial it.
- **No special entitlement.** The node is part of your app, not a VPN, so App
  Review does not ask for the Network Extension entitlement.
- **One node per process.** Create the node where it lives as long as the part
  of the app that uses the network, and call `await node.shutdown()` when that
  part ends.

## Building

On Linux you need the Rust toolchain, a C compiler and Swift 6.0 or newer. On a
Mac you also need Xcode. `Package.swift` stays on `swift-tools-version:5.9` to
keep Swift 5 language mode, while Linux builds require Swift 6.0 or newer.

```sh
# Linux, or a Mac without the XCFramework: the static library and the header
bindings/swift/build.sh
cd bindings/swift && swift test -Xlinker -L$PWD/lib/linux-x86_64     # macos-arm64 on a Mac

# iOS device, iOS simulator and macOS in one XCFramework (needs a Mac with Xcode)
bindings/swift/build-xcframework.sh
```

`build.sh --size` also reports what the library adds to a linked program.
`build-xcframework.sh` needs the Rust targets `aarch64-apple-ios`,
`aarch64-apple-ios-sim`, `x86_64-apple-ios`, `aarch64-apple-darwin` and
`x86_64-apple-darwin`. When `Latchet.xcframework` sits next to `Package.swift`,
the package links it; otherwise it links `lib/`. Both are build products and
are not committed. To use the package in an app, add the directory (with the
XCFramework built) as a local Swift Package dependency.

`lab/Dockerfile` describes an image with the Swift 6.0 toolchain (Ubuntu 22.04),
Rust and everything else the tests need.

## Tests

`swift test` runs the unit tests anywhere: parsing, argument checks and the
descriptor stream over a local socket pair. The network tests need a control
plane, a relay and an echo node; they join with the token in `LATCHET_JOIN` and
run when `LATCHET_LAB=1` is set. They cover joining, a TCP round trip
checked byte for byte, UDP, forwarding, the proxy, exposing a local service,
cancellation, descriptor leaks, power modes, losing the network and a frozen
process.

## How it works

Control calls block with a deadline, and the library runs each one on a thread
of its own, so `up`, `dial`, `accept` and the receives are `async`. A TCP
connection is handed over as a file descriptor of a local socket the library
connects to the encrypted stream. The package reads and writes it with
`DispatchIO`: `socket.chunks` is an `AsyncSequence`, `socket.write` is `async`,
and `shutdownWrite()` half-closes. No bytes are copied across the C boundary
per message.

At most one read of 64 KiB is outstanding per connection, so a slow consumer
holds the sender back instead of filling memory.

Every `LatchetSocket` owns its descriptor and its library handle until you call
`close()`, which releases both exactly once and wakes any read or write that is
waiting. A socket or listener that is dropped closes itself. If a task is
cancelled while a dial is in flight, the connection is closed as soon as the dial
completes.

UDP has no stream to hand over, so each datagram crosses the boundary in one
call.

Errors are `LatchetError` with the protocol `code`, a sentence about what
happened and a `hint`.

## Platforms

iOS 15 and macOS 12 or newer, through the XCFramework. The package also builds on
Linux x86_64. Windows and watchOS are not supported.
