<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Go SDK quick reference

Module: `latchet.dev/latchet` (Apache-2.0). `v0.2.3` and older need Go 1.21 and
cgo; later releases need Go 1.24 and build [with or without cgo](#builds).
Install per [Installing an SDK](install-sdk.md) with `go get latchet.dev/latchet@v0.2.7`.

## Join

```go
ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
defer cancel()

node, err := latchet.Up(ctx, latchet.Options{
	Name:      "api",
	StateDir:  "./latchet-state",   // keeps the key and the identity across runs
	Timeout:   30 * time.Second,   // default deadline for control calls
})
if err != nil {
	log.Fatal(err)
}
defer node.Close()
```

`Options`:

| Field | Meaning |
|---|---|
| `JoinToken` | the join key; empty reads `LATCHET_JOIN` |
| `StateDir` | the directory that keeps `node.key` across runs |
| `Name` | requested on the first registration |
| `Ephemeral` | keep the key in memory and write nothing to disk |
| `Gateway` | serve the public ingress entries a self-hosted network assigns to a gateway node |
| `Router` | serve as a subnet router for policy-approved routes (default `false`; requires cgo built with `bindings/go/build.sh --router`) |
| `Timeout` | default deadline for control calls |
| `ShutdownTimeout` | how long `Close` waits for peers to acknowledge in-flight data (default 2 s) |

Set exactly one of `StateDir` or `Ephemeral` (`invalid_argument` otherwise).
Never commit the state directory.

`Name` is a requested name on the first registration. In an unlocked network, if
another node already holds that name, the control plane assigns a numbered
suffix (such as `api-2`) instead of failing; call `node.Name()` to read the
assigned name. In a locked network, a collision fails with `name_taken`. An SDK
node runs inside your Go process without a CLI daemon socket, so inspect and
stop it with `node.Status()`, `node.Peers()`, and `node.Close()` instead of the
CLI.

## Publish and serve

```go
listener, err := node.Listen(8000)   // publishes tcp:8000 inside the network
if err != nil {
	log.Fatal(err)
}
http.Serve(listener, handler)        // ordinary net/http
```

`Accept` returns `net.Conn`; assert it to `*latchet.Conn` for the peer identity:

```go
conn, err := listener.Accept()
if peer, ok := conn.(*latchet.Conn); ok {
	log.Printf("caller %s (%s)", peer.Peer().Name, peer.Peer().IP6)
}
```

To publish an existing loopback service without touching its code:

```go
if err := node.Expose(8000, "127.0.0.1:8080"); err != nil {
	log.Fatal(err)
}
```

Closing `Listener` unpublishes the port; `Expose` is released by `node.Close`.

## Dial, forward, proxy

```go
conn, err := node.Dial(ctx, "db", 5432)             // *latchet.Conn, a net.Conn
conn, err := node.DialVia(ctx, "connector1", "10.20.0.5", 5432)

err = node.Forward(15432, "db", 5432)               // 127.0.0.1:15432 -> db:5432
httpURL, socksURL, err := node.ProxyURLs()          // both loopback proxies
url, err := node.Proxy()                            // HTTP CONNECT URL only
```

`Dial` returns `net.Conn`; assert it to `*latchet.Conn` to call `CloseWrite()`
and `WaitClosed()`. Call `conn.WaitClosed()` after `CloseWrite()` to wait until
the peer's transport acknowledges all bytes you wrote. `WaitClosed()` covers
only the write direction; read from `conn` until `io.EOF` before closing the
connection or calling `node.Close()` if you expect a reply:

```go
rawConn, err := node.Dial(ctx, "db", 5432)
if err != nil { return err }
defer rawConn.Close()
conn := rawConn.(*latchet.Conn)
if _, err := conn.Write(request); err != nil { return err }
if err := conn.CloseWrite(); err != nil { return err }
if err := conn.WaitClosed(); err != nil { return err }
reply, err := io.ReadAll(conn)
```

`Node.Close()` (alias `Node.Shutdown()`) stops accepting new streams and waits up to
`Options.ShutdownTimeout` (default 2 s) for in-flight bytes to flush.

`HTTPClient()` and `HTTPTransport()` dial through the node (ignoring host
`HTTP_PROXY`):

```go
response, err := node.HTTPClient().Get("http://db.latchet.internal:8080/health")
```

## UDP

```go
listener, err := node.BindUDP(5353)      // publishes udp:5353 inside the network
data, peer, err := listener.RecvFrom()   // blocks until a datagram arrives
err = listener.SendTo(peer, data)        // reply to that member

socket, err := node.DialUDP(ctx, "dns", 53)
err = socket.Send(query)
reply, err := socket.Recv()              // io.EOF once the association ended
```

Payloads above `latchet.MaxUDPPayload` (65,507 bytes) fail with
`frame_too_large`; unpublished ports fail with `port_not_published`.
`RecvFrom` and `Recv` honour `SetReadDeadline`.

## Routes

```go
db, err := node.DialVia(ctx, "connector1", "10.20.0.5", 5432)
dns, err := node.DialUDPVia(ctx, "connector1", "10.20.0.7", 9300)
routes, err := node.Routes()   // []RouteInfo { Name, Via, Targets, Ports, Standby }

err = node.SetRouter(true)     // turn the router role on while running (requires cgo built with --router)
active := node.IsRouter()
```

A routed target is an IPv4 address or a host name, resolved once by the router.
The router role is off by default; turn it on with `Options{Router: true}` or
`node.SetRouter(true)`. With `StateDir`, `Router: true` is saved across
restarts: a later start with `Router: false` keeps the role on; call
`node.SetRouter(false)` to turn it off. See [Recipe: deploy a router node](recipe-router.md).

## Delegation

```go
key, err := node.MintChildKey([]string{"agent"}, 5*time.Minute, 1)
if err != nil {
	log.Fatal(err)   // delegation_denied, delegation_tag_denied, delegation_ttl_denied, delegation_limit
}
if key.KeyID != "" {
	if err := node.RevokeChildKey(key.KeyID); err != nil {
		log.Fatal(err)
	}
}
// Token-only convenience wrapper (delegates to MintChildKey):
token, err := node.MintJoinToken([]string{"agent"}, 5*time.Minute, 1)
```

Pass the minted token to the child through its environment; never log or commit it.
`ChildKey.String()` and `ChildKey.GoString()` redact `Token`. Revoking a key blocks
further joins and immediately frees its unused `max_children` slot without
disconnecting child nodes that already joined.

## Observe

```go
status, err := node.Status()   // state, node id, name, ip6, peers, map version
peers, err := node.Peers()
name, err := node.Name()
peer, err := node.Whois(localAddress)   // caller behind an exposed connection
version := latchet.Version()
commit := latchet.Commit()

events, err := node.Events(ctx)
for event := range events {
	if event.Kind == "lagged" {
		status, _ = node.Status()   // events were dropped
	}
}
```

The `Events` channel closes when `ctx` is cancelled or the node closes.

Use `node.SetPowerMode(latchet.PowerForeground)`, `latchet.PowerBackground`,
or `latchet.PowerSilent` to reduce idle probing or pause control and data
traffic until resumed.

## Errors

Every failure is `*latchet.Error` with `Code`, `Message`, and `Hint`. Branch on
`Code`:

```go
var e *latchet.Error
if errors.As(err, &e) && e.CodeIs("policy_denied") {
	// ask for a policy allowance; do not widen anything yourself
}
```

`e.Timeout()` is true for `timeout`. See [Handling errors](error-codes.md).

## Builds

The build constraint picks one of two implementations of the same API:

| Build | Platforms | Needs |
|---|---|---|
| `CGO_ENABLED=1` | Linux (`amd64`, `arm64`, `riscv64`), macOS (`amd64`, `arm64`) | a C compiler; links the prebuilt native library in the module |
| `CGO_ENABLED=0`, after `v0.2.3` | Linux, macOS, Windows, FreeBSD | Go only |

`v0.2.3` and older support only the first row. The build tag `latchet_purego`
selects the second one while cgo is enabled, for example for `go test -race`.
Both builds read the same state directory, so a service can change from one to the
other and keep its identity.

The FreeBSD build is compiled in CI, but no test runs on FreeBSD.

A build without cgo has these differences:

- It refuses a [locked network](../spec/lock.md): `Up` fails with `unsupported`,
  for a join key of a locked network and for a state directory that was used in one.
- Packet mode (`-tags latchet_packet`) fails with `unsupported`.
- Serving as a router (`Options.Router` or `SetRouter(true)`) fails with `unsupported`.
- It cannot be [shared into another network](../spec/sharing.md). It can
  reach a node that another network shares with its own.
- `Version()` ends in `(go)`, and `Commit()` is the module's own commit, or
  `unknown` when the build did not record one.

## Size and memory

<!-- sdk-footprint:go -->
Measured footprint on Linux amd64 (`v0.2.0` sizes, `v0.2.7` memory): **6.8 MiB** binary increment by default (**6.2 MiB** with `go build -ldflags="-s -w"`; 8.1 MiB / 5.6 MiB stripped on macOS arm64) and **6.4 MiB** idle memory increment ([size and memory table](../resource-usage.md)).
<!-- /sdk-footprint:go -->
