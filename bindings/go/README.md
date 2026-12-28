# Latchet for Go

A Go process joins a private network by importing this package. The package is a
thin layer over a node that comes in two builds with the same API:

- With cgo, on Linux and macOS, it links the project's native library. The module
  carries that library, so `go build` needs a C compiler but no Rust.
- With `CGO_ENABLED=0`, on Linux, macOS, Windows and FreeBSD, the node is written
  in Go. Nothing has to be linked, and cross-compiling works as usual.

Install the module with `go get latchet.dev/latchet@v0.2.7`. Releases up to
`v0.2.3` have only the build with cgo, and with 0.1.1 the library has to be built
first; see [Building](#building).

```go
node, err := latchet.Up(ctx, latchet.Options{StateDir: "./latchet-state"})
if err != nil {
	log.Fatal(err)
}
defer node.Close()

// Publish a port to the network and serve HTTP on it.
listener, err := node.Listen(8000)
if err != nil {
	log.Fatal(err)
}
http.Serve(listener, handler)

// Reach a service another member published.
response, err := node.HTTPClient().Get("http://db:8080/")

// Or dial through a router member to a target outside the network, when a
// route allows it.
conn, err := node.DialVia(ctx, "connector1", "10.20.0.5", 5432)

// UDP: publish a port, answer each datagram, and reach another member's port.
udp, err := node.BindUDP(5353)
data, peer, err := udp.RecvFrom()
err = udp.SendTo(peer, data)

socket, err := node.DialUDP(ctx, "dns", 53)
err = socket.Send(query)
reply, err := socket.Recv()
```

A UDP payload over `latchet.MaxUDPPayload` bytes is refused with the
`frame_too_large` error instead of being dropped on the wire, and a dial to a
port the destination does not publish reports `port_not_published`. Datagrams
that are lost or dropped on the way are not reported, because UDP allows loss.

The join key comes from `Options.JoinToken` or from the `LATCHET_JOIN`
environment variable. It is a credential: keep it in the environment or a secret
store, never in source code.

A node has to be told where its key lives. `Options.StateDir` keeps the key, and
with it the node's identity, across restarts; `Options.Ephemeral` keeps it in
memory for a test or a short lived job. `Up` fails when neither is set.

## Building

Released modules from 0.2.0 on already contain the library in `lib/`, with
`lib/SHA256SUMS` and `lib/SOURCE` (the commit it was built from). The rest of
this section is for a checkout, for `v0.1.1`, and for the `latchet_packet` tag,
whose library the module does not carry.

With cgo the package links a Rust static library. From the repository root,
run `make build` in the standalone Go checkout or `bindings/go/build.sh` in the
full checkout. Both use the Rust toolchain and a C compiler and write the archive to
`lib/<goos>_<goarch>/liblatchet_ffi.a` under the Go module root.

Clear the Go build cache after rebuilding the native archive so the linker uses
the new library.

## Platforms

With cgo: Linux amd64, arm64 and riscv64 and macOS amd64 and arm64 (the `v0.1.1`
module has no riscv64 link settings). The native library hands out a descriptor
from a local socket pair, so it needs a Unix socket. Every other platform uses
the build without cgo, as does the build tag `latchet_purego`.

## Without cgo

The node in `internal/` speaks the same protocol as the native one: the QUIC
connections come from [quic-go](https://github.com/quic-go/quic-go) and the
cryptography from the Go standard library and `golang.org/x/crypto`. It shares the state directory format
with the native library, so a program can change builds and keep its identity.

Three things fail with the code `unsupported`: a locked network, because this
build cannot check the network's signatures, packet mode
(`-tags latchet_packet`), and the router role (`Options.Router` and
`Node.SetRouter(true)`). In addition, a node built without cgo cannot be shared
into another network (`Peer.Shared` is always `false`), though it can reach a
node that another network shares with its own.

Connections are ordinary Go values instead of descriptors, so `*latchet.Conn` does
not use a file descriptor of the process.

`scripts/diff-wire.sh` in the full checkout compares the Go parsers with the Rust
ones over generated input, and `lab/scenarios/go-pure.sh` runs the node against
the real server, relay and native nodes.

## How it works

This section describes the build with cgo.

Control calls block with a deadline and return `*latchet.Error` with the
protocol error code, a message and a hint. `Dial` and `Accept` transfer the
connection as a file descriptor: the library connects one end of a local socket
pair to the encrypted network stream and hands the other end to Go, so a
connection is an ordinary `net.Conn` with operating system deadlines,
half-close and non-blocking mode.

UDP has no stream to inherit, so a datagram crosses the ABI one call and one
copy at a time: `RecvFrom` hands back one payload with the member that sent it,
and `SendTo` takes that member's key back. A blocked receive wakes up when the
port or the association is closed and reports `net.ErrClosed` or `io.EOF`.
