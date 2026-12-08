// Package latchet joins a private network from a Go process.
//
// A process calls Up to join a network, then publishes ports with Listen or
// Expose, reaches services other members published with Dial, and can hand the
// network to existing code through net/http: Serve accepts connections from a
// Listener and HTTPClient dials through the node.
//
// The package is a thin layer over the C ABI. Control operations block with a
// deadline and report failures as *Error, which carries the protocol error code,
// a message and a hint. The data plane is a file descriptor per connection: the
// library hands over one end of a local socket pair connected to the network
// stream, so deadlines, half-close and non-blocking mode are ordinary
// net.Conn behaviour.
//
// # Getting started
//
//	node, err := latchet.Up(ctx, latchet.Options{StateDir: "./latchet-state"})
//	if err != nil {
//		log.Fatal(err)
//	}
//	defer node.Close()
//
//	// Publish a port to the network and serve HTTP on it.
//	listener, err := node.Listen(8000)
//	if err != nil {
//		log.Fatal(err)
//	}
//	http.Serve(listener, handler)
//
//	// Reach a service another member published.
//	conn, err := node.Dial(ctx, "db", 5432)
//
// Up reads the join key from the environment variable LATCHET_JOIN when the
// options do not carry one. The token is a credential: keep it in the
// environment or a secret store, never in source code.
//
// A node has to be told where its key lives: Options.StateDir keeps it across
// restarts, Options.Ephemeral keeps it in memory for a test or a short lived
// job. Up fails when neither is set.
//
// # UDP
//
// A UDP port is published like a TCP port, and datagrams carry one payload each:
//
//	listener, err := node.BindUDP(5353)
//	data, peer, err := listener.RecvFrom()
//	err = listener.SendTo(peer, data)
//	socket, err := node.DialUDP(ctx, "dns", 53)
//	err = socket.Send(query)
//	reply, err := socket.Recv()
//
// Datagrams are unreliable: a payload that is lost, dropped or too large for the
// path is not reported beyond the protocol limit. A payload above
// MaxUDPPayload bytes is refused, so a programming mistake is not hidden behind
// a silent loss. SetReadDeadline bounds a receive the way it does on a net.Conn.
//
// # Deadlines
//
// Every control call takes a deadline from Options.Timeout or from the
// context; a call that runs past it reports an *Error with Code "timeout".
// Connections returned by Dial and Accept are ordinary net.Conns and use
// SetDeadline for their own I/O.
//
// # Build
//
// The package needs the static library and the header produced by the
// repository's build script:
//
//	bindings/go/build.sh
//
// It builds liblatchet_ffi.a for this platform into lib/ and copies the
// generated headers into include/. They are build products and are not
// committed.
//
// The default build links the base library, which carries streams and
// datagrams. Packet mode, for a program that owns a virtual network interface
// itself, needs the larger packet library: build it with
// "bindings/go/build.sh --packet" and compile with "-tags latchet_packet".
package latchet
