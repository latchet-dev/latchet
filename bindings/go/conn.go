package latchet

import (
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

// Conn is one network connection.
//
// It behaves like any other net.Conn: reading, writing, deadlines and half
// close are the operating system's socket semantics. Peer returns the identity
// of the other end. An accepted connection carries the full identity the
// network verified. A connection returned by Dial carries only the target the
// caller dialled, as the name.
type Conn struct {
	underlying net.Conn
	// stream is the handle the C ABI returned next to the descriptor. It names
	// the stream for WaitClosed and is released by Close.
	stream uint64
	peer   Peer
	port   uint16
	local  string
	remote string

	closeOnce sync.Once
	closeErr  error
}

// newConn wraps a stream the C ABI handed over.
//
// net.FileConn duplicates the descriptor into the Go runtime's poller, so the
// original is closed here and the returned connection owns the duplicate. A
// stream that cannot be wrapped is released, so nothing is left open.
func newConn(stream bridged, peer Peer, port uint16, local string) (net.Conn, error) {
	file := os.NewFile(uintptr(stream.descriptor), "latchet-stream")
	if file == nil {
		ffiStreamFree(stream.stream)
		return nil, &Error{
			Status:  int(statusError),
			Code:    "internal",
			Message: "The connection descriptor could not be wrapped.",
			Hint:    "Retry the connection; if it keeps failing, report the version.",
		}
	}
	underlying, err := net.FileConn(file)
	// The duplicate, when there is one, is all the connection needs.
	_ = file.Close()
	if err != nil {
		ffiStreamFree(stream.stream)
		return nil, fmt.Errorf("latchet: wrapping the connection descriptor: %w", err)
	}
	remote := peer.Name
	if remote == "" {
		remote = "peer"
	}
	return &Conn{
		underlying: underlying,
		stream:     stream.stream,
		peer:       peer,
		port:       port,
		local:      local,
		remote:     fmt.Sprintf("%s:%d", remote, port),
	}, nil
}

// Peer returns the identity of the member on the other end.
func (c *Conn) Peer() Peer { return c.peer }

// Port returns the published port of the connection: the remote port for a
// dialled connection, the local published port for an accepted one.
func (c *Conn) Port() uint16 { return c.port }

// Read implements io.Reader.
func (c *Conn) Read(buffer []byte) (int, error) { return c.underlying.Read(buffer) }

// Write implements io.Writer.
func (c *Conn) Write(buffer []byte) (int, error) { return c.underlying.Write(buffer) }

// Close closes both directions of the connection.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		c.closeErr = c.underlying.Close()
		if failure := ffiStreamClose(c.stream); failure != nil && c.closeErr == nil {
			c.closeErr = failure
		}
	})
	return c.closeErr
}

// LocalAddr returns the local name of the node and the published port.
func (c *Conn) LocalAddr() net.Addr {
	return latchetAddr{network: "latchet", address: fmt.Sprintf("%s:%d", c.local, c.port)}
}

// RemoteAddr returns the member name and port on the other end.
func (c *Conn) RemoteAddr() net.Addr {
	return latchetAddr{network: "latchet", address: c.remote}
}

// SetDeadline implements net.Conn.
func (c *Conn) SetDeadline(deadline time.Time) error { return c.underlying.SetDeadline(deadline) }

// SetReadDeadline implements net.Conn.
func (c *Conn) SetReadDeadline(deadline time.Time) error {
	return c.underlying.SetReadDeadline(deadline)
}

// SetWriteDeadline implements net.Conn.
func (c *Conn) SetWriteDeadline(deadline time.Time) error {
	return c.underlying.SetWriteDeadline(deadline)
}

// CloseWrite half-closes the connection: the member on the other end reads end
// of file while this side can still read its remaining data. It reports an
// error when the underlying socket does not support a half close.
func (c *Conn) CloseWrite() error {
	if closer, ok := c.underlying.(interface{ CloseWrite() error }); ok {
		return closer.CloseWrite()
	}
	return &Error{
		Status:  int(statusUnsupported),
		Code:    "unsupported",
		Message: "This connection cannot be half-closed on this platform.",
		Hint:    "Close the whole connection instead.",
	}
}

// WaitClosed waits until the peer has acknowledged everything written to the
// connection and its write side was half-closed.
//
// CloseWrite() only queues a FIN; this waits for the peer's transport to confirm
// it received the data, so calling CloseWrite and then WaitClosed tells you the
// peer got everything. WaitClosed only covers the write side: if you expect a
// reply, keep reading until io.EOF before closing the connection or shutting
// down the node. It reports an error when the peer stopped reading first.
// Call it before Close: a closed connection has released its stream and reports
// the invalid_argument code.
func (c *Conn) WaitClosed() error {
	if failure := ffiStreamWaitClosed(c.stream, 0); failure != nil {
		return failure
	}
	return nil
}

// latchetAddr is the address type the binding reports. The network has names,
// not routable addresses, so the string form is the member name and port.
type latchetAddr struct {
	network string
	address string
}

// Network implements net.Addr.
func (a latchetAddr) Network() string { return a.network }

// String implements net.Addr.
func (a latchetAddr) String() string { return a.address }
