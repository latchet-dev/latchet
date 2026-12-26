package path

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"time"
)

// Conn is the packet connection the QUIC engine works on. Its addresses stand
// for peers; the layer decides how each packet travels.
type Conn struct {
	layer *Layer
	// sized is set once the engine is done with the socket buffers.
	sized atomic.Bool
}

// PacketConn returns the connection for the QUIC engine. There is only one
// reader.
func (l *Layer) PacketConn() net.PacketConn { return &Conn{layer: l} }

// LocalAddr names a fixed address, because the engine asks the kernel for the
// destination address of every packet when the socket is bound to all of them.
func (c *Conn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv6loopback, Port: int(c.layer.port)}
}

// SyscallConn lets the engine set the socket options it needs. It is withheld
// while the engine looks at the socket buffers: the layer has sized them
// already, and the engine would write a warning to the application's log about
// every host that keeps the default limits.
func (c *Conn) SyscallConn() (syscall.RawConn, error) {
	if !c.sized.Load() {
		return nil, errors.ErrUnsupported
	}
	return c.layer.udp.SyscallConn()
}

// SetReadBuffer keeps the size the layer chose.
func (c *Conn) SetReadBuffer(int) error { return nil }

// SetWriteBuffer keeps the size the layer chose. The engine calls it last.
func (c *Conn) SetWriteBuffer(int) error {
	c.sized.Store(true)
	return nil
}

// Close does nothing: the layer outlives the engine.
func (c *Conn) Close() error { return nil }

// SetDeadline implements net.PacketConn.
func (c *Conn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

// SetWriteDeadline implements net.PacketConn. Writes never block.
func (c *Conn) SetWriteDeadline(time.Time) error { return nil }

// SetReadDeadline implements net.PacketConn. The engine only uses it to stop
// its reader, with a time that has passed.
func (c *Conn) SetReadDeadline(t time.Time) error {
	l := c.layer
	l.injectMu.Lock()
	l.ended = !t.IsZero()
	l.injectMu.Unlock()
	return l.udp.SetReadDeadline(t)
}

// takeInjected returns a waiting packet that did not come from the socket.
func (c *Conn) takeInjected() (packet injected, ok bool, err error) {
	l := c.layer
	l.injectMu.Lock()
	defer l.injectMu.Unlock()
	if l.ended {
		return injected{}, false, os.ErrDeadlineExceeded
	}
	if len(l.injected) == 0 {
		return injected{}, false, nil
	}
	packet = l.injected[0]
	l.injected[0] = injected{}
	l.injected = l.injected[1:]
	if len(l.injected) == 0 {
		l.injected = nil
	}
	return packet, true, nil
}

// resume decides whether a failed read may be repeated.
func (c *Conn) resume(err error) error {
	if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		return c.layer.udp.SetReadDeadline(time.Time{})
	}
	if c.layer.ctx.Err() != nil {
		return net.ErrClosed
	}
	// Some systems report an unreachable destination of an earlier packet as
	// an error of the next read.
	time.Sleep(time.Millisecond)
	return nil
}

// ReadFrom implements net.PacketConn.
func (c *Conn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		packet, ok, err := c.takeInjected()
		if err != nil {
			return 0, nil, err
		}
		if ok {
			return copy(p, packet.data), packet.addr, nil
		}
		n, source, err := c.layer.udp.ReadFromUDPAddrPort(p)
		if err != nil {
			if err := c.resume(err); err != nil {
				return 0, nil, err
			}
			continue
		}
		if data, addr := c.layer.route(p[:n], source); data != nil {
			return copy(p, data), addr, nil
		}
	}
}

// WriteTo implements net.PacketConn.
func (c *Conn) WriteTo(p []byte, addr net.Addr) (int, error) {
	udp, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, net.InvalidAddrError("not a peer address")
	}
	c.layer.send(p, len(p), udp)
	return len(p), nil
}

// ReadMsgUDP completes the interface the engine looks for; it reads through
// ReadBatch where it uses the interface at all.
func (c *Conn) ReadMsgUDP(b, _ []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	n, source, err := c.ReadFrom(b)
	addr, _ = source.(*net.UDPAddr)
	return n, 0, 0, addr, err
}

// WriteMsgUDP sends one packet, or several of the segment size the control
// message names. Other control messages describe an address family the packet
// may not use, so they are dropped.
func (c *Conn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error) {
	c.layer.send(b, segmentSize(oob), addr)
	return len(b), len(oob), nil
}

// writeEach sends packets of one size one by one.
func writeEach(udp *net.UDPConn, data []byte, size int, to netip.AddrPort) error {
	var firstErr error
	for len(data) > 0 {
		n := min(size, len(data))
		if _, err := udp.WriteToUDPAddrPort(data[:n], to); err != nil && firstErr == nil {
			firstErr = err
		}
		data = data[n:]
	}
	return firstErr
}
