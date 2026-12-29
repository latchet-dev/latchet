package session

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"time"

	"github.com/quic-go/quic-go"

	"latchet.dev/latchet/internal/wire"
)

// backendTimeout stays below the time a dialler waits for a status on a
// connection it reuses.
const backendTimeout = time.Second

const pingTrailer = 5 * time.Millisecond

func nonce() (n [8]byte) {
	rand.Read(n[:])
	return n
}

// Backend connects a published port to a service outside this process. The peer
// only gets a success once that worked.
type Backend func(ctx context.Context) (net.Conn, error)

// Incoming is a connection the policy let in.
type Incoming struct {
	Stream *Stream
	Peer   *wire.Peer
	// Backend is the connection the listener's backend made, if it has one.
	Backend net.Conn
}

func (i *Incoming) drop() {
	i.Stream.abort(0)
	if i.Backend != nil {
		i.Backend.Close()
	}
}

// TCPListener is a published TCP port.
type TCPListener struct {
	session *Session
	port    uint16
	backend Backend
	queue   chan *Incoming
	done    chan struct{}
	// reserved counts the places taken in queue; guarded by the session.
	reserved int
	closed   bool
}

func portInUse(port uint16) *wire.Error {
	return wire.Errorf(wire.CodeServiceInvalid, "port %d is already published by this node", port)
}

// ListenTCP starts to accept connections to a port. Until then peers are told
// that it is not published.
func (s *Session) ListenTCP(port uint16, backend Backend) (*TCPListener, *wire.Error) {
	l := &TCPListener{session: s, port: port, backend: backend,
		queue: make(chan *Incoming, listenerBacklog), done: make(chan struct{})}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		return nil, cancelled()
	}
	if s.tcp[port] != nil {
		return nil, portInUse(port)
	}
	s.tcp[port] = l
	return l, nil
}

// Port returns the published port.
func (l *TCPListener) Port() uint16 { return l.port }

// Accept waits for the next connection. A nil timeout channel waits for ever.
func (l *TCPListener) Accept(timeout <-chan time.Time) (*Incoming, *wire.Error) {
	select {
	case in := <-l.queue:
		return l.take(in), nil
	default:
	}
	select {
	case in := <-l.queue:
		return l.take(in), nil
	case <-l.done:
		return nil, cancelled()
	case <-timeout:
		return nil, wire.NewError(wire.CodeTimeout)
	}
}

func (l *TCPListener) take(in *Incoming) *Incoming {
	l.session.mu.Lock()
	l.reserved--
	l.session.mu.Unlock()
	return in
}

// Close withdraws the port. Connections nobody accepted are reset; those that
// were accepted go on.
func (l *TCPListener) Close() {
	s := l.session
	s.mu.Lock()
	if l.closed {
		s.mu.Unlock()
		return
	}
	l.closed = true
	if s.tcp[l.port] == l {
		delete(s.tcp, l.port)
	}
	close(l.done)
	s.mu.Unlock()
	for {
		select {
		case in := <-l.queue:
			in.drop()
		default:
			return
		}
	}
}

// deliver hands over a connection its place was reserved for.
func (l *TCPListener) deliver(in *Incoming) {
	l.session.mu.Lock()
	closed := l.closed
	if !closed {
		l.queue <- in
	}
	l.session.mu.Unlock()
	if closed {
		in.drop()
	}
}

func refuse(qs *quic.Stream, status wire.Status) {
	answer(qs, status)
	qs.CancelRead(0)
}

func answer(qs *quic.Stream, status wire.Status) {
	_, _ = qs.Write([]byte{byte(status)})
	_ = qs.Close()
}

func reset(qs *quic.Stream, code quic.StreamErrorCode) {
	qs.CancelWrite(code)
	qs.CancelRead(code)
}

// handle serves one stream a peer opened. Everything not listed here is
// refused.
func (c *conn) handle(qs *quic.Stream) {
	_ = qs.SetDeadline(time.Now().Add(statusTimeout))
	header, err := readHeader(qs)
	switch {
	case err == wire.ErrUnknownStream:
		reset(qs, wire.ResetUnknownType)
		return
	case err != nil:
		reset(qs, wire.ResetMalformed)
		return
	}
	if code, ok := c.admits(); !ok {
		// Without a code the end of the connection is the answer. It also says
		// why, which a reset would hide.
		if code != 0 {
			reset(qs, code)
		}
		return
	}
	if header.Type != wire.StreamPing && c.session.admitStream(c.peer) != nil {
		reset(qs, wire.ResetNotAllowed)
		return
	}
	switch header.Type {
	case wire.StreamTCP:
		c.acceptTCP(qs, header.Port)
	case wire.StreamUDP:
		c.acceptUDP(qs, header.Port)
	case wire.StreamPing:
		// Anything after a ping breaks its format.
		_ = qs.SetReadDeadline(time.Now().Add(pingTrailer))
		if n, _ := qs.Read(make([]byte, 1)); n > 0 {
			reset(qs, wire.ResetMalformed)
			return
		}
		_, _ = qs.Write(header.Nonce[:])
		_ = qs.Close()
		qs.CancelRead(0)
	case wire.StreamTCPVia, wire.StreamUDPVia, wire.StreamICMP:
		// This node is never a router.
		refuse(qs, wire.StatusNotPublished)
	default:
		refuse(qs, wire.StatusUnsupported)
	}
}

// readHeader reads exactly one header. Nothing after it is consumed, because
// it belongs to the connection the stream carries.
func readHeader(qs io.Reader) (wire.StreamHeader, error) {
	buffer := make([]byte, 1, 64)
	if _, err := io.ReadFull(qs, buffer); err != nil {
		return wire.StreamHeader{}, err
	}
	for {
		size := wire.HeaderSize(buffer)
		if size == 0 {
			return wire.StreamHeader{}, wire.ErrUnknownStream
		}
		if size <= len(buffer) {
			header, _, err := wire.DecodeStreamHeader(buffer)
			return header, err
		}
		have := len(buffer)
		buffer = append(buffer, make([]byte, size-have)...)
		if _, err := io.ReadFull(qs, buffer[have:]); err != nil {
			return wire.StreamHeader{}, err
		}
	}
}

// acceptTCP decides about one inbound connection. The order of the checks is
// part of the protocol: it decides what a peer without access may learn.
func (c *conn) acceptTCP(qs *quic.Stream, port uint16) {
	s := c.session
	peer := s.netmap.Load().Peer(c.peer)
	if peer == nil {
		reset(qs, wire.ResetNotAllowed)
		return
	}
	if peer.Paused || !peer.AllowIn.Allows(wire.TCP, port) {
		s.record(c.peer, true, wire.TCP, port, Denied)
		refuse(qs, wire.StatusDenied)
		return
	}
	// A place is taken before success is answered, so a full queue is a
	// failure instead of a success that goes nowhere.
	s.mu.Lock()
	l := s.tcp[port]
	full := l != nil && l.reserved >= listenerBacklog
	if l != nil && !full {
		l.reserved++
	}
	s.mu.Unlock()
	switch {
	case l == nil:
		s.record(c.peer, true, wire.TCP, port, NotPublished)
		refuse(qs, wire.StatusNotPublished)
		return
	case full:
		refuse(qs, wire.StatusUnreachable)
		return
	}
	in := &Incoming{}
	delivered := false
	defer func() {
		if !delivered {
			l.take(in)
			if in.Backend != nil {
				in.Backend.Close()
			}
		}
	}()
	if l.backend != nil {
		ctx, cancel := context.WithTimeout(s.ctx, backendTimeout)
		backend, err := l.backend(ctx)
		cancel()
		if err != nil {
			refuse(qs, wire.StatusUnreachable)
			return
		}
		in.Backend = backend
	}
	f := &flow{conn: c, peer: c.peer, proto: wire.TCP, port: port}
	stream := c.newStream(qs, f, 0)
	// The policy and the listener may have changed while the backend was
	// being connected.
	if err := s.open(f); err != nil {
		if err.Code != wire.CodePolicyDenied {
			code, _ := c.admits()
			stream.abort(code)
			return
		}
		s.record(c.peer, true, wire.TCP, port, Denied)
		stream.refuse(wire.StatusDenied)
		return
	}
	s.mu.Lock()
	withdrawn := l.closed
	s.mu.Unlock()
	if withdrawn {
		stream.refuse(wire.StatusNotPublished)
		return
	}
	if _, err := qs.Write([]byte{byte(wire.StatusOK)}); err != nil {
		stream.abort(0)
		return
	}
	_ = qs.SetDeadline(time.Time{})
	s.record(c.peer, true, wire.TCP, port, Allowed)
	in.Stream, in.Peer = stream, peer
	delivered = true
	l.deliver(in)
}

func (s *Stream) refuse(status wire.Status) {
	refuse(s.qs, status)
	s.conn.tracker.forget(s.qs.StreamID())
	s.end(readOver | writeOver)
}
