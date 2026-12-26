package engine

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"latchet.dev/latchet/internal/session"
	"latchet.dev/latchet/internal/wire"
)

const (
	incomingBacklog = 256
	socketBacklog   = 64
	maxAssociations = 4096
)

// Datagram is one datagram that reached a published port.
type Datagram struct {
	Data []byte
	Peer *wire.Peer
}

// UDPListener is a published UDP port.
type UDPListener struct {
	node     *Node
	port     uint16
	listener *session.UDPListener
	incoming chan Datagram
	done     chan struct{}
	once     sync.Once

	mu    sync.Mutex
	peers map[wire.NodeID]*session.Association
	open  map[*session.Association]bool
}

// ListenUDP publishes a UDP port.
func (n *Node) ListenUDP(ctx context.Context, port uint16) (*UDPListener, *wire.Error) {
	listener, err := n.session.ListenUDP(port)
	if err != nil {
		return nil, err
	}
	l := &UDPListener{
		node:     n,
		port:     port,
		listener: listener,
		incoming: make(chan Datagram, incomingBacklog),
		done:     make(chan struct{}),
		peers:    map[wire.NodeID]*session.Association{},
		open:     map[*session.Association]bool{},
	}
	if err := n.announce(ctx, service{wire.UDP, port}); err != nil {
		listener.Close()
		return nil, err
	}
	if !n.run(l.accept) {
		listener.Close()
		return nil, cancelled()
	}
	return l, nil
}

func (l *UDPListener) accept() {
	defer l.Close()
	for {
		in, err := l.listener.Accept()
		if err != nil {
			return
		}
		a := in.Association
		l.mu.Lock()
		closed := false
		select {
		case <-l.done:
			closed = true
		default:
		}
		if closed || len(l.open) >= maxAssociations {
			l.mu.Unlock()
			a.Close()
			continue
		}
		l.open[a] = true
		// Answers go to the newest association of a peer: an older one is
		// most likely a leftover of an earlier run.
		l.peers[a.Peer()] = a
		l.mu.Unlock()
		if !l.node.run(func() { l.receive(a, in.Peer) }) {
			a.Close()
		}
	}
}

func (l *UDPListener) receive(a *session.Association, peer *wire.Peer) {
	for {
		data, err := a.Receive(nil)
		if err != nil {
			break
		}
		select {
		case l.incoming <- Datagram{data, peer}:
		default:
			peerID := a.Peer()
			port := l.port
			l.node.session.Drop(session.DropReceive, &peerID, &port)
		}
	}
	l.mu.Lock()
	delete(l.open, a)
	if l.peers[a.Peer()] == a {
		delete(l.peers, a.Peer())
	}
	l.mu.Unlock()
}

// Receive waits for the next datagram.
func (l *UDPListener) Receive(ctx context.Context) (Datagram, *wire.Error) {
	closed := wire.Errorf(wire.CodeCancelled, "The UDP listener was closed.")
	select {
	case <-l.done:
		return Datagram{}, closed
	default:
	}
	select {
	case d := <-l.incoming:
		return d, nil
	case <-l.done:
		return Datagram{}, closed
	case <-ctx.Done():
		return Datagram{}, asError(ctx.Err(), wire.CodeCancelled)
	}
}

// Send answers a peer that has sent to this port.
func (l *UDPListener) Send(peer wire.NodeID, data []byte) *wire.Error {
	l.mu.Lock()
	a := l.peers[peer]
	l.mu.Unlock()
	if a == nil {
		return wire.Errorf(wire.CodeNotFound, "No UDP association from %s is open on this port.", peer.Short()).
			WithHint("Send to a peer that has already sent a datagram to this port, or open an association with dial_udp.")
	}
	// A lost datagram is not an error, whatever the reason.
	_ = a.Send(data)
	return nil
}

// Close withdraws the port and ends its associations.
func (l *UDPListener) Close() {
	l.once.Do(func() {
		close(l.done)
		// First, so that it cannot withdraw the port of the next listener.
		l.node.withdraw(service{wire.UDP, l.listener.Port()})
		l.listener.Close()
		l.mu.Lock()
		var open []*session.Association
		for a := range l.open {
			open = append(open, a)
		}
		l.mu.Unlock()
		for _, a := range open {
			a.Close()
		}
	})
}

// UDPSocket is an association with a port another member published. For a custom
// name it moves on to another node when the one behind it goes away.
type UDPSocket struct {
	node *Node
	// target is set when the socket follows a custom name.
	target string
	port   uint16

	incoming chan []byte
	outgoing chan []byte
	done     chan struct{}
	once     sync.Once
	direct   *session.Association
	peer     atomic.Pointer[wire.NodeID]
}

func (s *UDPSocket) setPeer(a *session.Association) {
	if a == nil {
		s.peer.Store(nil)
		return
	}
	id := a.Peer()
	s.peer.Store(&id)
}

func (s *UDPSocket) currentPeer() *wire.NodeID {
	p := s.peer.Load()
	if p == nil {
		return nil
	}
	id := *p
	return &id
}

// DialUDP opens an association with a port another member published.
func (n *Node) DialUDP(ctx context.Context, target string, port uint16) (*UDPSocket, *wire.Error) {
	keys, shared, err := n.candidates(target, wire.UDP, port)
	if err != nil {
		return nil, err
	}
	a, err := n.session.DialUDP(ctx, keys[0], port)
	if err != nil {
		return nil, n.dialError(keys[0], err)
	}
	s := &UDPSocket{node: n, port: port, done: make(chan struct{}), direct: a}
	if !shared {
		return s, nil
	}
	if !n.eligible(target, wire.UDP, port, keys[0]) {
		a.Close()
		return nil, wire.NewError(wire.CodeServiceUnavailable)
	}
	s.target, s.direct = target, nil
	s.setPeer(a)
	s.incoming, s.outgoing = make(chan []byte, socketBacklog), make(chan []byte, socketBacklog)
	if !n.run(func() { s.follow(a) }) {
		a.Close()
		return nil, cancelled()
	}
	return s, nil
}

// DialUDPVia opens a UDP association to an address behind a router.
func (n *Node) DialUDPVia(ctx context.Context, router, target string, port uint16) (*UDPSocket, *wire.Error) {
	via, ok := wire.ParseViaTarget(target)
	if !ok {
		return nil, wire.Errorf(wire.CodeInvalidArgument, "%.253s is not an IPv4 address or a host name.", target).
			WithHint("Pass an IPv4 address such as 10.20.0.5, or a host name such as db.corp.internal.")
	}
	key, err := n.router(router)
	if err != nil {
		return nil, err
	}
	a, err := n.session.DialUDPVia(ctx, key, via, port)
	if err != nil {
		return nil, err
	}
	return &UDPSocket{node: n, port: port, done: make(chan struct{}), direct: a}, nil
}

// follow carries the datagrams of a custom name. It opens a new association
// when there is something to send and the old one no longer serves the name.
func (s *UDPSocket) follow(current *session.Association) {
	n := s.node
	defer func() {
		s.setPeer(nil)
		if current != nil {
			current.Close()
		}
	}()
	ctx, cancel := context.WithCancel(n.ctx)
	defer cancel()
	watch := func(a *session.Association) {
		for {
			data, err := a.Receive(nil)
			if err != nil {
				return
			}
			if !n.eligible(s.target, wire.UDP, s.port, a.Peer()) {
				a.Close()
				return
			}
			select {
			case s.incoming <- data:
			default:
				peerID := a.Peer()
				port := s.port
				n.session.Drop(session.DropReceive, &peerID, &port)
			}
		}
	}
	first := current
	if !n.run(func() { watch(first) }) {
		return
	}
	for {
		select {
		case <-s.done:
			return
		case <-n.ctx.Done():
			return
		case data := <-s.outgoing:
			if current == nil || current.Reason() != nil || !n.eligible(s.target, wire.UDP, s.port, current.Peer()) {
				if current != nil {
					current.Close()
				}
				if current = s.reopen(ctx); current == nil {
					s.setPeer(nil)
					continue
				}
				s.setPeer(current)
				next := current
				if !n.run(func() { watch(next) }) {
					return
				}
			}
			_ = current.Send(data)
		}
	}
}

func (s *UDPSocket) reopen(ctx context.Context) *session.Association {
	keys, shared, err := s.node.candidates(s.target, wire.UDP, s.port)
	if err != nil || !shared {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-s.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	a, err := s.node.session.DialUDP(ctx, keys[0], s.port)
	if err != nil {
		return nil
	}
	if !s.node.eligible(s.target, wire.UDP, s.port, keys[0]) {
		a.Close()
		return nil
	}
	return a
}

// Send sends one datagram.
func (s *UDPSocket) Send(data []byte) *wire.Error {
	if s.direct != nil {
		return s.direct.Send(data)
	}
	select {
	case <-s.done:
		return wire.NewError(wire.CodeCancelled)
	case <-s.node.ctx.Done():
		return wire.NewError(wire.CodeCancelled)
	default:
	}
	if len(data) > wire.MaxUDPPayload {
		port := s.port
		s.node.session.Drop(session.DropSend, s.currentPeer(), &port)
		return wire.NewError(wire.CodeFrameTooLarge)
	}
	select {
	case s.outgoing <- append([]byte(nil), data...):
	default:
		port := s.port
		s.node.session.Drop(session.DropSend, s.currentPeer(), &port)
	}
	return nil
}

// Receive waits for the next datagram. ended is set when there will be none.
func (s *UDPSocket) Receive(ctx context.Context) (data []byte, ended bool, failure *wire.Error) {
	if s.direct != nil {
		return s.receiveDirect(ctx)
	}
	select {
	case data := <-s.incoming:
		return data, false, nil
	case <-s.done:
		return nil, true, nil
	case <-s.node.ctx.Done():
		return nil, true, nil
	case <-ctx.Done():
		return nil, false, asError(ctx.Err(), wire.CodeCancelled)
	}
}

func (s *UDPSocket) receiveDirect(ctx context.Context) ([]byte, bool, *wire.Error) {
	var timeout <-chan time.Time
	if deadline, ok := ctx.Deadline(); ok {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		timeout = timer.C
	}
	data, err := s.direct.Receive(timeout)
	switch {
	case err == nil:
		return data, false, nil
	case s.direct.Reason() == nil:
		return nil, false, err
	}
	return nil, true, nil
}

// Close ends the association.
func (s *UDPSocket) Close() {
	s.once.Do(func() {
		close(s.done)
		if s.direct != nil {
			s.direct.Close()
		}
	})
}
