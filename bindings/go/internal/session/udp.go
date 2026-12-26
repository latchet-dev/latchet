package session

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"latchet.dev/latchet/internal/wire"
)

const (
	// minPacket is the QUIC packet size every path carries.
	minPacket = 1200
	// MaxDatagram is the largest QUIC datagram that fits minPacket whatever
	// the size of the packet's header.
	MaxDatagram = minPacket - 44

	flowBacklog   = 64
	udpBacklog    = 256
	receiveBudget = 256 << 10
	sendBacklog   = 64
	maxFlows      = wire.MaxUDPFlows
)

type queuedDatagram struct {
	port   uint16
	frames [][]byte
}

// udpState is the part of a connection that carries UDP.
type udpState struct {
	mu sync.Mutex
	// flows holds the associations this side opened under true and those of
	// the peer under false: either side numbers its own.
	flows     map[bool]map[uint64]*Association
	next      uint64
	assembler reassembler
	expiring  bool
	queued    int
	receiving bool
	out       chan queuedDatagram
}

// Association is a UDP flow between this node and one port of a peer.
type Association struct {
	conn   *conn
	qs     *quic.Stream
	id     uint64
	dialed bool
	flow   *flow

	parts    assembly
	incoming chan []byte
	done     chan struct{}
	once     sync.Once
	reason   *wire.Error

	sendMu sync.Mutex
	packet uint64
}

// associate adds a flow to the connection. It fails when there are too many.
func (c *conn) associate(qs *quic.Stream, id uint64, f *flow) (*Association, bool) {
	a := &Association{conn: c, qs: qs, id: id, dialed: f.dialed, flow: f,
		incoming: make(chan []byte, flowBacklog), done: make(chan struct{})}
	f.revoke = func(reason *wire.Error) {
		a.end(reason, wire.ResetNotAllowed)
		a.discard()
	}
	u := &c.udp
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.flows == nil {
		u.flows = map[bool]map[uint64]*Association{true: {}, false: {}}
		u.out = make(chan queuedDatagram, sendBacklog)
	}
	flows := u.flows[f.dialed]
	if len(flows) >= maxFlows || flows[id] != nil {
		return nil, false
	}
	flows[id] = a
	return a, true
}

// begin starts the goroutines that carry datagrams, once per connection, and
// the one that watches the association's stream.
func (a *Association) begin() {
	c := a.conn
	c.udp.mu.Lock()
	start := !c.udp.receiving
	c.udp.receiving = true
	c.udp.mu.Unlock()
	if start {
		c.session.run(c.receiveDatagrams)
		c.session.run(c.sendDatagrams)
	}
	c.session.run(func() {
		// The stream carries nothing; its end is the end of the association.
		_, _ = io.Copy(io.Discard, a.qs)
		a.end(wire.NewError(wire.CodeCancelled), 0)
	})
}

func (a *Association) end(reason *wire.Error, code quic.StreamErrorCode) {
	a.once.Do(func() {
		a.reason = reason
		c := a.conn
		c.udp.mu.Lock()
		delete(c.udp.flows[a.dialed], a.id)
		lost := c.udp.assembler.discard(&a.parts)
		c.udp.mu.Unlock()
		c.session.drops[DropReceive].Add(uint64(lost))
		if code == 0 {
			_ = a.qs.Close()
		} else {
			a.qs.CancelWrite(code)
		}
		a.qs.CancelRead(code)
		close(a.done)
		c.session.release(a.flow)
	})
}

// Close ends the association. What was received and not read is lost.
func (a *Association) Close() {
	a.end(wire.NewError(wire.CodeCancelled), 0)
	a.discard()
}

// discard gives back the share of the connection's receive budget that unread
// datagrams hold. Nothing is added once the association has ended. When the
// peer ends it, what it sent before stays readable.
func (a *Association) discard() {
	for {
		select {
		case data := <-a.incoming:
			a.consumed(data)
		default:
			return
		}
	}
}

// Done is closed when the association has ended.
func (a *Association) Done() <-chan struct{} { return a.done }

// Reason says why the association ended.
func (a *Association) Reason() *wire.Error {
	select {
	case <-a.done:
		return a.reason
	default:
		return nil
	}
}

// Peer returns the node at the other end.
func (a *Association) Peer() wire.NodeID { return a.conn.peer }

// Receive waits for the next datagram.
func (a *Association) Receive(timeout <-chan time.Time) ([]byte, *wire.Error) {
	select {
	case data := <-a.incoming:
		return a.consumed(data), nil
	default:
	}
	select {
	case data := <-a.incoming:
		return a.consumed(data), nil
	case <-a.done:
		// The last datagram may have come just before the end.
		select {
		case data := <-a.incoming:
			return a.consumed(data), nil
		default:
			return nil, a.reason
		}
	case <-timeout:
		return nil, wire.NewError(wire.CodeTimeout)
	}
}

func (a *Association) consumed(data []byte) []byte {
	a.conn.udp.mu.Lock()
	a.conn.udp.queued -= max(len(data), 1)
	a.conn.udp.mu.Unlock()
	return data
}

func (a *Association) dropMeta() (*wire.NodeID, *uint16) {
	peer := a.conn.peer
	var port *uint16
	if a.flow != nil {
		p := a.flow.port
		port = &p
	}
	return &peer, port
}

// Send queues one datagram. Like any UDP datagram it may get lost; what does
// not even leave this node is counted.
func (a *Association) Send(data []byte) *wire.Error {
	if len(data) > wire.MaxUDPPayload {
		peer, port := a.dropMeta()
		a.conn.session.dropped(DropSend, peer, port)
		return wire.NewError(wire.CodeFrameTooLarge)
	}
	select {
	case <-a.done:
		return a.reason
	default:
	}
	var port uint16
	if a.flow != nil {
		port = a.flow.port
	}
	frames := a.fragment(data)
	select {
	case a.conn.udp.out <- queuedDatagram{port: port, frames: frames}:
	default:
		peer, portPtr := a.dropMeta()
		a.conn.session.dropped(DropSend, peer, portPtr)
	}
	return nil
}

func (a *Association) fragment(data []byte) [][]byte {
	d := wire.UDPDatagram{Flow: a.id, ToInitiator: !a.dialed, Payload: data}
	if wire.UDPHeaderLen(a.id, false)+len(data) <= MaxDatagram {
		return [][]byte{d.Append(nil)}
	}
	a.sendMu.Lock()
	packet := a.packet
	a.packet++
	a.sendMu.Unlock()
	size := MaxDatagram - wire.UDPHeaderLen(a.id, true)
	var frames [][]byte
	for offset := 0; offset < len(data); offset += size {
		d.Fragment = &wire.Fragment{Packet: packet, Offset: uint16(offset), Total: uint16(len(data))}
		d.Payload = data[offset:min(offset+size, len(data))]
		frames = append(frames, d.Append(nil))
	}
	return frames
}

// PayloadLimit is the largest payload that travels in one packet.
func (a *Association) PayloadLimit() int { return MaxDatagram - wire.UDPHeaderLen(a.id, false) }

func (c *conn) sendDatagrams() {
	for {
		select {
		case <-c.qc.Context().Done():
			return
		case item := <-c.udp.out:
			c.noteDatagram()
			for _, frame := range item.frames {
				if c.qc.SendDatagram(frame) != nil {
					peer := c.peer
					port := item.port
					c.session.dropped(DropSend, &peer, &port)
					break
				}
			}
		}
	}
}

func (c *conn) receiveDatagrams() {
	for {
		data, err := c.qc.ReceiveDatagram(c.session.ctx)
		if err != nil {
			return
		}
		c.noteDatagram()
		if _, ok := c.admits(); !ok {
			continue
		}
		c.deliverDatagram(data)
	}
}

func (c *conn) deliverDatagram(data []byte) {
	peer := c.peer
	d, err := wire.DecodeUDPDatagram(data)
	if err != nil {
		c.session.dropped(DropInvalidFragment, &peer, nil)
		return
	}
	u := &c.udp
	u.mu.Lock()
	defer u.mu.Unlock()
	a := u.flows[d.ToInitiator][d.Flow]
	if a == nil {
		c.session.dropped(DropReceive, &peer, nil)
		return
	}
	var port *uint16
	if a.flow != nil {
		p := a.flow.port
		port = &p
	}
	payload, result := u.assembler.push(&a.parts, &d, time.Now())
	switch result {
	case pending:
		if !u.expiring {
			u.expiring = true
			time.AfterFunc(partialLifetime, c.expireDatagrams)
		}
	case invalid:
		c.session.dropped(DropInvalidFragment, &peer, port)
	case limited:
		c.session.dropped(DropReassemblyLimit, &peer, port)
	case complete:
		cost := max(len(payload), 1)
		if u.queued+cost > receiveBudget {
			c.session.dropped(DropReceive, &peer, port)
			return
		}
		select {
		case a.incoming <- payload:
			u.queued += cost
		default:
			c.session.dropped(DropReceive, &peer, port)
		}
	}
}

func (c *conn) expireDatagrams() {
	type expiredFlow struct {
		port  *uint16
		count int
	}
	u := &c.udp
	u.mu.Lock()
	u.expiring = false
	now := time.Now()
	var expired []expiredFlow
	for _, flows := range u.flows {
		for _, a := range flows {
			if n := u.assembler.expire(&a.parts, now); n > 0 {
				var port *uint16
				if a.flow != nil {
					p := a.flow.port
					port = &p
				}
				expired = append(expired, expiredFlow{port: port, count: n})
			}
			if len(a.parts.parts) > 0 && !u.expiring {
				u.expiring = true
				time.AfterFunc(partialLifetime/4, c.expireDatagrams)
			}
		}
	}
	u.mu.Unlock()
	peer := c.peer
	for _, item := range expired {
		for i := 0; i < item.count; i++ {
			c.session.dropped(DropReassemblyTimeout, &peer, item.port)
		}
	}
}

// IncomingUDP is an association the policy let in.
type IncomingUDP struct {
	Association *Association
	Peer        *wire.Peer
}

// UDPListener is a published UDP port.
type UDPListener struct {
	session *Session
	port    uint16
	queue   chan IncomingUDP
	done    chan struct{}
	closed  bool
}

// ListenUDP starts to accept associations to a port.
func (s *Session) ListenUDP(port uint16) (*UDPListener, *wire.Error) {
	l := &UDPListener{session: s, port: port, queue: make(chan IncomingUDP, udpBacklog), done: make(chan struct{})}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		return nil, cancelled()
	}
	if s.udp[port] != nil {
		return nil, portInUse(port)
	}
	s.udp[port] = l
	return l, nil
}

// Port returns the published port.
func (l *UDPListener) Port() uint16 { return l.port }

// Accept waits for the next association.
func (l *UDPListener) Accept() (IncomingUDP, *wire.Error) {
	select {
	case in := <-l.queue:
		return in, nil
	case <-l.done:
		return IncomingUDP{}, cancelled()
	}
}

// Close withdraws the port.
func (l *UDPListener) Close() {
	s := l.session
	s.mu.Lock()
	if l.closed {
		s.mu.Unlock()
		return
	}
	l.closed = true
	if s.udp[l.port] == l {
		delete(s.udp, l.port)
	}
	close(l.done)
	s.mu.Unlock()
	for {
		select {
		case in := <-l.queue:
			in.Association.Close()
		default:
			return
		}
	}
}

// acceptUDP decides about one inbound association, in the order of acceptTCP.
func (c *conn) acceptUDP(qs *quic.Stream, port uint16) {
	s := c.session
	peer := s.netmap.Load().Peer(c.peer)
	if peer == nil {
		reset(qs, wire.ResetNotAllowed)
		return
	}
	if !c.qc.ConnectionState().SupportsDatagrams.Remote {
		refuse(qs, wire.StatusUnsupported)
		return
	}
	if peer.Paused || !peer.AllowIn.Allows(wire.UDP, port) {
		s.record(c.peer, true, wire.UDP, port, Denied)
		refuse(qs, wire.StatusDenied)
		return
	}
	s.mu.Lock()
	l := s.udp[port]
	full := l != nil && len(l.queue) == cap(l.queue)
	s.mu.Unlock()
	switch {
	case l == nil:
		s.record(c.peer, true, wire.UDP, port, NotPublished)
		refuse(qs, wire.StatusNotPublished)
		return
	case full:
		refuse(qs, wire.StatusUnreachable)
		return
	}
	c.udp.mu.Lock()
	id := c.udp.next
	if id <= wire.MaxVarint {
		c.udp.next++
	}
	c.udp.mu.Unlock()
	if id > wire.MaxVarint {
		c.close(wire.CloseStreamLimit)
		return
	}
	f := &flow{conn: c, peer: c.peer, proto: wire.UDP, port: port}
	a, ok := c.associate(qs, id, f)
	if !ok {
		refuse(qs, wire.StatusUnreachable)
		return
	}
	if err := s.open(f); err != nil {
		if err.Code != wire.CodePolicyDenied {
			code, _ := c.admits()
			a.end(err, code)
			return
		}
		s.record(c.peer, true, wire.UDP, port, Denied)
		_, _ = qs.Write([]byte{byte(wire.StatusDenied)})
		a.Close()
		return
	}
	if _, err := qs.Write(wire.AppendVarint([]byte{byte(wire.StatusOK)}, id)); err != nil {
		a.Close()
		return
	}
	_ = qs.SetDeadline(time.Time{})
	a.begin()
	s.mu.Lock()
	delivered := !l.closed
	if delivered {
		select {
		case l.queue <- IncomingUDP{a, peer}:
		default:
			delivered = false
		}
	}
	s.mu.Unlock()
	if !delivered {
		a.Close()
		return
	}
	s.record(c.peer, true, wire.UDP, port, Allowed)
}

// DialUDP opens an association with a published UDP port of a peer.
func (s *Session) DialUDP(ctx context.Context, peer wire.NodeID, port uint16) (*Association, *wire.Error) {
	if err := s.check(peer, wire.UDP, port); err != nil {
		return nil, err
	}
	return s.dialUDP(ctx, peer, port, nil)
}

// DialUDPVia opens an association with an address behind a router.
func (s *Session) DialUDPVia(ctx context.Context, router wire.NodeID, target wire.ViaTarget, port uint16) (*Association, *wire.Error) {
	return throughRouters(ctx, s, router, target, wire.UDP, port, func(ctx context.Context, router wire.NodeID) (*Association, *wire.Error) {
		return s.dialUDP(ctx, router, port, &target)
	})
}

func (s *Session) dialUDP(ctx context.Context, peer wire.NodeID, port uint16, target *wire.ViaTarget) (a *Association, err *wire.Error) {
	header := wire.StreamHeader{Type: wire.StreamUDP, Port: port}
	if target != nil {
		header.Type, header.Target = wire.StreamUDPVia, *target
	}
	err = s.settleDuplicates(ctx, peer, func() (*conn, *wire.Error) {
		o, status, err := s.request(ctx, peer, header, true)
		if err != nil {
			return o.conn, err
		}
		defer o.conn.settle()
		if status != wire.StatusOK {
			reset(o.qs, 0)
			s.recordStatus(peer, wire.UDP, port, status)
			return nil, statusError(status)
		}
		if !o.conn.qc.ConnectionState().SupportsDatagrams.Remote {
			reset(o.qs, 0)
			return nil, wire.NewError(wire.CodeUnsupported)
		}
		_ = o.qs.SetReadDeadline(time.Now().Add(reusedTimeout))
		id, failed := readFlow(o.qs)
		if failed != nil {
			reset(o.qs, 0)
			return o.conn, streamFailure(failed)
		}
		_ = o.qs.SetReadDeadline(time.Time{})
		f := &flow{conn: o.conn, peer: peer, proto: wire.UDP, port: port, dialed: true, target: target}
		association, ok := o.conn.associate(o.qs, id, f)
		if !ok {
			reset(o.qs, wire.ResetNotAllowed)
			return nil, wire.Errorf(wire.CodeResourceLimit, "too many UDP associations")
		}
		if err := s.open(f); err != nil {
			association.end(err, wire.ResetNotAllowed)
			return o.conn, err
		}
		association.begin()
		a = association
		return o.conn, nil
	})
	return a, err
}

// readFlow reads the flow number that follows a success.
func readFlow(qs io.Reader) (uint64, error) {
	reply := make([]byte, 2, 9)
	if _, err := io.ReadFull(qs, reply[1:]); err != nil {
		return 0, err
	}
	reply = reply[:1+1<<(reply[1]>>6)]
	if _, err := io.ReadFull(qs, reply[2:]); err != nil {
		return 0, err
	}
	flow, _, err := wire.DecodeFlowReply(reply)
	return flow, err
}
