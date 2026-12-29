// Package session runs the connections between this node and its peers: one
// mutually authenticated QUIC connection per peer, a stream per TCP connection
// and a flow of QUIC datagrams per UDP association. It decides on every inbound
// stream whether the network map lets the peer use the port.
package session

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"latchet.dev/latchet/internal/identity"
	"latchet.dev/latchet/internal/wire"
)

// Timing and bounds of the session layer. Those a peer can notice are the same
// in every implementation.
const (
	dialTimeout      = 10 * time.Second
	statusTimeout    = 10 * time.Second
	reusedTimeout    = 5 * time.Second
	keepaliveEvery   = 15 * time.Second
	keepaliveWait    = 10 * time.Second
	keepaliveTries   = 2
	datagramActivity = 60 * time.Second
	departedGrace    = 1500 * time.Millisecond
	idleTimeout      = 300 * time.Second
	handshakeTimeout = 10 * time.Second
	firstDialWindow  = 2 * time.Second
	firstDialWait    = 400 * time.Millisecond
	firstDialSettle  = 20 * time.Millisecond
	duplicateWait    = time.Second

	maxHandshakes   = 64
	maxStreams      = 1024
	streamsPerSec   = 256
	streamWindow    = 8 << 20
	connWindow      = 16 << 20
	listenerBacklog = 256
	maxDuplicates   = 3
)

var dialBackoff = [...]time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 10 * time.Second}

// Result says how an access attempt ended.
type Result string

// The results the network's log keeps.
const (
	Allowed      Result = "allowed"
	Denied       Result = "denied"
	NotPublished Result = "not_published"
)

// Event is one access attempt, for the network's log.
type Event struct {
	Peer    wire.NodeID
	Inbound bool
	Proto   wire.Proto
	Port    uint16
	Result  Result
	Time    uint64
}

// Drop says why a datagram was not delivered.
type Drop uint8

// The reasons, in the order the counters are reported.
const (
	DropReassemblyTimeout Drop = iota
	DropReassemblyLimit
	DropInvalidFragment
	DropSend
	DropReceive
	dropReasons
)

// String returns the canonical event reason name for this drop.
func (d Drop) String() string {
	switch d {
	case DropReassemblyTimeout:
		return "udp_reassembly_timeout"
	case DropReassemblyLimit:
		return "udp_reassembly_limit"
	case DropInvalidFragment:
		return "udp_invalid_fragment"
	case DropSend:
		return "udp_send_dropped"
	case DropReceive:
		return "udp_receive_dropped"
	default:
		return "unknown"
	}
}

// Path carries the packets of the session layer. It names a peer by an address
// that stays the same whichever way the packets take.
type Path interface {
	PacketConn() net.PacketConn
	Addr(peer wire.NodeID) net.Addr
	PeerOf(addr net.Addr) (wire.NodeID, bool)
	// Update hands over a new map before the session enforces it.
	Update(netmap *wire.Netmap)
	// Opened notes that a peer has a connection until closed is called.
	Opened(peer wire.NodeID) (closed func())
}

// Session is the session layer of one node.
type Session struct {
	identity  *identity.Identity
	path      Path
	event     func(Event)
	onDrop    func(reason Drop, peer *wire.NodeID, port *uint16)
	transport *quic.Transport
	listener  *quic.Listener
	config    *quic.Config
	ctx       context.Context
	stop      context.CancelFunc
	tasks     sync.WaitGroup
	started   time.Time
	drops     [dropReasons]atomic.Uint64

	netmap    atomic.Pointer[wire.Netmap]
	admission atomic.Pointer[Admission]

	mu         sync.Mutex
	changed    chan struct{}
	conns      map[wire.NodeID]*conn
	draining   map[*conn]bool
	rounds     map[wire.NodeID]*round
	flows      map[*flow]bool
	finishing  map[*Stream]bool
	tcp        map[uint16]*TCPListener
	udp        map[uint16]*UDPListener
	handshakes  map[wire.NodeID]*admission
	expiryTimer *time.Timer
	failed      []failedRouter
	firstMap   uint64
	paused     bool
	stopping   bool
	closeIdle  bool
}

// flow is one open stream or association. The enforcement of a new map walks
// all of them.
type flow struct {
	conn   *conn
	peer   wire.NodeID
	proto  wire.Proto
	port   uint16
	dialed bool
	// target is set for a routed dial, which the routes govern instead of the
	// peer's port lists.
	target *wire.ViaTarget
	revoke func(*wire.Error)
}

// New creates the layer on top of the path layer. Start opens it.
func New(id *identity.Identity, event func(Event)) *Session {
	ctx, stop := context.WithCancel(context.Background())
	return &Session{
		identity: id,
		event:    event,
		ctx:      ctx,
		stop:     stop,
		config: &quic.Config{
			HandshakeIdleTimeout:       handshakeTimeout,
			MaxIdleTimeout:             idleTimeout,
			InitialPacketSize:          minPacket,
			MaxStreamReceiveWindow:     streamWindow,
			MaxConnectionReceiveWindow: connWindow,
			MaxIncomingStreams:         maxStreams,
			MaxIncomingUniStreams:      -1,
			EnableDatagrams:            true,
			Tracer:                     traceConnection,
		},
		changed:    make(chan struct{}),
		conns:      map[wire.NodeID]*conn{},
		draining:   map[*conn]bool{},
		rounds:     map[wire.NodeID]*round{},
		flows:      map[*flow]bool{},
		finishing:  map[*Stream]bool{},
		tcp:        map[uint16]*TCPListener{},
		udp:        map[uint16]*UDPListener{},
		handshakes: map[wire.NodeID]*admission{},
	}
}

// Start accepts connections from the peers of the map.
func (s *Session) Start(layer Path, netmap *wire.Netmap) error {
	s.path = layer
	s.started = time.Now()
	s.firstMap = netmap.Version
	s.Apply(netmap)
	s.transport = &quic.Transport{
		Conn:                             layer.PacketConn(),
		DisableVersionNegotiationPackets: true,
		ConnContext:                      s.admit,
		VerifySourceAddress:              s.contended,
	}
	listener, err := s.transport.Listen(s.identity.Server(wire.PeerALPN, s.known), s.config)
	if err != nil {
		return err
	}
	s.listener = listener
	s.run(s.accept)
	return nil
}

func (s *Session) run(f func()) {
	s.tasks.Add(1)
	go func() {
		defer s.tasks.Done()
		f()
	}()
}

// SetAdmission installs the network-lock session admission gate. Passing nil
// disables admission gating (for unlocked networks).
func (s *Session) SetAdmission(a *Admission) {
	if prev := s.admission.Swap(a); prev != nil {
		prev.setOnUpdate(nil)
	}
	if a != nil {
		a.setOnUpdate(s.scheduleExpiry)
	}
	s.scheduleExpiry()
}

// scheduleExpiry recomputes the earliest verified Network Lock deadline across
// connected peers and arms the single session-level eviction timer.
func (s *Session) scheduleExpiry() {
	s.mu.Lock()
	s.scheduleExpiryLocked()
	s.mu.Unlock()
}

func (s *Session) scheduleExpiryLocked() {
	if s.expiryTimer != nil {
		s.expiryTimer.Stop()
		s.expiryTimer = nil
	}
	if s.stopping {
		return
	}
	a := s.admission.Load()
	if a == nil || len(s.conns) == 0 {
		return
	}
	expiredKeys, nextWait, hasNext := a.classifyDeadlines(s.conns)
	if len(expiredKeys) > 0 {
		s.expiryTimer = time.AfterFunc(0, s.evictExpired)
		return
	}
	if hasNext {
		s.expiryTimer = time.AfterFunc(nextWait, s.evictExpired)
	}
}

func (s *Session) evictExpired() {
	var draining []*conn
	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		return
	}
	a := s.admission.Load()
	if a != nil && len(s.conns) > 0 {
		expiredKeys, _, _ := a.classifyDeadlines(s.conns)
		for _, key := range expiredKeys {
			if c := s.conns[key]; c != nil {
				c.gone = true
				delete(s.conns, key)
				s.draining[c] = true
				draining = append(draining, c)
			}
		}
		s.scheduleExpiryLocked()
	}
	s.mu.Unlock()
	for _, c := range draining {
		conn := c
		time.AfterFunc(departedGrace, func() { conn.close(wire.ClosePeerUnknown) })
	}
}

// RevokeAll immediately revokes all active streams and closes every peer QUIC
// connection when a cryptographically verified policy revokes this node or has
// expired.
func (s *Session) RevokeAll() {
	s.mu.Lock()
	if s.expiryTimer != nil {
		s.expiryTimer.Stop()
		s.expiryTimer = nil
	}
	all := s.connections()
	for key := range s.conns {
		delete(s.conns, key)
	}
	for _, c := range all {
		c.gone = true
	}
	var revoked []*flow
	for f := range s.flows {
		revoked = append(revoked, f)
	}
	s.mu.Unlock()
	for _, f := range revoked {
		f.revoke(wire.NewError(wire.CodePolicyDenied))
	}
	for _, c := range all {
		c.close(wire.ClosePeerUnknown)
	}
}

func (s *Session) admitPeer(peer wire.NodeID) *wire.Error {
	a := s.admission.Load()
	if a == nil {
		return nil
	}
	return a.Check(s.netmap.Load(), peer)
}

// known accepts the keys of the current map, before anything else is sent.
func (s *Session) known(key wire.NodeID) error {
	if key == s.identity.ID || s.netmap.Load().Peer(key) == nil || s.admitPeer(key) != nil {
		return identity.ErrUntrusted
	}
	return nil
}

var errBusy = errors.New("too many handshakes at once")

// admission is one handshake another node started.
type admission struct {
	peer wire.NodeID
	// verified reports that the peer answered a Retry, so the handshake is not
	// from somebody who only writes its address on their packets.
	verified bool
	started  time.Time
	cancel   context.CancelFunc
}

type admissionKey struct{}

// displaced returns the handshake a new one from peer has to replace, and
// whether it needs a place at all. The caller holds mu.
func (s *Session) displaced(peer wire.NodeID) (held *admission, full bool) {
	if held = s.handshakes[peer]; held != nil {
		return held, true
	}
	if len(s.handshakes) < maxHandshakes {
		return nil, false
	}
	for _, a := range s.handshakes {
		if !a.verified && (held == nil || a.started.Before(held.started)) {
			held = a
		}
	}
	return held, true
}

// contended asks a peer to prove its address when there is no free place for
// its handshake.
func (s *Session) contended(addr net.Addr) bool {
	peer, ok := s.path.PeerOf(addr)
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, full := s.displaced(peer)
	return full
}

// admit bounds the handshakes other nodes can start: one per peer, and a fixed
// number overall. The address of a first packet can be forged, so a place taken
// that way must not shut out the peer that really has the address: a peer that
// proved its address takes the place of one that did not.
func (s *Session) admit(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
	peer, ok := s.path.PeerOf(info.RemoteAddr)
	if !ok {
		return nil, identity.ErrUntrusted
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping || s.paused {
		return nil, errBusy
	}
	if held, full := s.displaced(peer); full {
		if !info.AddrVerified || held == nil || held.verified {
			return nil, errBusy
		}
		delete(s.handshakes, held.peer)
		held.cancel()
	}
	ctx, cancel := context.WithCancel(ctx)
	a := &admission{peer: peer, verified: info.AddrVerified, started: time.Now(), cancel: cancel}
	s.handshakes[peer] = a
	context.AfterFunc(ctx, func() { s.vacate(a) })
	ctx, _ = withTracker(ctx)
	return context.WithValue(ctx, admissionKey{}, a), nil
}

// vacate gives the place of a handshake back.
func (s *Session) vacate(a *admission) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handshakes[a.peer] == a {
		delete(s.handshakes, a.peer)
	}
}

func (s *Session) accept() {
	for {
		qc, err := s.listener.Accept(s.ctx)
		if err != nil {
			return
		}
		if a, ok := qc.Context().Value(admissionKey{}).(*admission); ok {
			s.vacate(a)
		}
		key, err := identity.ConnectedPeer(qc.ConnectionState().TLS)
		// The address names a peer too; both have to be the same one, or
		// answers would go to somebody else.
		if at, ok := s.path.PeerOf(qc.RemoteAddr()); err != nil || !ok || at != key {
			_ = qc.CloseWithError(wire.CloseWrongPeerKey, "")
			continue
		}
		_ = s.adopt(qc, key, false)
	}
}

// Netmap returns the map in force.
func (s *Session) Netmap() *wire.Netmap { return s.netmap.Load() }

// Apply puts a newer map in force and ends whatever it no longer allows.
func (s *Session) Apply(netmap *wire.Netmap) {
	s.mu.Lock()
	if current := s.netmap.Load(); current != nil && netmap.Version <= current.Version {
		s.mu.Unlock()
		return
	}
	s.netmap.Store(netmap)
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
	s.path.Update(netmap)
	s.enforce(netmap)
}

func (s *Session) enforce(netmap *wire.Netmap) {
	var revoked []*flow
	var closed []*conn
	s.mu.Lock()
	for key, c := range s.conns {
		switch peer := netmap.Peer(key); {
		case peer == nil:
			// Nothing new is accepted from a peer that left, but data that
			// already arrived can still be read for a moment.
			c.gone = true
			delete(s.conns, key)
			s.draining[c] = true
			time.AfterFunc(departedGrace, func() { c.close(wire.ClosePeerUnknown) })
		case peer.Paused:
			delete(s.conns, key)
			closed = append(closed, c)
		}
	}
	for f := range s.flows {
		if !f.conn.gone && !f.permitted(netmap) {
			revoked = append(revoked, f)
		}
	}
	s.mu.Unlock()
	for _, f := range revoked {
		f.revoke(wire.NewError(wire.CodePolicyDenied))
	}
	for _, c := range closed {
		c.close(wire.CloseNoError)
	}
}

// permitted reports whether the map still allows a flow. A port that is no
// longer published keeps its open flows: a service may close its listener right
// after the last answer.
func (f *flow) permitted(netmap *wire.Netmap) bool {
	peer := netmap.Peer(f.peer)
	switch {
	case peer == nil:
		return false
	case f.target != nil:
		return wire.CheckDial(netmap.RoutesOut, f.peer, *f.target, f.proto, f.port) == wire.RouteAllowed
	case f.dialed:
		return peer.AllowOut.Allows(f.proto, f.port)
	default:
		return peer.AllowIn.Allows(f.proto, f.port)
	}
}

// open registers a flow and reports whether the map in force still allows it.
// Registering first means a map change either refuses the flow here or finds it
// in its enforcement.
func (s *Session) open(f *flow) *wire.Error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping || f.conn.closed.Load() {
		return wire.NewError(wire.CodePeerUnreachable)
	}
	netmap := s.netmap.Load()
	peer := netmap.Peer(f.peer)
	if f.conn.gone || peer == nil {
		return wire.NewError(wire.CodePeerUnreachable)
	}
	if err := s.admitPeer(f.peer); err != nil {
		if f.dialed {
			return err
		}
		// Inbound stream admission refusal resets with wire.ResetNotAllowed
		// via c.admits(), rather than answering StatusDenied.
		return wire.NewError(wire.CodePeerUnreachable)
	}
	if !f.permitted(netmap) || !f.dialed && peer.Paused {
		return wire.NewError(wire.CodePolicyDenied)
	}
	s.flows[f] = true
	f.conn.flows++
	return nil
}

func (s *Session) release(f *flow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.flows[f] {
		delete(s.flows, f)
		f.conn.flows--
	}
}

func (s *Session) record(peer wire.NodeID, inbound bool, proto wire.Proto, port uint16, result Result) {
	s.event(Event{Peer: peer, Inbound: inbound, Proto: proto, Port: port, Result: result, Time: uint64(time.Now().Unix())})
}

// SetOnDrop registers a callback invoked whenever a UDP datagram is dropped.
func (s *Session) SetOnDrop(fn func(reason Drop, peer *wire.NodeID, port *uint16)) {
	s.mu.Lock()
	s.onDrop = fn
	s.mu.Unlock()
}

// Drop counts a datagram that was lost outside the session.
func (s *Session) Drop(reason Drop, peer *wire.NodeID, port *uint16) { s.dropped(reason, peer, port) }

func (s *Session) dropped(reason Drop, peer *wire.NodeID, port *uint16) {
	s.drops[reason].Add(1)
	s.mu.Lock()
	cb := s.onDrop
	s.mu.Unlock()
	if cb != nil {
		cb(reason, peer, port)
	}
}

// Dropped returns how many datagrams were lost for a reason.
func (s *Session) Dropped(reason Drop) uint64 { return s.drops[reason].Load() }

// Authenticated returns how many packets of a peer the engine decrypted.
func (s *Session) Authenticated(peer wire.NodeID) (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.conns[peer]; c != nil {
		return c.tracker.received.Load(), true
	}
	return 0, false
}

// Flowing reports whether a peer has an open stream or recent datagrams.
func (s *Session) Flowing(peer wire.NodeID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.conns[peer]
	return c != nil && c.active()
}

// Peer describes the connection to a peer: its round trip in milliseconds and
// the key exchange that protects it.
func (s *Session) Peer(peer wire.NodeID) (rtt uint32, exchange string, connected bool) {
	s.mu.Lock()
	c := s.conns[peer]
	s.mu.Unlock()
	if c == nil {
		return 0, "", false
	}
	return uint32(c.qc.ConnectionStats().SmoothedRTT.Milliseconds()),
		identity.KeyExchange(c.qc.ConnectionState().TLS), true
}

// SetCloseIdle makes connections without a flow end early, to save power.
func (s *Session) SetCloseIdle(on bool) {
	s.mu.Lock()
	s.closeIdle = on
	s.mu.Unlock()
}

// SetPaused closes every connection and refuses new ones until it is undone.
func (s *Session) SetPaused(paused bool) {
	s.mu.Lock()
	s.paused = paused
	var closed []*conn
	if paused {
		for key, c := range s.conns {
			delete(s.conns, key)
			closed = append(closed, c)
		}
	}
	s.mu.Unlock()
	for _, c := range closed {
		c.close(wire.CloseNoError)
	}
}

// Shutdown waits until the peers have acknowledged what was written to finished
// streams, but not beyond the deadline, and closes everything. It reports how
// many streams were not acknowledged and an upper bound on bytes written to them.
func (s *Session) Shutdown(deadline time.Duration) (unacknowledged int, undeliveredBytes uint64) {
	s.mu.Lock()
	s.stopping = true
	var waiting []*Stream
	for stream := range s.finishing {
		waiting = append(waiting, stream)
	}
	s.mu.Unlock()
	timer := time.NewTimer(deadline)
	defer timer.Stop()
	expired := false
	for _, stream := range waiting {
		if !expired {
			select {
			case <-stream.progress.done:
			case <-stream.conn.qc.Context().Done():
			case <-timer.C:
				expired = true
			}
		}
		if delivered, _ := stream.delivery(); !delivered {
			unacknowledged++
			undeliveredBytes += stream.writtenBytes()
		}
	}
	s.close()
	return unacknowledged, undeliveredBytes
}

// connections lists the live and the draining ones. The lock is held.
func (s *Session) connections() []*conn {
	var all []*conn
	for _, c := range s.conns {
		all = append(all, c)
	}
	for c := range s.draining {
		all = append(all, c)
	}
	return all
}

func (s *Session) close() {
	s.mu.Lock()
	s.stopping = true
	if s.expiryTimer != nil {
		s.expiryTimer.Stop()
		s.expiryTimer = nil
	}
	all := s.connections()
	var listeners []interface{ Close() }
	for _, l := range s.tcp {
		listeners = append(listeners, l)
	}
	for _, l := range s.udp {
		listeners = append(listeners, l)
	}
	s.mu.Unlock()
	for _, l := range listeners {
		l.Close()
	}
	s.stop()
	for _, c := range all {
		c.close(wire.CloseNoError)
	}
	if s.transport != nil {
		if s.listener != nil {
			s.listener.Close()
		}
		s.transport.Close()
	}
	s.tasks.Wait()
}

func failure(err error, fallback string) *wire.Error {
	var known *wire.Error
	var ended *quic.ApplicationError
	switch {
	case errors.As(err, &known):
		return known
	case errors.As(err, &ended):
		// The engine reports this as closed too, but a lost connection is not
		// an operation that this node gave up.
		return wire.NewError(fallback)
	case errors.Is(err, context.DeadlineExceeded):
		return wire.NewError(wire.CodeTimeout)
	case errors.Is(err, context.Canceled), errors.Is(err, net.ErrClosed):
		return wire.NewError(wire.CodeCancelled)
	}
	return wire.NewError(fallback)
}
