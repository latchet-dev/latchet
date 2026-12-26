// Package path moves QUIC packets between nodes: straight to a verified address
// of the peer when there is one, through the peer's home relay otherwise. The
// QUIC engine above only sees one stable address per peer, so a change of path
// never looks like a migration to it.
package path

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"latchet.dev/latchet/internal/egress"
	"latchet.dev/latchet/internal/identity"
	"latchet.dev/latchet/internal/wire"
)

const (
	// MaxPacket is the largest QUIC packet any path carries. A direct path
	// might take more, but the engine does not shrink its packets again when
	// a connection moves to the relay.
	MaxPacket = wire.MaxRelayPayload

	dualMaxLen       = 300
	tickInterval     = time.Second
	hostInterval     = 5 * time.Second
	settling         = 3 * time.Second
	earlyPerPeer     = 8
	earlyTotal       = 128
	injectQueue      = 1024
	socketBuffer     = 4 << 20
	packetsPerRelay  = 4
	unknownRelayTime = time.Hour
)

// Config connects the layer to the rest of the node.
type Config struct {
	Identity *identity.Identity
	Proxy    *egress.Proxy
	// VerifiesTicket checks that a relay ticket came from this node's server.
	VerifiesTicket func(wire.Ticket) bool
	// Authenticated returns how many packets of a peer the QUIC engine has
	// decrypted; ok is false while there is no connection. The layer never
	// calls it with its lock held.
	Authenticated func(peer wire.NodeID) (packets uint64, ok bool)
	// Flowing reports whether a peer has traffic, for the power saving modes.
	Flowing func(peer wire.NodeID) bool
	// Changed is called when Published may return something new.
	Changed func()
	// PathChanged is called when the active path to a peer changes.
	PathChanged func(peer wire.NodeID, kind string, rtt uint32, fallbackReason string)
}

type peer struct {
	key         wire.NodeID
	addr        *net.UDPAddr
	homeRelay   string
	connections int
	// relayed bounds how many packets came through a relay.
	relayed uint64
	early   [][]byte
}

// Mode is a power mode.
type Mode uint8

// The power modes.
const (
	Unmanaged Mode = iota
	Foreground
	Background
	Silent
)

// Layer owns the node's UDP socket.
type Layer struct {
	config Config
	udp    *net.UDPConn
	port   uint16
	ctx    context.Context
	stop   context.CancelFunc
	tasks  sync.WaitGroup
	wake   chan struct{}
	socket socket

	mu           sync.Mutex
	direct       *direct
	peers        map[wire.NodeID]*peer
	byAddr       map[netip.AddrPort]*peer
	nextAddr     uint32
	early        int
	netmap       *wire.Netmap
	relays       map[string]*relayClient
	relaySources map[netip.AddrPort]string
	home         string
	observed     map[string]netip.AddrPort
	host         *host
	changedAt    time.Time
	announce     bool
	reported     bool
	mode         Mode
	paused       bool
	closed       bool
	lastPath     map[wire.NodeID]lastPathState
	readHost     func([]netip.AddrPort, netip.Addr) (*host, bool)
	routeSource  func(netip.AddrPort) netip.Addr

	injectMu sync.Mutex
	injected []injected
	ended    bool
}

type injected struct {
	addr *net.UDPAddr
	data []byte
}

// New opens the socket and starts the layer.
func New(config Config) (*Layer, error) {
	udp, err := net.ListenUDP("udp", nil)
	if err != nil {
		// A host without IPv6 has no dual-stack socket.
		if udp, err = net.ListenUDP("udp4", nil); err != nil {
			return nil, err
		}
	}
	// The kernel may grant less; that costs throughput, not correctness.
	_ = udp.SetReadBuffer(socketBuffer)
	_ = udp.SetWriteBuffer(socketBuffer)
	ctx, stop := context.WithCancel(context.Background())
	l := &Layer{
		config:       config,
		udp:          udp,
		port:         uint16(udp.LocalAddr().(*net.UDPAddr).Port),
		ctx:          ctx,
		stop:         stop,
		wake:         make(chan struct{}, 1),
		direct:       newDirect(config.Identity.ID, config.Identity.Sign),
		peers:        map[wire.NodeID]*peer{},
		byAddr:       map[netip.AddrPort]*peer{},
		relays:       map[string]*relayClient{},
		relaySources: map[netip.AddrPort]string{},
		observed:     map[string]netip.AddrPort{},
	}
	l.socket.init(udp)
	l.tasks.Add(1)
	go func() {
		defer l.tasks.Done()
		l.loop()
	}()
	return l, nil
}

// Close ends every relay session and closes the socket.
func (l *Layer) Close() {
	l.mu.Lock()
	l.closed = true
	l.dropRelays()
	l.mu.Unlock()
	l.stop()
	l.udp.Close()
	l.tasks.Wait()
}

func (l *Layer) wakeLoop() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

func (l *Layer) currentTicket() (wire.Ticket, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.netmap == nil {
		return wire.Ticket{}, false
	}
	return l.netmap.Ticket, true
}

// Update applies a network map.
func (l *Layer) Update(netmap *wire.Netmap) {
	now := time.Now()
	l.mu.Lock()
	l.netmap = netmap
	clear(l.relaySources)
	for _, relay := range netmap.Relays {
		for _, addr := range relay.UDP {
			l.relaySources[canonical(addr)] = relay.ID
		}
	}
	for key, p := range l.peers {
		if netmap.Peer(key) == nil {
			l.early -= len(p.early)
			delete(l.byAddr, p.addr.AddrPort())
			delete(l.peers, key)
		}
	}
	for i := range netmap.Peers {
		entry := &netmap.Peers[i]
		p := l.peers[entry.Key]
		if p == nil {
			l.nextAddr++
			n := l.nextAddr
			p = &peer{key: entry.Key, addr: &net.UDPAddr{
				IP:   net.IP{0xfc, 11: 0, 12: byte(n >> 24), 13: byte(n >> 16), 14: byte(n >> 8), 15: byte(n)},
				Port: 1,
			}}
			l.peers[entry.Key] = p
			l.byAddr[p.addr.AddrPort()] = p
		}
		p.homeRelay = entry.HomeRelay
	}
	l.ensureRelays()
	l.direct.update(now, netmap)
	var flush []func()
	if !l.paused {
		for key, p := range l.peers {
			if p.connections > 0 {
				l.direct.activate(now, key)
			}
			if p.homeRelay != "" && len(p.early) > 0 {
				waiting, client := p.early, l.relays[p.homeRelay]
				l.early -= len(waiting)
				p.early = nil
				if client != nil {
					flush = append(flush, func() {
						for _, data := range waiting {
							client.send(key, data)
						}
					})
				}
			}
		}
	}
	out := l.direct.take()
	l.mu.Unlock()
	for _, f := range flush {
		f()
	}
	l.dispatch(out)
	l.wakeLoop()
}

func (l *Layer) ensureRelays() {
	if l.paused || l.closed || l.netmap == nil {
		return
	}
	for id, client := range l.relays {
		// A relay that restarted may keep its name and come back with another
		// key or address.
		if relay := l.netmap.Relay(id); relay == nil || !client.serves(relay) {
			client.cancel()
			delete(l.relays, id)
		}
	}
	for _, relay := range l.netmap.Relays {
		if l.relays[relay.ID] == nil && len(relay.UDP)+len(relay.TCP) > 0 {
			l.relays[relay.ID] = startRelay(l, relay)
		}
	}
}

func (l *Layer) dropRelays() {
	for id, client := range l.relays {
		client.cancel()
		delete(l.relays, id)
	}
}

// Addr returns the address that stands for a peer, or nil when the network map
// does not name it.
func (l *Layer) Addr(key wire.NodeID) net.Addr {
	l.mu.Lock()
	defer l.mu.Unlock()
	if p := l.peers[key]; p != nil {
		return p.addr
	}
	return nil
}

// PeerOf returns the peer an address stands for.
func (l *Layer) PeerOf(addr net.Addr) (wire.NodeID, bool) {
	udp, ok := addr.(*net.UDPAddr)
	if !ok {
		return wire.NodeID{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if p := l.byAddr[udp.AddrPort()]; p != nil {
		return p.key, true
	}
	return wire.NodeID{}, false
}

// Opened tells the layer about a connection to a peer, and returns what to call
// once it ended. Only connected peers are probed.
func (l *Layer) Opened(key wire.NodeID) (closed func()) {
	l.mu.Lock()
	p := l.peers[key]
	if p == nil {
		l.mu.Unlock()
		return func() {}
	}
	p.connections++
	if p.connections == 1 && !l.paused {
		l.direct.activate(time.Now(), key)
	}
	out := l.direct.take()
	l.mu.Unlock()
	l.dispatch(out)
	return sync.OnceFunc(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		// A peer that left the map and came back has a new entry.
		if p.connections--; p.connections == 0 && l.peers[key] == p {
			l.direct.deactivate(key)
		}
	})
}

// Info describes the path to a peer: "direct", "relay:ID", "relay-tcp:ID" or
// nothing when there is none. rtt is in milliseconds, 0 when unknown.
func (l *Layer) Info(key wire.NodeID) (kind string, rtt uint32) {
	l.mu.Lock()
	defer l.mu.Unlock()
	kind, rtt, _ = l.infoLocked(key, time.Now())
	return kind, rtt
}

func (l *Layer) infoLocked(key wire.NodeID, now time.Time) (kind string, rtt uint32, fallbackReason string) {
	if d := l.direct.peers[key]; d != nil {
		if c := d.find(d.selected); c != nil {
			return "direct", c.rtt, ""
		}
	}
	p := l.peers[key]
	if p == nil || p.homeRelay == "" {
		return "", 0, ""
	}
	kind = "relay:" + p.homeRelay
	tcpRelay := false
	if client := l.relays[p.homeRelay]; client != nil {
		if session := client.ready(); session != nil {
			rtt = uint32(session.rtt.Milliseconds())
			if session.tcp != nil {
				kind = "relay-tcp:" + p.homeRelay
				tcpRelay = true
			}
		}
	}
	if tcpRelay || l.config.Proxy != nil {
		fallbackReason = FallbackUDPBlocked
	} else {
		fallbackReason = l.direct.fallbackReason(key, now)
	}
	return kind, rtt, fallbackReason
}

type lastPathState struct {
	kind           string
	fallbackReason string
}

type pathChange struct {
	peer           wire.NodeID
	kind           string
	rtt            uint32
	fallbackReason string
}

func (l *Layer) notifyPathChanges() {
	if l.config.PathChanged == nil {
		return
	}
	var changes []pathChange
	now := time.Now()
	l.mu.Lock()
	if l.lastPath == nil {
		l.lastPath = map[wire.NodeID]lastPathState{}
	}
	for key := range l.peers {
		kind, rtt, reason := l.infoLocked(key, now)
		state := lastPathState{kind: kind, fallbackReason: reason}
		if prev, seen := l.lastPath[key]; !seen {
			if kind != "" {
				l.lastPath[key] = state
				changes = append(changes, pathChange{peer: key, kind: kind, rtt: rtt, fallbackReason: reason})
			}
		} else if prev != state {
			l.lastPath[key] = state
			changes = append(changes, pathChange{peer: key, kind: kind, rtt: rtt, fallbackReason: reason})
		}
	}
	for key, prev := range l.lastPath {
		if _, ok := l.peers[key]; !ok {
			delete(l.lastPath, key)
			if prev.kind != "" {
				changes = append(changes, pathChange{peer: key, kind: "", rtt: 0, fallbackReason: ""})
			}
		}
	}
	l.mu.Unlock()
	for _, change := range changes {
		l.config.PathChanged(change.peer, change.kind, change.rtt, change.fallbackReason)
	}
}

// Published returns what other nodes need to reach this one.
func (l *Layer) Published() (candidates []wire.Candidate, home string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.direct.candidates, l.home
}

// SetMode changes the power mode. Silent stops all traffic, the relay sessions
// included.
func (l *Layer) SetMode(mode Mode) {
	l.mu.Lock()
	previous := l.mode
	l.mode = mode
	l.direct.economy = mode != Unmanaged
	if mode == Silent {
		l.paused = true
		l.dropRelays()
		l.direct.pause()
		clear(l.observed)
		l.home, l.announce = "", false
		for _, p := range l.peers {
			p.early = nil
		}
		l.early = 0
	} else {
		l.paused = false
		l.reported = previous == Silent || previous == Background && mode == Foreground
		l.ensureRelays()
		if previous == Silent {
			now := time.Now()
			for key, p := range l.peers {
				if p.connections > 0 {
					l.direct.activate(now, key)
				}
			}
		}
	}
	out := l.direct.take()
	l.mu.Unlock()
	l.dispatch(out)
	l.wakeLoop()
}

// loop does the work that is not caused by a packet.
func (l *Layer) loop() {
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	var hostAt time.Time
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-ticker.C:
		case <-l.wake:
		}
		l.mu.Lock()
		paused, reported := l.paused, l.reported
		l.reported = false
		l.mu.Unlock()
		if paused {
			continue
		}
		if reported || time.Since(hostAt) >= hostInterval {
			hostAt = time.Now()
			l.checkHost(reported)
		}
		l.chooseHome()
		l.tick()
		l.notifyPathChanges()
		if l.config.Changed != nil {
			l.config.Changed()
		}
	}
}

// chooseHome names the ready relay that answers fastest. While none is ready
// the current one stays, since peers drop what they send to a node without one.
func (l *Layer) chooseHome() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.paused {
		return
	}
	best, bestRTT := "", unknownRelayTime
	clear(l.observed)
	ips := map[netip.Addr]bool{}
	for id, client := range l.relays {
		session := client.ready()
		if session == nil {
			continue
		}
		if session.observed.Addr().IsValid() && !session.observed.Addr().IsUnspecified() {
			ips[session.observed.Addr()] = true
			if session.tcp == nil {
				l.observed[id] = session.observed
			}
		}
		if session.rtt < bestRTT || session.rtt == bestRTT && id < best {
			best, bestRTT = id, session.rtt
		}
	}
	if best == "" && l.relays[l.home] != nil {
		best = l.home
	}
	l.home = best
	l.direct.setObserved(time.Now(), ips)
}

func (l *Layer) tick() {
	now := time.Now()
	l.mu.Lock()
	due := l.direct.dueReadings(now)
	var managed []wire.NodeID
	if l.mode != Unmanaged && l.config.Flowing != nil {
		for key, p := range l.peers {
			if p.connections > 0 {
				managed = append(managed, key)
			}
		}
	}
	l.mu.Unlock()
	for _, key := range due {
		l.readAuthenticated(key)
	}
	flowing := make([]bool, len(managed))
	for i, key := range managed {
		flowing[i] = l.config.Flowing(key)
	}
	l.mu.Lock()
	if l.paused {
		l.mu.Unlock()
		return
	}
	for i, key := range managed {
		l.direct.setFlowing(now, key, flowing[i])
	}
	if l.announce {
		if client := l.relays[l.home]; client != nil && client.ready() != nil {
			l.announce = false
			l.setLocal(now)
			l.direct.announce(now)
		}
	}
	l.direct.tick(now)
	out := l.direct.take()
	l.mu.Unlock()
	l.dispatch(out)
}

func (l *Layer) readAuthenticated(key wire.NodeID) {
	if l.config.Authenticated == nil {
		return
	}
	packets, ok := l.config.Authenticated(key)
	l.mu.Lock()
	if p := l.peers[key]; p != nil {
		l.direct.authenticated(time.Now(), key, packets, p.relayed, ok)
	}
	out := l.direct.take()
	l.mu.Unlock()
	l.dispatch(out)
}

// localCandidates lists this node's addresses as the last host check and the
// relays saw them.
func (l *Layer) localCandidates() []wire.Candidate {
	var out []wire.Candidate
	for _, ip := range l.host.addrs {
		out = append(out, wire.Candidate{Addr: netip.AddrPortFrom(ip, l.port), Kind: wire.KindHost})
	}
	for _, addr := range l.observed {
		out = append(out, wire.Candidate{Addr: addr, Kind: wire.KindReflexive})
	}
	return out
}

func (l *Layer) setLocal(now time.Time) {
	if l.host != nil {
		l.direct.setLocal(now, l.localCandidates(), l.host.hints)
	}
}

// checkHost looks for new addresses and routes. After a route change the relay
// sessions start over, because they belong to the old source address. Any host
// address change still updates direct paths through networkChanged so paths
// the host keeps routing the same way survive.
func (l *Layer) checkHost(reported bool) {
	l.mu.Lock()
	var relays []netip.AddrPort
	var own netip.Addr
	if l.netmap != nil {
		own = l.netmap.SelfIP6
		for _, relay := range l.netmap.Relays {
			relays = append(relays, relay.UDP...)
		}
	}
	selected := l.direct.selectedPaths()
	read := l.readHost
	if read == nil {
		read = readHost
	}
	route := l.routeSource
	if route == nil {
		route = routeSource
	}
	l.mu.Unlock()

	current, ok := read(relays, own)
	if !ok {
		return
	}
	now := time.Now()
	l.mu.Lock()
	if l.paused || l.closed {
		l.mu.Unlock()
		return
	}
	previous := l.host
	l.host = current
	routeChanged := previous != nil && previous.differs(current)
	addrsChanged := previous != nil && !slices.Equal(previous.addrs, current.addrs)
	if routeChanged || reported {
		l.changedAt = now
	}
	restart := routeChanged || reported || within(l.changedAt, now, settling)
	if !restart && !addrsChanged {
		l.setLocal(now)
		out := l.direct.take()
		l.mu.Unlock()
		l.dispatch(out)
		return
	}
	if restart {
		l.dropRelays()
		l.ensureRelays()
	}
	l.mu.Unlock()

	// A path survives only if the host still routes it from an address it had
	// before.
	has := func(h *host, ip netip.Addr) bool {
		for _, addr := range h.addrs {
			if addr == ip {
				return true
			}
		}
		return false
	}
	var keep []netip.AddrPort
	for _, path := range selected[:min(len(selected), maxRouteChecks)] {
		if ip := route(path); previous != nil && has(previous, ip) && has(current, ip) {
			keep = append(keep, path)
		}
	}
	l.mu.Lock()
	l.direct.networkChanged(now, l.localCandidates(), current.hints, keep)
	l.announce = true
	out := l.direct.take()
	l.mu.Unlock()
	l.dispatch(out)
}

func (l *Layer) dispatch(out []outbound) {
	for _, m := range out {
		if m.direct {
			if err := l.writeUDP(m.data, m.to); err != nil && m.peer != (wire.NodeID{}) {
				l.mu.Lock()
				l.direct.noteSendError(m.peer)
				l.mu.Unlock()
			} else if err == nil && m.peer != (wire.NodeID{}) {
				l.mu.Lock()
				l.direct.clearSendError(m.peer)
				l.mu.Unlock()
			}
			continue
		}
		l.mu.Lock()
		var client *relayClient
		if p := l.peers[m.peer]; p != nil {
			client = l.relays[p.homeRelay]
		}
		l.mu.Unlock()
		if client != nil {
			client.send(m.peer, m.data)
		}
	}
}

// writeUDP sends one datagram. A datagram the kernel does not take is a lost
// packet; whoever sent it recovers like from any loss.
func (l *Layer) writeUDP(data []byte, to netip.AddrPort) error {
	_, err := l.udp.WriteToUDPAddrPort(data, to)
	return err
}

func canonical(addr netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(addr.Addr().Unmap().WithZone(""), addr.Port())
}

// route decides what happens to a datagram from the socket. It returns the QUIC
// packet in it and the peer it belongs to, or nil when it was something else.
func (l *Layer) route(data []byte, source netip.AddrPort) ([]byte, *net.UDPAddr) {
	source = canonical(source)
	now := time.Now()
	switch wire.Classify(data) {
	case wire.ClassQUIC:
		l.mu.Lock()
		if l.paused {
			l.mu.Unlock()
			return nil, nil
		}
		key, known, due := l.direct.quicFrom(now, source, len(data))
		p := l.peers[key]
		l.mu.Unlock()
		if !known || p == nil {
			return nil, nil
		}
		if due {
			l.readAuthenticated(key)
		}
		return data, p.addr
	case wire.ClassPing, wire.ClassPong:
		l.mu.Lock()
		if !l.paused {
			l.direct.receive(now, source, data)
		}
		out := l.direct.take()
		l.mu.Unlock()
		l.dispatch(out)
	case wire.ClassRelay:
		l.mu.Lock()
		client := l.relays[l.relaySources[source]]
		l.mu.Unlock()
		if client == nil {
			return nil, nil
		}
		message, err := wire.DecodeRelay(data)
		if err != nil {
			return nil, nil
		}
		if recv, ok := message.(wire.Recv); ok {
			if session := client.ready(); session == nil || session.tcp != nil {
				return nil, nil
			}
			client.heard.Add(1)
			return l.relayed(now, source, recv)
		}
		select {
		case client.in <- message:
		default:
		}
	}
	return nil, nil
}

// relayed handles a datagram a relay delivered. The relay vouches for the
// sender's key; QUIC and the signatures of path messages prove it.
func (l *Layer) relayed(now time.Time, relay netip.AddrPort, recv wire.Recv) ([]byte, *net.UDPAddr) {
	class := wire.Classify(recv.Payload)
	l.mu.Lock()
	p := l.peers[recv.Source]
	if p == nil || l.paused {
		l.mu.Unlock()
		return nil, nil
	}
	if class == wire.ClassQUIC {
		p.relayed += packetsPerRelay
		if len(recv.Payload) > dualMaxLen {
			l.direct.relayedQUIC(now, recv.Source)
		}
	} else {
		l.direct.receiveRelayed(now, relay, recv.Source, recv.Payload)
	}
	out := l.direct.take()
	l.mu.Unlock()
	l.dispatch(out)
	if class != wire.ClassQUIC {
		return nil, nil
	}
	return recv.Payload, p.addr
}

// injectRelayed hands over a datagram that came over TCP and so did not pass
// the reading goroutine.
func (l *Layer) injectRelayed(recv wire.Recv) {
	data, addr := l.relayed(time.Now(), wire.Unspecified, recv)
	if data == nil {
		return
	}
	l.injectMu.Lock()
	if l.ended || len(l.injected) >= injectQueue {
		l.injectMu.Unlock()
		return
	}
	l.injected = append(l.injected, injected{addr, data})
	l.injectMu.Unlock()
	_ = l.udp.SetReadDeadline(time.Unix(1, 0))
}

// send carries QUIC packets of one size, the last one possibly shorter.
func (l *Layer) send(data []byte, size int, addr *net.UDPAddr) {
	if size <= 0 || size > len(data) {
		size = len(data)
	}
	if size > MaxPacket {
		// The engine probes for larger packets; losing the probe tells it to
		// stay below.
		return
	}
	l.mu.Lock()
	p := l.byAddr[addr.AddrPort()]
	if p == nil || l.paused || len(data) == 0 {
		l.mu.Unlock()
		return
	}
	target, dualUntil := l.direct.target(p.key, (len(data)+size-1)/size)
	client := l.relays[p.homeRelay]
	if !target.IsValid() && p.homeRelay == "" {
		// The peer has only just joined and its first address update is on
		// the way.
		for rest := data; len(rest) > 0 && len(p.early) < earlyPerPeer && l.early < earlyTotal; {
			n := min(size, len(rest))
			p.early = append(p.early, append([]byte(nil), rest[:n]...))
			l.early++
			rest = rest[n:]
		}
	}
	l.mu.Unlock()
	if target.IsValid() {
		if err := l.socket.write(data, size, target); err != nil {
			l.mu.Lock()
			l.direct.noteSendError(p.key)
			l.mu.Unlock()
		}
		if client != nil && len(data) <= dualMaxLen && time.Now().Before(dualUntil) {
			client.send(p.key, data)
		}
		return
	}
	if client != nil {
		client.sendAll(p.key, data, size)
	}
}
