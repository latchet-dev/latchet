package path

import (
	"container/heap"
	"crypto/rand"
	"maps"
	"net/netip"
	"slices"
	"time"

	"latchet.dev/latchet/internal/wire"
)

// Timing of the direct path. Both ends keep the same values, because a node
// that gives up on a path earlier than its peer would leave the peer sending
// into it.
const (
	probeInterval    = 5 * time.Second
	flowGrace        = 5 * time.Second
	deadAfter        = 6 * time.Second
	blackholeAfter   = 3 * time.Second
	blackholeRest    = 30 * time.Second
	authSample       = 250 * time.Millisecond
	timestampWindow  = 60
	pongWindow       = 60 * time.Second
	hysteresis       = 80
	callmeFast       = 5 * time.Second
	callmeFastPeriod = 60 * time.Second
	callmeSlow       = 30 * time.Second
	callmeReprobe    = time.Second
	dualWindow       = 2 * time.Second
	suspectWindow    = time.Second

	failuresBeforeBackoff = 4
	backoffBase           = 5 * time.Second
	backoffMax            = 30 * time.Second
	backoffSteps          = 3
)

// Canonical snake_case fallback reasons matching latchet::FallbackReason.
const (
	FallbackUDPBlocked         = "udp_blocked"
	FallbackDirectBlackhole    = "direct_blackhole"
	FallbackDirectSendError    = "direct_send_error"
	FallbackHolePunchTimeout   = "hole_punch_timeout"
	FallbackNoDirectCandidates = "no_direct_candidates"
	FallbackInitialProbing     = "initial_probing"
)

// Bounds of what other nodes can make this one do.
const (
	// A probe over either limit gets no answer. A peer that probes all
	// maxCandidates addresses every probeInterval fills about 200 entries, twice
	// that when its clock is a minute ahead.
	replayGlobal        = 16384
	replayPerPeer       = 512
	maxRateSources      = 256
	maxLearnedReflexive = 8
	learnedReflexiveAge = 60 * time.Second
	fullQUIC            = 1200
)

// outbound is a path message to send: straight to an address, or to a peer
// through its home relay when direct is false.
type outbound struct {
	to     netip.AddrPort
	peer   wire.NodeID
	direct bool
	data   []byte
}

type status uint8

const (
	statusUnknown status = iota
	statusProbing
	statusVerified
	statusStale
	statusFailed
)

type probe struct {
	tx   wire.TxID
	addr netip.AddrPort
	sent time.Time
}

type candidate struct {
	addr   netip.AddrPort
	status status
	// rtt is the smoothed round trip in milliseconds, 0 when unknown.
	rtt           uint32
	lastProbe     time.Time
	lastRx        time.Time
	lastPong      time.Time
	lastQUIC      time.Time
	quicSeen      time.Time
	quicConfirmed time.Time
	fullSeen      time.Time
	// quicUnproven is set while arrivals from this address were not backed by
	// packets the QUIC engine could authenticate.
	quicUnproven    bool
	seenWindow      bool
	seenPrevious    bool
	verified        time.Time
	observedByPeer  netip.AddrPort
	blackholedUntil time.Time
	peerConfirmed   bool
	failures        int
	backoffUntil    time.Time
	probes          bucket
	pongs           bucket
}

func newCandidate(addr netip.AddrPort, now time.Time) candidate {
	return candidate{addr: addr, probes: newBucket(2, 1, now), pongs: newBucket(20, 10, now)}
}

func (c *candidate) working(now time.Time) bool {
	return c.status == statusVerified && !now.Before(c.blackholedUntil) && within(c.lastRx, now, deadAfter)
}

// within reports whether at happened less than span ago. The zero time never did.
func within(at, now time.Time, span time.Duration) bool {
	return !at.IsZero() && now.Sub(at) < span
}

func latest(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

type reading struct {
	frames, indirect uint64
	at               time.Time
}

type peerState struct {
	key        wire.NodeID
	homeRelay  string
	endpoints  []wire.Candidate
	candidates []candidate
	pending    []probe
	// selected is the address QUIC goes to; the zero value means the relay.
	selected        netip.AddrPort
	fallbackReason  string
	directSendError bool
	active          bool
	flowing         bool
	activeSince     time.Time
	probingSince    time.Time
	nextCallme      time.Time
	callmes         bucket
	pingReplies     bucket
	callmeTakes     bucket
	suspectSince    time.Time
	dualUntil       time.Time

	tx, txSeen        uint64
	firstTx, secondTx time.Time

	readings [2]reading
	readAt   time.Time
}

func (p *peerState) find(addr netip.AddrPort) *candidate {
	if !addr.IsValid() {
		return nil
	}
	for i := range p.candidates {
		if p.candidates[i].addr == addr {
			return &p.candidates[i]
		}
	}
	return nil
}

func (p *peerState) resetProgress() {
	p.txSeen = p.tx
	p.firstTx, p.secondTx = time.Time{}, time.Time{}
}

// direct finds and keeps paths to peers that do not pass through a relay. It
// is driven by the layer, which holds its lock around every call and sends
// what the call left in out.
type direct struct {
	local   wire.NodeID
	sign    func([]byte) []byte
	peers   map[wire.NodeID]*peerState
	byAddr  map[netip.AddrPort]wire.NodeID
	sources sourceLimiter
	replay  replayWindow
	pings   bucket
	answers bucket
	economy bool

	base       []wire.Candidate
	hints      addrHints
	learned    []netip.AddrPort
	learnedAt  map[netip.AddrPort]time.Time
	candidates []wire.Candidate
	observed   map[netip.Addr]bool
	epoch      time.Time

	out []outbound
}

func newDirect(local wire.NodeID, sign func([]byte) []byte) *direct {
	now := time.Now()
	return &direct{
		learnedAt: map[netip.AddrPort]time.Time{},
		local:     local,
		sign:      sign,
		peers:     map[wire.NodeID]*peerState{},
		byAddr:    map[netip.AddrPort]wire.NodeID{},
		sources:   sourceLimiter{buckets: map[rateSource]*bucket{}},
		replay:    replayWindow{seen: map[wire.NodeID]map[wire.TxID]bool{}},
		pings:     newBucket(40, 20, now),
		answers:   newBucket(40, 20, now),
	}
}

func (d *direct) take() []outbound {
	out := d.out
	d.out = nil
	return out
}

func (d *direct) probesPeer(p *peerState) bool { return p.active && (!d.economy || p.flowing) }

// update applies a network map. Every peer in it is tracked, connected or not:
// a peer without a connection is never probed, but its probes are answered.
func (d *direct) update(now time.Time, netmap *wire.Netmap) {
	for key, p := range d.peers {
		if netmap.Peer(key) == nil {
			for i := range p.candidates {
				d.unindex(key, p.candidates[i].addr)
			}
			delete(d.peers, key)
		}
	}
	for i := range netmap.Peers {
		peer := &netmap.Peers[i]
		if peer.Key == d.local {
			continue
		}
		p := d.peers[peer.Key]
		if p == nil {
			p = &peerState{
				key:         peer.Key,
				callmes:     newBucket(2, 0.2, now),
				pingReplies: newBucket(50, 50, now),
				callmeTakes: newBucket(2, 1, now),
			}
			d.peers[peer.Key] = p
		}
		endpoints := boundCandidates(peer.Endpoints, addrHints{})
		relayChanged := p.homeRelay != peer.HomeRelay
		p.homeRelay = peer.HomeRelay
		// Addresses the peer stopped publishing are dropped unless they still
		// work, so a restarted peer's old ports do not use up the places.
		previous := p.endpoints
		p.endpoints = endpoints
		p.candidates = slices.DeleteFunc(p.candidates, func(c candidate) bool {
			named := func(list []wire.Candidate) bool {
				return slices.ContainsFunc(list, func(e wire.Candidate) bool { return e.Addr == c.addr })
			}
			if !named(previous) || named(endpoints) || p.selected == c.addr || c.working(now) {
				return false
			}
			d.forget(p, c.addr)
			return true
		})
		for _, endpoint := range endpoints {
			d.ensure(p, endpoint.Addr, now)
		}
		if relayChanged && d.probesPeer(p) {
			p.nextCallme = now
		}
	}
}

func (d *direct) forget(p *peerState, addr netip.AddrPort) {
	p.pending = slices.DeleteFunc(p.pending, func(q probe) bool { return q.addr == addr })
	d.unindex(p.key, addr)
}

func (d *direct) unindex(peer wire.NodeID, addr netip.AddrPort) {
	if d.byAddr[addr] == peer {
		delete(d.byAddr, addr)
	}
}

// ensure returns the index of an address, adding it when it is new. When all
// places are taken it replaces the least promising entry; -1 means there is
// none to give up.
func (d *direct) ensure(p *peerState, addr netip.AddrPort, now time.Time) int {
	if !usable(addr) {
		return -1
	}
	for i := range p.candidates {
		if p.candidates[i].addr == addr {
			return i
		}
	}
	if len(p.candidates) < maxCandidates {
		p.candidates = append(p.candidates, newCandidate(addr, now))
		return len(p.candidates) - 1
	}
	victim := -1
	for _, wanted := range []status{statusFailed, statusUnknown, statusStale} {
		victim = slices.IndexFunc(p.candidates, func(c candidate) bool {
			return c.status == wanted && c.addr != p.selected
		})
		if victim >= 0 {
			break
		}
	}
	if victim < 0 {
		for i := range p.candidates {
			c := &p.candidates[i]
			if c.status != statusProbing || c.addr == p.selected {
				continue
			}
			if victim < 0 || worseProbe(c, &p.candidates[victim]) {
				victim = i
			}
		}
	}
	if victim < 0 {
		return -1
	}
	d.forget(p, p.candidates[victim].addr)
	p.candidates[victim] = newCandidate(addr, now)
	return victim
}

// worseProbe orders entries that are still being probed by how little is lost
// when they are dropped.
func worseProbe(a, b *candidate) bool {
	if a.peerConfirmed != b.peerConfirmed {
		return !a.peerConfirmed
	}
	if a.failures != b.failures {
		return a.failures > b.failures
	}
	if x, y := scopeRank(a.addr.Addr(), nil), scopeRank(b.addr.Addr(), nil); x != y {
		return x > y
	}
	return a.lastProbe.Before(b.lastProbe)
}

// setLocal replaces the addresses found on this host.
func (d *direct) setLocal(now time.Time, candidates []wire.Candidate, hints addrHints) {
	d.hints = hints
	base := boundCandidates(candidates, hints)
	changed := !slices.Equal(base, d.base)
	d.base = base
	if d.rebuild() || changed {
		d.localChanged(now)
	}
}

// setObserved replaces the addresses relays saw this node come from. Only those
// may back an address a peer reports.
func (d *direct) setObserved(now time.Time, observed map[netip.Addr]bool) {
	same := len(observed) == len(d.observed)
	for ip := range observed {
		same = same && d.observed[ip]
	}
	if same {
		return
	}
	d.observed = observed
	d.learned = slices.DeleteFunc(d.learned, func(a netip.AddrPort) bool { return !observed[a.Addr()] })
	maps.DeleteFunc(d.learnedAt, func(a netip.AddrPort, _ time.Time) bool { return !observed[a.Addr()] })
	if d.rebuild() {
		d.localChanged(now)
	}
}

func (d *direct) rebuild() bool {
	merged := slices.Clone(d.base)
	for _, addr := range d.learned {
		merged = append(merged, wire.Candidate{Addr: addr, Kind: wire.KindReflexive})
	}
	merged = boundCandidates(merged, d.hints)
	if slices.Equal(merged, d.candidates) {
		return false
	}
	d.candidates = merged
	return true
}

func (d *direct) learnReflexive(addr netip.AddrPort, now time.Time) bool {
	if slices.Contains(d.learned, addr) {
		d.learnedAt[addr] = now
		return false
	}
	if !usable(addr) || slices.ContainsFunc(d.candidates, func(c wire.Candidate) bool { return c.Addr == addr }) {
		return false
	}
	if len(d.learned) >= maxLearnedReflexive {
		// A NAT with a port for each destination has more than fit; they must
		// not take turns.
		oldest := slices.MinFunc(d.learned, func(a, b netip.AddrPort) int { return d.learnedAt[a].Compare(d.learnedAt[b]) })
		if now.Sub(d.learnedAt[oldest]) < learnedReflexiveAge {
			return false
		}
		delete(d.learnedAt, oldest)
		d.learned = slices.DeleteFunc(d.learned, func(a netip.AddrPort) bool { return a == oldest })
	}
	d.learned = slices.Insert(d.learned, 0, addr)
	d.learnedAt[addr] = now
	return d.rebuild()
}

// localChanged reacts to a new set of own addresses: probes sent from the
// previous ones cannot be answered any more, unless they left after the last
// network change and so already used the current address.
func (d *direct) localChanged(now time.Time) {
	// Without a network change so far, everything used the current address.
	current := func(at time.Time) bool { return !at.IsZero() && !at.Before(d.epoch) }
	for _, p := range d.peers {
		p.pending = slices.DeleteFunc(p.pending, func(q probe) bool { return !current(q.sent) })
		selected := p.find(p.selected)
		keep := selected != nil && current(selected.verified)
		for i := range p.candidates {
			c := &p.candidates[i]
			c.lastProbe = time.Time{}
			if !keep && c.addr == p.selected {
				c.status = statusStale
			}
		}
		if !keep {
			d.clearSelected(p)
		}
		if d.probesPeer(p) {
			p.nextCallme = now
		}
	}
}

func (d *direct) clearSelected(p *peerState) {
	p.selected = netip.AddrPort{}
	p.suspectSince = time.Time{}
	p.resetProgress()
}

func (d *direct) selectedPaths() []netip.AddrPort {
	var paths []netip.AddrPort
	for _, p := range d.peers {
		if p.selected.IsValid() && !slices.Contains(paths, p.selected) {
			paths = append(paths, p.selected)
		}
	}
	return paths
}

// networkChanged moves off paths the host no longer routes the same way and
// probes everything again. A path in keep stays selected but in doubt.
func (d *direct) networkChanged(now time.Time, candidates []wire.Candidate, hints addrHints, keep []netip.AddrPort) {
	d.hints = hints
	d.base = boundCandidates(candidates, hints)
	d.rebuild()
	d.epoch = now
	for _, p := range d.peers {
		p.pending = nil
		p.fallbackReason = ""
		p.directSendError = false
		for i := range p.candidates {
			c := &p.candidates[i]
			c.lastProbe = time.Time{}
			c.observedByPeer = netip.AddrPort{}
			c.blackholedUntil = time.Time{}
			c.peerConfirmed = false
			if c.status == statusFailed {
				c.status, c.failures, c.backoffUntil = statusUnknown, 0, time.Time{}
			}
		}
		if p.selected.IsValid() {
			if slices.Contains(keep, p.selected) {
				p.suspectSince = now
			} else {
				if c := p.find(p.selected); c != nil {
					c.status = statusStale
				}
				d.clearSelected(p)
			}
		}
		if !d.probesPeer(p) {
			continue
		}
		p.dualUntil = now.Add(dualWindow)
		if !p.selected.IsValid() {
			p.probingSince = now
		}
		// The relay session is being set up again; announce sends the CALLME
		// once it can carry one.
		p.nextCallme = now.Add(callmeFast)
		for i := range p.candidates {
			if s := p.candidates[i].status; s == statusVerified || s == statusStale {
				d.ping(p, i, now, true, true)
			}
		}
		d.service(p, now)
	}
}

// announce asks every connected peer to probe this node's new addresses.
func (d *direct) announce(now time.Time) {
	for _, p := range d.peers {
		if d.probesPeer(p) && d.callme(p, now) {
			p.nextCallme = now.Add(callmeFast)
		}
	}
}

func (d *direct) activate(now time.Time, peer wire.NodeID) {
	p := d.peers[peer]
	if p == nil {
		return
	}
	if !p.active {
		p.active, p.flowing = true, true
		p.activeSince, p.probingSince = now, now
		p.nextCallme = now
	}
	d.service(p, now)
}

func (d *direct) deactivate(peer wire.NodeID) {
	if p := d.peers[peer]; p != nil {
		p.active, p.flowing = false, false
		p.activeSince, p.nextCallme = time.Time{}, time.Time{}
		p.pending = nil
		p.resetProgress()
	}
}

func (d *direct) setFlowing(now time.Time, peer wire.NodeID, flowing bool) {
	p := d.peers[peer]
	if p == nil {
		return
	}
	flowing = flowing || within(p.activeSince, now, flowGrace)
	started := flowing && !p.flowing
	p.flowing = flowing
	if started && d.economy && p.active {
		if !p.selected.IsValid() {
			p.probingSince = now
		}
		p.nextCallme = now
		d.service(p, now)
	}
}

// pause forgets every selected path; nothing is probed until peers are active
// again.
func (d *direct) pause() {
	clear(d.byAddr)
	d.observed = nil
	for _, p := range d.peers {
		p.active, p.flowing = false, false
		p.activeSince, p.probingSince, p.nextCallme = time.Time{}, time.Time{}, time.Time{}
		p.pending = nil
		p.dualUntil = time.Time{}
		p.fallbackReason = ""
		p.directSendError = false
		d.clearSelected(p)
		for i := range p.candidates {
			c := &p.candidates[i]
			if c.status == statusVerified {
				c.status = statusStale
			}
			c.lastProbe = time.Time{}
			c.peerConfirmed = false
		}
	}
}

func (d *direct) tick(now time.Time) {
	for _, p := range d.peers {
		if !p.active && !p.selected.IsValid() && len(p.pending) == 0 {
			continue
		}
		d.expirePending(p, now)
		if d.probesPeer(p) {
			d.service(p, now)
		} else if p.selected.IsValid() {
			// Sends nothing, but a path that went silent meanwhile must not
			// carry the next handshake.
			d.checkSelected(p, now)
			p.nextCallme = time.Time{}
		}
	}
}

// service does whatever is due for one peer.
func (d *direct) service(p *peerState, now time.Time) {
	d.checkSelected(p, now)
	d.reselect(p, now)
	for i := range p.candidates {
		c := &p.candidates[i]
		if !within(c.lastProbe, now, probeInterval) && !now.Before(c.backoffUntil) {
			d.ping(p, i, now, false, false)
		}
	}
	// A path that takes packets but brings no QUIC back is probed at once, so
	// the black hole check knows whether small packets still pass.
	if p.selected.IsValid() && !p.firstTx.IsZero() && !p.secondTx.IsZero() {
		for i := range p.candidates {
			c := &p.candidates[i]
			if c.addr == p.selected && c.lastPong.Before(p.firstTx) && c.lastProbe.Before(p.firstTx) {
				d.ping(p, i, now, true, false)
			}
		}
	}
	if !p.selected.IsValid() && !now.Before(p.nextCallme) {
		interval := callmeSlow
		if within(p.probingSince, now, callmeFastPeriod) {
			interval = callmeFast
		}
		if d.callme(p, now) {
			p.nextCallme = now.Add(interval)
		}
	}
}

// checkSelected gives up the selected path when it went silent, or when it
// answers probes but swallows QUIC.
func (d *direct) checkSelected(p *peerState, now time.Time) {
	if !p.selected.IsValid() {
		return
	}
	if p.tx != p.txSeen {
		p.txSeen = p.tx
		switch {
		case p.firstTx.IsZero():
			p.firstTx = now
		case p.secondTx.IsZero() && now.Sub(p.firstTx) >= deadAfter:
			// A lone packet before an idle period must not pair up with the
			// first packet of a much later burst.
			p.firstTx = now
		case p.secondTx.IsZero():
			p.secondTx = now
		}
	}
	stalled := !p.firstTx.IsZero() && !p.secondTx.IsZero() &&
		now.Sub(p.firstTx) >= blackholeAfter && now.Sub(p.secondTx) >= time.Second
	c := p.find(p.selected)
	silent := true
	if c != nil {
		if !p.suspectSince.IsZero() && c.lastRx.After(p.suspectSince) {
			p.suspectSince = time.Time{}
		}
		doubted := !p.suspectSince.IsZero() && now.Sub(p.suspectSince) >= suspectWindow
		silent = doubted || !within(c.lastRx, now, deadAfter)
	}
	if !silent && !stalled {
		return
	}
	cooldown := false
	if stalled && c != nil {
		noQUIC := !c.verified.IsZero() && c.lastQUIC.Before(c.verified)
		cooldown = noQUIC || !c.lastPong.Before(p.firstTx)
	}
	reason := FallbackInitialProbing
	if stalled {
		reason = FallbackDirectBlackhole
	} else if p.directSendError {
		reason = FallbackDirectSendError
	}
	d.fallBack(p, now, cooldown, reason)
}

func (d *direct) fallBack(p *peerState, now time.Time, cooldown bool, reason string) {
	if c := p.find(p.selected); c != nil {
		if c.status == statusVerified {
			c.status = statusStale
		}
		c.peerConfirmed = false
		if cooldown {
			c.blackholedUntil = now.Add(blackholeRest)
		}
	}
	d.clearSelected(p)
	p.fallbackReason = reason
	p.probingSince = now
	p.nextCallme = now
}

func (d *direct) noteSendError(peer wire.NodeID) {
	if p := d.peers[peer]; p != nil {
		p.directSendError = true
	}
}

// fallbackReason classifies why traffic to peer is not using a direct UDP path,
// or returns "" when a direct path is active.
func (d *direct) fallbackReason(peer wire.NodeID, now time.Time) string {
	p := d.peers[peer]
	if p == nil {
		return ""
	}
	if p.selected.IsValid() {
		return ""
	}
	if p.fallbackReason == FallbackDirectBlackhole {
		return FallbackDirectBlackhole
	}
	for i := range p.candidates {
		if now.Before(p.candidates[i].blackholedUntil) {
			return FallbackDirectBlackhole
		}
	}
	if p.directSendError {
		return FallbackDirectSendError
	}
	if len(p.candidates) == 0 {
		return FallbackNoDirectCandidates
	}
	allFailed := true
	for i := range p.candidates {
		if p.candidates[i].status != statusFailed {
			allFailed = false
			break
		}
	}
	probeTimedOut := !p.probingSince.IsZero() && now.Sub(p.probingSince) >= callmeFastPeriod
	if allFailed || probeTimedOut {
		return FallbackHolePunchTimeout
	}
	return FallbackInitialProbing
}

func (d *direct) suspect(p *peerState, now time.Time) {
	if !p.selected.IsValid() {
		return
	}
	p.dualUntil = now.Add(dualWindow)
	if !p.suspectSince.IsZero() {
		return
	}
	p.suspectSince = now
	for i := range p.candidates {
		if p.candidates[i].addr == p.selected {
			d.ping(p, i, now, true, true)
		}
	}
}

// better orders working candidates: confirmed by the peer first, then IPv6,
// then the faster one.
func better(a, b *candidate) bool {
	if a.peerConfirmed != b.peerConfirmed {
		return a.peerConfirmed
	}
	if x, y := a.addr.Addr().Is4(), b.addr.Addr().Is4(); x != y {
		return !x
	}
	if a.rtt != b.rtt {
		return a.rtt < b.rtt
	}
	return a.addr.Compare(b.addr) < 0
}

func (d *direct) reselect(p *peerState, now time.Time) {
	current := p.find(p.selected)
	if current != nil && !current.working(now) {
		current = nil
	}
	var best *candidate
	for i := range p.candidates {
		c := &p.candidates[i]
		if c == current || !c.working(now) {
			continue
		}
		if current != nil {
			// QUIC still arriving keeps the current path. It never makes
			// another one win: a switch needs the peer's signed probe there.
			held := current.peerConfirmed || within(current.lastQUIC, now, deadAfter)
			upgrade := c.peerConfirmed && !held
			ipv6 := c.peerConfirmed && !c.addr.Addr().Is4() && current.addr.Addr().Is4()
			faster := c.addr.Addr().Is4() == current.addr.Addr().Is4() &&
				uint64(c.rtt)*100 < uint64(current.rtt)*hysteresis
			if !upgrade && !ipv6 && !faster {
				continue
			}
		}
		if best == nil || better(c, best) {
			best = c
		}
	}
	switch {
	case best != nil:
		p.selected = best.addr
		p.fallbackReason = ""
		p.directSendError = false
	case current != nil:
		return
	case !p.selected.IsValid():
		return
	default:
		p.selected = netip.AddrPort{}
	}
	if current == nil {
		p.suspectSince = time.Time{}
	}
	p.resetProgress()
}

func (d *direct) expirePending(p *peerState, now time.Time) {
	p.pending = slices.DeleteFunc(p.pending, func(q probe) bool {
		if now.Sub(q.sent) <= pongWindow {
			return false
		}
		if c := p.find(q.addr); c != nil {
			d.probeFailed(p, c, now)
		}
		return true
	})
}

func (d *direct) probeFailed(p *peerState, c *candidate, now time.Time) {
	// A path that still delivers is not dead because one answer was lost.
	if within(c.lastRx, now, deadAfter) {
		return
	}
	c.failures++
	if c.failures < failuresBeforeBackoff {
		return
	}
	c.status = statusFailed
	c.peerConfirmed = false
	steps := min(c.failures-failuresBeforeBackoff, backoffSteps)
	c.backoffUntil = now.Add(min(backoffBase<<steps, backoffMax))
	d.unindex(p.key, c.addr)
}

// ping probes one address. Probes that answer a peer draw from their own
// budget, so background probing of a large network cannot starve them.
func (d *direct) ping(p *peerState, index int, now time.Time, force, reactive bool) {
	c := &p.candidates[index]
	if !force && now.Before(c.backoffUntil) {
		return
	}
	budget := &d.pings
	if reactive {
		budget = &d.answers
	}
	if !budget.allow(now) {
		return
	}
	if reactive {
		c.probes.charge(now)
	} else if !c.probes.allow(now) {
		return
	}
	// A probe unanswered for a second counts as lost. A younger one stays
	// valid, so its answer is not thrown away because a peer's probe caused
	// another one in the meantime.
	if at := slices.IndexFunc(p.pending, func(q probe) bool {
		return q.addr == c.addr && now.Sub(q.sent) >= suspectWindow
	}); at >= 0 {
		p.pending = slices.Delete(p.pending, at, at+1)
		d.probeFailed(p, c, now)
	}
	waiting := 0
	for _, q := range p.pending {
		if q.addr == c.addr {
			waiting++
		}
	}
	if waiting >= 2 {
		at := slices.IndexFunc(p.pending, func(q probe) bool { return q.addr == c.addr })
		p.pending = slices.Delete(p.pending, at, at+1)
	}
	message := wire.Ping{From: d.local, To: p.key, Time: unixNow(), Target: c.addr}
	rand.Read(message.Tx[:])
	if c.status == statusUnknown {
		c.status = statusProbing
	}
	c.lastProbe = now
	p.pending = append(p.pending, probe{tx: message.Tx, addr: c.addr, sent: now})
	if len(p.pending) > maxCandidates*2 {
		p.pending = slices.Delete(p.pending, 0, 1)
	}
	d.out = append(d.out, outbound{to: c.addr, direct: true, data: message.Encode(d.sign)})
}

func (d *direct) callme(p *peerState, now time.Time) bool {
	if len(d.candidates) == 0 || !p.callmes.allow(now) {
		return false
	}
	message := wire.Callme{From: d.local, To: p.key, Time: unixNow(), Candidates: d.candidates}
	d.out = append(d.out, outbound{peer: p.key, data: message.Encode(d.sign)})
	return true
}

func unixNow() uint64 { return uint64(max(time.Now().Unix(), 0)) }

func fresh(at uint64) bool {
	now := unixNow()
	return at <= now+timestampWindow && now <= at+timestampWindow
}

// receive handles a path message that arrived straight from an address.
func (d *direct) receive(now time.Time, source netip.AddrPort, data []byte) {
	switch wire.Classify(data) {
	case wire.ClassPing:
		d.receivePing(now, source, data, nil)
	case wire.ClassPong:
		d.receivePong(now, source, data)
	}
}

// receiveRelayed handles a path message a relay delivered. A PONG that came
// this way verifies nothing: its source is the relay.
func (d *direct) receiveRelayed(now time.Time, relay netip.AddrPort, peer wire.NodeID, data []byte) {
	switch wire.Classify(data) {
	case wire.ClassPing:
		d.receivePing(now, relay, data, &peer)
	case wire.ClassCallme:
		d.receiveCallme(now, relay, peer, data)
	}
}

func (d *direct) receivePing(now time.Time, source netip.AddrPort, data []byte, relayed *wire.NodeID) {
	ping, err := wire.DecodePing(data)
	if err != nil {
		return
	}
	p := d.peers[ping.From]
	if p == nil || ping.To != d.local || relayed != nil && *relayed != ping.From {
		return
	}
	if !d.sources.allow(sourceOf(source, relayed), now) {
		return
	}
	if !d.isOwn(ping.Target, p, relayed != nil) || !fresh(ping.Time) || !ping.Verified() {
		return
	}
	if !p.pingReplies.allow(now) {
		return
	}
	// The timestamp stays valid through the end of its last accepted second.
	left := time.Duration(ping.Time+timestampWindow-unixNow()+1) * time.Second
	if !d.replay.accept(now, now.Add(left), ping.From, ping.Tx) {
		return
	}
	pong := wire.Pong{Tx: ping.Tx, From: d.local, To: ping.From, Observed: source}
	answer := outbound{to: source, direct: relayed == nil, peer: ping.From, data: pong.Encode(d.sign)}
	d.out = append(d.out, answer)
	if relayed == nil {
		d.learn(now, p, source)
	}
}

// isOwn reports whether a probe names an address of this node. It keeps a
// signed probe from being replayed against another address.
func (d *direct) isOwn(target netip.AddrPort, p *peerState, relayed bool) bool {
	if !relayed && target.IsValid() {
		for i := range p.candidates {
			if p.candidates[i].observedByPeer == target {
				return true
			}
		}
	}
	for _, c := range d.base {
		if c.Kind != wire.KindManual &&
			(c.Addr == target || c.Kind == wire.KindReflexive && c.Addr.Addr() == target.Addr()) {
			return true
		}
	}
	return slices.Contains(d.learned, target)
}

// learn takes a probe as evidence that the peer reaches this node from source,
// and probes back to find out about the other direction.
func (d *direct) learn(now time.Time, p *peerState, source netip.AddrPort) {
	index := d.ensure(p, source, now)
	if index < 0 {
		return
	}
	p.candidates[index].peerConfirmed = true
	if p.candidates[index].status == statusVerified {
		d.reselect(p, now)
		return
	}
	d.ping(p, index, now, true, true)
	if p.selected.IsValid() && p.selected != source {
		d.suspect(p, now)
	}
}

func (d *direct) receivePong(now time.Time, source netip.AddrPort, data []byte) {
	pong, err := wire.DecodePong(data)
	if err != nil || !d.sources.allow(sourceOf(source, nil), now) {
		return
	}
	p := d.peers[pong.From]
	if p == nil || pong.To != d.local {
		return
	}
	// A PONG answers one PING to exactly the address it came from, once. Only
	// that one is worth a signature check, which costs far more than sending
	// the datagram did.
	at := slices.IndexFunc(p.pending, func(q probe) bool { return q.tx == pong.Tx && q.addr == source })
	if at < 0 || !pong.Verified() {
		return
	}
	sent := p.pending[at].sent
	p.pending = slices.Delete(p.pending, at, at+1)
	c := p.find(source)
	if c == nil || now.Sub(sent) > pongWindow || !c.pongs.allow(now) {
		return
	}
	sample := uint32(max((now.Sub(sent) + 500*time.Microsecond).Milliseconds(), 1))
	if c.rtt == 0 {
		c.rtt = sample
	} else {
		c.rtt = uint32((uint64(c.rtt)*7 + uint64(sample)) / 8)
	}
	newly := c.status != statusVerified
	blackholed := now.Before(c.blackholedUntil)
	c.status = statusVerified
	c.lastRx, c.lastPong = now, now
	if !blackholed {
		c.verified = now
	}
	if usable(pong.Observed) {
		c.observedByPeer = pong.Observed
	}
	c.failures, c.backoffUntil = 0, time.Time{}
	// The first peer to prove an address keeps it, so a later one cannot
	// redirect another peer's packets.
	if _, taken := d.byAddr[source]; !taken {
		d.byAddr[source] = p.key
	}
	if d.observed[pong.Observed.Addr()] && d.learnReflexive(pong.Observed, now) {
		d.localChanged(now)
		c = p.find(source)
	}
	if newly && !blackholed {
		d.preferFresh(p, c, sent)
	}
	d.reselect(p, now)
}

// preferFresh switches at once when the selected path has been quiet since the
// probe that verified another one of the same family.
func (d *direct) preferFresh(p *peerState, fresh *candidate, probed time.Time) {
	old := p.find(p.selected)
	if old == nil || old == fresh || !fresh.peerConfirmed ||
		old.addr.Addr().Is4() != fresh.addr.Addr().Is4() || !old.lastRx.Before(probed) {
		return
	}
	old.status = statusStale
	old.peerConfirmed = false
	p.selected = fresh.addr
	p.suspectSince = time.Time{}
	p.fallbackReason = ""
	p.directSendError = false
	p.resetProgress()
}

func (d *direct) receiveCallme(now time.Time, relay netip.AddrPort, peer wire.NodeID, data []byte) {
	callme, err := wire.DecodeCallme(data)
	if err != nil {
		return
	}
	p := d.peers[callme.From]
	if p == nil || callme.From != peer || callme.To != d.local {
		return
	}
	if !d.sources.allow(sourceOf(relay, &peer), now) || !fresh(callme.Time) || !callme.Verified() {
		return
	}
	if !p.callmeTakes.allow(now) {
		return
	}
	// To save power a connection without a flow stays on the relay. A peer
	// that needs the direct path opens a stream, which makes this side flow.
	if d.economy && p.active && !p.flowing {
		return
	}
	for _, endpoint := range p.endpoints {
		d.ensure(p, endpoint.Addr, now)
	}
	d.suspect(p, now)
	for _, offered := range callme.Candidates {
		index := d.ensure(p, offered.Addr, now)
		if index < 0 {
			continue
		}
		c := &p.candidates[index]
		if !c.lastProbe.Equal(now) && (c.status != statusVerified || !within(c.lastProbe, now, callmeReprobe)) {
			d.ping(p, index, now, true, true)
		}
	}
}

// target returns the address QUIC packets to a peer go to, and counts them.
func (d *direct) target(peer wire.NodeID, packets int) (addr netip.AddrPort, dualUntil time.Time) {
	p := d.peers[peer]
	if p == nil || !p.selected.IsValid() {
		return netip.AddrPort{}, time.Time{}
	}
	p.tx += uint64(packets)
	return p.selected, p.dualUntil
}

// quicFrom attributes a QUIC datagram to the peer whose PONG verified the
// address. due asks the caller for a fresh reading of authenticated packets.
func (d *direct) quicFrom(now time.Time, source netip.AddrPort, size int) (peer wire.NodeID, known, due bool) {
	peer, known = d.byAddr[source]
	if !known {
		return peer, false, false
	}
	p := d.peers[peer]
	if p == nil {
		return peer, false, false
	}
	c := p.find(source)
	if c == nil {
		return peer, true, false
	}
	c.quicSeen = now
	c.seenWindow = true
	if size >= fullQUIC {
		c.fullSeen = now
	}
	if p.selected == source && !c.quicUnproven {
		c.lastRx, c.lastQUIC = now, now
		p.resetProgress()
	}
	return peer, true, p.reserveReading(now)
}

func (p *peerState) reserveReading(now time.Time) bool {
	if within(p.readAt, now, authSample) {
		return false
	}
	p.readAt = now
	return true
}

func (d *direct) dueReadings(now time.Time) []wire.NodeID {
	var due []wire.NodeID
	for key, p := range d.peers {
		if !p.active {
			continue
		}
		watched := p.selected.IsValid() ||
			slices.ContainsFunc(p.candidates, func(c candidate) bool { return !c.quicSeen.IsZero() })
		if watched && p.reserveReading(now) {
			due = append(due, key)
		}
	}
	return due
}

// authenticated compares how many packets the QUIC engine could decrypt with
// how many arrived. Anyone can send datagrams with a forged source address;
// only those the engine authenticated prove that the path is alive. frames is
// the engine's count and indirect an upper bound of what came through a relay.
func (d *direct) authenticated(now time.Time, peer wire.NodeID, frames, indirect uint64, ok bool) {
	p := d.peers[peer]
	if p == nil {
		return
	}
	if !ok {
		p.readings = [2]reading{}
		return
	}
	last, before := p.readings[0], p.readings[1]
	p.readings = [2]reading{{frames, indirect, now}, last}
	complete := !last.at.IsZero() && !before.at.IsZero() && frames >= last.frames && frames >= before.frames
	relayed := indirect - before.indirect
	if complete && frames-before.frames <= relayed {
		// Arrivals of the previous window had two windows to show up in the
		// engine and did not: they were not the peer's.
		for i := range p.candidates {
			if c := &p.candidates[i]; c.seenPrevious {
				c.quicUnproven = true
				c.lastQUIC = c.quicConfirmed
				c.lastRx = latest(c.lastPong, c.quicConfirmed)
			}
		}
	}
	for i := range p.candidates {
		c := &p.candidates[i]
		c.seenPrevious, c.seenWindow = c.seenWindow, false
	}
	if !complete || frames-last.frames <= relayed {
		return
	}
	// The engine cannot say on which address the packets came, so they count
	// only when one address could have delivered them.
	var only *candidate
	for i := range p.candidates {
		c := &p.candidates[i]
		if !c.quicSeen.After(before.at) {
			continue
		}
		if only != nil {
			return
		}
		only = c
	}
	if only != nil {
		d.credit(p, only, before.at, now)
	}
}

func (d *direct) credit(p *peerState, c *candidate, since, now time.Time) {
	c.quicUnproven = false
	c.quicConfirmed = c.quicSeen
	c.lastRx = latest(c.lastRx, c.quicSeen)
	c.lastQUIC = latest(c.lastQUIC, c.quicSeen)
	// After a black hole only full-size packets prove the path again.
	if now.Before(c.blackholedUntil) && !c.fullSeen.After(since) {
		return
	}
	c.blackholedUntil = time.Time{}
	c.failures, c.backoffUntil = 0, time.Time{}
	if c.status == statusStale {
		c.status = statusVerified
	}
	if p.selected == c.addr {
		p.fallbackReason = ""
		p.directSendError = false
		p.resetProgress()
	}
	d.reselect(p, now)
}

// relayedQUIC notices a peer that sends bulk traffic through the relay while
// this node believes in a direct path.
func (d *direct) relayedQUIC(now time.Time, peer wire.NodeID) {
	p := d.peers[peer]
	if p == nil {
		return
	}
	c := p.find(p.selected)
	if c == nil || c.verified.IsZero() || now.Sub(c.verified) < suspectWindow || within(c.lastQUIC, now, suspectWindow) {
		return
	}
	d.fallBack(p, now, false, FallbackDirectBlackhole)
	if d.probesPeer(p) && d.callme(p, now) {
		p.nextCallme = now.Add(callmeFast)
	}
}

// rateSource is whose messages one bucket counts. The port of a sender on the
// network is left out, because a sender picks it freely and each new one would
// start with a full burst; one IPv6 host has a whole /64. Behind a relay it is
// the sender, or one of them could use up the allowance of the others.
type rateSource struct {
	addr netip.Addr
	peer wire.NodeID
}

func sourceOf(source netip.AddrPort, relayed *wire.NodeID) rateSource {
	if relayed != nil {
		return rateSource{peer: *relayed}
	}
	addr := source.Addr().Unmap()
	if addr.Is6() {
		if prefix, err := addr.WithZone("").Prefix(64); err == nil {
			addr = prefix.Addr()
		}
	}
	return rateSource{addr: addr}
}

// sourceLimiter bounds how many path messages one source may cost.
type sourceLimiter struct {
	buckets map[rateSource]*bucket
	order   []rateSource
}

func (l *sourceLimiter) allow(source rateSource, now time.Time) bool {
	b := l.buckets[source]
	if b == nil {
		if len(l.order) >= maxRateSources {
			delete(l.buckets, l.order[0])
			l.order = append(l.order[:0], l.order[1:]...)
		}
		fresh := newBucket(200, 100, now)
		b = &fresh
		l.buckets[source] = b
		l.order = append(l.order, source)
	}
	return b.allow(now)
}

// replayWindow remembers the probes answered inside the timestamp window. It
// refuses new ones when it is full instead of forgetting a live one.
type replayWindow struct {
	seen    map[wire.NodeID]map[wire.TxID]bool
	expires expiryHeap
}

type expiry struct {
	at   time.Time
	from wire.NodeID
	tx   wire.TxID
}

type expiryHeap []expiry

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].at.Before(h[j].at) }
func (h expiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *expiryHeap) Push(x any)        { *h = append(*h, x.(expiry)) }
func (h *expiryHeap) Pop() any {
	old := *h
	last := old[len(old)-1]
	*h = old[:len(old)-1]
	return last
}

func (r *replayWindow) accept(now, until time.Time, from wire.NodeID, tx wire.TxID) bool {
	for len(r.expires) > 0 && !r.expires[0].at.After(now) {
		old := heap.Pop(&r.expires).(expiry)
		delete(r.seen[old.from], old.tx)
		if len(r.seen[old.from]) == 0 {
			delete(r.seen, old.from)
		}
	}
	if len(r.expires) >= replayGlobal || len(r.seen[from]) >= replayPerPeer || r.seen[from][tx] {
		return false
	}
	if r.seen[from] == nil {
		r.seen[from] = map[wire.TxID]bool{}
	}
	r.seen[from][tx] = true
	heap.Push(&r.expires, expiry{until, from, tx})
	return true
}
