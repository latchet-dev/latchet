package path

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"latchet.dev/latchet/internal/identity"
	"latchet.dev/latchet/internal/wire"
)

type party struct {
	id  wire.NodeID
	key ed25519.PrivateKey
}

func newParty() party {
	public, key, _ := ed25519.GenerateKey(rand.Reader)
	return party{wire.NodeID(public), key}
}

func (p party) sign(message []byte) []byte { return ed25519.Sign(p.key, message) }

var (
	here  = netip.MustParseAddrPort("192.0.2.1:4000")
	there = netip.MustParseAddrPort("192.0.2.2:4000")
	other = netip.MustParseAddrPort("192.0.2.66:6666")
)

// known sets up a node at here that knows one peer.
func known() (d *direct, self, peer party) {
	self, peer = newParty(), newParty()
	d = newDirect(self.id, self.sign)
	d.setLocal(time.Now(), []wire.Candidate{{Addr: here, Kind: wire.KindHost}}, addrHints{})
	d.update(time.Now(), &wire.Netmap{Self: self.id})
	d.peers[peer.id] = &peerState{key: peer.id, callmes: newBucket(2, 0.2, time.Now()),
		pingReplies: newBucket(50, 50, time.Now()), callmeTakes: newBucket(2, 1, time.Now())}
	return d, self, peer
}

func pingFrom(from party, to wire.NodeID, target netip.AddrPort, at uint64) wire.Ping {
	message := wire.Ping{From: from.id, To: to, Time: at, Target: target}
	rand.Read(message.Tx[:])
	return message
}

func classes(out []outbound) (list []wire.Class) {
	for _, o := range out {
		list = append(list, wire.Classify(o.data))
	}
	return list
}

func TestProbeIsAnsweredOnce(t *testing.T) {
	d, self, peer := known()
	message := pingFrom(peer, self.id, here, unixNow())
	data := message.Encode(peer.sign)
	d.receive(time.Now(), there, data)
	out := d.take()
	if len(out) != 2 || out[0].to != there || wire.Classify(out[0].data) != wire.ClassPong || wire.Classify(out[1].data) != wire.ClassPing {
		t.Fatalf("a probe led to %v", classes(out))
	}
	if len(out[0].data) > len(data) {
		t.Fatal("the answer is larger than the probe")
	}
	d.receive(time.Now(), other, data)
	if out := d.take(); len(out) != 0 {
		t.Fatalf("a replayed probe led to %v", classes(out))
	}
}

// A peer probes every address it knows for us every few seconds, and a probe is
// remembered for a minute: the table has to hold all of them.
func TestPeerProbingEveryAddressIsAlwaysAnswered(t *testing.T) {
	d, self, peer := known()
	start := time.Now()
	for round := range 15 {
		for i := range maxCandidates {
			message := pingFrom(peer, self.id, here, unixNow())
			d.receive(start.Add(time.Duration(round)*probeInterval), there, message.Encode(peer.sign))
			if out := d.take(); len(out) == 0 || wire.Classify(out[0].data) != wire.ClassPong {
				t.Fatalf("probe %d of round %d got no answer", i, round)
			}
		}
	}
}

func TestProbesThatGetNoAnswer(t *testing.T) {
	d, self, peer := known()
	stranger := newParty()
	forged := pingFrom(peer, self.id, here, unixNow())
	elsewhere := pingFrom(peer, self.id, other, unixNow())
	addressed := pingFrom(peer, stranger.id, here, unixNow())
	old := pingFrom(peer, self.id, here, unixNow()-timestampWindow-2)
	early := pingFrom(peer, self.id, here, unixNow()+timestampWindow+2)
	unknown := pingFrom(stranger, self.id, here, unixNow())
	for name, data := range map[string][]byte{
		"signed by somebody else":  forged.Encode(stranger.sign),
		"meant for another place":  elsewhere.Encode(peer.sign),
		"meant for another node":   addressed.Encode(peer.sign),
		"too old":                  old.Encode(peer.sign),
		"from the future":          early.Encode(peer.sign),
		"from a node off the map":  unknown.Encode(stranger.sign),
		"cut short":                elsewhere.Encode(peer.sign)[:40],
		"nothing of this protocol": {1, 2, 3},
	} {
		d.receive(time.Now(), there, data)
		if out := d.take(); len(out) != 0 {
			t.Errorf("a probe %s led to %v", name, classes(out))
		}
	}
	// A relay only delivers in the name of the node it authenticated.
	message := pingFrom(peer, self.id, here, unixNow())
	d.receiveRelayed(time.Now(), other, stranger.id, message.Encode(peer.sign))
	if out := d.take(); len(out) != 0 {
		t.Fatalf("a probe under another name led to %v", classes(out))
	}
}

func TestOnlyTheRightAnswerVerifiesAPath(t *testing.T) {
	d, self, peer := known()
	now := time.Now()
	p := d.peers[peer.id]
	d.ensure(p, there, now)
	d.activate(now, peer.id)
	var sent *wire.Ping
	for _, o := range d.take() {
		if ping, err := wire.DecodePing(o.data); err == nil && o.to == there {
			sent = ping
		}
	}
	if sent == nil {
		t.Fatal("a connected peer is not probed")
	}
	answer := func(tx wire.TxID, sign func([]byte) []byte, from netip.AddrPort) {
		pong := wire.Pong{Tx: tx, From: peer.id, To: self.id, Observed: here}
		d.receive(time.Now(), from, pong.Encode(sign))
	}
	answer(sent.Tx, newParty().sign, there)
	answer(sent.Tx, peer.sign, other)
	answer(wire.TxID{1}, peer.sign, there)
	if p.selected.IsValid() || len(d.byAddr) != 0 {
		t.Fatal("a wrong answer verified a path")
	}
	answer(sent.Tx, peer.sign, there)
	if p.selected != there || d.byAddr[there] != peer.id {
		t.Fatalf("the answer led to %v", p.selected)
	}
	// Another peer that proves the same address does not take it over.
	second := newParty()
	d.peers[second.id] = &peerState{key: second.id}
	q := d.peers[second.id]
	index := d.ensure(q, there, now)
	d.ping(q, index, now, true, true)
	probe := q.pending[0]
	pong := wire.Pong{Tx: probe.tx, From: second.id, To: self.id, Observed: here}
	d.receive(time.Now(), there, pong.Encode(second.sign))
	if d.byAddr[there] != peer.id {
		t.Fatal("an address changed hands")
	}
}

func TestSourceAllowance(t *testing.T) {
	d, self, peer := known()
	now := time.Now()
	forged := pingFrom(peer, self.id, here, unixNow())
	data := forged.Encode(newParty().sign)
	// A new port, or another address of the same IPv6 host, is not a new source.
	for port := range 300 {
		d.receive(now, netip.AddrPortFrom(there.Addr(), uint16(port+1)), data)
	}
	if left := d.sources.buckets[sourceOf(there, nil)].tokens; len(d.sources.buckets) != 1 || left >= 1 {
		t.Fatalf("%d sources, %v messages left", len(d.sources.buckets), left)
	}
	one, two := netip.MustParseAddrPort("[2001:db8::1]:1"), netip.MustParseAddrPort("[2001:db8::2]:2")
	if sourceOf(one, nil) != sourceOf(two, nil) {
		t.Fatal("one IPv6 network counts as two sources")
	}
	// Behind a relay the allowance is the sender's own.
	noisy := newParty()
	d.peers[noisy.id] = &peerState{key: noisy.id}
	message := pingFrom(noisy, self.id, here, unixNow())
	for range 300 {
		d.receiveRelayed(now, other, noisy.id, message.Encode(noisy.sign))
	}
	d.take()
	wanted := pingFrom(peer, self.id, here, unixNow())
	d.receiveRelayed(now, other, peer.id, wanted.Encode(peer.sign))
	if out := d.take(); len(out) != 1 {
		t.Fatalf("a probe behind a busy relay led to %v", classes(out))
	}
}

func TestSilentPathIsGivenUp(t *testing.T) {
	d, _, peer := known()
	now := time.Now()
	p := d.peers[peer.id]
	index := d.ensure(p, there, now)
	c := &p.candidates[index]
	c.status, c.lastRx, c.verified = statusVerified, now, now
	d.activate(now, peer.id)
	if p.selected != there {
		t.Fatal("a working path is not used")
	}
	d.tick(now.Add(deadAfter - time.Second))
	if p.selected != there {
		t.Fatal("a path was given up early")
	}
	d.tick(now.Add(deadAfter + time.Second))
	if p.selected.IsValid() {
		t.Fatal("a silent path is still used")
	}
}

// What peers send can never grow the tables without bound.
func TestTablesAreBounded(t *testing.T) {
	d, self, peer := known()
	p := d.peers[peer.id]
	now := time.Now()
	for i := 0; i < 10_000; i++ {
		now = now.Add(20 * time.Millisecond)
		message := pingFrom(peer, self.id, here, unixNow())
		source := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}), 1000)
		d.receive(now, source, message.Encode(peer.sign))
		d.take()
	}
	if len(p.candidates) > maxCandidates || len(p.pending) > 2*maxCandidates || len(d.sources.buckets) > maxRateSources ||
		len(d.replay.seen[peer.id]) > replayPerPeer {
		t.Fatalf("%d candidates, %d probes, %d sources, %d seen", len(p.candidates), len(p.pending), len(d.sources.buckets), len(d.replay.seen[peer.id]))
	}
}

func FuzzPathMessages(f *testing.F) {
	d, self, peer := known()
	message := pingFrom(peer, self.id, here, unixNow())
	f.Add(message.Encode(peer.sign))
	callme := wire.Callme{From: peer.id, To: self.id, Time: unixNow(), Candidates: []wire.Candidate{{Addr: there, Kind: wire.KindHost}}}
	f.Add(callme.Encode(peer.sign))
	f.Fuzz(func(t *testing.T, data []byte) {
		d.receive(time.Now(), there, data)
		d.receiveRelayed(time.Now(), other, peer.id, data)
		for _, o := range d.take() {
			if len(o.data) > 1200 {
				t.Fatal("an answer is larger than a packet")
			}
		}
	})
}

// The bridges of container networks must not push out the address the LAN reaches.
func TestLANAddressIsPublishedNextToManyContainerNetworks(t *testing.T) {
	lan := netip.MustParseAddr("10.0.0.20")
	var all []wire.Candidate
	for i := range 20 {
		bridge := netip.AddrFrom4([4]byte{172, 17, byte(i), 1})
		all = append(all, wire.Candidate{Addr: netip.AddrPortFrom(bridge, 4000), Kind: wire.KindHost})
	}
	all = append(all, wire.Candidate{Addr: netip.AddrPortFrom(lan, 4000), Kind: wire.KindHost})
	kept := boundCandidates(all, addrHints{outgoing: []netip.Addr{lan}})
	if len(kept) != maxCandidates || kept[0].Addr.Addr() != lan {
		t.Fatalf("published %v", kept)
	}
}

func TestHostDiffersIgnoresUnroutedAddressChurn(t *testing.T) {
	relay := netip.MustParseAddrPort("203.0.113.250:7301")
	other := netip.MustParseAddrPort("203.0.113.251:7301")
	lan := netip.MustParseAddr("192.0.2.10")
	bridge := netip.MustParseAddr("172.18.0.1")
	cell := netip.MustParseAddr("198.51.100.7")
	lanV6 := netip.MustParseAddr("2001:db8::10")

	snap := func(addrs []netip.Addr, routes map[netip.AddrPort]netip.Addr, outgoing []netip.Addr) *host {
		return &host{
			addrs:  addrs,
			hints:  addrHints{outgoing: outgoing},
			routes: routes,
		}
	}

	before := snap([]netip.Addr{lan}, map[netip.AddrPort]netip.Addr{relay: lan}, []netip.Addr{lan})
	if before.differs(before) {
		t.Fatal("identical host snapshot reported a network change")
	}

	// Creating or removing a container bridge does not change relay or default routes.
	withBridge := snap([]netip.Addr{bridge, lan}, map[netip.AddrPort]netip.Addr{relay: lan}, []netip.Addr{lan})
	if before.differs(withBridge) {
		t.Fatal("adding an unrouted bridge address counted as a network change")
	}
	if withBridge.differs(before) {
		t.Fatal("removing an unrouted bridge address counted as a network change")
	}

	// TCP-only relays (no UDP routes) with a stable default route.
	tcpOnly := snap([]netip.Addr{lan}, map[netip.AddrPort]netip.Addr{}, []netip.Addr{lan})
	tcpOnlyBridge := snap([]netip.Addr{bridge, lan}, map[netip.AddrPort]netip.Addr{}, []netip.Addr{lan})
	if tcpOnly.differs(tcpOnlyBridge) || tcpOnlyBridge.differs(tcpOnly) {
		t.Fatal("bridge churn with TCP-only relays counted as a network change")
	}

	// Air-gapped LAN with a UDP relay and no default route.
	airgapped := snap([]netip.Addr{lan}, map[netip.AddrPort]netip.Addr{relay: lan}, nil)
	airgappedBridge := snap([]netip.Addr{bridge, lan}, map[netip.AddrPort]netip.Addr{relay: lan}, nil)
	if airgapped.differs(airgappedBridge) || airgappedBridge.differs(airgapped) {
		t.Fatal("bridge churn on an air-gapped LAN with a routed relay counted as a network change")
	}

	// Default outgoing changes count as a network change.
	if !before.differs(snap([]netip.Addr{lan}, map[netip.AddrPort]netip.Addr{relay: lan}, []netip.Addr{cell})) {
		t.Fatal("changing default outgoing address was not detected")
	}
	if !before.differs(snap([]netip.Addr{lan}, map[netip.AddrPort]netip.Addr{relay: lan}, nil)) {
		t.Fatal("losing default outgoing route was not detected")
	}
	if !before.differs(snap([]netip.Addr{lan, lanV6}, map[netip.AddrPort]netip.Addr{relay: lan}, []netip.Addr{lan, lanV6})) {
		t.Fatal("gaining default IPv6 outgoing route was not detected")
	}

	// Relay route changes count as a network change.
	if !before.differs(snap([]netip.Addr{lan}, map[netip.AddrPort]netip.Addr{relay: cell}, []netip.Addr{lan})) {
		t.Fatal("relay route switching source address was not detected")
	}
	if !before.differs(snap([]netip.Addr{lan}, map[netip.AddrPort]netip.Addr{relay: {}}, []netip.Addr{lan})) {
		t.Fatal("losing route to relay was not detected")
	}

	// Without any default route or routed common relay, adding a bridge does not
	// trigger a change, while losing an address or coming online does.
	unrouted := snap([]netip.Addr{lan}, map[netip.AddrPort]netip.Addr{}, nil)
	if unrouted.differs(snap([]netip.Addr{bridge, lan}, map[netip.AddrPort]netip.Addr{}, nil)) {
		t.Fatal("adding a bridge without routes counted as a network change")
	}
	if !unrouted.differs(snap([]netip.Addr{cell}, map[netip.AddrPort]netip.Addr{}, nil)) {
		t.Fatal("losing the only host address without routes was not detected")
	}
	offline := snap(nil, map[netip.AddrPort]netip.Addr{}, nil)
	if !offline.differs(unrouted) {
		t.Fatal("coming online from no addresses was not detected")
	}

	// Relays that appear or disappear with a map are not a network change.
	if before.differs(snap([]netip.Addr{lan}, map[netip.AddrPort]netip.Addr{relay: lan, other: cell}, []netip.Addr{lan})) {
		t.Fatal("adding a relay to the map counted as a network change")
	}
	if before.differs(snap([]netip.Addr{lan}, map[netip.AddrPort]netip.Addr{}, []netip.Addr{lan})) {
		t.Fatal("removing a relay from the map counted as a network change")
	}
}

func TestDirectPathSurvivesBridgeChurn(t *testing.T) {
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	selfID, err := identity.New(newParty().key)
	if err != nil {
		t.Fatalf("new identity: %v", err)
	}
	remote := newParty()
	relayAddr := netip.MustParseAddrPort("127.0.0.1:7301")
	lan := netip.MustParseAddr("192.0.2.10")
	bridge := netip.MustParseAddr("172.18.0.1")
	cell := netip.MustParseAddr("198.51.100.7")

	step := 0
	ctx, stop := context.WithCancel(context.Background())
	l := &Layer{
		config:       Config{Identity: selfID},
		udp:          udp,
		port:         uint16(udp.LocalAddr().(*net.UDPAddr).Port),
		ctx:          ctx,
		stop:         stop,
		wake:         make(chan struct{}, 1),
		direct:       newDirect(selfID.ID, selfID.Sign),
		peers:        map[wire.NodeID]*peer{},
		byAddr:       map[netip.AddrPort]*peer{},
		relays:       map[string]*relayClient{},
		relaySources: map[netip.AddrPort]string{},
		observed:     map[string]netip.AddrPort{},
		readHost: func(relays []netip.AddrPort, _ netip.Addr) (*host, bool) {
			cur := step
			step++
			routes := func(src netip.Addr) map[netip.AddrPort]netip.Addr {
				m := make(map[netip.AddrPort]netip.Addr, len(relays))
				for _, r := range relays {
					m[r] = src
				}
				return m
			}
			switch cur {
			case 0:
				return &host{addrs: []netip.Addr{lan}, hints: addrHints{outgoing: []netip.Addr{lan}}, routes: routes(lan)}, true
			case 1:
				return &host{addrs: []netip.Addr{bridge, lan}, hints: addrHints{outgoing: []netip.Addr{lan}}, routes: routes(lan)}, true
			case 2:
				return &host{addrs: []netip.Addr{lan}, hints: addrHints{outgoing: []netip.Addr{lan}}, routes: routes(lan)}, true
			default:
				return &host{addrs: []netip.Addr{cell}, hints: addrHints{outgoing: []netip.Addr{cell}}, routes: routes(cell)}, true
			}
		},
		routeSource: func(_ netip.AddrPort) netip.Addr {
			if step <= 3 {
				return lan
			}
			return cell
		},
	}
	l.socket.init(udp)
	defer l.Close()

	l.Update(&wire.Netmap{
		Self: selfID.ID,
		Relays: []wire.Relay{{
			ID:  "r1",
			UDP: []netip.AddrPort{relayAddr},
		}},
		Peers: []wire.Peer{{
			Key:       remote.id,
			HomeRelay: "r1",
			Endpoints: []wire.Candidate{{Addr: there, Kind: wire.KindHost}},
		}},
	})
	closed := l.Opened(remote.id)
	defer closed()

	// Baseline host read establishes the initial local candidates and snapshot.
	l.checkHost(false)

	l.mu.Lock()
	initialRelay := l.relays["r1"]
	if initialRelay == nil {
		l.mu.Unlock()
		t.Fatal("relay was not started")
	}
	now := time.Now()
	p := l.direct.peers[remote.id]
	index := l.direct.ensure(p, there, now)
	c := &p.candidates[index]
	c.status, c.lastRx, c.verified = statusVerified, now, now
	p.selected = there
	l.direct.byAddr[there] = remote.id
	l.mu.Unlock()

	if kind, _ := l.Info(remote.id); kind != "direct" {
		t.Fatalf("expected direct path before bridge churn, got %q", kind)
	}

	// Container bridge added: relay stays up, direct path survives, bridge is published.
	l.checkHost(false)
	l.mu.Lock()
	if l.relays["r1"] != initialRelay {
		l.mu.Unlock()
		t.Fatal("adding a bridge restarted the relay session")
	}
	if !l.changedAt.IsZero() {
		l.mu.Unlock()
		t.Fatal("adding a bridge updated changedAt")
	}
	selected := l.direct.peers[remote.id].selected
	l.mu.Unlock()
	if selected != there {
		t.Fatalf("selected direct path did not survive adding a bridge: got %v", selected)
	}
	if kind, _ := l.Info(remote.id); kind != "direct" {
		t.Fatalf("expected direct path after adding bridge, got %q", kind)
	}
	published, _ := l.Published()
	if !slices.ContainsFunc(published, func(c wire.Candidate) bool { return c.Addr.Addr() == bridge }) {
		t.Fatalf("bridge address was not published: %v", published)
	}

	// Container bridge removed: relay stays up and direct path still survives.
	l.checkHost(false)
	l.mu.Lock()
	if l.relays["r1"] != initialRelay {
		l.mu.Unlock()
		t.Fatal("removing a bridge restarted the relay session")
	}
	if !l.changedAt.IsZero() {
		l.mu.Unlock()
		t.Fatal("removing a bridge updated changedAt")
	}
	selected = l.direct.peers[remote.id].selected
	l.mu.Unlock()
	if selected != there {
		t.Fatalf("selected direct path did not survive removing a bridge: got %v", selected)
	}
	if kind, _ := l.Info(remote.id); kind != "direct" {
		t.Fatalf("expected direct path after removing bridge, got %q", kind)
	}

	// Real route change to cell: relay restarts and old direct path is cleared.
	l.checkHost(false)
	l.mu.Lock()
	restarted := l.relays["r1"] != initialRelay
	changedAtSet := !l.changedAt.IsZero()
	selected = l.direct.peers[remote.id].selected
	l.mu.Unlock()
	if !restarted {
		t.Fatal("a real route change did not restart the relay session")
	}
	if !changedAtSet {
		t.Fatal("a real route change did not update changedAt")
	}
	if selected.IsValid() {
		t.Fatalf("direct path routed from a new address was not cleared: got %v", selected)
	}
}

func TestDirectFallbackReasonClassification(t *testing.T) {
	now := time.Now()
	local := newParty()
	remote := newParty()
	d := newDirect(local.id, local.sign)

	// No direct candidates.
	d.update(now, &wire.Netmap{
		Peers: []wire.Peer{{Key: remote.id, HomeRelay: "r1"}},
	})
	if got := d.fallbackReason(remote.id, now); got != FallbackNoDirectCandidates {
		t.Fatalf("no candidates: got %q, want %q", got, FallbackNoDirectCandidates)
	}

	// Candidate present, still probing.
	cand := netip.MustParseAddrPort("198.51.100.10:51820")
	d.update(now, &wire.Netmap{
		Peers: []wire.Peer{{
			Key:       remote.id,
			HomeRelay: "r1",
			Endpoints: []wire.Candidate{{Addr: cand, Kind: wire.KindHost}},
		}},
	})
	d.activate(now, remote.id)
	if got := d.fallbackReason(remote.id, now); got != FallbackInitialProbing {
		t.Fatalf("initial probing: got %q, want %q", got, FallbackInitialProbing)
	}

	// Hole-punch timeout after fast callme period.
	if got := d.fallbackReason(remote.id, now.Add(callmeFastPeriod)); got != FallbackHolePunchTimeout {
		t.Fatalf("hole punch timeout: got %q, want %q", got, FallbackHolePunchTimeout)
	}

	// All candidates failed also classifies as hole_punch_timeout.
	d.peers[remote.id].candidates[0].status = statusFailed
	if got := d.fallbackReason(remote.id, now); got != FallbackHolePunchTimeout {
		t.Fatalf("all failed: got %q, want %q", got, FallbackHolePunchTimeout)
	}
	d.peers[remote.id].candidates[0].status = statusProbing

	// Direct send error is not cleared until a direct path is selected,
	// network changes, or the layer pauses.
	d.noteSendError(remote.id)
	if got := d.fallbackReason(remote.id, now); got != FallbackDirectSendError {
		t.Fatalf("direct send error: got %q, want %q", got, FallbackDirectSendError)
	}

	// networkChanged resets fallbackReason and directSendError.
	d.networkChanged(now.Add(time.Second), nil, addrHints{}, nil)
	if got := d.fallbackReason(remote.id, now.Add(time.Second)); got != FallbackInitialProbing {
		t.Fatalf("after networkChanged: got %q, want %q", got, FallbackInitialProbing)
	}

	// Direct blackhole WITH cooldown.
	d.peers[remote.id].selected = cand
	d.fallBack(d.peers[remote.id], now, true, FallbackDirectBlackhole)
	if got := d.fallbackReason(remote.id, now.Add(time.Second)); got != FallbackDirectBlackhole {
		t.Fatalf("direct blackhole with cooldown: got %q, want %q", got, FallbackDirectBlackhole)
	}

	// pause resets fallbackReason and directSendError.
	d.noteSendError(remote.id)
	d.pause()
	if d.peers[remote.id].fallbackReason != "" || d.peers[remote.id].directSendError {
		t.Fatalf("pause did not reset fallback state: reason=%q sendErr=%v",
			d.peers[remote.id].fallbackReason, d.peers[remote.id].directSendError)
	}

	// Direct blackhole WITHOUT cooldown (via relayedQUIC).
	p := d.peers[remote.id]
	p.candidates[0].status = statusVerified
	p.candidates[0].verified = now
	p.candidates[0].blackholedUntil = time.Time{}
	p.candidates[0].lastQUIC = time.Time{}
	p.selected = cand
	d.relayedQUIC(now.Add(2*suspectWindow), remote.id)
	if p.selected.IsValid() {
		t.Fatalf("relayedQUIC did not fall back")
	}
	if !p.candidates[0].blackholedUntil.IsZero() {
		t.Fatalf("relayedQUIC unexpectedly set blackholedUntil")
	}
	if got := d.fallbackReason(remote.id, now.Add(2*suspectWindow)); got != FallbackDirectBlackhole {
		t.Fatalf("direct blackhole without cooldown: got %q, want %q", got, FallbackDirectBlackhole)
	}

	// Direct blackhole WITHOUT cooldown (via checkSelected stalled).
	p.fallbackReason = ""
	p.candidates[0].status = statusVerified
	p.candidates[0].verified = now
	p.candidates[0].lastQUIC = now
	p.candidates[0].lastRx = now.Add(blackholeAfter)
	p.candidates[0].lastPong = now
	p.candidates[0].blackholedUntil = time.Time{}
	p.selected = cand
	p.firstTx = now.Add(time.Second)
	p.secondTx = now.Add(2 * time.Second)
	d.checkSelected(p, now.Add(time.Second+blackholeAfter))
	if got := d.fallbackReason(remote.id, now.Add(time.Second+blackholeAfter)); got != FallbackDirectBlackhole {
		t.Fatalf("stalled without cooldown: got %q, want %q", got, FallbackDirectBlackhole)
	}

	// Selected direct path clears fallback reason.
	d.peers[remote.id].selected = cand
	if got := d.fallbackReason(remote.id, now.Add(time.Second)); got != "" {
		t.Fatalf("selected direct: got %q, want empty", got)
	}
}

func TestLayerNotifyPathChangesIncludesFallbackReason(t *testing.T) {
	local, err := identity.New(newParty().key)
	if err != nil {
		t.Fatal(err)
	}
	remote := newParty()
	var events []pathChange
	l, err := New(Config{
		Identity: local,
		PathChanged: func(peer wire.NodeID, kind string, rtt uint32, fallbackReason string) {
			events = append(events, pathChange{
				peer:           peer,
				kind:           kind,
				rtt:            rtt,
				fallbackReason: fallbackReason,
			})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	// The layer reports from its own loop as well, which this test stands in for.
	l.stop()
	l.tasks.Wait()

	l.Update(&wire.Netmap{
		Peers: []wire.Peer{{Key: remote.id, HomeRelay: "r1"}},
	})
	l.notifyPathChanges()
	if len(events) != 1 {
		t.Fatalf("expected 1 path event, got %d (%+v)", len(events), events)
	}
	if events[0].kind != "relay:r1" || events[0].fallbackReason != FallbackNoDirectCandidates {
		t.Fatalf("unexpected relayed path event: %+v", events[0])
	}

	// Switching to a direct candidate emits direct with empty fallback_reason.
	cand := netip.MustParseAddrPort("198.51.100.11:51820")
	l.mu.Lock()
	p := l.direct.peers[remote.id]
	c := newCandidate(cand, time.Now())
	c.status = statusVerified
	c.rtt = 4
	p.candidates = []candidate{c}
	p.selected = cand
	l.mu.Unlock()

	l.notifyPathChanges()
	if len(events) != 2 {
		t.Fatalf("expected 2 path events, got %d (%+v)", len(events), events)
	}
	if events[1].kind != "direct" || events[1].fallbackReason != "" {
		t.Fatalf("unexpected direct path event: %+v", events[1])
	}
}

func TestLayerDirectSendErrorOnlyOnDataSend(t *testing.T) {
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	local, err := identity.New(newParty().key)
	if err != nil {
		t.Fatalf("new identity: %v", err)
	}
	remote := newParty()
	var events []pathChange
	ctx, stop := context.WithCancel(context.Background())
	l := &Layer{
		config: Config{
			Identity: local,
			PathChanged: func(peer wire.NodeID, kind string, rtt uint32, fallbackReason string) {
				events = append(events, pathChange{
					peer:           peer,
					kind:           kind,
					rtt:            rtt,
					fallbackReason: fallbackReason,
				})
			},
		},
		udp:          udp,
		port:         uint16(udp.LocalAddr().(*net.UDPAddr).Port),
		ctx:          ctx,
		stop:         stop,
		wake:         make(chan struct{}, 1),
		direct:       newDirect(local.ID, local.Sign),
		peers:        map[wire.NodeID]*peer{},
		byAddr:       map[netip.AddrPort]*peer{},
		relays:       map[string]*relayClient{},
		relaySources: map[netip.AddrPort]string{},
		observed:     map[string]netip.AddrPort{},
	}
	l.socket.init(udp)
	defer l.Close()

	// An IPv6 candidate cannot be sent on an IPv4-only socket.
	ipv6Cand := netip.MustParseAddrPort("[2001:db8::1]:51820")
	l.Update(&wire.Netmap{
		Peers: []wire.Peer{{
			Key:       remote.id,
			HomeRelay: "r1",
			Endpoints: []wire.Candidate{{Addr: ipv6Cand, Kind: wire.KindHost}},
		}},
	})

	// Probing via Opened -> dispatch fails writeUDP, which must NOT set
	// directSendError (matching Rust: unreachable candidates time out as
	// hole_punch_timeout rather than direct_send_error).
	closed := l.Opened(remote.id)
	defer closed()

	l.mu.Lock()
	p := l.direct.peers[remote.id]
	probeErrSet := p.directSendError
	reasonAfterTimeout := l.direct.fallbackReason(remote.id, p.probingSince.Add(callmeFastPeriod))
	l.mu.Unlock()
	if probeErrSet {
		t.Fatal("probe send error in dispatch must not set directSendError")
	}
	if reasonAfterTimeout != FallbackHolePunchTimeout {
		t.Fatalf("after unreachable probe timeout: got %q, want %q", reasonAfterTimeout, FallbackHolePunchTimeout)
	}

	// Select the unreachable candidate and send a QUIC data packet through
	// PacketConn().WriteTo -> Layer.send -> socket.write.
	now := time.Now()
	l.mu.Lock()
	p.candidates[0].status = statusVerified
	p.candidates[0].verified = now
	p.candidates[0].lastRx = now
	p.selected = ipv6Cand
	l.mu.Unlock()

	l.notifyPathChanges()
	if len(events) != 1 || events[0].kind != "direct" || events[0].fallbackReason != "" {
		t.Fatalf("expected direct path event before send error, got %+v", events)
	}

	peerAddr := l.Addr(remote.id)
	if peerAddr == nil {
		t.Fatal("expected peer address")
	}
	if _, err := l.PacketConn().WriteTo([]byte{0x40, 0x01, 0x02, 0x03}, peerAddr); err != nil {
		t.Fatalf("WriteTo returned unexpected error: %v", err)
	}

	l.mu.Lock()
	dataErrSet := p.directSendError
	// Once the selected direct path goes silent and falls back, the recorded
	// data-send error surfaces as direct_send_error.
	l.direct.checkSelected(p, now.Add(deadAfter))
	l.mu.Unlock()
	if !dataErrSet {
		t.Fatal("direct data send failure did not set directSendError")
	}

	l.notifyPathChanges()
	if len(events) != 2 {
		t.Fatalf("expected 2 path events, got %d (%+v)", len(events), events)
	}
	if events[1].kind != "relay:r1" || events[1].fallbackReason != FallbackDirectSendError {
		t.Fatalf("after direct data send error fallback: got %+v, want kind=relay:r1 reason=%q",
			events[1], FallbackDirectSendError)
	}
}

func TestALearnedAddressKeepsPathsThatWork(t *testing.T) {
	d, _, peer := known()
	now := time.Now()
	p := d.peers[peer.id]
	c := &p.candidates[d.ensure(p, there, now)]
	c.status, c.lastRx, c.verified = statusVerified, now, now
	d.activate(now, peer.id)
	d.localChanged(now)
	if p.selected != there {
		t.Fatal("a new own address took the working path away")
	}
}

// A NAT that uses a port per destination reports more addresses than are kept.
func TestLearnedAddressesDoNotTakeTurns(t *testing.T) {
	d, _, _ := known()
	now := time.Now()
	at := func(port uint16) netip.AddrPort { return netip.AddrPortFrom(there.Addr(), port) }
	for i := range maxLearnedReflexive {
		if !d.learnReflexive(at(uint16(1000+i)), now) {
			t.Fatal("not learned")
		}
	}
	if d.learnReflexive(at(2000), now.Add(time.Second)) {
		t.Fatal("a ninth address pushed one out")
	}
	if !d.learnReflexive(at(2000), now.Add(learnedReflexiveAge)) {
		t.Fatal("an unused address was never replaced")
	}
}

func TestAddressesOfSeveralNetworksAreRecognised(t *testing.T) {
	address := func(text string, bits int) net.Addr {
		return &net.IPNet{IP: net.ParseIP(text), Mask: net.CIDRMask(bits, 128)}
	}
	one := []net.Addr{address("fd00:1:1::1", 128), address("fd00:1:1::2", 128), address("fd00:2:2::1", 64)}
	if severalNetworks(one) || !severalNetworks(append(one, address("fd00:3:3::1", 128))) {
		t.Fatal("the addresses of a second network were not told apart")
	}
}
