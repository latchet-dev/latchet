package path

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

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
	lan := netip.MustParseAddr("192.168.120.103")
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
