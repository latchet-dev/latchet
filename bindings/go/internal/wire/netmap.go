package wire

import (
	"crypto/ed25519"
	"encoding/hex"
	"net/netip"
	"slices"
)

// EndpointKind says how an address of a peer was found.
type EndpointKind uint8

// The kinds, in the order endpoint lists are sorted by.
const (
	KindHost EndpointKind = iota
	KindReflexive
	KindManual
)

var kindNames = [...]string{"host", "reflexive", "manual"}

func (k EndpointKind) String() string { return kindNames[k] }

// Candidate is one address a node may be reached at.
type Candidate struct {
	Addr netip.AddrPort
	Kind EndpointKind
}

// Service is one published port of a peer.
type Service struct {
	Proto Proto
	Port  uint16
	// Available is false when the peer reported that its local service does not
	// answer. Unknown reachability counts as available.
	Available *bool
}

// Peer is one other member of the network as this node may see it.
type Peer struct {
	Key       NodeID
	Name      string
	IP6       netip.Addr
	Tags      []string
	Online    bool
	Endpoints []Candidate
	HomeRelay string
	Services  []Service
	AllowIn   AllowList
	AllowOut  AllowList
	Router    bool
	Paused    bool
	Lock      *PeerLock
}

// Relay is one relay of the network.
type Relay struct {
	ID     string
	Key    NodeID
	UDP    []netip.AddrPort
	TCP    []netip.AddrPort
	Region string
}

// Ticket proves to a relay that the server admitted this node.
type Ticket struct {
	Payload   []byte
	Signature []byte
	Node      NodeID
	Network   NetworkID
	Expires   uint64
}

// GoString keeps the ticket out of %#v.
func (t Ticket) GoString() string { return "Ticket(<redacted>)" }

// String keeps the ticket out of %v.
func (t Ticket) String() string { return "Ticket(<redacted>)" }

// SigningInput is what the server signed.
func (t Ticket) SigningInput() []byte { return tagged("relay-ticket/1", t.Payload) }

// Ingress is one public endpoint this node serves as a gateway.
type Ingress struct {
	Name       string
	Listen     uint16
	Target     NodeID
	Port       uint16
	AllowCIDRs []netip.Prefix
	Expires    *uint64
}

// ServerKeyNext announces the key a server is about to switch to.
type ServerKeyNext struct {
	Key       NodeID
	At        uint64
	signature [ed25519.SignatureSize]byte
}

// SignedBy reports whether a key vouches for the announcement.
func (n *ServerKeyNext) SignedBy(key NodeID) bool {
	input := append([]byte(serverKeyNextLabel), n.Key[:]...)
	for shift := 56; shift >= 0; shift -= 8 {
		input = append(input, byte(n.At>>shift))
	}
	return key.Verify(input, n.signature[:])
}

type multihopOffer struct {
	entry, exit      [8]byte
	predicted, share uint16
}

// Netmap is what the server lets this node know about the network. It is
// never changed after it was decoded, so readers share one value.
type Netmap struct {
	Version   uint64
	Network   NetworkID
	Suffix    string
	Self      NodeID
	SelfName  string
	SelfIP6   netip.Addr
	SelfTags  []string
	Expires   *uint64
	RoutesOut  []RouteOut
	RoutesIn   []RouteIn
	Peers      []Peer
	Relays     []Relay
	Ticket     Ticket
	Ingress    []Ingress
	// ServerTime is the server's clock when it built the map.
	ServerTime uint64
	KeyNext    *ServerKeyNext
	Names      []NameEntry
	LockPolicy *string
	offers     []multihopOffer
	hasOffers  bool
	byKey      map[NodeID]int
}

// Clone returns a copy of m whose mutable slices can be rewritten independently
// (for example, when applying local network lock verification without mutating
// the wire base retained for deltas).
func (m *Netmap) Clone() *Netmap {
	if m == nil {
		return nil
	}
	cp := *m
	cp.SelfTags = slices.Clone(m.SelfTags)
	cp.RoutesOut = slices.Clone(m.RoutesOut)
	cp.RoutesIn = slices.Clone(m.RoutesIn)
	cp.Ingress = slices.Clone(m.Ingress)
	cp.Names = slices.Clone(m.Names)
	cp.Peers = make([]Peer, len(m.Peers))
	for i := range m.Peers {
		cp.Peers[i] = m.Peers[i]
		cp.Peers[i].Tags = slices.Clone(m.Peers[i].Tags)
		cp.Peers[i].AllowIn = slices.Clone(m.Peers[i].AllowIn)
		cp.Peers[i].AllowOut = slices.Clone(m.Peers[i].AllowOut)
		if m.Peers[i].Lock != nil {
			l := *m.Peers[i].Lock
			cp.Peers[i].Lock = &l
		}
	}
	cp.byKey = make(map[NodeID]int, len(cp.Peers))
	for i := range cp.Peers {
		cp.byKey[cp.Peers[i].Key] = i
	}
	return &cp
}

// Validate re-checks map invariants and rebuilds the peer lookup index.
func (m *Netmap) Validate() error {
	return m.check()
}

// Peer returns the entry for a key, or nil when the map does not name it.
func (m *Netmap) Peer(key NodeID) *Peer {
	if m == nil {
		return nil
	}
	if index, ok := m.byKey[key]; ok {
		return &m.Peers[index]
	}
	return nil
}

// Relay returns a relay by its id, or nil.
func (m *Netmap) Relay(id string) *Relay {
	for i := range m.Relays {
		if m.Relays[i].ID == id {
			return &m.Relays[i]
		}
	}
	return nil
}

func (f *fields) tags(name string) []string {
	tags := f.strings(name, MaxTags)
	for i, tag := range tags {
		if !ValidLabel(tag) || i > 0 && tags[i-1] >= tag {
			f.fail()
		}
	}
	return tags
}

func (f *fields) ip6(name string) netip.Addr {
	ip, ok := parseIPv6(f.str(name))
	if !ok {
		f.fail()
	}
	return ip
}

func (f *fields) relayID(name string) string {
	id := f.str(name)
	if id == "" || len(id) > 63 || id[0] == '-' || !lowerAlnumHyphen(id) {
		f.fail()
	}
	return id
}

func (f *fields) candidates(name string) []Candidate {
	items := f.list(name, MaxEndpoints)
	out := make([]Candidate, 0, len(items))
	for _, item := range items {
		entry := f.open(item, "addr", "kind")
		candidate := Candidate{Addr: entry.addr(entry.str("addr"))}
		switch entry.str("kind") {
		case "host":
		case "reflexive":
			candidate.Kind = KindReflexive
		case "manual":
			candidate.Kind = KindManual
		default:
			entry.fail()
		}
		if len(out) > 0 {
			last := out[len(out)-1]
			if last.Kind > candidate.Kind || last.Kind == candidate.Kind && last.Addr.Compare(candidate.Addr) >= 0 {
				entry.fail()
			}
		}
		f.close(entry)
		out = append(out, candidate)
	}
	return out
}

func (f *fields) addr(text string) netip.AddrPort {
	addr, err := ParseAddr(text)
	if err != nil {
		f.fail()
	}
	return addr
}

func (f *fields) services(name string) []Service {
	items := f.list(name, MaxServices)
	out := make([]Service, 0, len(items))
	for _, item := range items {
		entry := f.open(item, "proto", "port", "available")
		proto, ok := parseProto(entry.str("proto"))
		service := Service{Proto: proto, Port: uint16(entry.uint("port", 65535))}
		if !entry.null("available") {
			available := entry.boolean("available")
			service.Available = &available
		}
		if !ok || service.Port == 0 || service.Proto == UDP && service.Available != nil {
			entry.fail()
		}
		if len(out) > 0 {
			last := out[len(out)-1]
			if last.Proto > service.Proto || last.Proto == service.Proto && last.Port >= service.Port {
				entry.fail()
			}
		}
		f.close(entry)
		out = append(out, service)
	}
	return out
}

func (f *fields) peers(name string, limit int) []Peer {
	items := f.list(name, limit)
	out := make([]Peer, 0, len(items))
	for _, item := range items {
		entry := f.open(item, "key", "name", "ip6", "tags", "online", "endpoints", "home_relay",
			"services", "allow_in", "allow_out", "lock", "offers", "paused")
		peer := Peer{
			Key:       entry.node("key"),
			Name:      entry.str("name"),
			IP6:       entry.ip6("ip6"),
			Tags:      entry.tags("tags"),
			Online:    entry.boolean("online"),
			Endpoints: entry.candidates("endpoints"),
			Services:  entry.services("services"),
			AllowIn:   entry.allowList("allow_in"),
			AllowOut:  entry.allowList("allow_out"),
		}
		if !ValidLabel(peer.Name) || len(out) > 0 && out[len(out)-1].Name >= peer.Name {
			entry.fail()
		}
		if !entry.null("home_relay") {
			peer.HomeRelay = entry.relayID("home_relay")
		}
		if entry.has("offers") {
			for i, offer := range entry.strings("offers", 8) {
				peer.Router = true
				if offer != "router" || i > 0 {
					entry.fail()
				}
			}
		}
		if entry.has("paused") {
			peer.Paused = entry.boolean("paused")
		}
		if !entry.null("lock") {
			lock := entry.open(entry.object["lock"], "grant", "member")
			pl := PeerLock{Grant: lock.str("grant"), Member: lock.str("member")}
			if _, _, _, _, err := pl.Decode(); err != nil {
				lock.fail()
			} else {
				peer.Lock = &pl
			}
			entry.close(lock)
		}
		f.close(entry)
		if f.err != nil {
			return nil
		}
		out = append(out, peer)
	}
	return out
}

func (f *fields) relays(name string) []Relay {
	items := f.list(name, MaxNetmapRelays)
	out := make([]Relay, 0, len(items))
	for _, item := range items {
		entry := f.open(item, "id", "key", "udp", "tcp", "region")
		relay := Relay{ID: entry.relayID("id"), Key: entry.node("key"), Region: entry.str("region")}
		for _, text := range entry.strings("udp", 2) {
			relay.UDP = append(relay.UDP, entry.addr(text))
		}
		for _, text := range entry.strings("tcp", 2) {
			relay.TCP = append(relay.TCP, entry.addr(text))
		}
		if len(relay.UDP)+len(relay.TCP) == 0 || relay.Region == "" || len(relay.Region) > 32 ||
			!lowerAlnumHyphen(relay.Region) || len(out) > 0 && out[len(out)-1].ID >= relay.ID {
			entry.fail()
		}
		f.close(entry)
		out = append(out, relay)
	}
	return out
}

func (f *fields) ticket(name string) Ticket {
	entry := f.open(f.object[name], "payload", "sig")
	payload, payloadErr := DecodeBase64(entry.str("payload"), MaxTicketPayload)
	signature, signatureErr := DecodeBase64(entry.str("sig"), ed25519.SignatureSize)
	object, objectErr := ParseObject(payload)
	if payloadErr != nil || signatureErr != nil || objectErr != nil || len(signature) != ed25519.SignatureSize {
		entry.fail()
	}
	claims := entry.open(object, "node", "net", "exp", "aud", "mh", "cp")
	ticket := Ticket{Payload: payload, Signature: signature, Node: claims.node("node"), Expires: claims.uint("exp", MaxSafeInt)}
	network, err := ParseNetworkID(claims.str("net"))
	if err != nil {
		claims.fail()
	}
	ticket.Network = network
	if claims.has("aud") {
		pools := claims.strings("aud", 4)
		if len(pools) == 0 {
			claims.fail()
		}
		for _, pool := range pools {
			if pool == "" || len(pool) > 32 || !lowerAlnumHyphen(pool) {
				claims.fail()
			}
		}
	}
	multihop := claims.has("mh") && claims.boolean("mh")
	if claims.has("cp") {
		claims.uint("cp", 255)
		if !multihop {
			claims.fail()
		}
	}
	entry.close(claims)
	f.close(entry)
	return ticket
}

func (f *fields) ingress(name string) []Ingress {
	items := f.list(name, MaxIngressEndpoints)
	out := make([]Ingress, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		entry := f.open(item, "name", "listen", "target", "port", "allow_cidrs", "expires_at")
		listen, okListen := parsePortSpec(entry.str("listen"))
		port, okPort := parsePortSpec(entry.str("port"))
		ingress := Ingress{
			Name:    entry.str("name"),
			Listen:  listen.lo,
			Target:  entry.node("target"),
			Port:    port.lo,
			Expires: entry.optionalUint("expires_at"),
		}
		for _, text := range entry.strings("allow_cidrs", MaxIngressCIDRs) {
			prefix, ok := parseCIDR(text)
			if !ok {
				entry.fail()
			}
			ingress.AllowCIDRs = append(ingress.AllowCIDRs, prefix)
		}
		if !okListen || !okPort || !listen.singleTCP() || !port.singleTCP() || len(ingress.AllowCIDRs) == 0 ||
			ingress.Name == "" || len(ingress.Name) > 63 || seen[ingress.Name] {
			entry.fail()
		}
		seen[ingress.Name] = true
		f.close(entry)
		out = append(out, ingress)
	}
	return out
}

func (f *fields) offers(name string, relays []Relay) []multihopOffer {
	known := map[[8]byte]bool{}
	for _, relay := range relays {
		known[[8]byte(relay.Key[:8])] = true
	}
	items := f.list(name, MaxMultihopOffers)
	out := make([]multihopOffer, 0, len(items))
	for _, item := range items {
		entry := f.open(item, "entry", "exit", "predicted_ms", "share")
		offer := multihopOffer{
			predicted: uint16(entry.uint("predicted_ms", 65535)),
			share:     uint16(entry.uint("share", MaxMultihopShare)),
		}
		if parseHex(entry.str("entry"), offer.entry[:]) != nil || parseHex(entry.str("exit"), offer.exit[:]) != nil ||
			offer.entry == offer.exit || !known[offer.entry] || !known[offer.exit] {
			entry.fail()
		}
		if len(out) > 0 {
			last := out[len(out)-1]
			if string(last.entry[:])+string(last.exit[:]) >= string(offer.entry[:])+string(offer.exit[:]) {
				entry.fail()
			}
		}
		f.close(entry)
		out = append(out, offer)
	}
	return out
}

func decodeNetmap(value any) (*Netmap, error) {
	var root fields
	f := root.open(value, "version", "network", "self", "peers", "relays", "relay_ticket", "endpoints",
		"server_time", "server_key_next", "lock_policy", "names", "multihop_offers")
	m := &Netmap{Version: f.uint("version", MaxSafeInt)}
	network := f.open(f.object["network"], "id", "suffix")
	id, err := ParseNetworkID(network.str("id"))
	m.Network, m.Suffix = id, network.str("suffix")
	if err != nil || !validSuffix(m.Suffix) || m.Version == 0 {
		network.fail()
	}
	f.close(network)

	self := f.open(f.object["self"], "key", "name", "ip6", "tags", "expires_at", "routes_out", "routes_in")
	m.Self = self.node("key")
	m.SelfName = self.str("name")
	m.SelfIP6 = self.ip6("ip6")
	m.SelfTags = self.tags("tags")
	m.Expires = self.optionalUint("expires_at")
	m.RoutesOut = self.routesOut("routes_out")
	m.RoutesIn = self.routesIn("routes_in")
	if !ValidLabel(m.SelfName) {
		self.fail()
	}
	f.close(self)

	m.Peers = f.peers("peers", MaxNetmapPeers)
	m.Relays = f.relays("relays")
	m.Ticket = f.ticket("relay_ticket")
	m.Ingress = f.ingress("endpoints")
	m.ServerTime = f.uint("server_time", MaxSafeInt)
	m.Names = f.names("names")
	if !f.null("server_key_next") {
		next := f.open(f.object["server_key_next"], "key", "at", "sig")
		m.KeyNext = &ServerKeyNext{Key: next.node("key"), At: next.uint("at", MaxSafeInt)}
		signature, err := hex.DecodeString(next.str("sig"))
		if err != nil || copy(m.KeyNext.signature[:], signature) != len(signature) ||
			len(signature) != ed25519.SignatureSize || m.KeyNext.At == 0 {
			next.fail()
		}
		f.close(next)
	}
	if !f.null("lock_policy") {
		policy := f.str("lock_policy")
		m.LockPolicy = &policy
		if _, err := DecodeBase64(policy, MaxLockPolicyObject); err != nil {
			f.fail()
		}
	}
	if f.has("multihop_offers") {
		m.offers, m.hasOffers = f.offers("multihop_offers", m.Relays), true
	}
	if f.err != nil {
		return nil, f.err
	}
	return m, m.check()
}

// check verifies what ties the parts of a map together and builds the index.
func (m *Netmap) check() error {
	m.byKey = make(map[NodeID]int, len(m.Peers))
	if len(m.Peers) > MaxNetmapPeers || m.Ticket.Network != m.Network || m.SelfIP6 != NodeIP6(m.Network, m.Self) {
		return errSchema
	}
	relays := map[string]bool{"": true}
	for i := range m.Relays {
		relays[m.Relays[i].ID] = true
	}
	for i := range m.Peers {
		peer := &m.Peers[i]
		if _, twice := m.byKey[peer.Key]; twice || peer.Key == m.Self || !relays[peer.HomeRelay] ||
			peer.IP6 != NodeIP6(m.Network, peer.Key) || i > 0 && m.Peers[i-1].Name >= peer.Name {
			return errSchema
		}
		m.byKey[peer.Key] = i
	}
	for i := range m.RoutesOut {
		for _, router := range m.RoutesOut[i].Routers() {
			if _, visible := m.byKey[router]; !visible {
				return errSchema
			}
		}
	}
	for i := range m.Names {
		for _, key := range m.Names[i].Targets {
			if _, visible := m.byKey[key]; !visible && key != m.Self {
				return errSchema
			}
		}
	}
	return nil
}

// Delta changes the peers of one map version into those of a later one.
type Delta struct {
	Base    uint64
	Version uint64
	upsert  []Peer
	remove  []NodeID
}

func decodeDelta(value any) (*Delta, error) {
	var root fields
	f := root.open(value, "base", "version", "upsert", "remove")
	d := &Delta{
		Base:    f.uint("base", MaxSafeInt),
		Version: f.uint("version", MaxSafeInt),
		upsert:  f.peers("upsert", MaxDeltaEntries),
		remove:  f.nodeList("remove", MaxDeltaEntries),
	}
	if d.Base == 0 || d.Base >= d.Version {
		f.fail()
	}
	keys := make(map[NodeID]bool, len(d.upsert))
	for i := range d.upsert {
		if keys[d.upsert[i].Key] {
			f.fail()
		}
		keys[d.upsert[i].Key] = true
	}
	for i, key := range d.remove {
		if keys[key] || i > 0 && d.remove[i-1].Compare(key) >= 0 {
			f.fail()
		}
	}
	return d, f.err
}

// Apply merges a delta and returns the new map. The base stays as it was.
func (m *Netmap) Apply(d *Delta) (*Netmap, error) {
	if d.Base != m.Version {
		return nil, errSchema
	}
	changed := make(map[NodeID]bool, len(d.remove)+len(d.upsert))
	for _, key := range d.remove {
		changed[key] = true
	}
	for i := range d.upsert {
		changed[d.upsert[i].Key] = true
	}
	next := *m
	next.Version = d.Version
	next.Peers = make([]Peer, 0, len(m.Peers)+len(d.upsert))
	added := 0
	for i := range m.Peers {
		if changed[m.Peers[i].Key] {
			continue
		}
		for added < len(d.upsert) && d.upsert[added].Name < m.Peers[i].Name {
			next.Peers = append(next.Peers, d.upsert[added])
			added++
		}
		next.Peers = append(next.Peers, m.Peers[i])
	}
	next.Peers = append(next.Peers, d.upsert[added:]...)
	if err := next.check(); err != nil {
		return nil, err
	}
	return &next, nil
}

// Part is one piece of an event too large for one frame.
type Part struct {
	Version uint64
	Index   int
	Count   int
	Data    []byte
}

func decodePart(value any) (*Part, error) {
	var root fields
	f := root.open(value, "version", "index", "count", "data")
	p := &Part{
		Version: f.uint("version", MaxSafeInt),
		Index:   int(f.uint("index", 255)),
		Count:   int(f.uint("count", MaxNetmapParts)),
	}
	data, err := DecodeBase64(f.str("data"), MaxNetmapPartPayload)
	p.Data = data
	if err != nil || p.Version == 0 || p.Index >= p.Count {
		f.fail()
	}
	return p, f.err
}
