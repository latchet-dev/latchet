package path

import (
	"bytes"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"latchet.dev/latchet/internal/wire"
)

const (
	maxCandidates     = wire.MaxPathCandidates
	reservedPerFamily = 4
	maxRouteChecks    = 64
)

// The addresses a daemon on the same host gives its network interface. Packets
// sent from them would travel through the overlay they are meant to carry.
var (
	overlaySelf = []netip.Addr{
		netip.MustParseAddr("100.127.1.1"),
		netip.MustParseAddr("198.19.1.1"),
		netip.MustParseAddr("198.18.1.1"),
		netip.MustParseAddr("10.213.1.1"),
	}
	overlayReserved = netip.MustParsePrefix("fd81:a0f3:8d5a::/48")
	cgnat           = netip.MustParsePrefix("100.64.0.0/10")
	uniqueLocal     = netip.MustParsePrefix("fc00::/7")
	thisNetwork     = netip.MustParsePrefix("0.0.0.0/8")
	broadcast       = netip.MustParseAddr("255.255.255.255")
)

// usable reports whether an address may name a peer at all. Whatever a peer or
// the server claims, this node never sends probes to loopback, link-local,
// multicast or broadcast addresses.
func usable(addr netip.AddrPort) bool {
	ip := addr.Addr()
	return ip.IsValid() && addr.Port() != 0 && !ip.IsUnspecified() && !ip.IsLoopback() &&
		!ip.IsMulticast() && !ip.IsLinkLocalUnicast() && !thisNetwork.Contains(ip) &&
		ip != broadcast && !ip.Is4In6()
}

func publishRank(kind wire.EndpointKind) int {
	switch kind {
	case wire.KindReflexive:
		return 0
	case wire.KindManual:
		return 1
	default:
		return 2
	}
}

// scopeRank orders addresses by how far they reach, the widest first.
func scopeRank(ip netip.Addr, temporary map[netip.Addr]bool) int {
	switch {
	case ip.Is4() && cgnat.Contains(ip):
		return 2
	case ip.Is4() && ip.IsPrivate():
		return 1
	case ip.Is6() && uniqueLocal.Contains(ip):
		return 3
	case temporary[ip]:
		return 1
	default:
		return 0
	}
}

// addrHints is what the system says about the local addresses, to choose which
// ones to publish.
type addrHints struct {
	temporary map[netip.Addr]bool
	// outgoing holds the addresses the host sends from by default. They come
	// first among addresses of the same scope: on a host with many container
	// networks the bridge addresses would otherwise push out the one its LAN
	// can reach.
	outgoing []netip.Addr
}

// boundCandidates drops unusable and duplicate addresses and keeps the best
// ones, with a few places reserved for each address family.
func boundCandidates(endpoints []wire.Candidate, hints addrHints) []wire.Candidate {
	var unique []wire.Candidate
	for _, endpoint := range endpoints {
		if !usable(endpoint.Addr) {
			continue
		}
		at := slices.IndexFunc(unique, func(c wire.Candidate) bool { return c.Addr == endpoint.Addr })
		if at < 0 {
			unique = append(unique, endpoint)
		} else if publishRank(endpoint.Kind) < publishRank(unique[at].Kind) {
			unique[at].Kind = endpoint.Kind
		}
	}
	slices.SortFunc(unique, func(a, b wire.Candidate) int {
		if d := publishRank(a.Kind) - publishRank(b.Kind); d != 0 {
			return d
		}
		if d := scopeRank(a.Addr.Addr(), hints.temporary) - scopeRank(b.Addr.Addr(), hints.temporary); d != 0 {
			return d
		}
		first := slices.Contains(hints.outgoing, a.Addr.Addr())
		if first != slices.Contains(hints.outgoing, b.Addr.Addr()) {
			if first {
				return -1
			}
			return 1
		}
		return a.Addr.Compare(b.Addr)
	})
	if len(unique) <= maxCandidates {
		return unique
	}
	keep := make([]bool, len(unique))
	kept := 0
	reserved := map[bool]int{}
	for i, endpoint := range unique {
		family := endpoint.Addr.Addr().Is4()
		if reserved[family] < reservedPerFamily {
			reserved[family]++
			keep[i] = true
			kept++
		}
	}
	for i := range unique {
		if kept >= maxCandidates {
			break
		}
		if !keep[i] {
			keep[i] = true
			kept++
		}
	}
	out := unique[:0]
	for i, endpoint := range unique {
		if keep[i] {
			out = append(out, endpoint)
		}
	}
	return out
}

// host is what the machine looks like from the network's side.
type host struct {
	addrs []netip.Addr
	hints addrHints
	// routes names the source address used towards each relay.
	routes map[netip.AddrPort]netip.Addr
}

// differs reports whether the host's default outgoing address changed, a relay
// that both snapshots know is now routed from another local address (or not at
// all), or — when neither snapshot has a default route or a routed common
// relay — an existing address disappeared or the first address appeared.
//
// Adding or removing an address that does not affect any relay or default
// route (such as a container bridge) is not a network change, so relay
// sessions stay up. Relays that appear or disappear with a map are also not a
// change.
func (h *host) differs(next *host) bool {
	if !slices.Equal(h.hints.outgoing, next.hints.outgoing) {
		return true
	}
	routed := len(h.hints.outgoing) > 0
	for relay, source := range h.routes {
		if other, ok := next.routes[relay]; ok {
			if other != source {
				return true
			}
			if source.IsValid() {
				routed = true
			}
		}
	}
	if routed {
		return false
	}
	if len(h.addrs) == 0 && len(next.addrs) > 0 {
		return true
	}
	for _, addr := range h.addrs {
		if !slices.Contains(next.addrs, addr) {
			return true
		}
	}
	return false
}

// anyDestination holds destinations only the default route covers: the
// documentation prefixes.
var anyDestination = []netip.AddrPort{
	netip.MustParseAddrPort("192.0.2.1:9"),
	netip.MustParseAddrPort("[2001:db8::1]:9"),
}

func readHost(relays []netip.AddrPort, own netip.Addr) (*host, bool) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, false
	}
	unusable, temporary := ipv6Flags()
	h := &host{hints: addrHints{temporary: temporary}, routes: map[netip.AddrPort]netip.Addr{}}
	several := severalNetworks(addrs)
	for _, addr := range addrs {
		network, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(network.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		bits, _ := network.Mask.Size()
		if !usable(netip.AddrPortFrom(ip, 1)) || unusable[ip] || ip == own ||
			overlayReserved.Contains(ip) ||
			bits == 32 && slices.Contains(overlaySelf, ip) ||
			(bits == 48 || bits == 128 && several) && ip.Is6() && uniqueLocal.Contains(ip) {
			continue
		}
		h.addrs = append(h.addrs, ip)
	}
	slices.SortFunc(h.addrs, netip.Addr.Compare)
	for _, relay := range relays[:min(len(relays), maxRouteChecks)] {
		h.routes[relay] = routeSource(relay)
	}
	for _, any := range anyDestination {
		if source := routeSource(any); source.IsValid() {
			h.hints.outgoing = append(h.hints.outgoing, source)
		}
	}
	return h, true
}

// severalNetworks reports whether a daemon on this host is in several networks.
// It then gives its interface one /128 address per network, each from another
// /48. A LAN may hand out /128 addresses too, but from one /48.
func severalNetworks(addrs []net.Addr) bool {
	var first []byte
	for _, addr := range addrs {
		network, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip := network.IP.To16()
		if bits, size := network.Mask.Size(); bits != 128 || size != 128 || network.IP.To4() != nil || ip[0]&0xfe != 0xfc {
			continue
		}
		if first == nil {
			first = ip[:6]
		} else if !bytes.Equal(first, ip[:6]) {
			return true
		}
	}
	return false
}

// routeSource asks the kernel which local address it would use to reach a
// destination. Connecting a UDP socket sends nothing.
func routeSource(destination netip.AddrPort) netip.Addr {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(destination))
	if err != nil {
		return netip.Addr{}
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

// ipv6Flags reads which addresses the kernel is retiring or still checking, and
// which are temporary. Only Linux tells; elsewhere every address counts.
func ipv6Flags() (unusable, temporary map[netip.Addr]bool) {
	unusable, temporary = map[netip.Addr]bool{}, map[netip.Addr]bool{}
	text, err := os.ReadFile("/proc/net/if_inet6")
	if err != nil {
		return unusable, temporary
	}
	const (
		flagTemporary  = 0x01
		flagDADFailed  = 0x08
		flagDeprecated = 0x20
		flagTentative  = 0x40
	)
	for _, line := range strings.Split(string(text), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		raw, err := hex.DecodeString(fields[0])
		if err != nil {
			continue
		}
		ip, ok := netip.AddrFromSlice(raw)
		flags, err := strconv.ParseUint(fields[4], 16, 32)
		if !ok || err != nil {
			continue
		}
		if flags&(flagDADFailed|flagDeprecated|flagTentative) != 0 {
			unusable[ip] = true
		}
		if flags&flagTemporary != 0 {
			temporary[ip] = true
		}
	}
	return unusable, temporary
}

// bucket is a token bucket.
type bucket struct {
	burst, rate, tokens float64
	last                time.Time
}

func newBucket(burst, rate float64, now time.Time) bucket {
	return bucket{burst: burst, rate: rate, tokens: burst, last: now}
}

func (b *bucket) refill(now time.Time) {
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = min(b.tokens+elapsed*b.rate, b.burst)
		b.last = now
	}
}

func (b *bucket) allow(now time.Time) bool {
	b.refill(now)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// charge takes a token without asking whether there is one.
func (b *bucket) charge(now time.Time) {
	b.refill(now)
	b.tokens = max(b.tokens-1, 0)
}
