package wire

import (
	"net/netip"
	"strings"
)

type targetKind uint8

const (
	targetIP targetKind = iota
	targetCIDR
	targetHost
)

// RouteTarget is an address, a range or a host pattern behind a router.
type RouteTarget struct {
	kind   targetKind
	prefix netip.Prefix
	host   string
}

func parseRouteTarget(text string) (RouteTarget, bool) {
	if text == "" || len(text) > MaxViaTarget {
		return RouteTarget{}, false
	}
	if !strings.HasPrefix(text, "*.") {
		if ip, ok := parseIPv4(text); ok {
			return RouteTarget{kind: targetIP, prefix: netip.PrefixFrom(ip, 32)}, true
		}
		if strings.Contains(text, "/") {
			prefix, ok := parseCIDR(text)
			return RouteTarget{kind: targetCIDR, prefix: prefix}, ok
		}
	}
	host, ok := parseHostPattern(text)
	return RouteTarget{kind: targetHost, host: host}, ok
}

func (t RouteTarget) String() string {
	switch t.kind {
	case targetIP:
		return t.prefix.Addr().String()
	case targetCIDR:
		return t.prefix.String()
	}
	return t.host
}

// Compare orders targets in canonical order: addresses, ranges, hosts.
func (t RouteTarget) Compare(other RouteTarget) int { return t.compare(other) }

// compare is the order targets are listed in: addresses, ranges, hosts.
func (t RouteTarget) compare(other RouteTarget) int {
	if t.kind != other.kind {
		return int(t.kind) - int(other.kind)
	}
	if t.kind == targetHost {
		return strings.Compare(t.host, other.host)
	}
	if c := t.prefix.Addr().Compare(other.prefix.Addr()); c != 0 {
		return c
	}
	return t.prefix.Bits() - other.prefix.Bits()
}

// ViaTarget is the destination of a routed dial: one IPv4 address or one host
// name, never a range or a pattern.
type ViaTarget struct {
	ip   netip.Addr
	host string
}

// ParseViaTarget parses what a caller asked to reach through a router.
func ParseViaTarget(text string) (ViaTarget, bool) {
	target, ok := parseRouteTarget(text)
	if !ok || target.kind == targetCIDR || strings.HasPrefix(target.host, "*.") {
		return ViaTarget{}, false
	}
	if target.kind == targetIP {
		return ViaTarget{ip: target.prefix.Addr()}, true
	}
	return ViaTarget{host: target.host}, true
}

func (t ViaTarget) String() string {
	if t.ip.IsValid() {
		return t.ip.String()
	}
	return t.host
}

// RouteOut is a route this node may use as a source.
type RouteOut struct {
	Name    string
	Via     NodeID
	Targets []RouteTarget
	Ports   AllowList
	Standby []NodeID
}

// Routers lists the route's routers, the named one first.
func (r *RouteOut) Routers() []NodeID { return append([]NodeID{r.Via}, r.Standby...) }

// ServedBy reports whether a router belongs to the route.
func (r *RouteOut) ServedBy(router NodeID) bool {
	for _, id := range r.Routers() {
		if id == router {
			return true
		}
	}
	return false
}

// RouteIn is a route this node serves as a router. A node of this package
// never routes, so only its shape matters.
type RouteIn struct {
	Name    string
	Sources []NodeID
	Targets []RouteTarget
	Ports   AllowList
}

func (f *fields) routeBase(limitName string) (string, []RouteTarget, AllowList) {
	name := f.str("name")
	if !ValidLabel(name) || name <= limitName {
		f.fail()
	}
	var targets []RouteTarget
	for _, text := range f.strings("targets", MaxRouteTargets) {
		target, ok := parseRouteTarget(text)
		if !ok || len(targets) > 0 && targets[len(targets)-1].compare(target) >= 0 {
			f.fail()
			break
		}
		targets = append(targets, target)
	}
	ports := f.allowList("ports")
	if len(targets) == 0 || len(ports) == 0 {
		f.fail()
	}
	return name, targets, ports
}

func (f *fields) nodeList(name string, limit int) []NodeID {
	texts := f.strings(name, limit)
	out := make([]NodeID, 0, len(texts))
	for _, text := range texts {
		id, err := ParseNodeID(text)
		if err != nil {
			f.fail()
			return nil
		}
		out = append(out, id)
	}
	return out
}

func (f *fields) routesOut(name string) []RouteOut {
	if f.null(name) {
		return nil
	}
	var out []RouteOut
	previous := ""
	for _, item := range f.list(name, MaxRoutesPerNode) {
		entry := f.open(item, "name", "via", "targets", "ports", "standby")
		route := RouteOut{Via: entry.node("via")}
		route.Name, route.Targets, route.Ports = entry.routeBase(previous)
		if entry.has("standby") {
			route.Standby = entry.nodeList("standby", MaxRouteRouters-1)
		}
		seen := map[NodeID]bool{}
		for _, router := range route.Routers() {
			if seen[router] {
				entry.fail()
			}
			seen[router] = true
		}
		f.close(entry)
		if f.err != nil {
			return nil
		}
		previous = route.Name
		out = append(out, route)
	}
	return out
}

func (f *fields) routesIn(name string) []RouteIn {
	if f.null(name) {
		return nil
	}
	var out []RouteIn
	previous := ""
	for _, item := range f.list(name, MaxRoutesPerNode) {
		entry := f.open(item, "name", "src", "targets", "ports")
		var route RouteIn
		route.Sources = entry.nodeList("src", MaxRouteSources)
		route.Name, route.Targets, route.Ports = entry.routeBase(previous)
		if len(route.Sources) == 0 {
			entry.fail()
		}
		for i := 1; i < len(route.Sources); i++ {
			if route.Sources[i-1].Compare(route.Sources[i]) >= 0 {
				entry.fail()
				break
			}
		}
		f.close(entry)
		if f.err != nil {
			return nil
		}
		previous = route.Name
		out = append(out, route)
	}
	return out
}

// Refusal says why no route covers a dial. It reaches the caller so an
// administrator knows what to add.
type Refusal string

// The refusal reasons.
const (
	RouteAllowed     Refusal = ""
	NoRoute          Refusal = "no_route"
	NotInTargets     Refusal = "not_in_targets"
	SpecialAddress   Refusal = "special_address"
	PrivateUnderExit Refusal = "private_under_exit"
)

func prefixes(texts ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(texts))
	for i, text := range texts {
		out[i] = netip.MustParsePrefix(text)
	}
	return out
}

// Addresses that mean something local to the router. A route reaches them only
// when it names them.
var (
	specialRanges = prefixes("0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4")
	privateRanges = []netip.Prefix{
		ipv4Range(10, 0, 8),
		ipv4Range(100, 64, 10),
		ipv4Range(172, 16, 12),
		ipv4Range(192, 168, 16),
	}
)

func ipv4Range(a, b byte, bits int) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{a, b, 0, 0}), bits)
}

func inRanges(ranges []netip.Prefix, ip netip.Addr) bool {
	for _, r := range ranges {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}

func (t RouteTarget) contains(ip netip.Addr) bool {
	return t.kind != targetHost && t.prefix.Contains(ip)
}

// names reports whether the target spells out this part of the special ranges
// instead of covering it by accident.
func (t RouteTarget) names(ip netip.Addr, ranges []netip.Prefix) bool {
	if !t.contains(ip) {
		return false
	}
	if t.kind == targetIP {
		return true
	}
	for _, r := range ranges {
		if r.Bits() <= t.prefix.Bits() && r.Contains(t.prefix.Addr()) {
			return true
		}
	}
	return false
}

// exitRoute reports whether the ranges cover half of the address space or
// more, which is how a route to the whole internet looks.
func exitRoute(targets []RouteTarget) bool {
	var covered uint64
	for _, target := range targets {
		if target.kind == targetCIDR {
			covered += 1 << (32 - target.prefix.Bits())
		}
	}
	return covered >= 1<<31
}

// CheckDial decides whether the routes let this node reach a target through a
// router. The router checks again on its side; this check gives an immediate
// and precise answer.
func CheckDial(routes []RouteOut, via NodeID, target ViaTarget, proto Proto, port uint16) Refusal {
	var matched [][]RouteTarget
	for i := range routes {
		if routes[i].ServedBy(via) && routes[i].Ports.Allows(proto, port) {
			matched = append(matched, routes[i].Targets)
		}
	}
	if len(matched) == 0 {
		return NoRoute
	}
	if target.ip.IsValid() {
		return checkIP(matched, target.ip)
	}
	for _, targets := range matched {
		for _, t := range targets {
			// A name may resolve into a range; only the router can tell.
			if t.kind == targetCIDR || t.kind == targetHost && patternMatches(t.host, target.host) {
				return RouteAllowed
			}
		}
	}
	return NotInTargets
}

func checkIP(matched [][]RouteTarget, ip netip.Addr) Refusal {
	covered, coveredByOrdinary, namedSpecial, namedPrivate := false, false, false, false
	for _, targets := range matched {
		exit := exitRoute(targets)
		for _, t := range targets {
			if !t.contains(ip) {
				continue
			}
			covered = true
			coveredByOrdinary = coveredByOrdinary || !exit
			namedSpecial = namedSpecial || t.names(ip, specialRanges)
			namedPrivate = namedPrivate || t.names(ip, privateRanges)
		}
	}
	switch {
	case namedSpecial:
		return RouteAllowed
	case !covered:
		return NotInTargets
	case inRanges(specialRanges, ip):
		return SpecialAddress
	case inRanges(privateRanges, ip) && !namedPrivate && !coveredByOrdinary:
		return PrivateUnderExit
	}
	return RouteAllowed
}
