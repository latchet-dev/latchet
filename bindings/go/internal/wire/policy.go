package wire

import (
	"net/netip"
	"strconv"
	"strings"
)

// Proto is a transport protocol of a published port.
type Proto uint8

// The two protocols, in the order lists are sorted by.
const (
	TCP Proto = iota
	UDP
)

// String returns "tcp" or "udp".
func (p Proto) String() string {
	if p == UDP {
		return "udp"
	}
	return "tcp"
}

func parseProto(text string) (Proto, bool) {
	switch text {
	case "tcp":
		return TCP, true
	case "udp":
		return UDP, true
	}
	return 0, false
}

type portKind uint8

const (
	portAny portKind = iota
	portRange
	portICMP
)

// PortSpec is one entry of an allow list.
type PortSpec struct {
	kind   portKind
	proto  Proto
	lo, hi uint16
}

func parsePortSpec(text string) (PortSpec, bool) {
	switch text {
	case "*":
		return PortSpec{kind: portAny}, true
	case "icmp":
		return PortSpec{kind: portICMP}, true
	}
	name, ports, found := strings.Cut(text, ":")
	proto, known := parseProto(name)
	if !found || !known {
		return PortSpec{}, false
	}
	first, last, ranged := strings.Cut(ports, "-")
	if !ranged {
		last = first
	}
	lo, okLo := parseSpecPort(first)
	hi, okHi := parseSpecPort(last)
	return PortSpec{kind: portRange, proto: proto, lo: lo, hi: hi}, okLo && okHi && lo <= hi
}

// parseSpecPort rejects a leading zero, which would give one port two
// spellings.
func parseSpecPort(text string) (uint16, bool) {
	if text == "" || text[0] == '0' || !allDigits(text) {
		return 0, false
	}
	port, err := strconv.ParseUint(text, 10, 16)
	return uint16(port), err == nil
}

func (s PortSpec) String() string {
	switch s.kind {
	case portAny:
		return "*"
	case portICMP:
		return "icmp"
	}
	text := s.proto.String() + ":" + strconv.Itoa(int(s.lo))
	if s.hi != s.lo {
		text += "-" + strconv.Itoa(int(s.hi))
	}
	return text
}

func (s PortSpec) singleTCP() bool {
	return s.kind == portRange && s.proto == TCP && s.lo == s.hi
}

// Port returns the port of a specification that names exactly one.
func (s PortSpec) Port() uint16 { return s.lo }

// AllowList is a canonical list of allowed ports. The empty list allows
// nothing.
type AllowList []PortSpec

// Allows reports whether a port of a protocol is covered.
func (l AllowList) Allows(proto Proto, port uint16) bool {
	for _, spec := range l {
		if spec.kind == portAny ||
			spec.kind == portRange && spec.proto == proto && spec.lo <= port && port <= spec.hi {
			return true
		}
	}
	return false
}

// canonical checks the one form a list may have: "*" alone, or merged TCP
// ranges followed by merged UDP ranges, with "icmp" last in both cases.
func (l AllowList) canonical() bool {
	if len(l) > 0 && l[len(l)-1].kind == portICMP {
		l = l[:len(l)-1]
	}
	if len(l) == 1 && l[0].kind == portAny {
		return true
	}
	for i, spec := range l {
		if spec.kind != portRange {
			return false
		}
		if i == 0 {
			continue
		}
		before := l[i-1]
		if before.proto > spec.proto ||
			before.proto == spec.proto && uint32(before.hi)+1 >= uint32(spec.lo) {
			return false
		}
	}
	return true
}

func (f *fields) allowList(name string) AllowList {
	texts := f.strings(name, MaxAllowEntries)
	list := make(AllowList, 0, len(texts))
	for _, text := range texts {
		spec, ok := parsePortSpec(text)
		if !ok {
			f.fail()
			return nil
		}
		list = append(list, spec)
	}
	if !list.canonical() {
		f.fail()
	}
	return list
}

func parseCIDR(text string) (netip.Prefix, bool) {
	split := strings.LastIndexByte(text, '/')
	if split < 0 {
		return netip.Prefix{}, false
	}
	ip, ok := parseIPv4(text[:split])
	bits, valid := parsePort(text[split+1:])
	if !ok || !valid || bits > 32 {
		return netip.Prefix{}, false
	}
	prefix := netip.PrefixFrom(ip, int(bits))
	return prefix, prefix.Masked() == prefix
}
