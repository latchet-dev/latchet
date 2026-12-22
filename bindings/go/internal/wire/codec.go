package wire

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

var (
	errTruncated = errors.New("truncated input")
	errTrailing  = errors.New("trailing bytes after message")
	errLimit     = errors.New("limit exceeded")
	errVarint    = errors.New("non-canonical varint encoding")
	errValue     = errors.New("invalid value")
	errBase64    = errors.New("not canonical unpadded base64url")
)

// reader walks one message. The first problem is kept, and every read after it
// returns zero values.
type reader struct {
	rest []byte
	err  error
}

func (r *reader) fail(err error) {
	if r.err == nil {
		r.err = err
	}
	r.rest = nil
}

func (r *reader) take(count int) []byte {
	if r.err != nil {
		return nil
	}
	if count < 0 || count > len(r.rest) {
		r.fail(errTruncated)
		return nil
	}
	out := r.rest[:count]
	r.rest = r.rest[count:]
	return out
}

func (r *reader) copy(out []byte) { copy(out, r.take(len(out))) }

func (r *reader) u8() byte {
	if b := r.take(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *reader) u16() uint16 {
	if b := r.take(2); b != nil {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}

func (r *reader) u64() uint64 {
	if b := r.take(8); b != nil {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

func (r *reader) node() (id NodeID) {
	r.copy(id[:])
	return id
}

// addr reads a family byte, the address and the port. Port zero is only valid
// for the unspecified address, which has one form whatever its family.
func (r *reader) addr() netip.AddrPort {
	var ip netip.Addr
	switch r.u8() {
	case 4:
		if b := r.take(4); b != nil {
			ip = netip.AddrFrom4([4]byte(b))
		}
	case 6:
		if b := r.take(16); b != nil {
			ip = netip.AddrFrom16([16]byte(b))
		}
	default:
		r.fail(errValue)
	}
	port := r.u16()
	if r.err != nil {
		return netip.AddrPort{}
	}
	if port == 0 {
		if !ip.IsUnspecified() {
			r.fail(errValue)
		}
		return Unspecified
	}
	return netip.AddrPortFrom(ip, port)
}

func (r *reader) finish() error {
	if r.err == nil && len(r.rest) != 0 {
		r.err = errTrailing
	}
	return r.err
}

// Unspecified is the address of an endpoint nobody observed.
var Unspecified = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)

func appendAddr(out []byte, addr netip.AddrPort) []byte {
	if addr.Addr().Is4() {
		out = append(out, 4)
	} else {
		out = append(out, 6)
	}
	out = append(out, addr.Addr().AsSlice()...)
	return binary.BigEndian.AppendUint16(out, addr.Port())
}

// parsePort accepts what the reference implementation's integer parser does:
// decimal digits with an optional plus sign.
func parsePort(text string) (uint16, bool) {
	text = strings.TrimPrefix(text, "+")
	if text == "" || text[0] == '+' || text[0] == '-' {
		return 0, false
	}
	port, err := strconv.ParseUint(text, 10, 16)
	return uint16(port), err == nil
}

func parseIPv4(text string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(text)
	return ip, err == nil && ip.Is4()
}

func parseIPv6(text string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(text)
	return ip, err == nil && ip.Is6() && ip.Zone() == ""
}

// ParseAddr parses "a.b.c.d:port" or "[a::b]:port".
func ParseAddr(text string) (netip.AddrPort, error) {
	var ip netip.Addr
	var port string
	var ok bool
	if rest, bracketed := strings.CutPrefix(text, "["); bracketed {
		host, tail, found := strings.Cut(rest, "]")
		if !found || !strings.HasPrefix(tail, ":") {
			return netip.AddrPort{}, errValue
		}
		port = tail[1:]
		ip, ok = parseIPv6(host)
	} else {
		host, tail, found := strings.Cut(text, ":")
		if !found {
			return netip.AddrPort{}, errValue
		}
		port = tail
		ip, ok = parseIPv4(host)
	}
	number, valid := parsePort(port)
	if !ok || !valid {
		return netip.AddrPort{}, errValue
	}
	if number == 0 {
		if ip.IsUnspecified() {
			return Unspecified, nil
		}
		return netip.AddrPort{}, errValue
	}
	return netip.AddrPortFrom(ip, number), nil
}

var base64url = base64.RawURLEncoding.Strict()

// EncodeBase64 encodes bytes as unpadded base64url.
func EncodeBase64(data []byte) string { return base64url.EncodeToString(data) }

// DecodeBase64 decodes canonical unpadded base64url of at most limit bytes.
func DecodeBase64(text string, limit int) ([]byte, error) {
	if len(text)*3/4 > limit {
		return nil, errLimit
	}
	// The standard decoder skips line breaks, which would give one value more
	// than one spelling.
	if strings.ContainsAny(text, "\r\n") {
		return nil, errBase64
	}
	out, err := base64url.DecodeString(text)
	if err != nil {
		return nil, errBase64
	}
	return out, nil
}

// MaxVarint is the largest value a QUIC variable-length integer carries.
const MaxVarint = 1<<62 - 1

// AppendVarint appends the shortest encoding of a value up to MaxVarint.
func AppendVarint(out []byte, value uint64) []byte {
	switch {
	case value < 1<<6:
		return append(out, byte(value))
	case value < 1<<14:
		return binary.BigEndian.AppendUint16(out, uint16(value)|0x4000)
	case value < 1<<30:
		return binary.BigEndian.AppendUint32(out, uint32(value)|0x80000000)
	}
	return binary.BigEndian.AppendUint64(out, value|0xc000000000000000)
}

// VarintLen is the size of the shortest encoding.
func VarintLen(value uint64) int {
	switch {
	case value < 1<<6:
		return 1
	case value < 1<<14:
		return 2
	case value < 1<<30:
		return 4
	}
	return 8
}

// DecodeVarint reads one integer and returns how many bytes it used. Only the
// shortest encoding of a value is accepted.
func DecodeVarint(data []byte) (uint64, int, error) {
	if len(data) == 0 {
		return 0, 0, errTruncated
	}
	size := 1 << (data[0] >> 6)
	if len(data) < size {
		return 0, 0, errTruncated
	}
	value := uint64(data[0] & 0x3f)
	for _, b := range data[1:size] {
		value = value<<8 | uint64(b)
	}
	if VarintLen(value) != size {
		return 0, 0, errVarint
	}
	return value, size, nil
}
