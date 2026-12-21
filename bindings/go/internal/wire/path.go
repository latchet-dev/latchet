package wire

import (
	"encoding/binary"
	"net/netip"
)

// Class says who handles a datagram, decided by its first byte alone.
type Class uint8

// The classes of datagrams that share the node's UDP socket.
const (
	ClassUnknown Class = iota
	ClassQUIC
	ClassPing
	ClassPong
	ClassCallme
	ClassRelay
)

// Classify returns the class of a datagram.
func Classify(data []byte) Class {
	if len(data) == 0 {
		return ClassUnknown
	}
	switch first := data[0]; {
	case first >= 0x40:
		return ClassQUIC
	case first == 0x01:
		return ClassPing
	case first == 0x02:
		return ClassPong
	case first == 0x03:
		return ClassCallme
	case first>>4 == 2:
		return ClassRelay
	}
	return ClassUnknown
}

// TxID ties a PONG to its PING.
type TxID [12]byte

// Ping probes one address of a peer.
type Ping struct {
	Tx     TxID
	From   NodeID
	To     NodeID
	Time   uint64
	Target netip.AddrPort
	signed []byte
	sig    []byte
}

// Pong answers a ping and reports the address it came from.
type Pong struct {
	Tx       TxID
	From     NodeID
	To       NodeID
	Observed netip.AddrPort
	signed   []byte
	sig      []byte
}

// Callme asks a peer to probe this node's addresses.
type Callme struct {
	From       NodeID
	To         NodeID
	Time       uint64
	Candidates []Candidate
	signed     []byte
	sig        []byte
}

// Verified reports whether the sender named in the message signed it.
func (m *Ping) Verified() bool { return m.From.Verify(m.signed, m.sig) }

// Verified reports whether the sender named in the message signed it.
func (m *Pong) Verified() bool { return m.From.Verify(m.signed, m.sig) }

// Verified reports whether the sender named in the message signed it.
func (m *Callme) Verified() bool { return m.From.Verify(m.signed, m.sig) }

// Encode returns the signed message.
func (m *Ping) Encode(sign func([]byte) []byte) []byte {
	out := append(append(append([]byte{1}, m.Tx[:]...), m.From[:]...), m.To[:]...)
	out = appendAddr(binary.BigEndian.AppendUint64(out, m.Time), m.Target)
	return append(out, sign(out)...)
}

// Encode returns the signed message.
func (m *Pong) Encode(sign func([]byte) []byte) []byte {
	out := append(append(append([]byte{2}, m.Tx[:]...), m.From[:]...), m.To[:]...)
	out = appendAddr(out, m.Observed)
	return append(out, sign(out)...)
}

// Encode returns the signed message. It carries between 1 and 16 distinct
// candidates.
func (m *Callme) Encode(sign func([]byte) []byte) []byte {
	out := append(append([]byte{3}, m.From[:]...), m.To[:]...)
	out = append(binary.BigEndian.AppendUint64(out, m.Time), byte(len(m.Candidates)))
	for _, c := range m.Candidates {
		kind := byte(c.Kind) + 1
		if c.Addr.Addr().Is6() {
			kind += 3
		}
		out = append(append(out, kind), c.Addr.Addr().AsSlice()...)
		out = binary.BigEndian.AppendUint16(out, c.Addr.Port())
	}
	return append(out, sign(out)...)
}

// signature takes the trailing signature and finishes the message.
func (r *reader) signature(data []byte) (signed, sig []byte, err error) {
	sig = r.take(signatureLen)
	if err := r.finish(); err != nil {
		return nil, nil, err
	}
	return data[:len(data)-signatureLen], sig, nil
}

// DecodePing decodes a PING without checking its signature.
func DecodePing(data []byte) (*Ping, error) {
	r := reader{rest: data}
	m := &Ping{}
	if len(data) > MaxPathMessage || r.u8() != 1 {
		return nil, errValue
	}
	r.copy(m.Tx[:])
	m.From, m.To, m.Time, m.Target = r.node(), r.node(), r.u64(), r.addr()
	if r.err == nil && m.Target.Port() == 0 {
		return nil, errValue
	}
	var err error
	m.signed, m.sig, err = r.signature(data)
	return m, err
}

// DecodePong decodes a PONG without checking its signature.
func DecodePong(data []byte) (*Pong, error) {
	r := reader{rest: data}
	m := &Pong{}
	if len(data) > MaxPathMessage || r.u8() != 2 {
		return nil, errValue
	}
	r.copy(m.Tx[:])
	m.From, m.To, m.Observed = r.node(), r.node(), r.addr()
	var err error
	m.signed, m.sig, err = r.signature(data)
	return m, err
}

// DecodeCallme decodes a CALLME without checking its signature.
func DecodeCallme(data []byte) (*Callme, error) {
	r := reader{rest: data}
	m := &Callme{}
	if len(data) > MaxPathMessage || r.u8() != 3 {
		return nil, errValue
	}
	m.From, m.To, m.Time = r.node(), r.node(), r.u64()
	count := int(r.u8())
	if r.err == nil && (count < 1 || count > MaxPathCandidates) {
		return nil, errLimit
	}
	for i := 0; i < count && r.err == nil; i++ {
		kind := r.u8()
		var ip netip.Addr
		switch {
		case kind >= 1 && kind <= 3:
			if b := r.take(4); b != nil {
				ip = netip.AddrFrom4([4]byte(b))
			}
		case kind >= 4 && kind <= 6:
			kind -= 3
			if b := r.take(16); b != nil {
				ip = netip.AddrFrom16([16]byte(b))
			}
		default:
			r.fail(errValue)
		}
		candidate := Candidate{Addr: netip.AddrPortFrom(ip, r.u16()), Kind: EndpointKind(kind - 1)}
		if candidate.Addr.Port() == 0 {
			r.fail(errValue)
		}
		for _, known := range m.Candidates {
			if known.Addr == candidate.Addr {
				r.fail(errValue)
			}
		}
		m.Candidates = append(m.Candidates, candidate)
	}
	var err error
	m.signed, m.sig, err = r.signature(data)
	return m, err
}
