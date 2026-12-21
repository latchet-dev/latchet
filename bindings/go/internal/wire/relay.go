package wire

import (
	"encoding/binary"
	"net/netip"
)

// Relay message types.
const (
	relayHello        = 0x20
	relayChallenge    = 0x21
	relayAuth         = 0x23
	relayAuthOK       = 0x24
	relayAuthErr      = 0x25
	relaySend         = 0x26
	relayRecv         = 0x27
	relayPeerGone     = 0x28
	relayKeepalive    = 0x29
	relayKeepaliveAck = 0x2a
)

const (
	nonceLen     = 16
	signatureLen = 64
)

// Nonce ties an answer to the request that caused it.
type Nonce [nonceLen]byte

// AppendHello asks a relay for a challenge. The padding keeps the answer from
// being larger than the request.
func AppendHello(out []byte, nonce Nonce, node NodeID) []byte {
	out = append(append(append(out, relayHello), nonce[:]...), node[:]...)
	return append(out, 0, 0, 0)
}

// AppendKeepalive asks a relay to confirm the session.
func AppendKeepalive(out []byte, nonce Nonce) []byte {
	out = append(append(out, relayKeepalive), nonce[:]...)
	return append(out, make([]byte, 19)...)
}

// Challenge is a relay's answer to a hello.
type Challenge struct {
	Nonce    Nonce
	Cookie   [16]byte
	Observed netip.AddrPort
}

// AuthInput is what a node signs to prove it owns its key to one relay.
func AuthInput(cookie [16]byte, relay NodeID, nonce Nonce) []byte {
	out := append([]byte("latchet-relay-auth"), cookie[:]...)
	return append(append(out, relay[:]...), nonce[:]...)
}

// AppendAuth answers a challenge.
func AppendAuth(out []byte, nonce Nonce, node NodeID, cookie [16]byte, ticket Ticket, signature []byte) []byte {
	out = append(append(append(append(out, relayAuth), nonce[:]...), node[:]...), cookie[:]...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(ticket.Payload)))
	return append(append(append(out, ticket.Payload...), ticket.Signature...), signature...)
}

// AuthOK confirms a relay session.
type AuthOK struct {
	Nonce         Nonce
	KeepaliveSecs uint16
	Observed      netip.AddrPort
	Signature     [signatureLen]byte
}

// Verify checks that the pinned relay answered this node's request.
func (a *AuthOK) Verify(node, relay NodeID) bool {
	input := append([]byte("latchet-relay-ok/1"), a.Nonce[:]...)
	input = append(append(input, node[:]...), relay[:]...)
	input = binary.BigEndian.AppendUint16(appendAddr(input, a.Observed), a.KeepaliveSecs)
	return relay.Verify(input, a.Signature[:])
}

// Why a relay refused a session. A code this version does not know counts as
// AuthInternal.
const (
	AuthBadCookie = iota + 1
	AuthTicketInvalid
	AuthTicketExpired
	AuthNodeMismatch
	AuthNodeSignature
	AuthRateLimited
	AuthInternal
)

// AuthErr refuses a relay session.
type AuthErr struct {
	Nonce Nonce
	Code  byte
}

// Recv is a datagram another node sent through the relay. Payload is a part of
// the decoded buffer.
type Recv struct {
	Source  NodeID
	Payload []byte
}

// PeerGone says that a sent datagram had nobody to go to.
type PeerGone struct {
	Nonce Nonce
	Peer  NodeID
}

// KeepaliveAck confirms that the session is alive.
type KeepaliveAck struct {
	Nonce    Nonce
	Observed netip.AddrPort
}

// RelaySendHeader is how many bytes AppendSend puts before the payload.
const RelaySendHeader = 1 + nonceLen + 32

// AppendSend wraps a datagram for another node. The payload must have between
// 1 and MaxRelayPayload bytes.
func AppendSend(out []byte, nonce Nonce, peer NodeID, payload []byte) []byte {
	return append(append(append(append(out, relaySend), nonce[:]...), peer[:]...), payload...)
}

// DecodeRelay decodes one message a relay may send to a node: *Challenge,
// *AuthOK, *AuthErr, Recv, PeerGone or KeepaliveAck. Requests a node sends are
// not accepted back.
func DecodeRelay(data []byte) (any, error) {
	if len(data) > MaxRelayDatagram {
		return nil, errLimit
	}
	r := reader{rest: data}
	switch r.u8() {
	case relayChallenge:
		m := &Challenge{}
		r.copy(m.Nonce[:])
		r.copy(m.Cookie[:])
		m.Observed = r.addr()
		return m, r.finish()
	case relayAuthOK:
		m := &AuthOK{}
		r.copy(m.Nonce[:])
		m.KeepaliveSecs = r.u16()
		m.Observed = r.addr()
		r.copy(m.Signature[:])
		if r.err == nil && (m.KeepaliveSecs < 1 || m.KeepaliveSecs > 60) {
			return nil, errValue
		}
		return m, r.finish()
	case relayAuthErr:
		m := &AuthErr{}
		r.copy(m.Nonce[:])
		m.Code = r.u8()
		if m.Code == 0 || m.Code > AuthInternal {
			m.Code = AuthInternal
		}
		return m, r.finish()
	case relayRecv:
		m := Recv{Source: r.node()}
		m.Payload = r.rest
		if r.err == nil && (len(m.Payload) == 0 || len(m.Payload) > MaxRelayPayload) {
			return nil, errLimit
		}
		return m, r.err
	case relayPeerGone:
		m := PeerGone{}
		r.copy(m.Nonce[:])
		m.Peer = r.node()
		return m, r.finish()
	case relayKeepaliveAck:
		m := KeepaliveAck{}
		r.copy(m.Nonce[:])
		m.Observed = r.addr()
		return m, r.finish()
	}
	return nil, errValue
}
