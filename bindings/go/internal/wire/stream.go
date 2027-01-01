package wire

import (
	"encoding/binary"
	"errors"
)

// StreamType is the first byte of every stream between two nodes.
type StreamType uint8

// The stream types.
const (
	StreamTCP    StreamType = 0x01
	StreamPing   StreamType = 0x02
	StreamUDP    StreamType = 0x03
	StreamTCPVia StreamType = 0x04
	StreamUDPVia StreamType = 0x05
	StreamICMP   StreamType = 0x06
	StreamDNS    StreamType = 0x07
	// StreamL3 is reserved: a node answers it with StatusUnsupported.
	StreamL3 StreamType = 0x10
)

// Status is the first byte of the answer to a stream header.
type Status uint8

// The stream statuses. An unknown one means the same as StatusUnsupported.
const (
	StatusOK           Status = 0
	StatusDenied       Status = 1
	StatusNotPublished Status = 2
	StatusUnreachable  Status = 3
	StatusUnsupported  Status = 4
)

// Stream reset and connection close codes.
const (
	ResetUnknownType  = 0x01
	ResetMalformed    = 0x02
	ResetFlowIDs      = 0x03
	ResetUDPTooLarge  = 0x04
	ResetNotAllowed   = 0x05
	CloseNoError      = 0x00
	ClosePeerUnknown  = 0x01
	CloseDuplicate    = 0x02
	CloseViolation    = 0x03
	CloseStreamLimit  = 0x04
	CloseWrongPeerKey = 0x05
)

// StreamHeader opens a stream.
type StreamHeader struct {
	Type   StreamType
	Port   uint16
	Nonce  [8]byte
	Target ViaTarget
}

// Encode returns the wire form.
func (h StreamHeader) Encode() []byte {
	out := []byte{byte(h.Type)}
	switch h.Type {
	case StreamPing:
		return append(out, h.Nonce[:]...)
	case StreamTCP, StreamUDP, StreamTCPVia, StreamUDPVia:
		out = binary.BigEndian.AppendUint16(out, h.Port)
	}
	if text := h.Target.String(); text != "" {
		out = append(append(out, byte(len(text))), text...)
	}
	return out
}

// ErrUnknownStream reports a type byte this protocol does not define.
var ErrUnknownStream = errors.New("the stream type is not known")

// HeaderSize says how many bytes a header needs, judged by the bytes read so
// far. It returns 0 for an unknown type byte. A result above len(data) means
// that more has to be read before the size is certain.
func HeaderSize(data []byte) int {
	if len(data) == 0 {
		return 1
	}
	length := 0
	switch StreamType(data[0]) {
	case StreamTCP, StreamUDP:
		return 3
	case StreamPing:
		return 9
	case StreamDNS, StreamL3:
		return 1
	case StreamTCPVia, StreamUDPVia:
		length = 4
	case StreamICMP:
		length = 2
	default:
		return 0
	}
	if len(data) < length {
		return length
	}
	return length + int(data[length-1])
}

// DecodeStreamHeader decodes one header and returns its size.
func DecodeStreamHeader(data []byte) (StreamHeader, int, error) {
	r := reader{rest: data}
	h := StreamHeader{Type: StreamType(r.u8())}
	switch h.Type {
	case StreamPing:
		r.copy(h.Nonce[:])
	case StreamTCP, StreamUDP, StreamTCPVia, StreamUDPVia:
		h.Port = r.u16()
		if h.Port == 0 {
			r.fail(errValue)
		}
	case StreamICMP, StreamDNS, StreamL3:
	default:
		r.fail(ErrUnknownStream)
	}
	switch h.Type {
	case StreamTCPVia, StreamUDPVia, StreamICMP:
		text := string(r.take(int(r.u8())))
		target, ok := ParseViaTarget(text)
		// Only the canonical spelling is valid, so both ends compare the same
		// bytes.
		if r.err == nil && (!ok || target.String() != text) {
			r.fail(errValue)
		}
		h.Target = target
	}
	return h, len(data) - len(r.rest), r.err
}

// Fragment places a piece of a UDP datagram that did not fit one packet.
type Fragment struct {
	Packet uint64
	Offset uint16
	Total  uint16
}

// UDPDatagram is one QUIC datagram of a UDP flow.
type UDPDatagram struct {
	Flow uint64
	// ToInitiator is set on datagrams that travel towards the side that opened
	// the flow. Flow numbers are chosen by the accepting side, so two flows in
	// opposite directions may share one.
	ToInitiator bool
	Fragment    *Fragment
	Payload     []byte
}

const (
	udpTag            = 0xd0
	fragmentHeaderLen = 12
)

// UDPHeaderLen is what a datagram adds to its payload.
func UDPHeaderLen(flow uint64, fragmented bool) int {
	size := 1 + VarintLen(flow)
	if fragmented {
		size += fragmentHeaderLen
	}
	return size
}

// Append appends the wire form.
func (d *UDPDatagram) Append(out []byte) []byte {
	tag := byte(udpTag)
	if d.ToInitiator {
		tag |= 1
	}
	if d.Fragment != nil {
		tag |= 2
	}
	out = AppendVarint(append(out, tag), d.Flow)
	if d.Fragment != nil {
		out = binary.BigEndian.AppendUint64(out, d.Fragment.Packet)
		out = binary.BigEndian.AppendUint16(out, d.Fragment.Offset)
		out = binary.BigEndian.AppendUint16(out, d.Fragment.Total)
	}
	return append(out, d.Payload...)
}

// DecodeUDPDatagram decodes one datagram. The payload is a part of data.
func DecodeUDPDatagram(data []byte) (UDPDatagram, error) {
	if len(data) == 0 || data[0]&^3 != udpTag {
		return UDPDatagram{}, errValue
	}
	flow, used, err := DecodeVarint(data[1:])
	if err != nil {
		return UDPDatagram{}, err
	}
	d := UDPDatagram{Flow: flow, ToInitiator: data[0]&1 != 0}
	r := reader{rest: data[1+used:]}
	if data[0]&2 != 0 {
		d.Fragment = &Fragment{Packet: r.u64(), Offset: r.u16(), Total: r.u16()}
	}
	d.Payload = r.rest
	if r.err != nil {
		return UDPDatagram{}, r.err
	}
	if len(d.Payload) > MaxUDPPayload {
		return UDPDatagram{}, errLimit
	}
	if f := d.Fragment; f != nil {
		size, total := len(d.Payload), int(f.Total)
		if total > MaxUDPPayload || size == 0 || size >= total || int(f.Offset)+size > total {
			return UDPDatagram{}, errValue
		}
	}
	return d, nil
}

// DecodeFlowReply decodes the whole answer to a UDP stream header: the flow
// number, or the status that refused it.
func DecodeFlowReply(data []byte) (flow uint64, status Status, err error) {
	if len(data) == 0 {
		return 0, 0, errTruncated
	}
	rest := data[1:]
	if data[0] == byte(StatusOK) {
		flow, used, err := DecodeVarint(rest)
		if err == nil && used != len(rest) {
			err = errTrailing
		}
		return flow, StatusOK, err
	}
	if len(rest) != 0 {
		return 0, 0, errTrailing
	}
	return 0, KnownStatus(data[0]), nil
}

// KnownStatus maps a status byte this version does not define to
// StatusUnsupported.
func KnownStatus(b byte) Status {
	if b > byte(StatusUnsupported) {
		return StatusUnsupported
	}
	return Status(b)
}
