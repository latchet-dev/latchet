package wire

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
)

// ErrFrame reports a control message that breaks the framing or the schema.
// The connection that carried it cannot be trusted any further.
var ErrFrame = errors.New("the control message is not valid")

// ReadFrame reads one length-prefixed control frame.
func ReadFrame(r io.Reader) ([]byte, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(prefix[:])
	if length < 2 || length > MaxControlFrame {
		return nil, ErrFrame
	}
	// Growing with what arrives keeps a sender from making this side reserve a
	// megabyte with four bytes.
	var body bytes.Buffer
	if _, err := io.CopyN(&body, r, int64(length)); err != nil {
		return nil, err
	}
	return body.Bytes(), nil
}

// EncodeRequest frames one request.
func EncodeRequest(id uint64, method string, params any) ([]byte, error) {
	if params == nil {
		params = struct{}{}
	}
	var body bytes.Buffer
	body.Write(make([]byte, 4))
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(false)
	err := encoder.Encode(struct {
		ID     uint64 `json:"id"`
		Method string `json:"method"`
		Params any    `json:"params"`
	}{id, method, params})
	frame := bytes.TrimSuffix(body.Bytes(), []byte("\n"))
	if err != nil || len(frame)-4 > MaxControlFrame {
		return nil, ErrFrame
	}
	binary.BigEndian.PutUint32(frame, uint32(len(frame)-4))
	return frame, nil
}

// Message is one decoded server message: an answer when ID is not zero, an
// event otherwise.
type Message struct {
	ID     uint64
	Result Object
	Err    *Error

	// Event is one of *Netmap, *Delta, *Part, *Error (the server cannot build
	// a map), or nil for an event this node does not use.
	Event any
	// Invalid is set when the server sent a whole map that is well formed JSON
	// but not a valid map. The connection can go on.
	Invalid bool
}

// DecodeMessage decodes the payload of a server frame.
func DecodeMessage(payload []byte) (*Message, error) {
	object, err := ParseObject(payload)
	if err != nil {
		return nil, ErrFrame
	}
	f := fields{object: object}
	if f.has("id") {
		m := &Message{ID: f.uint("id", MaxSafeInt)}
		result, answered := object["result"].(Object)
		switch {
		case m.ID == 0 || f.err != nil || f.has("result") == f.has("error") || f.has("result") && !answered:
			return nil, ErrFrame
		case answered:
			m.Result = result
		default:
			if m.Err, err = parseError(object["error"]); err != nil {
				return nil, ErrFrame
			}
		}
		return m, nil
	}
	name := f.str("event")
	if f.err != nil || !f.has("data") {
		return nil, ErrFrame
	}
	return decodeEvent(name, object["data"])
}

func decodeEvent(name string, data any) (*Message, error) {
	m := &Message{}
	var err error
	switch name {
	case "netmap":
		var netmap *Netmap
		if netmap, err = decodeNetmap(data); err != nil {
			return &Message{Invalid: true}, nil
		}
		m.Event = netmap
	case "netmap_delta":
		m.Event, err = decodeDelta(data)
	case "netmap_part":
		m.Event, err = decodePart(data)
	case "map_error":
		var problem *Error
		problem, err = parseError(data)
		if err == nil && problem.Code == CodeUnknown {
			err = errSchema
		}
		m.Event = problem
	}
	if err != nil {
		return nil, ErrFrame
	}
	return m, nil
}

// Registration is what the server answers to a register request.
type Registration struct {
	Name      string
	Tags      []string
	Network   NetworkID
	Suffix    string
	Expires   *uint64
	Notice    string
	Endpoints []Endpoint
}

// DecodeRegistration reads the result of a register request. Results may carry
// members a newer server added.
func DecodeRegistration(result Object) (*Registration, error) {
	f := fields{object: result}
	network := fields{}
	if object, ok := result["network"].(Object); ok {
		network.object = object
	}
	out := &Registration{
		Name:    f.str("name"),
		Suffix:  network.str("suffix"),
		Expires: f.optionalUint("expires_at"),
	}
	for _, tag := range f.strings("tags", MaxControlFrame) {
		if !ValidLabel(tag) {
			f.fail()
		}
		out.Tags = append(out.Tags, tag)
	}
	id, err := ParseNetworkID(network.str("id"))
	out.Network = id
	var endpoints []string
	if !f.null("control_endpoints") {
		endpoints = f.strings("control_endpoints", MaxControlFrame)
	}
	if !f.null("notice") {
		// A terminal interprets what the server controls, so a notice with a
		// control character is dropped whole.
		notice := strings.TrimSpace(f.str("notice"))
		if len(notice) <= MaxNotice && !strings.ContainsFunc(notice, unicode.IsControl) {
			out.Notice = notice
		}
	}
	if f.err != nil || network.err != nil || err != nil || !ValidLabel(out.Name) {
		return nil, ErrFrame
	}
	// A list with one address this node cannot read is not used at all: a
	// partial list would silently drop a backup.
	if len(endpoints) > MaxExtraEndpoints+1 {
		endpoints = nil
	}
	for _, text := range endpoints {
		endpoint, err := ParseEndpoint(text)
		if err != nil {
			out.Endpoints = nil
			break
		}
		out.Endpoints = append(out.Endpoints, endpoint)
	}
	return out, nil
}

// SplitTCPFrame cuts the first length-prefixed relay message off a buffer. It
// returns nothing when the message is not complete yet.
func SplitTCPFrame(buffer []byte) (message, rest []byte, err error) {
	if len(buffer) < 2 {
		return nil, buffer, nil
	}
	length := int(binary.BigEndian.Uint16(buffer))
	if length == 0 || length > MaxRelayTCPMessage {
		return nil, nil, errLimit
	}
	if len(buffer) < 2+length {
		return nil, buffer, nil
	}
	return buffer[2 : 2+length], buffer[2+length:], nil
}
