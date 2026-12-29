package wire

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// The fingerprint belongs to the Ed25519 key made from a seed of 32 sevens.
const testShortKey = "latchet1_aebagbafaydqqcikbmga2dqpca.72asyextvngonlc5w2nmguxzay.join.example.com"

// describe prints what a parser made of its input. The Rust implementation
// prints the same lines, so an input both describe alike was understood alike.
func describe(parser string, data []byte) string {
	line, ok := describeInput(parser, data)
	if !ok {
		return "refused"
	}
	return "ok " + line
}

func describeInput(parser string, data []byte) (string, bool) {
	text := string(data)
	switch parser {
	case "json":
		object, err := ParseObject(data)
		return compact(object), err == nil
	case "join_token":
		token, err := ParseJoinToken(text)
		return describeToken(token), err == nil
	case "short_key":
		key, err := ParseShortKey(text)
		return fmt.Sprintf("%s %x %s", EncodeBase64(key.secret[:]), key.fingerprint, key.Domain), err == nil
	case "discovery":
		key, err := ParseShortKey(testShortKey)
		if err != nil {
			panic(err)
		}
		token, err := key.Resolve(data)
		return describeToken(token), err == nil
	case "endpoint":
		endpoint, err := ParseEndpoint(text)
		return endpoint.String(), err == nil
	case "via_target":
		target, ok := ParseViaTarget(text)
		return target.String(), ok
	case "netmap":
		value, err := ParseObject(data)
		if err != nil {
			return "", false
		}
		m, err := decodeNetmap(value)
		if err != nil {
			return "", false
		}
		return compact(describeNetmap(m)), true
	case "delta":
		value, err := ParseObject(data)
		if err != nil {
			return "", false
		}
		d, err := decodeDelta(value)
		if err != nil {
			return "", false
		}
		return compact(describeDelta(d)), true
	case "message":
		m, err := DecodeMessage(data)
		if err != nil || m.Invalid {
			return "", false
		}
		return describeMessage(m), true
	case "registration":
		value, err := ParseObject(data)
		if err != nil {
			return "", false
		}
		r, err := DecodeRegistration(value)
		if err != nil {
			return "", false
		}
		out := Object{
			"name": r.Name, "tags": anyList(r.Tags),
			"network":    Object{"id": r.Network.String(), "suffix": r.Suffix},
			"expires_at": optional(r.Expires), "endpoints": texts(r.Endpoints),
		}
		if r.Notice != "" {
			out["notice"] = hex.EncodeToString([]byte(r.Notice))
		}
		return compact(out), true
	case "relay":
		return describeRelay(data)
	case "relay_tcp":
		var out []string
		rest := data
		for {
			message, next, err := SplitTCPFrame(rest)
			if err != nil {
				return "", false
			}
			if message == nil {
				return strings.Join(out, " "), true
			}
			out = append(out, hex.EncodeToString(message))
			rest = next
		}
	case "ping":
		m, err := DecodePing(data)
		if err != nil {
			return "", false
		}
		return fmt.Sprintf("%x %s %s %d %s %x", m.Tx, m.From, m.To, m.Time, m.Target, m.sig), true
	case "pong":
		m, err := DecodePong(data)
		if err != nil {
			return "", false
		}
		return fmt.Sprintf("%x %s %s %s %x", m.Tx, m.From, m.To, m.Observed, m.sig), true
	case "callme":
		m, err := DecodeCallme(data)
		if err != nil {
			return "", false
		}
		out := fmt.Sprintf("%s %s %d", m.From, m.To, m.Time)
		for _, c := range m.Candidates {
			out += fmt.Sprintf(" %s=%s", c.Kind, c.Addr)
		}
		return fmt.Sprintf("%s %x", out, m.sig), true
	case "stream_header":
		h, used, err := DecodeStreamHeader(data)
		if err != nil {
			return "", false
		}
		return fmt.Sprintf("%d %x", used, h.Encode()), true
	case "flow_reply":
		flow, status, err := DecodeFlowReply(data)
		if status == StatusOK {
			return fmt.Sprintf("flow %d", flow), err == nil
		}
		return fmt.Sprintf("status %d", status), err == nil
	case "udp_datagram":
		d, err := DecodeUDPDatagram(data)
		if err != nil {
			return "", false
		}
		fragment := ""
		if f := d.Fragment; f != nil {
			fragment = fmt.Sprintf(" %d/%d/%d", f.Packet, f.Offset, f.Total)
		}
		return fmt.Sprintf("%d %t%s %x", d.Flow, d.ToInitiator, fragment, d.Payload), true
	case "varint":
		value, used, err := DecodeVarint(data)
		return fmt.Sprintf("%d %d", value, used), err == nil
	}
	panic("unknown parser " + parser)
}

func describeToken(t JoinToken) string {
	addresses := make([]string, len(t.Endpoints))
	for i, e := range t.Endpoints {
		addresses[i] = e.String()
	}
	return fmt.Sprintf("%s %s %s %t", strings.Join(addresses, ","), t.ServerKey, t.Secret, t.Locked)
}

func describeMessage(m *Message) string {
	switch {
	case m.Err != nil:
		return fmt.Sprintf("%d error %s %x", m.ID, m.Err.Code, m.Err.Message)
	case m.ID != 0:
		return fmt.Sprintf("%d ok %s", m.ID, compact(m.Result))
	}
	switch event := m.Event.(type) {
	case *Netmap:
		return "netmap " + compact(describeNetmap(event))
	case *Delta:
		return "netmap_delta " + compact(describeDelta(event))
	case *Part:
		return fmt.Sprintf("netmap_part %d %d/%d %s", event.Version, event.Index, event.Count, EncodeBase64(event.Data))
	case *Error:
		return fmt.Sprintf("map_error %s %x", event.Code, event.Message)
	}
	return "other"
}

func describeRelay(data []byte) (string, bool) {
	message, err := DecodeRelay(data)
	if err != nil {
		return "", false
	}
	switch m := message.(type) {
	case *Challenge:
		return fmt.Sprintf("challenge %x %x %s", m.Nonce, m.Cookie, m.Observed), true
	case *AuthOK:
		return fmt.Sprintf("auth_ok %x %d %s %x", m.Nonce, m.KeepaliveSecs, m.Observed, m.Signature), true
	case *AuthErr:
		return fmt.Sprintf("auth_err %x %d", m.Nonce, m.Code), true
	case Recv:
		return fmt.Sprintf("recv %s %x", m.Source, m.Payload), true
	case PeerGone:
		return fmt.Sprintf("peer_gone %x %s", m.Nonce, m.Peer), true
	case KeepaliveAck:
		return fmt.Sprintf("keepalive_ack %x %s", m.Nonce, m.Observed), true
	}
	panic("unexpected relay message")
}

func texts[T fmt.Stringer](items []T) []any {
	out := make([]any, len(items))
	for i, item := range items {
		out[i] = item.String()
	}
	return out
}

func anyList(items []string) []any {
	out := make([]any, len(items))
	for i, item := range items {
		out[i] = item
	}
	return out
}

func optional(value *uint64) any {
	if value == nil {
		return nil
	}
	return int64(*value)
}

func orNil(text string) any {
	if text == "" {
		return nil
	}
	return text
}

func objects[T any](items []T, describe func(*T) Object) []any {
	out := make([]any, len(items))
	for i := range items {
		out[i] = describe(&items[i])
	}
	return out
}

func describePeer(p *Peer) Object {
	out := Object{
		"key": p.Key.String(), "name": p.Name, "ip6": p.IP6.String(), "tags": anyList(p.Tags),
		"online": p.Online, "home_relay": orNil(p.HomeRelay), "allow_in": texts(p.AllowIn),
		"allow_out": texts(p.AllowOut), "paused": p.Paused,
		"endpoints": objects(p.Endpoints, func(c *Candidate) Object {
			return Object{"addr": c.Addr.String(), "kind": c.Kind.String()}
		}),
		"services": objects(p.Services, func(s *Service) Object {
			service := Object{"proto": s.Proto.String(), "port": int64(s.Port)}
			if s.Available != nil {
				service["available"] = *s.Available
			}
			return service
		}),
	}
	if p.Router {
		out["offers"] = []any{"router"}
	}
	if p.Lock != nil {
		out["lock"] = Object{"grant": p.Lock.Grant, "member": p.Lock.Member}
	}
	return out
}

func describeDelta(d *Delta) Object {
	return Object{
		"base": int64(d.Base), "version": int64(d.Version),
		"upsert": objects(d.upsert, describePeer), "remove": texts(d.remove),
	}
}

func describeNetmap(m *Netmap) Object {
	out := Object{
		"version": int64(m.Version),
		"network": Object{"id": m.Network.String(), "suffix": m.Suffix},
		"self": Object{
			"key": m.Self.String(), "name": m.SelfName, "ip6": m.SelfIP6.String(),
			"tags": anyList(m.SelfTags), "expires_at": optional(m.Expires),
			"routes_out": objects(m.RoutesOut, func(r *RouteOut) Object {
				return Object{"name": r.Name, "via": r.Via.String(), "targets": texts(r.Targets),
					"ports": texts(r.Ports), "standby": texts(r.Standby)}
			}),
			"routes_in": objects(m.RoutesIn, func(r *RouteIn) Object {
				return Object{"name": r.Name, "src": texts(r.Sources), "targets": texts(r.Targets),
					"ports": texts(r.Ports)}
			}),
		},
		"peers": objects(m.Peers, describePeer),
		"relays": objects(m.Relays, func(r *Relay) Object {
			return Object{"id": r.ID, "key": r.Key.String(), "udp": texts(r.UDP), "tcp": texts(r.TCP), "region": r.Region}
		}),
		"relay_ticket": Object{
			"payload": EncodeBase64(m.Ticket.Payload), "sig": EncodeBase64(m.Ticket.Signature),
		},
		"endpoints": objects(m.Ingress, func(i *Ingress) Object {
			return Object{"name": i.Name, "listen": fmt.Sprintf("tcp:%d", i.Listen), "target": i.Target.String(),
				"port": fmt.Sprintf("tcp:%d", i.Port), "allow_cidrs": texts(i.AllowCIDRs), "expires_at": optional(i.Expires)}
		}),
		"server_time": int64(m.ServerTime),
		"names": objects(m.Names, func(n *NameEntry) Object {
			targets := make([]any, len(n.Targets))
			for i, key := range n.Targets {
				targets[i] = Object{"kind": "node", "key": key.String()}
			}
			return Object{"name": n.Name, "targets": targets}
		}),
		"multihop_offers": objects(m.offers, func(o *multihopOffer) Object {
			return Object{"entry": hex.EncodeToString(o.entry[:]), "exit": hex.EncodeToString(o.exit[:]),
				"predicted_ms": int64(o.predicted), "share": int64(o.share)}
		}),
	}
	if m.LockPolicy != nil {
		out["lock_policy"] = *m.LockPolicy
	}
	if n := m.KeyNext; n != nil {
		out["server_key_next"] = Object{"key": n.Key.String(), "at": int64(n.At), "sig": hex.EncodeToString(n.signature[:])}
	}
	return out
}

// compact leaves out the members that say nothing: null, false and empty lists
// mean the same as an absent member everywhere in the protocol.
func compact(value any) string {
	// Escaping rules differ between encoders, the bytes do not.
	plain := func(text string) string {
		for i := 0; i < len(text); i++ {
			if text[i] < 0x20 || text[i] >= 0x7f {
				return "hex:" + hex.EncodeToString([]byte(text))
			}
		}
		return text
	}
	var strip func(value any) any
	strip = func(value any) any {
		switch value := value.(type) {
		case Object:
			out := map[string]any{}
			for name, member := range value {
				member = strip(member)
				list, isList := member.([]any)
				if member != nil && member != false && !(isList && len(list) == 0) {
					out[plain(name)] = member
				}
			}
			return out
		case []any:
			out := make([]any, len(value))
			for i, item := range value {
				out[i] = strip(item)
			}
			return out
		case string:
			return plain(value)
		}
		return value
	}
	var out strings.Builder
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(strip(value)); err != nil {
		panic(err)
	}
	return strings.TrimSuffix(out.String(), "\n")
}
