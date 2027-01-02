package engine

import (
	"context"
	"encoding/json"
	"sync"

	"latchet.dev/latchet/internal/session"
	"latchet.dev/latchet/internal/wire"
)

const eventStreamCapacity = 256

// EventStream is a bounded subscription to a node's JSON-encoded events.
type EventStream struct {
	node *Node

	mu     sync.Mutex
	queue  []string
	missed uint64
	closed bool
	notify chan struct{}
}

func newEventStream(node *Node) *EventStream {
	return &EventStream{
		node:   node,
		notify: make(chan struct{}, 1),
	}
}

func (s *EventStream) signal() {
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

func (s *EventStream) push(payload string) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if len(s.queue) >= eventStreamCapacity {
		// Drop the oldest event and count it as missed, keeping memory bounded.
		copy(s.queue, s.queue[1:])
		s.queue[len(s.queue)-1] = payload
		s.missed++
	} else {
		s.queue = append(s.queue, payload)
	}
	s.mu.Unlock()
	s.signal()
}

// Close ends the subscription immediately (dropping unread items) and wakes any waiting Next call.
func (s *EventStream) Close() {
	s.mu.Lock()
	already := s.closed
	s.closed = true
	s.queue = nil
	s.missed = 0
	s.mu.Unlock()
	if !already {
		s.signal()
		if s.node != nil {
			s.node.unsubscribeEvents(s)
		}
	}
}

// Finish marks the stream ended because the node stopped, preserving any
// already-queued events (such as stopped or shutdown_incomplete) for the reader
// to drain before Next reports ended=true.
func (s *EventStream) Finish() {
	s.mu.Lock()
	already := s.closed
	s.closed = true
	s.mu.Unlock()
	if !already {
		s.signal()
	}
}

// Next waits for the next event JSON payload. It returns ended=true when the
// stream is closed or the node has stopped.
func (s *EventStream) Next(ctx context.Context) (string, bool, *wire.Error) {
	for {
		s.mu.Lock()
		if s.missed > 0 {
			missed := s.missed
			s.missed = 0
			s.mu.Unlock()
			return marshalEvent(map[string]any{
				"kind":   "lagged",
				"missed": missed,
			}), false, nil
		}
		if len(s.queue) > 0 {
			payload := s.queue[0]
			copy(s.queue, s.queue[1:])
			s.queue[len(s.queue)-1] = ""
			s.queue = s.queue[:len(s.queue)-1]
			s.mu.Unlock()
			return payload, false, nil
		}
		if s.closed {
			s.mu.Unlock()
			return "", true, nil
		}
		s.mu.Unlock()

		select {
		case <-s.notify:
		case <-ctx.Done():
			return "", false, asError(ctx.Err(), wire.CodeTimeout)
		}
	}
}

// SubscribeEvents registers a bounded event stream on the node.
func (n *Node) SubscribeEvents() *EventStream {
	stream := newEventStream(n)
	n.eventSubsMu.Lock()
	if n.eventsClosed {
		n.eventSubsMu.Unlock()
		stream.Finish()
		return stream
	}
	if n.eventSubs == nil {
		n.eventSubs = make(map[*EventStream]struct{})
	}
	n.eventSubs[stream] = struct{}{}
	n.eventSubsMu.Unlock()
	return stream
}

func (n *Node) unsubscribeEvents(stream *EventStream) {
	n.eventSubsMu.Lock()
	delete(n.eventSubs, stream)
	n.eventSubsMu.Unlock()
}

func (n *Node) finishEventStreams() {
	n.eventSubsMu.Lock()
	n.eventsClosed = true
	subs := make([]*EventStream, 0, len(n.eventSubs))
	for sub := range n.eventSubs {
		subs = append(subs, sub)
	}
	n.eventSubs = nil
	n.eventSubsMu.Unlock()
	for _, sub := range subs {
		sub.Finish()
	}
}

func (n *Node) broadcastEvent(payload string) {
	n.eventSubsMu.Lock()
	if len(n.eventSubs) == 0 {
		n.eventSubsMu.Unlock()
		return
	}
	subs := make([]*EventStream, 0, len(n.eventSubs))
	for sub := range n.eventSubs {
		subs = append(subs, sub)
	}
	n.eventSubsMu.Unlock()
	for _, sub := range subs {
		sub.push(payload)
	}
}

func (n *Node) emitControlEvent(state State) {
	obj := map[string]any{
		"kind":  "control",
		"state": state.Name,
	}
	if state.Name == Reconnecting {
		obj["attempt"] = state.Attempt
		obj["delay_ms"] = state.Delay.Milliseconds()
		if state.Code != "" {
			obj["code"] = state.Code
		} else {
			obj["code"] = nil
		}
	}
	if state.Name == Failed && state.Err != nil {
		obj["code"] = state.Err.Code
		obj["message"] = state.Err.Message
	}
	n.broadcastEvent(marshalEvent(obj))
}

func (n *Node) emitNetmapEvent(version uint64) {
	n.broadcastEvent(marshalEvent(map[string]any{
		"kind":    "netmap",
		"version": version,
	}))
}

func (n *Node) emitNetmapRejectedEvent(err *wire.Error) {
	if err == nil {
		return
	}
	n.broadcastEvent(marshalEvent(map[string]any{
		"kind":    "netmap_rejected",
		"code":    err.Code,
		"message": err.Message,
		"hint":    err.Hint,
	}))
}

func (n *Node) emitPathEvent(peer wire.NodeID, kind string, rtt uint32, fallbackReason string) {
	var pathVal any
	var rttVal any
	if kind != "" {
		pathVal = kind
		if rtt > 0 || kind == "direct" {
			rttVal = rtt
		}
	}
	obj := map[string]any{
		"kind":   "path",
		"peer":   peer.String(),
		"path":   pathVal,
		"rtt_ms": rttVal,
	}
	if kind != "" && fallbackReason != "" {
		obj["fallback_reason"] = fallbackReason
	}
	n.broadcastEvent(marshalEvent(obj))
}

func (n *Node) emitConnectionEvent(event session.Event) {
	n.broadcastEvent(marshalEvent(map[string]any{
		"kind":   "connection",
		"peer":   event.Peer.String(),
		"proto":  event.Proto.String(),
		"port":   event.Port,
		"result": string(event.Result),
		"ts":     event.Time,
	}))
}

func (n *Node) emitUdpDropEvent(reason session.Drop, peer *wire.NodeID, port *uint16, ts uint64) {
	var peerVal any
	if peer != nil {
		peerVal = peer.String()
	}
	var portVal any
	if port != nil {
		portVal = *port
	}
	n.broadcastEvent(marshalEvent(map[string]any{
		"kind":   "udp_drop",
		"reason": reason.String(),
		"peer":   peerVal,
		"port":   portVal,
		"ts":     ts,
	}))
}

func (n *Node) emitIngressEvent(ingress, source string, target wire.NodeID, port uint16, result session.Result, ts uint64) {
	n.broadcastEvent(marshalEvent(map[string]any{
		"kind":    "ingress",
		"ingress": ingress,
		"source":  source,
		"target":  target.String(),
		"port":    port,
		"result":  string(result),
		"ts":      ts,
	}))
}

func (n *Node) emitShutdownIncompleteEvent(undeliveredBytes uint64, streams uint64) {
	n.broadcastEvent(marshalEvent(map[string]any{
		"kind":              "shutdown_incomplete",
		"undelivered_bytes": undeliveredBytes,
		"streams":           streams,
	}))
}

func marshalEvent(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return `{"kind":"unknown"}`
	}
	return string(data)
}
