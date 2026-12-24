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

// Close ends the subscription and wakes any waiting Next call.
func (s *EventStream) Close() {
	s.mu.Lock()
	already := s.closed
	s.closed = true
	s.queue = nil
	s.mu.Unlock()
	if !already {
		s.signal()
		if s.node != nil {
			s.node.unsubscribeEvents(s)
		}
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
		stream.Close()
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

func (n *Node) closeEventStreams() {
	n.eventSubsMu.Lock()
	n.eventsClosed = true
	subs := make([]*EventStream, 0, len(n.eventSubs))
	for sub := range n.eventSubs {
		subs = append(subs, sub)
	}
	n.eventSubs = nil
	n.eventSubsMu.Unlock()
	for _, sub := range subs {
		sub.Close()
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

func (n *Node) emitConnectionEvent(event session.Event) {
	n.broadcastEvent(marshalEvent(map[string]any{
		"kind":   "connection",
		"peer":   event.Peer.String(),
		"proto":  string(event.Proto),
		"port":   event.Port,
		"result": string(event.Result),
		"ts":     event.Time,
	}))
}

func marshalEvent(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return `{"kind":"unknown"}`
	}
	return string(data)
}
