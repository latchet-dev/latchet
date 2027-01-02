package engine

import (
	"context"
	"slices"
	"time"

	"latchet.dev/latchet/internal/session"
	"latchet.dev/latchet/internal/wire"
)

const (
	eventQueue = 1024
	eventBatch = 500

	// A little above the server's limit of one batch in five seconds, which
	// network jitter would otherwise trip.
	eventInterval   = 5500 * time.Millisecond
	endpointRefresh = 2 * time.Second
	burstDelay      = 20 * time.Millisecond
	limitedDelay    = time.Second
	limitedRetries  = 2
)

// service is one port this node publishes.
type service struct {
	proto wire.Proto
	port  uint16
}

type servicesParams struct {
	Services []serviceEntry `json:"services"`
}

type serviceEntry struct {
	Proto     string `json:"proto"`
	Port      uint16 `json:"port"`
	Available *bool  `json:"available,omitempty"`
}

type endpointsParams struct {
	Candidates []candidateEntry `json:"candidates"`
	HomeRelay  *string          `json:"home_relay"`
}

type candidateEntry struct {
	Addr string `json:"addr"`
	Kind string `json:"kind"`
}

type eventsParams struct {
	Events []eventEntry `json:"events"`
}

type eventEntry struct {
	Peer      string `json:"peer"`
	Direction string `json:"dir,omitempty"`
	Proto     string `json:"proto"`
	Port      uint16 `json:"port"`
	Result    string `json:"result"`
	Time      uint64 `json:"ts"`
}

func (n *Node) markDirty() {
	n.mu.Lock()
	n.dirty = true
	n.mu.Unlock()
	n.nudge()
}

// serviceSnapshot lists the published ports in a stable order. A port whose
// local service does not answer is marked, so members do not dial it.
func (n *Node) serviceSnapshot() servicesParams {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := servicesParams{Services: []serviceEntry{}}
	for s, available := range n.published {
		entry := serviceEntry{Proto: s.proto.String(), Port: s.port}
		if !available {
			entry.Available = new(bool)
		}
		out.Services = append(out.Services, entry)
	}
	slices.SortFunc(out.Services, func(a, b serviceEntry) int {
		if a.Proto != b.Proto {
			if a.Proto < b.Proto {
				return -1
			}
			return 1
		}
		return int(a.Port) - int(b.Port)
	})
	return out
}

// announce publishes a port and waits until the control plane has it: other
// members can only dial what the map lists.
func (n *Node) announce(ctx context.Context, s service) *wire.Error {
	n.mu.Lock()
	n.published[s] = true
	n.mu.Unlock()
	err := n.sendServices(ctx)
	if err != nil {
		n.withdraw(s)
	}
	return err
}

func (n *Node) withdraw(s service) {
	n.mu.Lock()
	_, known := n.published[s]
	delete(n.published, s)
	n.mu.Unlock()
	if known {
		n.markDirty()
	}
}

// setHealth records whether the local service behind a port answers.
func (n *Node) setHealth(s service, available bool) {
	n.mu.Lock()
	current, known := n.published[s]
	if known {
		n.published[s] = available
	}
	n.mu.Unlock()
	if known && current != available {
		n.markDirty()
	}
}

// sendServices sends the current list. Lists sent at the same time can arrive
// in any order, so the last of them has the list sent once more.
func (n *Node) sendServices(ctx context.Context) *wire.Error {
	n.mu.Lock()
	n.sending++
	n.overlapped = n.overlapped || n.sending > 1
	n.mu.Unlock()
	defer func() {
		n.mu.Lock()
		n.sending--
		again := n.sending == 0 && n.overlapped
		if again {
			n.overlapped = false
		}
		n.mu.Unlock()
		if again {
			n.markDirty()
		}
	}()
	for attempt := 0; ; attempt++ {
		_, err := n.request(ctx, "set_services", n.serviceSnapshot())
		if err == nil || err.Code != wire.CodeRateLimited || attempt == limitedRetries {
			return err
		}
		select {
		case <-time.After(limitedDelay):
		case <-ctx.Done():
			return asError(ctx.Err(), wire.CodeCancelled)
		case <-n.ctx.Done():
			return cancelled()
		}
	}
}

// publish keeps the control plane informed: the ports and addresses of this
// node, and the access attempts it saw.
func (n *Node) publish() {
	refresh := time.NewTicker(endpointRefresh)
	defer refresh.Stop()
	report := time.NewTicker(eventInterval)
	defer report.Stop()
	var events []eventEntry
	var sent endpointsParams
	var sentTo uint64
	var retry time.Duration
	for {
		select {
		case <-n.ctx.Done():
			return
		case event := <-n.events:
			if len(events) < eventBatch {
				events = append(events, eventOf(event))
			}
			continue
		case <-report.C:
			if len(events) > 0 && n.online() {
				_, _ = n.request(n.ctx, "report_events", eventsParams{events})
				events = nil
			}
			continue
		case <-n.kick:
			// Ports often change in bursts, and the control plane limits how
			// often it takes a new list.
			select {
			case <-time.After(burstDelay):
			case <-n.ctx.Done():
				return
			}
		case <-refresh.C:
		}
		if !n.online() {
			continue
		}
		n.mu.Lock()
		dirty, generation := n.dirty, n.generation
		n.dirty = false
		n.mu.Unlock()
		if dirty {
			// Nothing else would send a refused list again while the
			// connection stays up.
			err := n.sendServices(n.ctx)
			if err != nil && (err.Code == wire.CodeInternal || err.Code == wire.CodeRateLimited) {
				retry = min(max(2*retry, time.Second), time.Minute)
				time.AfterFunc(retry, n.markDirty)
			} else {
				retry = 0
			}
		}
		current := n.endpointSnapshot()
		if len(current.Candidates) == 0 && current.HomeRelay == nil && sentTo == 0 ||
			sentTo == generation && sameEndpoints(sent, current) {
			continue
		}
		if _, err := n.request(n.ctx, "set_endpoints", current); err == nil {
			sent, sentTo = current, generation
		}
	}
}

func (n *Node) online() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.state.Name == Registered
}

func (n *Node) endpointSnapshot() endpointsParams {
	candidates, home := n.path.Published()
	out := endpointsParams{Candidates: []candidateEntry{}}
	for _, candidate := range candidates {
		out.Candidates = append(out.Candidates, candidateEntry{candidate.Addr.String(), candidate.Kind.String()})
	}
	if home != "" {
		out.HomeRelay = &home
	}
	return out
}

func sameEndpoints(a, b endpointsParams) bool {
	if (a.HomeRelay == nil) != (b.HomeRelay == nil) || a.HomeRelay != nil && *a.HomeRelay != *b.HomeRelay {
		return false
	}
	return slices.Equal(a.Candidates, b.Candidates)
}

func eventOf(e session.Event) eventEntry {
	out := eventEntry{Peer: e.Peer.String(), Proto: e.Proto.String(), Port: e.Port, Result: string(e.Result), Time: e.Time}
	if e.Inbound {
		out.Direction = "inbound"
	}
	return out
}
