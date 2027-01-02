package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"latchet.dev/latchet/internal/control"
	"latchet.dev/latchet/internal/session"
	"latchet.dev/latchet/internal/wire"
)

const (
	ingressConnections = 1024
	ingressPerSecond   = 200
	ingressDial        = 15 * time.Second
	ingressCheck       = 250 * time.Millisecond
	ingressRetry       = time.Second
)

// gateway serves the public endpoints the network assigned to this node. Its
// listeners follow the network map: no entry, no listener.
type gateway struct {
	node *Node

	mu      sync.Mutex
	entries []wire.Ingress
	open    map[uint16]*ingress
	closed  bool
}

type ingress struct {
	entry    wire.Ingress
	listener net.Listener
	tried    time.Time
	places   chan struct{}
	tokens   float64
	refilled time.Time
}

func startGateway(n *Node) *gateway {
	g := &gateway{node: n, open: map[uint16]*ingress{}}
	n.run(func() {
		ticker := time.NewTicker(ingressCheck)
		defer ticker.Stop()
		for {
			select {
			case <-n.ctx.Done():
				return
			case <-ticker.C:
				g.reconcile()
			}
		}
	})
	return g
}

func (g *gateway) apply(netmap *wire.Netmap) {
	g.mu.Lock()
	g.entries = netmap.Ingress
	g.mu.Unlock()
	g.reconcile()
}

func live(entry *wire.Ingress) bool { return entry.Expires == nil || control.Now() < *entry.Expires }

func sameIngress(a, b *wire.Ingress) bool {
	return a.Name == b.Name && a.Listen == b.Listen && a.Target == b.Target && a.Port == b.Port &&
		slices.Equal(a.AllowCIDRs, b.AllowCIDRs) &&
		(a.Expires == nil) == (b.Expires == nil) && (a.Expires == nil || *a.Expires == *b.Expires)
}

// reconcile opens and closes listeners until they match the map and the time.
func (g *gateway) reconcile() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return
	}
	entries := slices.Clone(g.entries)
	slices.SortFunc(entries, func(a, b wire.Ingress) int { return strings.Compare(a.Name, b.Name) })
	wanted := map[uint16]*wire.Ingress{}
	for i := range entries[:min(len(entries), wire.MaxIngressPerGateway)] {
		if entry := &entries[i]; live(entry) && wanted[entry.Listen] == nil {
			wanted[entry.Listen] = entry
		}
	}
	for port, current := range g.open {
		if entry := wanted[port]; entry == nil || !sameIngress(entry, &current.entry) {
			current.close()
			delete(g.open, port)
		}
	}
	for port, entry := range wanted {
		if current := g.open[port]; current != nil && (current.listener != nil || time.Since(current.tried) < ingressRetry) {
			continue
		}
		current := &ingress{entry: *entry, tried: time.Now(), places: make(chan struct{}, ingressConnections),
			tokens: ingressPerSecond, refilled: time.Now()}
		// The address rules of an entry are IPv4 only.
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{Port: int(port)})
		if err == nil {
			current.listener = listener
			if !g.node.run(func() { g.serve(current) }) {
				listener.Close()
			}
		}
		g.open[port] = current
	}
}

func (i *ingress) close() {
	if i.listener != nil {
		i.listener.Close()
	}
}

func (g *gateway) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	for port, current := range g.open {
		current.close()
		delete(g.open, port)
	}
}

func (g *gateway) record(i *ingress, source netip.Addr, result session.Result) {
	ts := control.Now()
	g.report(i, source, result, ts)
	g.node.record(session.Event{Peer: i.entry.Target, Proto: wire.TCP, Port: i.entry.Port, Result: result, Time: ts})
}

// report tells the local event stream only.
func (g *gateway) report(i *ingress, source netip.Addr, result session.Result, ts uint64) {
	g.node.emitIngressEvent(i.entry.Name, source.Unmap().String(), i.entry.Target, i.entry.Port, result, ts)
}

func (i *ingress) admits(source netip.Addr) bool {
	return slices.ContainsFunc(i.entry.AllowCIDRs, func(p netip.Prefix) bool { return p.Contains(source.Unmap()) })
}

func (i *ingress) withinRate() bool {
	now := time.Now()
	i.tokens = min(i.tokens+now.Sub(i.refilled).Seconds()*ingressPerSecond, ingressPerSecond)
	i.refilled = now
	if i.tokens < 1 {
		return false
	}
	i.tokens--
	return true
}

func (g *gateway) serve(i *ingress) {
	for {
		accepted, err := i.listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		public := accepted.(*net.TCPConn)
		source := public.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()
		if !live(&i.entry) {
			g.report(i, source, "expired", control.Now())
			public.Close()
			continue
		}
		if !i.admits(source) {
			g.record(i, source, session.Denied)
			public.Close()
			continue
		}
		select {
		case i.places <- struct{}{}:
		default:
			g.record(i, source, session.Denied)
			public.Close()
			continue
		}
		if !i.withinRate() || !g.node.run(func() {
			defer func() { <-i.places }()
			g.bridge(i, public, source)
		}) {
			public.Close()
			<-i.places
		}
	}
}

func (g *gateway) bridge(i *ingress, public *net.TCPConn, source netip.Addr) {
	ctx, cancel := context.WithTimeout(g.node.ctx, ingressDial)
	stream, err := g.node.session.DialTCP(ctx, i.entry.Target, i.entry.Port, true)
	cancel()
	if err != nil {
		// The session layer has logged a refusal for the network already.
		result := session.Result("unreachable")
		switch err.Code {
		case wire.CodePolicyDenied:
			result = session.Denied
		case wire.CodePortNotPublished:
			result = session.NotPublished
		}
		g.report(i, source, result, control.Now())
		public.Close()
		return
	}
	g.record(i, source, session.Allowed)
	g.node.splice(public, stream, drainTime)
}
