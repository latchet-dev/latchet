package session

import (
	"context"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/quic-go/quic-go"

	"latchet.dev/latchet/internal/identity"
	"latchet.dev/latchet/internal/wire"
)

const (
	routerAttempt    = 2 * time.Second
	routerProbeEvery = 5 * time.Second
	maxFailedRouters = 64
)

// round is one attempt to connect to a peer, shared by everybody who dials it.
type round struct {
	done chan struct{}
	err  *wire.Error
}

func cancelled() *wire.Error { return wire.NewError(wire.CodeCancelled) }

func (s *Session) usable(peer wire.NodeID) (*wire.Peer, *wire.Error) {
	s.mu.Lock()
	refused := s.paused || s.stopping
	s.mu.Unlock()
	if refused {
		return nil, cancelled()
	}
	entry := s.netmap.Load().Peer(peer)
	if entry == nil {
		return nil, wire.Errorf(wire.CodePeerUnreachable, "The network map does not name node %s.", peer.Short())
	}
	if entry.Paused {
		return nil, wire.NewError(wire.CodePeerPaused)
	}
	return entry, nil
}

// connection returns a live connection to a peer, dialling if there is none.
// The caller settles it when its stream is open or given up.
func (s *Session) connection(ctx context.Context, peer wire.NodeID) (c *conn, reused bool, err *wire.Error) {
	limit := time.NewTimer(dialTimeout)
	defer limit.Stop()
	for attempt := 0; ; attempt++ {
		if _, err := s.usable(peer); err != nil {
			return nil, false, err
		}
		s.mu.Lock()
		if c := s.conns[peer]; c != nil && !c.closed.Load() {
			if err := s.admitStream(peer); err != nil {
				s.mu.Unlock()
				return nil, false, err
			}
			c.dials++
			s.mu.Unlock()
			return c, attempt == 0, nil
		}
		if attempt > 1 {
			s.mu.Unlock()
			return nil, false, wire.NewError(wire.CodePeerUnreachable)
		}
		if err := s.admitPeer(peer); err != nil {
			s.mu.Unlock()
			return nil, false, err
		}
		r := s.rounds[peer]
		if r == nil && !s.stopping {
			r = &round{done: make(chan struct{})}
			s.rounds[peer] = r
			s.run(func() {
				r.err = s.dial(peer)
				s.mu.Lock()
				delete(s.rounds, peer)
				s.mu.Unlock()
				close(r.done)
			})
		}
		s.mu.Unlock()
		if r == nil {
			return nil, false, cancelled()
		}
		select {
		case <-r.done:
			if r.err != nil {
				return nil, false, r.err
			}
		case <-limit.C:
			return nil, false, wire.NewError(wire.CodeTimeout)
		case <-ctx.Done():
			return nil, false, failure(ctx.Err(), wire.CodeTimeout)
		}
	}
}

// dial connects to a peer, trying again until the time is up.
func (s *Session) dial(peer wire.NodeID) *wire.Error {
	ctx, cancel := context.WithTimeout(s.ctx, dialTimeout)
	defer cancel()
	s.awaitFirstUpdate(ctx)
	last := wire.NewError(wire.CodeTimeout)
	for attempt := 0; ; attempt++ {
		if _, err := s.usable(peer); err != nil {
			return err
		}
		if err := s.admitPeer(peer); err != nil {
			return err
		}
		addr := s.path.Addr(peer)
		if addr == nil {
			return wire.NewError(wire.CodePeerUnreachable)
		}
		traced, _ := withTracker(ctx)
		qc, err := s.transport.Dial(traced, addr, s.identity.Client(wire.PeerALPN, "node", identity.Only(peer)), s.config)
		if err == nil {
			if err := s.adopt(qc, peer, true); err != nil {
				return err
			}
			// The peer may have dialled at the same time and kept its own
			// connection, which is on its way.
			return s.awaitConnection(ctx, peer)
		}
		if ctx.Err() == nil {
			last = failure(err, wire.CodePeerUnreachable)
		}
		timer := time.NewTimer(dialBackoff[min(attempt, len(dialBackoff)-1)])
		select {
		case <-ctx.Done():
			timer.Stop()
			if s.ctx.Err() != nil {
				return cancelled()
			}
			return last
		case <-timer.C:
		}
		// The peer's own dial may have come through meanwhile.
		if s.connected(peer) {
			return nil
		}
	}
}

func (s *Session) connected(peer wire.NodeID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.conns[peer]
	return c != nil && !c.closed.Load()
}

func (s *Session) awaitConnection(ctx context.Context, peer wire.NodeID) *wire.Error {
	for !s.connected(peer) {
		select {
		case <-ctx.Done():
			return wire.NewError(wire.CodePeerUnreachable)
		case <-time.After(10 * time.Millisecond):
		}
	}
	return nil
}

// awaitFirstUpdate gives the map a moment to catch up when a node dials right
// after it joined: the first map may be older than what the peer published.
func (s *Session) awaitFirstUpdate(ctx context.Context) {
	if time.Since(s.started) >= firstDialWindow {
		return
	}
	s.mu.Lock()
	changed := s.changed
	s.mu.Unlock()
	if s.netmap.Load().Version != s.firstMap {
		return
	}
	select {
	case <-changed:
		time.Sleep(firstDialSettle)
	case <-time.After(firstDialWait):
	case <-ctx.Done():
	}
}

// opened is a stream whose header the peer has accepted.
type opened struct {
	conn *conn
	qs   *quic.Stream
}

// request opens a stream and reads the status the peer answers with. A
// connection that does not answer is most likely a leftover of a peer that
// restarted, so one more try gets a new one. When it still serves others, only
// this request is slow and they go on. The caller settles the
// connection.
func (s *Session) request(ctx context.Context, peer wire.NodeID, header wire.StreamHeader, retry bool) (opened, wire.Status, *wire.Error) {
	encoded := header.Encode()
	for {
		c, reused, err := s.connection(ctx, peer)
		if err != nil {
			return opened{}, 0, err
		}
		received := c.tracker.received.Load()
		qs, status, err := c.request(ctx, encoded, reused, received)
		if err == nil {
			c.answered(true)
			return opened{c, qs}, status, nil
		}
		slow := err.Code == wire.CodeTimeout && c.servesOthers(received)
		if slow {
			c.answered(false)
		}
		c.settle()
		if err.Code == wire.CodePolicyDenied || err.Code == wire.CodeCancelled || !retry || ctx.Err() != nil || c.duplicate() || slow {
			return opened{conn: c}, 0, err
		}
		retry = false
		c.close(wire.CloseNoError)
	}
}

func (c *conn) request(ctx context.Context, header []byte, reused bool, received uint64) (*quic.Stream, wire.Status, *wire.Error) {
	limited, cancel := context.WithTimeout(ctx, statusTimeout)
	defer cancel()
	if reused {
		defer time.AfterFunc(reusedTimeout, func() {
			if !c.servesOthers(received) {
				cancel()
			}
		}).Stop()
	}
	qs, err := c.qc.OpenStreamSync(limited)
	if err != nil {
		return nil, 0, c.interrupted(ctx, limited, err)
	}
	stop := context.AfterFunc(limited, func() { _ = qs.SetDeadline(time.Unix(1, 0)) })
	var status [1]byte
	_, err = qs.Write(header)
	if err == nil {
		_, err = io.ReadFull(qs, status[:])
	}
	if !stop() && err == nil {
		err = limited.Err()
	}
	if err != nil {
		qs.CancelWrite(0)
		qs.CancelRead(0)
		return nil, 0, c.interrupted(ctx, limited, err)
	}
	return qs, wire.KnownStatus(status[0]), nil
}

func (c *conn) answered(yes bool) {
	c.session.mu.Lock()
	defer c.session.mu.Unlock()
	c.unanswered = !yes
}

// servesOthers reports whether the peer sent anything since it had sent
// `received` packets, on a connection that not only this request needs. After
// one request without an answer, others that only wait for one as well do not
// count.
func (c *conn) servesOthers(received uint64) bool {
	c.session.mu.Lock()
	defer c.session.mu.Unlock()
	return c.tracker.received.Load() != received && (c.flows > 0 || c.dials > 1 && !c.unanswered)
}

// duplicate reports whether the connection ended because another one to the same
// peer took its place.
func (c *conn) duplicate() bool {
	if c.closed.Load() {
		// This side is closing it, and the reason follows at once.
		<-c.qc.Context().Done()
	}
	var ended *quic.ApplicationError
	return errors.As(context.Cause(c.qc.Context()), &ended) && ended.ErrorCode == wire.CloseDuplicate
}

// settleDuplicates repeats a dial whose connection lost against one the peer
// opened at the same time. The peer is there, so that is no failed try.
func (s *Session) settleDuplicates(ctx context.Context, peer wire.NodeID, dial func() (*conn, *wire.Error)) *wire.Error {
	for lost := 0; ; lost++ {
		c, err := dial()
		if err == nil || err.Code != wire.CodePeerUnreachable || c == nil || !c.duplicate() || lost == maxDuplicates {
			return err
		}
		c.close(wire.CloseNoError)
		// The connection that stayed may still be on its way.
		wait, cancel := context.WithTimeout(ctx, duplicateWait)
		_ = s.awaitConnection(wait, peer)
		cancel()
		if ctx.Err() != nil {
			return err
		}
	}
}

func (c *conn) interrupted(ctx, limited context.Context, err error) *wire.Error {
	if ctx.Err() != nil {
		return failure(ctx.Err(), wire.CodeCancelled)
	}
	if limited.Err() != nil {
		return wire.NewError(wire.CodeTimeout)
	}
	return streamFailure(err)
}

// echo sends a ping and waits for the answer.
func (c *conn) echo(ctx context.Context) *wire.Error {
	header := wire.StreamHeader{Type: wire.StreamPing, Nonce: [8]byte(nonce())}
	qs, err := c.qc.OpenStreamSync(ctx)
	if err != nil {
		return failure(err, wire.CodePeerUnreachable)
	}
	defer qs.CancelRead(0)
	stop := context.AfterFunc(ctx, func() { _ = qs.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	var answer [8]byte
	if _, err = qs.Write(header.Encode()); err == nil {
		_ = qs.Close()
		_, err = io.ReadFull(qs, answer[:])
	}
	if err != nil || answer != header.Nonce {
		qs.CancelWrite(0)
		return wire.NewError(wire.CodePeerUnreachable)
	}
	return nil
}

func statusError(status wire.Status) *wire.Error {
	switch status {
	case wire.StatusDenied:
		return wire.NewError(wire.CodePolicyDenied)
	case wire.StatusNotPublished:
		return wire.NewError(wire.CodePortNotPublished)
	case wire.StatusUnreachable:
		return wire.NewError(wire.CodePeerUnreachable)
	default:
		return wire.NewError(wire.CodeUnsupported)
	}
}

func (s *Session) recordStatus(peer wire.NodeID, proto wire.Proto, port uint16, status wire.Status) {
	switch status {
	case wire.StatusDenied:
		s.record(peer, false, proto, port, Denied)
	case wire.StatusNotPublished:
		s.record(peer, false, proto, port, NotPublished)
	}
}

// check refuses a dial this node already knows cannot work. The peer decides
// again.
func (s *Session) check(peer wire.NodeID, proto wire.Proto, port uint16) *wire.Error {
	entry, err := s.usable(peer)
	if err != nil {
		return err
	}
	if !entry.AllowOut.Allows(proto, port) {
		s.record(peer, false, proto, port, Denied)
		return wire.NewError(wire.CodePolicyDenied)
	}
	for _, service := range entry.Services {
		if service.Proto == proto && service.Port == port && service.Available != nil && !*service.Available {
			return wire.NewError(wire.CodeServiceUnavailable)
		}
	}
	return nil
}

// DialTCP connects to a published port of a peer. Without retry a connection
// that does not answer is not replaced, for callers that have another node to
// try.
func (s *Session) DialTCP(ctx context.Context, peer wire.NodeID, port uint16, retry bool) (*Stream, *wire.Error) {
	if err := s.check(peer, wire.TCP, port); err != nil {
		return nil, err
	}
	return s.dialTCP(ctx, peer, port, nil, retry)
}

func (s *Session) dialTCP(ctx context.Context, peer wire.NodeID, port uint16, target *wire.ViaTarget, retry bool) (stream *Stream, err *wire.Error) {
	header := wire.StreamHeader{Type: wire.StreamTCP, Port: port}
	if target != nil {
		header.Type, header.Target = wire.StreamTCPVia, *target
	}
	err = s.settleDuplicates(ctx, peer, func() (*conn, *wire.Error) {
		stream = nil
		o, status, err := s.request(ctx, peer, header, retry)
		if err != nil {
			return o.conn, err
		}
		defer o.conn.settle()
		if status != wire.StatusOK {
			o.qs.CancelWrite(0)
			o.qs.CancelRead(0)
			s.recordStatus(peer, wire.TCP, port, status)
			return nil, statusError(status)
		}
		f := &flow{conn: o.conn, peer: peer, proto: wire.TCP, port: port, dialed: true, target: target}
		dialed := o.conn.newStream(o.qs, f, len(header.Encode()))
		if err := s.open(f); err != nil {
			dialed.abort(wire.ResetNotAllowed)
			return o.conn, err
		}
		stream = dialed
		return o.conn, nil
	})
	return stream, err
}

// DialTCPVia connects to an address behind a router.
func (s *Session) DialTCPVia(ctx context.Context, router wire.NodeID, target wire.ViaTarget, port uint16) (*Stream, *wire.Error) {
	return throughRouters(ctx, s, router, target, wire.TCP, port, func(ctx context.Context, router wire.NodeID) (*Stream, *wire.Error) {
		return s.dialTCP(ctx, router, port, &target, true)
	})
}

type failedRouter struct {
	key    wire.NodeID
	probed time.Time
}

// throughRouters tries the routers that serve a target: the one the caller
// named and its standbys, those that are known to work first. A refusal by the
// policy is final; anything else moves on to the next one.
func throughRouters[T any](ctx context.Context, s *Session, named wire.NodeID, target wire.ViaTarget, proto wire.Proto, port uint16,
	attempt func(context.Context, wire.NodeID) (T, *wire.Error)) (T, *wire.Error) {
	var none T
	order := s.routerOrder(named, target, proto, port)
	last := wire.NewError(wire.CodePeerUnreachable)
	for i, router := range order {
		var value T
		err := s.checkRouter(router, target, proto, port)
		if err == nil {
			limited, cancel := ctx, context.CancelFunc(func() {})
			if i < len(order)-1 {
				limited, cancel = context.WithTimeout(ctx, routerAttempt)
			}
			value, err = attempt(limited, router)
			cancel()
		}
		if err == nil {
			s.routerAnswered(router)
			return value, nil
		}
		if len(order) == 1 || ctx.Err() != nil || !routerFailed(err.Code) && !s.admission.Load().PeerExpired(router) {
			return none, err
		}
		s.routerSilent(router)
		last = err
	}
	return none, last
}

func routerFailed(code string) bool {
	switch code {
	case wire.CodePeerUnreachable, wire.CodeTimeout, wire.CodePortNotPublished, wire.CodePeerPaused, wire.CodeUnsupported:
		return true
	}
	return false
}

func (s *Session) checkRouter(router wire.NodeID, target wire.ViaTarget, proto wire.Proto, port uint16) *wire.Error {
	netmap := s.netmap.Load()
	if netmap.Peer(router) != nil && wire.CheckDial(netmap.RoutesOut, router, target, proto, port) != wire.RouteAllowed {
		s.record(router, false, proto, port, Denied)
		return wire.NewError(wire.CodePolicyDenied)
	}
	_, err := s.usable(router)
	return err
}

func (s *Session) routerOrder(named wire.NodeID, target wire.ViaTarget, proto wire.Proto, port uint16) []wire.NodeID {
	netmap := s.netmap.Load()
	order := []wire.NodeID{named}
	for i := range netmap.RoutesOut {
		route := &netmap.RoutesOut[i]
		if len(route.Standby) == 0 || !route.ServedBy(named) ||
			wire.CheckDial(netmap.RoutesOut[i:i+1], named, target, proto, port) != wire.RouteAllowed {
			continue
		}
		for _, router := range route.Routers() {
			if !slices.Contains(order, router) {
				order = append(order, router)
			}
		}
	}
	if len(order) == 1 {
		return order
	}
	var ready, waiting []wire.NodeID
	for _, router := range order {
		if s.routerReady(netmap.Peer(router)) {
			ready = append(ready, router)
		} else {
			waiting = append(waiting, router)
		}
	}
	return append(ready, waiting...)
}

// routerReady reports whether a router is worth trying first. One that failed
// is asked again in the background now and then.
func (s *Session) routerReady(peer *wire.Peer) bool {
	if peer == nil {
		return false
	}
	serving := peer.Online && !peer.Paused && peer.Router
	s.mu.Lock()
	defer s.mu.Unlock()
	at := slices.IndexFunc(s.failed, func(f failedRouter) bool { return f.key == peer.Key })
	if at < 0 {
		return serving
	}
	if serving && !s.stopping && time.Since(s.failed[at].probed) >= routerProbeEvery {
		s.failed[at].probed = time.Now()
		key := peer.Key
		s.run(func() {
			ctx, cancel := context.WithTimeout(s.ctx, routerProbeEvery)
			defer cancel()
			if s.Ping(ctx, key) == nil {
				s.routerAnswered(key)
			}
		})
	}
	return false
}

// Ping round trips a small encrypted message to peer, opening a session if needed.
func (s *Session) Ping(ctx context.Context, peer wire.NodeID) *wire.Error {
	c, _, err := s.connection(ctx, peer)
	if err != nil {
		return err
	}
	defer c.settle()
	return c.echo(ctx)
}

func (s *Session) routerSilent(router wire.NodeID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.ContainsFunc(s.failed, func(f failedRouter) bool { return f.key == router }) {
		return
	}
	if len(s.failed) == maxFailedRouters {
		s.failed = slices.Delete(s.failed, 0, 1)
	}
	s.failed = append(s.failed, failedRouter{router, time.Now()})
}

func (s *Session) routerAnswered(router wire.NodeID) {
	s.mu.Lock()
	s.failed = slices.DeleteFunc(s.failed, func(f failedRouter) bool { return f.key == router })
	s.mu.Unlock()
}
