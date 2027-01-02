package session

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"latchet.dev/latchet/internal/wire"
)

// conn is the connection to one peer. Unless noted otherwise its fields are
// guarded by the session's lock.
type conn struct {
	session *Session
	qc      *quic.Conn
	peer    wire.NodeID
	dialed  bool
	since   time.Time
	tracker *tracker
	unpath  func()
	closed  atomic.Bool

	// gone is set when the peer left the map: nothing new is accepted.
	gone bool
	// flows and dials keep the connection from being taken for idle.
	flows, dials int
	// unanswered is set when the last request got no answer in time.
	unanswered   bool
	streams      map[*Stream]bool
	lastDatagram atomic.Int64
	idleSince    time.Time
	missed       int
	keepalive    *time.Timer

	udp udpState
}

// active reports whether the connection is in use.
func (c *conn) active() bool {
	if c.flows > 0 || c.dials > 0 {
		return true
	}
	last := c.lastDatagram.Load()
	return last != 0 && time.Since(time.Unix(0, last)) < datagramActivity
}

func (c *conn) noteDatagram() { c.lastDatagram.Store(time.Now().UnixNano()) }

// close ends the connection once, whoever asks first.
func (c *conn) close(code quic.ApplicationErrorCode) {
	if c.closed.Swap(true) {
		return
	}
	s := c.session
	s.mu.Lock()
	if s.conns[c.peer] == c {
		delete(s.conns, c.peer)
	}
	delete(s.draining, c)
	for f := range s.flows {
		if f.conn == c {
			delete(s.flows, f)
			c.flows--
		}
	}
	// Nothing acknowledges the end of these streams any more.
	for stream := range s.finishing {
		if stream.conn == c {
			delete(s.finishing, stream)
		}
	}
	if c.keepalive != nil {
		c.keepalive.Stop()
	}
	s.mu.Unlock()
	_ = c.qc.CloseWithError(code, "")
	c.unpath()
}

// adopt takes over a finished connection. When both sides dialled at the same
// time, the one from the smaller key stays.
func (s *Session) adopt(qc *quic.Conn, peer wire.NodeID, dialed bool) *wire.Error {
	c := &conn{
		session:   s,
		qc:        qc,
		peer:      peer,
		dialed:    dialed,
		since:     time.Now(),
		tracker:   trackerOf(qc.Context()),
		idleSince: time.Now(),
		streams:   map[*Stream]bool{},
	}
	salvage := c.salvage
	c.tracker.closing.Store(&salvage)
	s.mu.Lock()
	entry := s.netmap.Load().Peer(peer)
	switch {
	case s.stopping || s.paused:
		s.mu.Unlock()
		_ = qc.CloseWithError(wire.CloseNoError, "")
		return wire.NewError(wire.CodeCancelled)
	case entry == nil:
		s.mu.Unlock()
		_ = qc.CloseWithError(wire.ClosePeerUnknown, "")
		return wire.NewError(wire.CodePeerUnreachable)
	}
	if err := s.admitPeer(peer); err != nil {
		s.mu.Unlock()
		_ = qc.CloseWithError(wire.ClosePeerUnknown, "")
		return err
	}
	existing := s.conns[peer]
	if existing != nil && !existing.closed.Load() {
		var keep bool
		switch {
		case existing.dialed && !dialed:
			// Older than a dial takes: the peer lost it and dials again.
			keep = peer.Compare(s.identity.ID) < 0 || time.Since(existing.since) > simultaneousDials
		case !existing.dialed && dialed:
			keep = s.identity.ID.Compare(peer) < 0
		default:
			// A second inbound connection means that the peer restarted and
			// forgot the first.
			keep = !dialed
		}
		if !keep {
			s.mu.Unlock()
			_ = qc.CloseWithError(wire.CloseDuplicate, "")
			return nil
		}
	}
	c.unpath = s.path.Opened(peer)
	s.conns[peer] = c
	c.keepalive = time.AfterFunc(keepaliveEvery, c.check)
	// Under the lock, so that close cannot start waiting for the tasks first.
	s.run(c.serve)
	s.mu.Unlock()
	if existing != nil {
		existing.salvage()
		existing.close(wire.CloseDuplicate)
	}
	return nil
}

// serve accepts the peer's streams until the connection ends.
func (c *conn) serve() {
	defer c.close(wire.CloseNoError)
	budget, last := float64(streamsPerSec), time.Now()
	for {
		stream, err := c.qc.AcceptStream(c.session.ctx)
		if err != nil {
			return
		}
		now := time.Now()
		budget = min(budget+now.Sub(last).Seconds()*streamsPerSec, streamsPerSec)
		last = now
		if budget < 1 {
			// More streams than allowed wait; the engine bounds how many can
			// be open at all.
			time.Sleep(time.Duration((1 - budget) / streamsPerSec * float64(time.Second)))
			budget = 1
		}
		budget--
		c.session.mu.Lock()
		c.dials++
		c.session.mu.Unlock()
		c.session.run(func() {
			defer c.settle()
			c.handle(stream)
		})
	}
}

// settle undoes one count of dials.
func (c *conn) settle() {
	c.session.mu.Lock()
	c.dials--
	c.idleSince = time.Now()
	c.session.mu.Unlock()
}

// check runs once per keepalive interval. A connection in use is pinged; one
// that is not stays silent.
func (c *conn) check() {
	s := c.session
	s.mu.Lock()
	if c.closed.Load() || s.stopping {
		s.mu.Unlock()
		return
	}
	if !c.active() {
		idle := s.closeIdle
		c.missed = 0
		c.keepalive.Reset(keepaliveEvery)
		s.mu.Unlock()
		if idle {
			c.close(wire.CloseNoError)
		}
		return
	}
	s.run(c.ping)
	s.mu.Unlock()
}

func (c *conn) ping() {
	s := c.session
	before := c.tracker.received.Load()
	ctx, cancel := context.WithTimeout(s.ctx, keepaliveWait)
	err := c.echo(ctx)
	cancel()
	s.mu.Lock()
	// A slow answer on a path that still delivers is no reason to give up.
	if err == nil || c.tracker.received.Load() != before {
		c.missed = 0
	} else {
		c.missed++
	}
	lost := c.missed >= keepaliveTries
	if !lost && !c.closed.Load() && !s.stopping {
		c.keepalive.Reset(keepaliveEvery)
	}
	s.mu.Unlock()
	if lost {
		// What arrived before the peer went silent is still the application's.
		c.salvage()
		c.close(wire.CloseNoError)
	}
}

// admits reports whether a peer may still open streams on this connection, and
// otherwise the code to reset them with. Only a peer that left the map is
// refused by the network; one whose connection is ending can dial again.
func (c *conn) admits() (quic.StreamErrorCode, bool) {
	c.session.mu.Lock()
	defer c.session.mu.Unlock()
	if c.gone {
		return wire.ResetNotAllowed, false
	}
	return 0, !c.closed.Load() && !c.session.stopping
}
