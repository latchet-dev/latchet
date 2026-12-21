package session

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"latchet.dev/latchet/internal/wire"
)

// Stream is a TCP connection carried between two nodes.
type Stream struct {
	conn     *conn
	qs       *quic.Stream
	flow     *flow
	progress *progress

	// writing keeps the end of the write side apart from writes, which the
	// engine requires.
	writing sync.Mutex
	ended   bool

	closing atomic.Bool
	failed  atomic.Pointer[wire.Error]
	// The flow is released when both directions are over.
	over atomic.Uint32
}

const (
	readOver uint32 = 1 << iota
	writeOver
)

// newStream wraps an engine stream whose header has been exchanged; sent is how
// many bytes this side has written. The flow still has to be opened.
func (c *conn) newStream(qs *quic.Stream, f *flow, sent int) *Stream {
	s := &Stream{conn: c, qs: qs, flow: f}
	f.revoke = s.revoke
	s.progress = c.tracker.follow(qs.StreamID(), sent, func() { s.end(writeOver) })
	return s
}

func (s *Stream) end(side uint32) {
	session := s.conn.session
	if side&writeOver != 0 {
		session.mu.Lock()
		delete(session.finishing, s)
		session.mu.Unlock()
	}
	if before := s.over.Or(side); before|side == readOver|writeOver {
		session.release(s.flow)
	}
}

// revoke ends the stream because access was withdrawn.
func (s *Stream) revoke(reason *wire.Error) {
	s.failed.CompareAndSwap(nil, reason)
	s.abort(wire.ResetNotAllowed)
}

func (s *Stream) abort(code quic.StreamErrorCode) {
	s.qs.CancelRead(code)
	s.qs.CancelWrite(code)
	s.conn.tracker.forget(s.qs.StreamID())
	s.end(readOver | writeOver)
}

// explain turns an error of the engine into one of the network.
func (s *Stream) explain(err error) error {
	if err == io.EOF {
		return err
	}
	if reason := s.failed.Load(); reason != nil {
		return reason
	}
	if s.closing.Load() {
		return net.ErrClosed
	}
	if timeout, ok := err.(net.Error); ok && timeout.Timeout() && s.conn.qc.Context().Err() == nil {
		return err
	}
	return streamFailure(err)
}

func streamFailure(err error) *wire.Error {
	var reset *quic.StreamError
	if errors.As(err, &reset) && reset.Remote && reset.ErrorCode == wire.ResetNotAllowed {
		return wire.NewError(wire.CodePolicyDenied)
	}
	return failure(err, wire.CodePeerUnreachable)
}

func isTimeout(err error) bool {
	timeout, ok := err.(net.Error)
	return ok && timeout.Timeout()
}

// Read implements net.Conn.
func (s *Stream) Read(p []byte) (int, error) {
	n, err := s.qs.Read(p)
	if err != nil {
		if err = s.explain(err); !isTimeout(err) {
			s.end(readOver)
		}
	}
	return n, err
}

// Write implements net.Conn.
func (s *Stream) Write(p []byte) (int, error) {
	s.writing.Lock()
	defer s.writing.Unlock()
	if s.ended {
		return 0, net.ErrClosed
	}
	n, err := s.qs.Write(p)
	if err != nil {
		err = s.explain(err)
	}
	return n, err
}

// CloseWrite tells the peer that nothing more follows.
func (s *Stream) CloseWrite() error {
	s.writing.Lock()
	defer s.writing.Unlock()
	return s.finish()
}

func (s *Stream) finish() error {
	if s.ended {
		return nil
	}
	s.ended = true
	session := s.conn.session
	session.mu.Lock()
	if s.over.Load()&writeOver == 0 {
		session.finishing[s] = true
	}
	session.mu.Unlock()
	if err := s.qs.Close(); err != nil {
		s.end(writeOver)
		return s.explain(err)
	}
	return nil
}

// Close implements net.Conn. What was written still reaches the peer; a write
// that is under way in another goroutine is cut off, and then the peer sees a
// reset instead of an end that looks complete.
func (s *Stream) Close() error {
	if s.closing.Swap(true) {
		return nil
	}
	if s.writing.TryLock() {
		_ = s.finish()
		s.writing.Unlock()
	} else {
		s.qs.CancelWrite(0)
		s.conn.tracker.forget(s.qs.StreamID())
		s.end(writeOver)
	}
	s.qs.CancelRead(0)
	s.end(readOver)
	return nil
}

// delivery reports whether the peer has everything, and whether that is final.
func (s *Stream) delivery() (delivered, final bool) {
	select {
	case <-s.progress.done:
		return !s.progress.stopped, true
	default:
		return false, s.over.Load()&writeOver != 0 || s.conn.qc.Context().Err() != nil
	}
}

// WaitClosed waits until the peer has acknowledged everything written to the
// stream and its end.
func (s *Stream) WaitClosed(limit time.Duration) *wire.Error {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-s.progress.done:
	case <-s.conn.qc.Context().Done():
	case <-timer.C:
	}
	delivered, final := s.delivery()
	switch {
	case delivered:
		return nil
	case !final:
		return wire.NewError(wire.CodeTimeout)
	}
	if reason := s.failed.Load(); reason != nil {
		return reason
	}
	select {
	case <-s.progress.done:
		return wire.Errorf(wire.CodeIoError, "the peer stopped the stream before acknowledging the data written to it")
	default:
		return wire.NewError(wire.CodePeerUnreachable)
	}
}

// SetDeadline implements net.Conn.
func (s *Stream) SetDeadline(t time.Time) error { return s.qs.SetDeadline(t) }

// SetReadDeadline implements net.Conn.
func (s *Stream) SetReadDeadline(t time.Time) error { return s.qs.SetReadDeadline(t) }

// SetWriteDeadline implements net.Conn.
func (s *Stream) SetWriteDeadline(t time.Time) error { return s.qs.SetWriteDeadline(t) }

// Peer returns the node at the other end. For a routed connection that is the
// router.
func (s *Stream) Peer() wire.NodeID { return s.conn.peer }
