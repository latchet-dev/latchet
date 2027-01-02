package session

import (
	"context"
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
	written atomic.Uint64

	// reading keeps salvage apart from reads.
	reading sync.Mutex
	// left is what salvage saved, and leftErr what follows it.
	left      []byte
	leftErr   error
	limits    sync.Mutex
	salvaging bool

	closing atomic.Bool
	failed  atomic.Pointer[wire.Error]
	// revoked is done once access was withdrawn.
	revoked  context.Context
	withdraw context.CancelFunc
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
	s.revoked, s.withdraw = context.WithCancel(context.Background())
	f.revoke = s.revoke
	s.progress = c.tracker.follow(qs.StreamID(), sent, func() { s.end(writeOver) })
	c.session.mu.Lock()
	c.streams[s] = true
	c.session.mu.Unlock()
	return s
}

func (s *Stream) end(side uint32) {
	session := s.conn.session
	session.mu.Lock()
	if side&writeOver != 0 {
		delete(session.finishing, s)
	}
	if side&readOver != 0 {
		delete(s.conn.streams, s)
	}
	session.mu.Unlock()
	if before := s.over.Or(side); before|side == readOver|writeOver {
		session.release(s.flow)
	}
}

// revoke ends the stream because access was withdrawn.
func (s *Stream) revoke(reason *wire.Error) {
	s.failed.CompareAndSwap(nil, reason)
	s.abort(wire.ResetNotAllowed)
	s.withdraw()
}

func (s *Stream) abort(code quic.StreamErrorCode) {
	// The write side goes first. A service whose read fails may close the stream
	// at once, and the peer would see a clean end instead of the reset.
	s.qs.CancelWrite(code)
	s.qs.CancelRead(code)
	s.conn.tracker.forget(s.qs.StreamID())
	s.end(readOver | writeOver)
}

// Reset breaks the stream off, so the peer does not take what it has for the
// whole.
func (s *Stream) Reset() { s.abort(0) }

// explain turns an error of the engine into one of the network.
func (s *Stream) explain(err error) error {
	if err == io.EOF {
		return err
	}
	if reason := s.failed.Load(); reason != nil {
		return reason
	}
	if s.closing.Load() || s.conn.session.ctx.Err() != nil {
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

// Read implements net.Conn. The engine can return the last bytes together with
// the end; a TCP connection never does, and callers that look at the error
// first would lose them. The next read reports the error again.
func (s *Stream) Read(p []byte) (int, error) {
	n, err := s.read(p)
	if err != nil {
		if err = s.explain(err); !isTimeout(err) {
			s.end(readOver)
		}
	}
	if n > 0 {
		return n, nil
	}
	return n, err
}

func (s *Stream) read(p []byte) (int, error) {
	for {
		s.reading.Lock()
		if s.leftErr != nil {
			defer s.reading.Unlock()
			if s.failed.Load() != nil {
				s.left = nil
			}
			n := copy(p, s.left)
			if s.left = s.left[n:]; n > 0 || len(p) == 0 {
				return n, nil
			}
			return 0, s.leftErr
		}
		n, err := s.qs.Read(p)
		s.reading.Unlock()
		if n > 0 || !isTimeout(err) || !s.interrupted() {
			return n, err
		}
	}
}

// interrupted reports whether a read was cut short for salvage, which has the
// lock or is about to take it.
func (s *Stream) interrupted() bool {
	s.limits.Lock()
	defer s.limits.Unlock()
	return s.salvaging
}

// salvageWait is how long the last read of a stream that has no end waits for
// data that is not there.
const salvageWait = 5 * time.Millisecond

// salvage saves what has arrived on a stream. The engine throws it away when
// the peer closes the connection, although the peer may have been told that it
// was received.
func (s *Stream) salvage() {
	s.limits.Lock()
	s.salvaging = true
	_ = s.qs.SetReadDeadline(time.Unix(1, 0))
	s.limits.Unlock()
	s.reading.Lock()
	defer s.reading.Unlock()
	_ = s.qs.SetReadDeadline(time.Now().Add(salvageWait))
	block := make([]byte, 32<<10)
	for s.leftErr == nil {
		n, err := s.qs.Read(block)
		s.left = append(s.left, block[:n]...)
		if n > 0 && err == nil {
			_ = s.qs.SetReadDeadline(time.Now().Add(salvageWait))
		}
		if isTimeout(err) {
			err = wire.NewError(wire.CodePeerUnreachable)
		}
		s.leftErr = err
	}
}

// salvage runs before the engine learns that the peer closed the connection.
func (c *conn) salvage() {
	c.session.mu.Lock()
	var all []*Stream
	for s := range c.streams {
		all = append(all, s)
	}
	c.session.mu.Unlock()
	var done sync.WaitGroup
	for _, s := range all {
		done.Add(1)
		go func() {
			defer done.Done()
			s.salvage()
		}()
	}
	done.Wait()
}

// Write implements net.Conn.
func (s *Stream) Write(p []byte) (int, error) {
	s.writing.Lock()
	defer s.writing.Unlock()
	if s.ended {
		return 0, net.ErrClosed
	}
	n, err := s.qs.Write(p)
	if n > 0 {
		s.written.Add(uint64(n))
	}
	if err != nil {
		err = s.explain(err)
	}
	return n, err
}

func (s *Stream) writtenBytes() uint64 { return s.written.Load() }

// Moved changes while what was written is still on its way to the peer.
func (s *Stream) Moved() int64 { return s.progress.moved.Load() }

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
	if s.over.Load()&writeOver == 0 && !s.conn.closed.Load() {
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
func (s *Stream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	return s.qs.SetWriteDeadline(t)
}

// SetReadDeadline implements net.Conn.
func (s *Stream) SetReadDeadline(t time.Time) error {
	s.limits.Lock()
	defer s.limits.Unlock()
	if s.salvaging {
		// Everything there is to read is on its way out of the engine.
		return nil
	}
	return s.qs.SetReadDeadline(t)
}

// SetWriteDeadline implements net.Conn.
func (s *Stream) SetWriteDeadline(t time.Time) error { return s.qs.SetWriteDeadline(t) }

// Peer returns the node at the other end. For a routed connection that is the
// router.
func (s *Stream) Peer() wire.NodeID { return s.conn.peer }

// OnRevoked calls f when access to the stream is withdrawn.
func (s *Stream) OnRevoked(f func()) { context.AfterFunc(s.revoked, f) }

// OnBroken calls f once nothing written to the stream can reach the peer any
// more: it was reset, or its connection ended. Closing the write side is not
// such an end.
func (s *Stream) OnBroken(f func()) {
	ctx := s.qs.Context()
	context.AfterFunc(ctx, func() {
		if context.Cause(ctx) != context.Canceled {
			f()
		}
	})
}
