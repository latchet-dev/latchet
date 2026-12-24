package latchet

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MaxUDPPayload is the largest payload one datagram may carry, in bytes.
//
// A payload above the protocol limit is refused before sending. Status includes
// the node's counters for drops that occur after the call accepts a payload.
const MaxUDPPayload = 65_507

// UDPListener is a UDP port published to the network.
//
// The port stays published until Close is called. Receives and sends take one
// datagram at a time; a receive can wait while another goroutine replies on the
// same port. Datagrams are unreliable and unordered.
type UDPListener struct {
	node   *Node
	handle uint64
	port   uint16

	deadlineMu   sync.Mutex
	readDeadline time.Time

	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

// BindUDP publishes a UDP port to the network.
//
// Nothing reaches the port until it is published, and a datagram is only
// delivered when the policy of this node allows the sender. Datagrams that
// arrive while the application is not receiving are dropped once the queue is
// full, which is what UDP allows.
func (n *Node) BindUDP(port uint16) (*UDPListener, error) {
	if err := n.checkOpen(); err != nil {
		return nil, err
	}
	if port == 0 {
		return nil, invalidArgument("Port 0 is not a valid published port.", "Pass a port between 1 and 65535.")
	}
	handle, failure := ffiBindUDP(n.handle, port, int32(maxTimeout.Milliseconds()))
	if failure != nil {
		return nil, failure
	}
	listener := &UDPListener{node: n, handle: handle, port: port}
	n.rememberUDPListener(listener)
	return listener, nil
}

// Port returns the published port.
func (l *UDPListener) Port() uint16 { return l.port }

// RecvFrom waits for the next datagram and returns it with the member that sent
// it.
//
// A read deadline set with SetReadDeadline bounds the wait; without one the call
// waits until a datagram arrives or the listener is closed, and reports
// net.ErrClosed in the second case.
func (l *UDPListener) RecvFrom() ([]byte, Peer, error) {
	for {
		if l.closed.Load() {
			return nil, Peer{}, net.ErrClosed
		}
		timeout, expired := l.callTimeout()
		if expired {
			return nil, Peer{}, os.ErrDeadlineExceeded
		}
		data, peerText, failure := ffiUDPRecvFrom(l.handle, timeout)
		if failure == nil {
			peer, err := parsePeer(peerText)
			if err != nil {
				return nil, Peer{}, err
			}
			return data, peer, nil
		}
		if l.closed.Load() || failure.CodeIs("cancelled") {
			return nil, Peer{}, net.ErrClosed
		}
		if failure.Timeout() {
			// A timeout without a deadline is the ABI's own bound: keep waiting,
			// because the SDK's receive has no deadline of its own.
			if l.deadlineExpired() {
				return nil, Peer{}, os.ErrDeadlineExceeded
			}
			continue
		}
		return nil, Peer{}, failure
	}
}

// SendTo sends one datagram back to a member that has an association with this
// port.
//
// The peer is the one RecvFrom returned, or an equal Peer built from its key. A
// member that has not sent to this port has no association yet and is reported
// as an error; a payload above MaxUDPPayload bytes is refused the same way.
// Datagrams that are lost on the way are not reported.
func (l *UDPListener) SendTo(peer Peer, data []byte) error {
	if l == nil || l.closed.Load() {
		return ErrClosed
	}
	if peer.Key == "" {
		return invalidArgument("The peer has no key.", "Pass the peer object a receive returned, or its Key.")
	}
	if err := checkDatagramSize(len(data)); err != nil {
		return err
	}
	if failure := ffiUDPSendTo(l.handle, peer.Key, data); failure != nil {
		return failure
	}
	return nil
}

// SetReadDeadline bounds how long RecvFrom waits for a datagram.
//
// A zero time removes the deadline. An expired deadline makes RecvFrom report
// os.ErrDeadlineExceeded, like any net.Conn.
func (l *UDPListener) SetReadDeadline(deadline time.Time) error {
	l.deadlineMu.Lock()
	l.readDeadline = deadline
	l.deadlineMu.Unlock()
	return nil
}

// Close unpublishes the port and releases every association it carries.
//
// A receive that is already waiting reports net.ErrClosed. It is safe to call
// more than once and from several goroutines.
func (l *UDPListener) Close() error {
	if l == nil {
		return nil
	}
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		if failure := ffiUDPListenerClose(l.handle); failure != nil {
			l.closeErr = failure
		}
		l.node.forgetUDPListener(l)
	})
	return l.closeErr
}

func (l *UDPListener) callTimeout() (int32, bool) {
	l.deadlineMu.Lock()
	deadline := l.readDeadline
	l.deadlineMu.Unlock()
	if deadline.IsZero() {
		return int32(maxTimeout.Milliseconds()), false
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return 0, true
	}
	millis := remaining.Milliseconds()
	if millis < 1 {
		millis = 1
	}
	if millis > maxTimeout.Milliseconds() {
		millis = maxTimeout.Milliseconds()
	}
	return int32(millis), false
}

func (l *UDPListener) deadlineExpired() bool {
	l.deadlineMu.Lock()
	defer l.deadlineMu.Unlock()
	return !l.readDeadline.IsZero() && !time.Now().Before(l.readDeadline)
}

// udpDialOutcome is the result of opening an association on its own goroutine,
// so a cancelled context can leave the handle to be released when it arrives.
//
// The failure is kept as *Error rather than error on purpose: a nil *Error stored
// in an error is not a nil error, and treating a successful dial as a failure is
// exactly the mistake that makes a caller inspect a nil *Error.
type udpDialOutcome struct {
	handle  uint64
	failure *Error
}

// UDPSocket is a UDP association this node opened to a published port.
//
// Datagrams are unreliable and unordered. Close releases the association; a
// receive that is already waiting then reports io.EOF.
type UDPSocket struct {
	node   *Node
	handle uint64
	peer   Peer

	deadlineMu   sync.Mutex
	readDeadline time.Time

	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

// DialUDP opens a UDP association to a port another member published.
//
// The target may be a member name, a name with the network suffix or a node id.
// A port the destination does not publish is reported with
// the port_not_published code. The context bounds the call that opens the
// association; the association itself is not tied to it.
func (n *Node) DialUDP(ctx context.Context, target string, port uint16) (*UDPSocket, error) {
	return n.dialUDP(ctx, "", target, port)
}

// DialUDPVia opens a UDP association to an external target through a router
// member.
//
// The route has to be in this node's route list and the router has to serve it;
// either failure is reported before an association is opened. The context
// bounds the call that opens the association; the association itself is not
// tied to it.
func (n *Node) DialUDPVia(ctx context.Context, router, target string, port uint16) (*UDPSocket, error) {
	if strings.TrimSpace(router) == "" {
		return nil, invalidArgument("The router must not be empty.", "Pass the name of the member that routes the connection.")
	}
	return n.dialUDP(ctx, router, target, port)
}

func (n *Node) dialUDP(ctx context.Context, router, target string, port uint16) (*UDPSocket, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := n.checkOpen(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(target) == "" {
		return nil, invalidArgument("The target must not be empty.", "Pass a member name, a suffixed name or a node id.")
	}
	if port == 0 {
		return nil, invalidArgument("Port 0 is not a valid destination port.", "Pass a port between 1 and 65535.")
	}
	timeout := timeoutMilliseconds(ctx, n.timeout)
	outcome := make(chan udpDialOutcome, 1)
	go func() {
		var handle uint64
		var failure *Error
		if router == "" {
			handle, failure = ffiDialUDP(n.handle, target, port, timeout)
		} else {
			handle, failure = ffiDialUDPVia(n.handle, router, target, port, timeout)
		}
		outcome <- udpDialOutcome{handle: handle, failure: failure}
	}()
	select {
	case <-ctx.Done():
		go func() {
			result := <-outcome
			if result.failure == nil {
				ffiUDPSocketFree(result.handle)
			}
		}()
		return nil, ctx.Err()
	case result := <-outcome:
		if result.failure != nil {
			return nil, result.failure
		}
		socket := &UDPSocket{
			node:   n,
			handle: result.handle,
			peer:   Peer{Name: target},
		}
		n.rememberUDPSocket(socket)
		return socket, nil
	}
}

// Peer returns the member the association leads to, as the caller named it.
func (s *UDPSocket) Peer() Peer { return s.peer }

// Send sends one datagram on the association.
//
// A payload above MaxUDPPayload bytes is refused; a datagram that is lost or
// that the path cannot carry is not reported, as UDP allows loss.
func (s *UDPSocket) Send(data []byte) error {
	if s == nil || s.closed.Load() {
		return ErrClosed
	}
	if err := checkDatagramSize(len(data)); err != nil {
		return err
	}
	if failure := ffiUDPSend(s.handle, data); failure != nil {
		return failure
	}
	return nil
}

// Recv waits for the next datagram.
//
// It reports io.EOF once the association ended or was closed. A read deadline
// set with SetReadDeadline bounds the wait and reports os.ErrDeadlineExceeded.
func (s *UDPSocket) Recv() ([]byte, error) {
	for {
		if s.closed.Load() {
			return nil, io.EOF
		}
		timeout, expired := s.callTimeout()
		if expired {
			return nil, os.ErrDeadlineExceeded
		}
		data, ended, failure := ffiUDPRecv(s.handle, timeout)
		if failure == nil {
			if ended {
				return nil, io.EOF
			}
			return data, nil
		}
		if s.closed.Load() || failure.CodeIs("cancelled") {
			return nil, io.EOF
		}
		if failure.Timeout() {
			if s.deadlineExpired() {
				return nil, os.ErrDeadlineExceeded
			}
			continue
		}
		return nil, failure
	}
}

// SetReadDeadline bounds how long Recv waits for a datagram.
//
// A zero time removes the deadline. An expired deadline makes Recv report
// os.ErrDeadlineExceeded, like any net.Conn.
func (s *UDPSocket) SetReadDeadline(deadline time.Time) error {
	s.deadlineMu.Lock()
	s.readDeadline = deadline
	s.deadlineMu.Unlock()
	return nil
}

// Close releases the association.
//
// A receive that is already waiting reports io.EOF. It is safe to call more than
// once and from several goroutines.
func (s *UDPSocket) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if failure := ffiUDPSocketClose(s.handle); failure != nil {
			s.closeErr = failure
		}
		s.node.forgetUDPSocket(s)
	})
	return s.closeErr
}

func (s *UDPSocket) callTimeout() (int32, bool) {
	s.deadlineMu.Lock()
	deadline := s.readDeadline
	s.deadlineMu.Unlock()
	if deadline.IsZero() {
		return int32(maxTimeout.Milliseconds()), false
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return 0, true
	}
	millis := remaining.Milliseconds()
	if millis < 1 {
		millis = 1
	}
	if millis > maxTimeout.Milliseconds() {
		millis = maxTimeout.Milliseconds()
	}
	return int32(millis), false
}

func (s *UDPSocket) deadlineExpired() bool {
	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()
	return !s.readDeadline.IsZero() && !time.Now().Before(s.readDeadline)
}

// checkDatagramSize refuses a payload the protocol cannot carry, with the same
// error code the Python and Node.js SDKs report.
func checkDatagramSize(length int) error {
	if length <= MaxUDPPayload {
		return nil
	}
	return &Error{
		Status:  int(statusError),
		Code:    "frame_too_large",
		Message: fmt.Sprintf("The datagram is %d bytes, over the %d byte protocol limit.", length, MaxUDPPayload),
		Hint:    fmt.Sprintf("Send at most %d bytes per datagram; the limit is in the protocol reference.", MaxUDPPayload),
	}
}
