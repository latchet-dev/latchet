package latchet

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
)

// Listener is a published port that accepts connections from the network.
//
// It implements net.Listener, so it works with http.Serve and any other code
// that takes one.
type Listener struct {
	node   *Node
	handle uint64
	port   uint16
	// local is the node name, resolved once so an accept does not ask the
	// node for its status on every connection.
	local string

	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

// Accept waits for the next connection from the network.
//
// It blocks until a connection arrives or the listener is closed, like any
// net.Listener. Closing the listener makes a waiting Accept report
// net.ErrClosed.
func (l *Listener) Accept() (net.Conn, error) {
	for {
		if l.closed.Load() {
			return nil, net.ErrClosed
		}
		stream, peerText, failure := ffiAccept(l.handle, int32(maxTimeout.Milliseconds()))
		if failure != nil {
			if l.closed.Load() {
				return nil, net.ErrClosed
			}
			if failure.Timeout() {
				// A long wait is normal for an idle listener; the C ABI needs a
				// deadline, so the binding waits again instead of surfacing it.
				continue
			}
			return nil, failure
		}
		peer, err := parsePeer(peerText)
		if err != nil {
			stream.release()
			return nil, err
		}
		return newConn(stream, peer, l.port, l.local)
	}
}

// Close stops publishing the port and releases the listener.
//
// Connections already accepted stay open until their own side closes them.
func (l *Listener) Close() error {
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		if failure := ffiListenerClose(l.handle); failure != nil {
			l.closeErr = failure
		}
		l.node.forgetListener(l)
	})
	return l.closeErr
}

// Addr returns the published port.
func (l *Listener) Addr() net.Addr {
	return latchetAddr{network: "latchet", address: fmt.Sprintf("latchet:%d", l.port)}
}

// Port returns the published port.
func (l *Listener) Port() uint16 { return l.port }
