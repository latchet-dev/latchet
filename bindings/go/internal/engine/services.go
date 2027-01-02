package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"latchet.dev/latchet/internal/session"
	"latchet.dev/latchet/internal/wire"
)

const (
	probeInterval      = 10 * time.Second
	probeTimeout       = 2 * time.Second
	resolveTimeout     = 3 * time.Second
	maxExposed         = 1024
	sourceAttempts     = 8
	forwardConnections = 1024
	maxWhois           = 4096
	maxEndpointText    = 128
	copyBuffer         = 64 << 10
)

// services are the local listeners the node has open.
type services struct {
	mu     sync.Mutex
	open   map[io.Closer]bool
	closed bool
}

func (s *services) add(c io.Closer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if s.open == nil {
		s.open = map[io.Closer]bool{}
	}
	s.open[c] = true
	return true
}

func (s *services) remove(c io.Closer) {
	s.mu.Lock()
	delete(s.open, c)
	s.mu.Unlock()
}

func (s *services) close() {
	s.mu.Lock()
	s.closed = true
	open := s.open
	s.open = nil
	s.mu.Unlock()
	for c := range open {
		c.Close()
	}
}

// halfCloser is a connection whose directions end one by one.
type halfCloser interface {
	io.ReadWriteCloser
	CloseWrite() error
}

var copyBuffers = sync.Pool{New: func() any { return new([copyBuffer]byte) }}

// drainTime is how long a stopping node still hands over data it has already
// acknowledged to the peer.
const drainTime = time.Second

// A broken connection is reset once nothing has moved for quiet and no bytes are
// known to wait, because a reset discards what the other side has not read yet.
// Past largeCopy bytes that takes three times as long: a peer that reads slowly
// says so only once per eighth of its window. breakLimit is the longest it is
// kept, however slow the reader is.
const (
	quiet      = time.Second
	largeCopy  = 320 << 10
	breakLimit = 2 * time.Minute
)

// closeSide closes a connection. Its other end gets an error unless it was told
// that nothing more follows, or it would take what it has for the whole.
func closeSide(c halfCloser, told bool) {
	if !told {
		switch c := c.(type) {
		case interface{ Reset() }:
			c.Reset()
		case interface{ SetLinger(int) error }:
			_ = c.SetLinger(0)
		}
	}
	c.Close()
}

// side is one end of a splice.
type side struct {
	halfCloser
	// told is set once the end knows that nothing more follows.
	told atomic.Bool
	// taken counts the bytes written to it.
	taken   atomic.Int64
	writing atomic.Bool
	// failed is set when a write took the error of a socket with it, so that
	// reads see an ordinary end.
	failed atomic.Bool
	// lost is set when the side takes nothing any more, whatever its socket says.
	lost atomic.Bool
}

func (s *side) Write(p []byte) (int, error) {
	s.writing.Store(true)
	n, err := s.halfCloser.Write(p)
	if err != nil {
		s.lost.Store(true)
	}
	if socket := new(net.OpError); errors.As(err, &socket) && !errors.Is(err, syscall.EPIPE) {
		s.failed.Store(true)
	}
	s.writing.Store(false)
	s.taken.Add(int64(n))
	return n, err
}

// brokeOff reports whether the end of what the side sent is a break after all.
func (s *side) brokeOff() bool {
	if s.writing.Load() {
		// A write that fails has just returned, or returns now.
		time.Sleep(5 * time.Millisecond)
	}
	return s.failed.Load()
}

// undelivered returns how many of the bytes written to the side wait for its
// reader, as far as that is known, and a number that changes while others are on
// their way.
func (s *side) undelivered() (waiting, moved int64) {
	if s.lost.Load() {
		return 0, 0
	}
	switch c := s.halfCloser.(type) {
	case interface{ Moved() int64 }:
		return 0, c.Moved()
	case syscall.Conn:
		if raw, err := c.SyscallConn(); err == nil {
			return unacknowledged(raw), 0
		}
	}
	return 0, 0
}

// splice carries bytes both ways until both directions are over. When one breaks
// off, the other still hands over what there is, and both end once that has
// arrived. A stopping node ends both after drain.
func (n *Node) splice(first, second halfCloser, drain time.Duration) {
	a, b := &side{halfCloser: first}, &side{halfCloser: second}
	var broken sync.Once
	ended := make(chan struct{})
	end := func() {
		broken.Do(func() {
			close(ended)
			closeSide(first, a.told.Load())
			closeSide(second, b.told.Load())
		})
	}
	// A side that neither reads nor sends blocks both directions, so neither
	// would notice that access was withdrawn or that the node is stopping.
	for _, c := range []halfCloser{first, second} {
		if stream, ok := c.(interface{ OnRevoked(func()) }); ok {
			stream.OnRevoked(end)
		}
	}
	defer context.AfterFunc(n.ctx, func() { time.AfterFunc(drain, end) })()
	settle := func() {
		before := [4]int64{-1}
		for limit := time.Now().Add(breakLimit); time.Now().Before(limit); {
			waitingA, movedA := a.undelivered()
			waitingB, movedB := b.undelivered()
			now := [4]int64{a.taken.Load(), b.taken.Load(), movedA, movedB}
			if now == before && waitingA+waitingB == 0 {
				return
			}
			before = now
			wait := quiet
			if max(now[0], now[1]) > largeCopy {
				wait *= 3
			}
			select {
			case <-ended:
				return
			case <-n.ctx.Done():
				return
			case <-time.After(wait):
			}
		}
	}
	pump := func(to, from *side) {
		buffer := copyBuffers.Get().(*[copyBuffer]byte)
		defer copyBuffers.Put(buffer)
		// Hiding the other methods keeps the pooled buffer in use.
		_, err := io.CopyBuffer(struct{ io.Writer }{to}, struct{ io.Reader }{from}, buffer[:])
		if err != nil && !to.lost.Load() {
			from.lost.Store(true)
		}
		if err == nil && from.brokeOff() {
			err = syscall.ECONNRESET
		}
		if err == nil {
			if err = to.CloseWrite(); err == nil {
				to.told.Store(true)
			}
		}
		if err != nil {
			settle()
			end()
		} else if peer, ok := from.halfCloser.(interface{ OnBroken(func()) }); ok {
			// The peer finished sending, so no read notices when it goes away.
			// Without this a silent service would keep its connection for good.
			peer.OnBroken(end)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		pump(a, b)
	}()
	pump(b, a)
	<-done
	first.Close()
	second.Close()
}

// parseLocal checks the address of a local service.
func parseLocal(text string) (string, *wire.Error) {
	text = strings.TrimSpace(text)
	if len(text) <= maxEndpointText {
		if _, err := netip.ParseAddrPort(text); err == nil {
			return text, nil
		}
	}
	host, port, err := net.SplitHostPort(text)
	if number, bad := strconv.ParseUint(port, 10, 16); err == nil && bad == nil && number != 0 && len(port) <= 5 && validHost(host) {
		return text, nil
	}
	return "", wire.Errorf(wire.CodeInvalidArgument, "The local address is not a usable address.").
		WithHint("Write the address as HOST:PORT, with an IP address or a DNS name, for example 127.0.0.1:8000 or web.shop.svc:80.")
}

func validHost(host string) bool {
	name := strings.TrimSuffix(host, ".")
	if name == "" || len(name) > maxTargetName || strings.Trim(name, "0123456789.") == "" {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.ContainsFunc(label, func(c rune) bool {
				return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_'
			}) {
			return false
		}
	}
	return true
}

// Listener is a published TCP port whose connections the application accepts.
type Listener struct {
	node     *Node
	listener *session.TCPListener
	once     sync.Once
}

// Listen publishes a TCP port.
func (n *Node) Listen(ctx context.Context, port uint16) (*Listener, *wire.Error) {
	return n.listen(ctx, port, nil)
}

func (n *Node) listen(ctx context.Context, port uint16, backend session.Backend) (*Listener, *wire.Error) {
	listener, err := n.session.ListenTCP(port, backend)
	if err != nil {
		return nil, err
	}
	if err := n.announce(ctx, service{wire.TCP, port}); err != nil {
		listener.Close()
		return nil, err
	}
	return &Listener{node: n, listener: listener}, nil
}

// Accept waits for the next connection.
func (l *Listener) Accept(timeout <-chan time.Time) (*session.Incoming, *wire.Error) {
	return l.listener.Accept(timeout)
}

// Close withdraws the port. Connections that were accepted stay open.
func (l *Listener) Close() {
	l.once.Do(func() {
		// First, so that it cannot withdraw the port of the next listener.
		l.node.withdraw(service{wire.TCP, l.listener.Port()})
		l.listener.Close()
	})
}

// exposed is a published port in front of a local service.
type exposed struct {
	listener *Listener
	stop     context.CancelFunc
	node     *Node
}

func (e *exposed) Close() error {
	e.stop()
	e.listener.Close()
	e.node.services.remove(e)
	return nil
}

// backendConn gives its place back when it is closed.
type backendConn struct {
	*net.TCPConn
	release func()
}

func (c *backendConn) Close() error {
	c.release()
	err := c.TCPConn.Close()
	sources.release(c)
	return err
}

// sources are the local addresses in use by the connections to exposed
// services. The system can give connections to two services the same one, and a
// service asks by that address who is connected. It therefore stands for one
// connection only, among all nodes of the process.
var sources = sourceTable{held: map[string]*backendConn{}}

type sourceTable struct {
	mu   sync.Mutex
	held map[string]*backendConn
}

func (t *sourceTable) claim(c *backendConn) bool {
	key := addressKey(c.LocalAddr())
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.held[key] != nil {
		return false
	}
	t.held[key] = c
	return true
}

func (t *sourceTable) release(c *backendConn) {
	key := addressKey(c.LocalAddr())
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.held[key] == c {
		delete(t.held, key)
	}
}

// dialBackend connects until the local address belongs to no other connection.
func dialBackend(dial func() (*net.TCPConn, error), release func()) (*backendConn, error) {
	for range sourceAttempts {
		conn, err := dial()
		if err != nil {
			return nil, err
		}
		backend := &backendConn{conn, release}
		if sources.claim(backend) {
			return backend, nil
		}
		// Open until the end, or the system could hand out the same address again.
		defer conn.Close()
	}
	return nil, errFull
}

var errFull = errors.New("too many connections")

func dialLocal(ctx context.Context, address string) (*net.TCPConn, error) {
	resolved, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(resolved, "tcp", address)
	if err != nil {
		return nil, err
	}
	return conn.(*net.TCPConn), nil
}

// Expose publishes a port and forwards its connections to a local service.
func (n *Node) Expose(ctx context.Context, port uint16, local string) (io.Closer, *wire.Error) {
	address, err := parseLocal(local)
	if err != nil {
		return nil, err
	}
	var used atomic.Int32
	listener, err := n.listen(ctx, port, func(ctx context.Context) (net.Conn, error) {
		release := sync.OnceFunc(func() { used.Add(-1) })
		if used.Add(1) > maxExposed {
			release()
			return nil, errFull
		}
		conn, err := dialBackend(func() (*net.TCPConn, error) { return dialLocal(ctx, address) }, release)
		if err != nil {
			release()
			return nil, err
		}
		return conn, nil
	})
	if err != nil {
		return nil, err
	}
	probing, stop := context.WithCancel(n.ctx)
	e := &exposed{listener: listener, stop: stop, node: n}
	started := n.services.add(e) &&
		n.run(func() { n.serveExposed(listener) }) &&
		n.run(func() { n.probe(probing, service{wire.TCP, port}, address) })
	if !started {
		e.Close()
		return nil, cancelled()
	}
	return e, nil
}

func (n *Node) serveExposed(listener *Listener) {
	for {
		in, err := listener.Accept(nil)
		if err != nil {
			return
		}
		backend := in.Backend.(*backendConn)
		if !n.run(func() {
			// The entry has to go before the address can be used again.
			source, release := addressKey(backend.LocalAddr()), backend.release
			backend.release = sync.OnceFunc(func() {
				n.forget(source)
				release()
			})
			n.remember(source, addressKey(backend.RemoteAddr()), in.Peer)
			n.splice(in.Stream, backend, drainTime)
		}) {
			in.Stream.Close()
			backend.Close()
		}
	}
}

// probe keeps the network informed whether the local service answers.
func (n *Node) probe(ctx context.Context, s service, address string) {
	for {
		n.mu.Lock()
		silent := n.silent
		n.mu.Unlock()
		if !silent {
			limited, cancel := context.WithTimeout(ctx, probeTimeout)
			conn, err := dialLocal(limited, address)
			cancel()
			if err == nil {
				conn.Close()
			}
			if ctx.Err() == nil {
				n.setHealth(s, err == nil)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(probeInterval):
		}
	}
}

func addressKey(addr net.Addr) string {
	if tcp, ok := addr.(*net.TCPAddr); ok {
		return canonical(tcp.AddrPort())
	}
	return addr.String()
}

func canonical(address netip.AddrPort) string {
	return netip.AddrPortFrom(address.Addr().Unmap(), address.Port()).String()
}

// forwarded is the peer behind one local connection and the address that
// connection was made to.
type forwarded struct {
	peer *wire.Peer
	to   string
}

func (n *Node) remember(source, to string, peer *wire.Peer) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.whois) >= maxWhois {
		for stale := range n.whois {
			delete(n.whois, stale)
			break
		}
	}
	n.whois[source] = forwarded{peer, to}
}

func (n *Node) forget(source string) {
	n.mu.Lock()
	delete(n.whois, source)
	n.mu.Unlock()
}

// Whois tells which member is behind a connection an exposed service accepted.
// A valid local, the address the service accepted it on, has to match as well.
func (n *Node) Whois(source, local netip.AddrPort) (*wire.Peer, *wire.Error) {
	n.mu.Lock()
	entry := n.whois[canonical(source)]
	n.mu.Unlock()
	peer := entry.peer
	if peer == nil || local.IsValid() && canonical(local) != entry.to {
		return nil, wire.Errorf(wire.CodeNotFound, "No network peer is using the local address %s.", source).
			WithHint("Pass the local peer address accepted by your service; whois only tracks connections forwarded through an exposed TCP service.")
	}
	return peer, nil
}

// localListener accepts connections of local programs.
type localListener struct {
	net.Listener
	node *Node
	once sync.Once
}

func (l *localListener) Close() error {
	l.once.Do(func() {
		l.Listener.Close()
		l.node.services.remove(l)
	})
	return nil
}

// serveLocal runs a loopback listener with a bound on its connections.
// serve calls stop before it hands the connection to splice, which ends it by
// itself.
func (n *Node) serveLocal(listener net.Listener, limit int, serve func(conn *net.TCPConn, stop func() bool)) (*localListener, *wire.Error) {
	l := &localListener{Listener: listener, node: n}
	places := make(chan struct{}, limit)
	accept := func() {
		for {
			conn, err := listener.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				// Most likely out of descriptors, which passes.
				time.Sleep(100 * time.Millisecond)
				continue
			}
			select {
			case places <- struct{}{}:
			default:
				conn.Close()
				continue
			}
			if !n.run(func() {
				defer func() { <-places }()
				defer conn.Close()
				// A stopping node does not wait for local programs.
				local := conn.(*net.TCPConn)
				stop := context.AfterFunc(n.ctx, func() { closeSide(local, false) })
				defer stop()
				serve(local, stop)
			}) {
				conn.Close()
				<-places
			}
		}
	}
	if !n.services.add(l) || !n.run(accept) {
		l.Close()
		return nil, cancelled()
	}
	return l, nil
}

// Forward listens on a loopback port and carries its connections to a member.
// It returns the port it listens on.
func (n *Node) Forward(localPort uint16, target string, port uint16) (io.Closer, uint16, *wire.Error) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(localPort)})
	if err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
			return nil, 0, wire.Errorf(wire.CodeIoError, "Local port %d is already in use.", localPort).
				WithHint("Pick another local port, or stop the program already listening on it.")
		}
		return nil, 0, wire.Errorf(wire.CodeIoError, "Could not bind the local forward address: %v.", err)
	}
	l, failure := n.serveLocal(listener, forwardConnections, func(local *net.TCPConn, stop func() bool) {
		stream, err := n.Dial(n.ctx, target, port)
		if err != nil {
			closeSide(local, false)
			return
		}
		if stop() {
			n.splice(local, stream, 0)
		} else {
			stream.Close()
		}
	})
	if failure != nil {
		return nil, 0, failure
	}
	return l, uint16(listener.Addr().(*net.TCPAddr).Port), nil
}
