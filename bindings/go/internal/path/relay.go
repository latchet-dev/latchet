package path

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"latchet.dev/latchet/internal/identity"
	"latchet.dev/latchet/internal/wire"
)

const (
	relayQueue        = 256
	relayDeferred     = 16
	relayAttempts     = 3
	relayAnswer       = time.Second
	relayBackoff      = 2 * time.Second
	relayConnect      = 10 * time.Second
	relayRetryUDP     = 60 * time.Second
	relayStagger      = 250 * time.Millisecond
	relayMissedMax    = 3
	relayReauthWindow = 10 * 60
	relayReauthPause  = 5 * time.Second
	relayTCPAttempt   = 3 * time.Second
)

// relaySession is an authenticated session with one relay.
type relaySession struct {
	addr      netip.AddrPort // zero over TCP
	tcp       *tcpLink
	keepalive time.Duration
	observed  netip.AddrPort
	rtt       time.Duration
	expires   uint64
}

// relayClient keeps a session with one relay: over UDP when that works, over
// TCP otherwise.
type relayClient struct {
	layer  *Layer
	relay  wire.Relay
	cancel context.CancelFunc
	// in carries the relay's UDP messages except forwarded datagrams.
	in chan any
	// heard counts forwarded datagrams; they prove the session alive as well as
	// an answered keepalive does.
	heard atomic.Uint64

	mu       sync.Mutex
	session  *relaySession
	deferred [][]byte
}

func startRelay(l *Layer, relay wire.Relay) *relayClient {
	ctx, cancel := context.WithCancel(l.ctx)
	c := &relayClient{layer: l, relay: relay, cancel: cancel, in: make(chan any, relayQueue)}
	l.tasks.Add(1)
	go func() {
		defer l.tasks.Done()
		c.run(ctx)
	}()
	return c
}

func (c *relayClient) serves(relay *wire.Relay) bool {
	return c.relay.Key == relay.Key && slices.Equal(c.relay.UDP, relay.UDP) && slices.Equal(c.relay.TCP, relay.TCP)
}

func (c *relayClient) ready() *relaySession {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session
}

// send forwards one datagram. Before a session exists the latest few wait for
// it, so the first packets of a dial are not lost.
func (c *relayClient) send(peer wire.NodeID, payload []byte) {
	if len(payload) == 0 || len(payload) > wire.MaxRelayPayload {
		return
	}
	message := wire.AppendSend(make([]byte, 0, wire.RelaySendHeader+len(payload)), nonce(), peer, payload)
	c.mu.Lock()
	session := c.session
	if session == nil {
		if len(c.deferred) >= relayDeferred {
			c.deferred = append(c.deferred[:0], c.deferred[1:]...)
		}
		c.deferred = append(c.deferred, message)
	}
	c.mu.Unlock()
	if session != nil {
		c.write(session, message)
	}
}

func (c *relayClient) write(session *relaySession, message []byte) {
	if session.tcp != nil {
		session.tcp.send(message)
		return
	}
	c.layer.writeUDP(message, session.addr)
}

func (c *relayClient) set(session *relaySession) {
	c.mu.Lock()
	c.session = session
	waiting := c.deferred
	c.deferred = nil
	c.mu.Unlock()
	if session != nil {
		for _, message := range waiting {
			c.write(session, message)
		}
	}
	c.layer.wakeLoop()
}

func (c *relayClient) run(ctx context.Context) {
	defer c.set(nil)
	for ctx.Err() == nil {
		session := c.authenticate(ctx)
		for session != nil {
			c.set(session)
			next := c.serve(ctx, session)
			if session.tcp != nil {
				session.tcp.close()
			}
			if next == nil {
				c.set(nil)
			}
			session = next
		}
		sleep(ctx, relayBackoff)
	}
}

func (c *relayClient) authenticate(ctx context.Context) *relaySession {
	// UDP cannot leave through an HTTP or SOCKS proxy.
	if c.layer.config.Proxy == nil {
		for attempt := range relayAttempts {
			if len(c.relay.UDP) == 0 || ctx.Err() != nil {
				break
			}
			session, refused := c.udpHandshake(ctx, c.relay.UDP[attempt%len(c.relay.UDP)])
			if session != nil || refused {
				return session
			}
		}
	}
	if len(c.relay.TCP) == 0 || ctx.Err() != nil {
		return nil
	}
	return c.tcpSession(ctx)
}

// handshake authenticates over any link. refused reports that the relay, or the
// ticket this node holds, rules the session out for now.
func (c *relayClient) handshake(ctx context.Context, answer time.Duration, in <-chan any, send func([]byte)) (session *relaySession, refused bool) {
	relay, local := c.relay.Key, c.layer.config.Identity.ID
	hello := nonce()
	started := time.Now()
	send(wire.AppendHello(nil, hello, local))
	challenge, _ := await(ctx, answer, in, func(m any) (*wire.Challenge, bool) {
		challenge, ok := m.(*wire.Challenge)
		return challenge, ok && challenge.Nonce == hello
	})
	if challenge == nil {
		return nil, false
	}
	rtt := time.Since(started)
	ticket, ok := c.layer.currentTicket()
	// A ticket this node cannot verify did not come from its server.
	if !ok || !c.layer.config.VerifiesTicket(ticket) {
		return nil, true
	}
	auth := nonce()
	signature := c.layer.config.Identity.Sign(wire.AuthInput(challenge.Cookie, relay, auth))
	send(wire.AppendAuth(nil, auth, local, challenge.Cookie, ticket, signature))
	accepted, answered := await(ctx, 2*answer, in, func(m any) (*wire.AuthOK, bool) {
		switch m := m.(type) {
		case *wire.AuthOK:
			return m, m.Nonce == auth && m.Verify(local, relay)
		case *wire.AuthErr:
			return nil, m.Nonce == auth
		}
		return nil, false
	})
	if accepted == nil {
		return nil, answered
	}
	return &relaySession{
		keepalive: time.Duration(accepted.KeepaliveSecs) * time.Second,
		observed:  accepted.Observed,
		rtt:       rtt,
		expires:   ticket.Expires,
	}, false
}

// await reads messages until one matches, and reports whether one did.
func await[T any](ctx context.Context, limit time.Duration, in <-chan any, match func(any) (T, bool)) (T, bool) {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	var none T
	for {
		select {
		case <-ctx.Done():
			return none, false
		case <-timer.C:
			return none, false
		case m, open := <-in:
			if !open {
				return none, false
			}
			if value, ok := match(m); ok {
				return value, true
			}
		}
	}
}

func (c *relayClient) udpHandshake(ctx context.Context, addr netip.AddrPort) (*relaySession, bool) {
	session, refused := c.handshake(ctx, relayAnswer, c.in, func(m []byte) { c.layer.writeUDP(m, addr) })
	if session != nil {
		session.addr = addr
	}
	return session, refused
}

func (c *relayClient) tcpSession(ctx context.Context) *relaySession {
	link := c.connect(ctx)
	if link == nil {
		return nil
	}
	session, _ := c.handshake(ctx, relayAnswer, link.in, link.send)
	if session == nil {
		link.close()
		return nil
	}
	session.tcp = link
	return session
}

// connect tries the relay's TCP addresses with a small delay between them and
// keeps the first that completes TLS with the relay's key.
func (c *relayClient) connect(ctx context.Context) *tcpLink {
	ctx, cancel := context.WithTimeout(ctx, relayConnect)
	defer cancel()
	links := make(chan *tcpLink)
	for i, addr := range c.relay.TCP {
		c.layer.tasks.Add(1)
		go func() {
			defer c.layer.tasks.Done()
			sleep(ctx, time.Duration(i)*relayStagger)
			var link *tcpLink
			if ctx.Err() == nil {
				link = c.dialTCP(ctx, addr)
			}
			select {
			case links <- link:
			case <-ctx.Done():
				if link != nil {
					link.close()
				}
			}
		}()
	}
	for range c.relay.TCP {
		select {
		case link := <-links:
			if link != nil {
				return link
			}
		case <-ctx.Done():
			return nil
		}
	}
	return nil
}

func (c *relayClient) dialTCP(ctx context.Context, addr netip.AddrPort) *tcpLink {
	conn, err := c.layer.config.Proxy.Dial(ctx, addr.Addr().String(), addr.Port())
	if err != nil {
		return nil
	}
	secure := tls.Client(conn, identity.Anonymous(wire.RelayALPN, "node", identity.Only(c.relay.Key)))
	if secure.HandshakeContext(ctx) != nil || secure.ConnectionState().NegotiatedProtocol != wire.RelayALPN {
		conn.Close()
		return nil
	}
	return newTCPLink(c, secure)
}

// serve keeps a session alive until it fails, and returns the session that
// replaces it, if any.
func (c *relayClient) serve(ctx context.Context, session *relaySession) *relaySession {
	in := (<-chan any)(c.in)
	var gone <-chan struct{}
	if session.tcp != nil {
		in, gone = session.tcp.in, session.tcp.gone
	}
	timer := time.NewTimer(session.keepalive)
	defer timer.Stop()
	reauth := time.NewTicker(relayReauthPause)
	defer reauth.Stop()

	// While the session runs over TCP, UDP is tried again now and then.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	switched := make(chan *relaySession, 1)
	if session.tcp != nil && c.layer.config.Proxy == nil && len(c.relay.UDP) > 0 {
		done := make(chan struct{})
		defer func() { cancel(); <-done }()
		go func() {
			defer close(done)
			for next := 0; ; next++ {
				sleep(ctx, relayRetryUDP)
				if ctx.Err() != nil {
					return
				}
				if found, _ := c.udpHandshake(ctx, c.relay.UDP[next%len(c.relay.UDP)]); found != nil {
					switched <- found
					return
				}
			}
		}()
	}

	missed := 0
	heard := c.heard.Load()
	var asked wire.Nonce
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-gone:
			return nil
		case found := <-switched:
			return found
		case m, open := <-in:
			if !open {
				return nil
			}
			if ack, ok := m.(wire.KeepaliveAck); ok && ack.Nonce == asked {
				missed = 0
			}
		case <-timer.C:
			if now := c.heard.Load(); now != heard {
				heard, missed = now, 0
			}
			if missed++; missed >= relayMissedMax {
				return nil
			}
			asked = nonce()
			c.write(session, wire.AppendKeepalive(nil, asked))
			timer.Reset(session.keepalive)
		case <-reauth.C:
			if !c.reauthDue(session.expires) {
				continue
			}
			// Only a node the server still sends maps to has a later ticket,
			// so a removed one cannot extend its access.
			answer := relayAnswer
			if session.tcp != nil {
				answer = relayTCPAttempt
			}
			renewed, _ := c.handshake(ctx, answer, in, func(m []byte) { c.write(session, m) })
			if renewed == nil {
				if session.tcp != nil {
					return nil
				}
				continue
			}
			renewed.addr, renewed.tcp = session.addr, session.tcp
			session, missed = renewed, 0
			c.set(session)
			timer.Reset(session.keepalive)
		}
	}
}

func (c *relayClient) reauthDue(expires uint64) bool {
	ticket, ok := c.layer.currentTicket()
	return ok && ticket.Expires > expires && expires <= unixNow()+relayReauthWindow
}

var errRelayMessage = errors.New("the relay sent a message of a forbidden size")

// tcpLink frames relay messages over TLS.
type tcpLink struct {
	conn net.Conn
	in   chan any
	out  chan []byte
	gone chan struct{}
	once sync.Once
}

func newTCPLink(c *relayClient, conn net.Conn) *tcpLink {
	t := &tcpLink{conn: conn, in: make(chan any, 64), out: make(chan []byte, relayQueue), gone: make(chan struct{})}
	c.layer.tasks.Add(2)
	go func() {
		defer c.layer.tasks.Done()
		defer t.close()
		t.read(c)
	}()
	go func() {
		defer c.layer.tasks.Done()
		defer t.close()
		t.write()
	}()
	return t
}

func (t *tcpLink) close() {
	t.once.Do(func() {
		close(t.gone)
		t.conn.Close()
	})
}

// send queues one message. A full queue drops it, like a congested network
// would.
func (t *tcpLink) send(message []byte) {
	select {
	case t.out <- message:
	default:
	}
}

func (t *tcpLink) write() {
	out := bufio.NewWriterSize(t.conn, 16<<10)
	var size [2]byte
	for {
		var message []byte
		select {
		case <-t.gone:
			return
		case message = <-t.out:
		}
		binary.BigEndian.PutUint16(size[:], uint16(len(message)))
		out.Write(size[:])
		out.Write(message)
		if len(t.out) == 0 && out.Flush() != nil {
			return
		}
	}
}

func (t *tcpLink) read(c *relayClient) {
	in := bufio.NewReaderSize(t.conn, 16<<10)
	for {
		message, err := readRelayMessage(in)
		if err != nil {
			return
		}
		if recv, ok := message.(wire.Recv); ok {
			c.heard.Add(1)
			c.layer.injectRelayed(recv)
			continue
		}
		select {
		case t.in <- message:
		default:
		}
	}
}

// readRelayMessage reads one message behind its two length bytes.
func readRelayMessage(in io.Reader) (any, error) {
	var size [2]byte
	if _, err := io.ReadFull(in, size[:]); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(size[:]))
	if length == 0 || length > wire.MaxRelayTCPMessage {
		return nil, errRelayMessage
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(in, data); err != nil {
		return nil, err
	}
	return wire.DecodeRelay(data)
}

func nonce() (n wire.Nonce) {
	rand.Read(n[:])
	return n
}

func sleep(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

// sendAll forwards packets of one size, the last one possibly shorter.
func (c *relayClient) sendAll(peer wire.NodeID, data []byte, size int) {
	session := c.ready()
	if session == nil || session.tcp != nil || size == len(data) {
		for len(data) > 0 {
			n := min(size, len(data))
			c.send(peer, data[:n])
			data = data[n:]
		}
		return
	}
	packets := (len(data) + size - 1) / size
	batch := make([]byte, 0, len(data)+packets*wire.RelaySendHeader)
	for len(data) > 0 {
		n := min(size, len(data))
		batch = wire.AppendSend(batch, nonce(), peer, data[:n])
		data = data[n:]
	}
	c.layer.socket.write(batch, wire.RelaySendHeader+size, session.addr)
}
