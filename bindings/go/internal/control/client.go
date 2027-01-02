// Package control keeps one node registered with its control plane and turns
// what the server pushes into verified network maps.
package control

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"crypto/tls"

	"latchet.dev/latchet/internal/egress"
	"latchet.dev/latchet/internal/identity"
	"latchet.dev/latchet/internal/statedir"
	"latchet.dev/latchet/internal/wire"
)

const (
	connectTimeout   = 5 * time.Second
	handshakeTimeout = 10 * time.Second
	requestTimeout   = 15 * time.Second
	pauseTimeout     = 2 * time.Second
	pingInterval     = 30 * time.Second
	idleTimeout      = 90 * time.Second
	firstRetrySpread = 5 * time.Second
	maxRetryDelay    = 60 * time.Second
	backupSticky     = 300 * time.Second
	primaryProbe     = 300 * time.Second
	primaryProbeEnv  = "LATCHET_CONTROL_PRIMARY_PROBE_SECS"
	resyncInterval   = time.Second
	maxResyncStreak  = 3
	firstFreeRequest = 4
)

// Config describes the control plane and this node.
type Config struct {
	// Endpoints lists the control addresses, the primary first.
	Endpoints []wire.Endpoint
	// Preferred is the address that worked last, when it is not the primary.
	Preferred *wire.Endpoint
	Trust     *Trust
	Identity  *identity.Identity
	Proxy     *egress.Proxy
	// Secret is sent with the first registration only.
	Secret    string
	Name      string
	Ephemeral bool
	Version   string
	// Lock is the signed admission grant and member declaration for a locked
	// network, sent with registration so the control plane can distribute it.
	Lock *wire.PeerLock
	// Handle receives every event, one at a time. It must not wait for a
	// request to this client.
	Handle func(Event)
}

// Event is one of the types below.
type Event any

// Connecting is sent before every attempt.
type Connecting struct{}

// Registered is sent when the server accepted this node.
type Registered struct {
	Registration *wire.Registration
	// Active is the address the node is connected to; Endpoints is the list it
	// will use from now on, the primary first.
	Active      wire.Endpoint
	Endpoints   []wire.Endpoint
	KeyExchange string
}

// Reconnecting is sent before the wait for the next attempt.
type Reconnecting struct {
	Attempt int
	Delay   time.Duration
	Code    string
}

// Paused is sent when the connection was closed on request.
type Paused struct{}

// Failed is the last event of a client that gave up.
type Failed struct {
	Err *wire.Error
	// Ended is set when a node that was a member lost its membership.
	Ended bool
}

// KeyPinned is sent when the server moved to the announced key.
type KeyPinned struct{ Key wire.NodeID }

// KeyWithdrawn is sent when the server no longer announces a new key.
type KeyWithdrawn struct{}

// KeyAnnounced is sent when the server announced a new key.
type KeyAnnounced struct{ Next statedir.NextKey }

// MapRejected is sent when the server's map cannot be used. Until the next
// map, this node cannot tell what is allowed.
type MapRejected struct{ Err *wire.Error }

// Client keeps one control connection.
type Client struct {
	config   Config
	commands chan command
	ctx      context.Context
	stop     context.CancelFunc
	done     chan struct{}

	mu      sync.Mutex
	paused  bool
	changed chan struct{}

	endpoints  []wire.Endpoint
	sticky     *wire.Endpoint
	stickyFrom time.Time
	registered bool
	probeEvery time.Duration
}

type reply struct {
	result wire.Object
	err    *wire.Error
}

type command struct {
	method string
	params any
	answer chan reply
}

// Start connects in the background.
func Start(config Config) *Client {
	c := &Client{
		config:     config,
		commands:   make(chan command),
		done:       make(chan struct{}),
		changed:    make(chan struct{}),
		endpoints:  unique(config.Endpoints),
		probeEvery: primaryProbe,
	}
	if seconds, err := strconv.Atoi(strings.TrimSpace(os.Getenv(primaryProbeEnv))); err == nil && seconds >= 1 && seconds <= 86400 {
		c.probeEvery = time.Duration(seconds) * time.Second
	}
	if p := config.Preferred; p != nil && *p != c.endpoints[0] && slices.Contains(c.endpoints, *p) {
		c.sticky, c.stickyFrom = p, time.Now()
	}
	c.ctx, c.stop = context.WithCancel(context.Background())
	go func() {
		defer close(c.done)
		c.run()
	}()
	return c
}

func unique(endpoints []wire.Endpoint) []wire.Endpoint {
	var out []wire.Endpoint
	for _, endpoint := range endpoints {
		if !slices.Contains(out, endpoint) {
			out = append(out, endpoint)
		}
	}
	return out
}

// Stop ends the client and waits for it.
func (c *Client) Stop() {
	c.stop()
	<-c.done
}

// SetPaused closes the control connection until it is called with false.
func (c *Client) SetPaused(paused bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.paused != paused {
		c.paused = paused
		close(c.changed)
		c.changed = make(chan struct{})
	}
}

// gate returns whether the client is paused and a channel that is closed when
// that changes.
func (c *Client) gate() (bool, <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.paused, c.changed
}

// Request sends one request over the control connection.
func (c *Client) Request(ctx context.Context, method string, params any) (wire.Object, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	timer := time.NewTimer(requestTimeout)
	defer timer.Stop()
	answer := make(chan reply, 1)
	stopped := func() error {
		return wire.Errorf(wire.CodeControlUnavailable, "The control client is not running.")
	}
	late := func() error {
		return wire.Errorf(wire.CodeTimeout, "The control server did not answer within 15 seconds.")
	}
	select {
	case c.commands <- command{method, params, answer}:
	case <-timer.C:
		return nil, late()
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, stopped()
	}
	select {
	case r := <-answer:
		if r.err != nil {
			return nil, r.err
		}
		return r.result, nil
	case <-timer.C:
		return nil, late()
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, stopped()
	}
}

func unavailable() *wire.Error {
	return wire.Errorf(wire.CodeControlUnavailable, "The control connection ended before the request was answered.")
}

// ended says how one connection finished.
type ended struct {
	stopped, paused, registered bool
	permanent                   *wire.Error
	code                        string
	// staged is an open connection to the primary to continue with.
	staged *transport
}

type transport struct {
	endpoint    wire.Endpoint
	conn        *tls.Conn
	key         wire.NodeID
	keyExchange string
}

func (c *Client) run() {
	attempt := 0
	var staged *transport
	for {
		paused, changed := c.gate()
		if paused {
			attempt = 0
			c.config.Handle(Paused{})
			if !c.wait(nil, changed) {
				return
			}
			continue
		}
		if staged == nil {
			c.config.Handle(Connecting{})
		}
		end := c.connect(staged, changed)
		staged = end.staged
		switch {
		case end.stopped:
			return
		case end.permanent != nil:
			ended := c.registered && (end.permanent.Code == wire.CodeNodeRemoved || end.permanent.Code == wire.CodeNodeExpired)
			c.config.Handle(Failed{Err: end.permanent, Ended: ended})
			return
		case end.paused || staged != nil:
			attempt = 0
			continue
		case end.registered:
			attempt = 1
		default:
			attempt++
		}
		if paused, _ := c.gate(); paused {
			continue
		}
		delay := retryDelay(attempt)
		c.config.Handle(Reconnecting{Attempt: attempt, Delay: delay, Code: end.code})
		timer := time.NewTimer(delay)
		alive := c.wait(timer.C, changed)
		timer.Stop()
		if !alive {
			return
		}
	}
}

// wait refuses requests until one of the channels fires. It returns false when
// the client was stopped.
func (c *Client) wait(timer <-chan time.Time, changed <-chan struct{}) bool {
	for {
		select {
		case <-c.ctx.Done():
			return false
		case <-timer:
			return true
		case <-changed:
			return true
		case request := <-c.commands:
			request.answer <- reply{err: unavailable()}
		}
	}
}

// retryDelay spreads the first retry, so that the nodes of a restarted server
// do not come back at once, and doubles the wait from the second on.
func retryDelay(attempt int) time.Duration {
	if attempt <= 1 {
		return time.Duration(rand.Int64N(int64(firstRetrySpread)))
	}
	base := time.Second << min(attempt-2, 6)
	delay := base*8/10 + time.Duration(rand.Int64N(int64(base*4/10)))
	return min(delay, maxRetryDelay)
}

func (c *Client) order() []wire.Endpoint {
	if c.sticky != nil && time.Since(c.stickyFrom) < backupSticky && slices.Contains(c.endpoints, *c.sticky) {
		return unique(append([]wire.Endpoint{*c.sticky}, c.endpoints...))
	}
	c.sticky = nil
	return c.endpoints
}

func (c *Client) stick(endpoint wire.Endpoint) {
	if slices.Contains(c.endpoints, endpoint) {
		c.sticky, c.stickyFrom = &endpoint, time.Now()
	}
}

func (c *Client) dial(ctx context.Context, endpoint wire.Endpoint) (*transport, error) {
	connectCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	raw, err := c.config.Proxy.Dial(connectCtx, endpoint.Host, endpoint.Port)
	if err != nil {
		return nil, err
	}
	// An address literal is no valid server name, and the server ignores the
	// name either way.
	name := endpoint.Host
	if ip, err := netip.ParseAddr(name); err == nil && ip.Is4() {
		name = wire.DomainSuffix
	}
	t := &transport{endpoint: endpoint}
	accepted := c.config.Trust.Accepted(Now())
	conn := tls.Client(raw, c.config.Identity.Client(wire.ControlALPN, name, func(key wire.NodeID) error {
		if !slices.Contains(accepted, key) {
			return identity.ErrUntrusted
		}
		t.key = key
		return nil
	}))
	handshakeCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	if err := conn.HandshakeContext(handshakeCtx); err != nil {
		raw.Close()
		return nil, err
	}
	t.conn = conn
	t.keyExchange = identity.KeyExchange(conn.ConnectionState())
	return t, nil
}

// connect opens one connection and serves it until it ends.
func (c *Client) connect(staged *transport, changed <-chan struct{}) ended {
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	t := staged
	primaryFailed := false
	if t == nil {
		dialCtx, stopDialing := context.WithCancel(ctx)
		go func() {
			select {
			case <-changed:
				stopDialing()
			case <-dialCtx.Done():
			}
		}()
		untrusted := false
		for _, endpoint := range c.order() {
			var err error
			if t, err = c.dial(dialCtx, endpoint); err == nil {
				break
			}
			untrusted = untrusted || errors.Is(err, identity.ErrUntrusted)
			primaryFailed = primaryFailed || endpoint == c.endpoints[0]
		}
		stopDialing()
		if c.ctx.Err() != nil {
			if t != nil {
				t.conn.Close()
			}
			return ended{stopped: true}
		}
		if t == nil {
			if !untrusted {
				return ended{code: wire.CodeControlUnavailable}
			}
			// A network that inspects connections can answer for the server for
			// a while, so only a node that is just joining gives up.
			if c.config.Secret != "" {
				return ended{permanent: KeyChanged()}
			}
			return ended{code: wire.CodeServerKeyChanged}
		}
	}
	defer t.conn.Close()
	// Stopping must also end a read or write that is under way.
	defer context.AfterFunc(ctx, func() { t.conn.NetConn().Close() })()
	if c.config.Trust.Pin(t.key) {
		c.config.Handle(KeyPinned{t.key})
	}
	if t.conn.ConnectionState().NegotiatedProtocol != wire.ControlALPN {
		return ended{permanent: wire.Errorf(wire.CodeVersionUnsupported,
			"This node runs Latchet %s (protocol %d). The control plane is too old to speak the protocol of this node.",
			c.config.Version, wire.ProtocolVersion)}
	}
	s := &session{client: c, ctx: ctx, transport: t, primaryFailed: primaryFailed}
	return s.serve(changed)
}

// KeyChanged says that the server's key is not one this node knows.
func KeyChanged() *wire.Error {
	return wire.Errorf(wire.CodeServerKeyChanged,
		"The server presented a key this node does not trust, so the network has rotated its server key.").
		WithHint("Try another network, as this one may inspect connections. If the server was set up again, use a new join key.")
}

// permanent lists the refusals that a retry cannot change.
func permanent(code string) bool {
	switch code {
	case wire.CodeJoinSecretInvalid, wire.CodeJoinSecretExpired, wire.CodeJoinSecretRevoked, wire.CodeJoinSecretExhausted,
		wire.CodeInvalidJoinToken, wire.CodeNodeRemoved, wire.CodeNodeExpired, wire.CodeNodeLimit,
		wire.CodeVersionUnsupported, wire.CodeNameTaken,
		wire.CodeNodeKeyInUse:
		return true
	}
	return false
}

type registerParams struct {
	JoinSecret string         `json:"join_secret,omitempty"`
	Name       string         `json:"name,omitempty"`
	Hostname   string         `json:"hostname"`
	OS         string         `json:"os"`
	Arch       string         `json:"arch"`
	Version    string         `json:"version"`
	Ephemeral  bool           `json:"ephemeral,omitempty"`
	Protocol   int            `json:"protocol"`
	Lock       *wire.PeerLock `json:"lock,omitempty"`
}

func hostname() string {
	name, err := os.Hostname()
	if err != nil || name == "" || len(name) > wire.MaxHostname ||
		strings.ContainsFunc(name, func(c rune) bool { return c < 0x21 || c > 0x7e }) {
		return "unknown"
	}
	return name
}

func platform() (system, arch string) {
	system, arch = "other", "other"
	switch runtime.GOOS {
	case "linux", "windows":
		system = runtime.GOOS
	case "darwin":
		system = "macos"
	}
	switch runtime.GOARCH {
	case "amd64":
		arch = "x86_64"
	case "arm64":
		arch = "aarch64"
	case "arm":
		arch = "armv7"
	case "386":
		arch = "x86"
	}
	return system, arch
}

// session is one registered connection.
type session struct {
	client        *Client
	ctx           context.Context
	transport     *transport
	primaryFailed bool
	messages      chan received
	nextID        uint64
	pending       map[uint64]pending
	view          view
	streak        int
	lastResync    time.Time
	lastMessage   time.Time
	// registered is set once this connection registered. Only that resets the
	// wait between attempts.
	registered bool
}

type received struct {
	message *wire.Message
	err     error
}

type pending struct {
	answer   chan reply
	deadline time.Time
	logout   bool
}

func (s *session) read() {
	defer close(s.messages)
	for {
		payload, err := wire.ReadFrame(s.transport.conn)
		var message *wire.Message
		if err == nil {
			message, err = wire.DecodeMessage(payload)
		}
		select {
		case s.messages <- received{message, err}:
		case <-s.ctx.Done():
			return
		}
		if err != nil {
			return
		}
	}
}

func (s *session) write(id uint64, method string, params any) error {
	frame, err := wire.EncodeRequest(id, method, params)
	if err != nil {
		return err
	}
	s.transport.conn.SetWriteDeadline(time.Now().Add(requestTimeout))
	_, err = s.transport.conn.Write(frame)
	return err
}

// failure classifies what ended a connection.
func (s *session) failure(err error) ended {
	code := wire.CodeControlUnavailable
	if errors.Is(err, wire.ErrFrame) {
		code = wire.CodeInvalidRequest
	}
	return ended{registered: s.registered, code: code}
}

// ask sends one of the first requests and waits for its answer. Nothing else
// is under way yet, so any other message breaks the protocol.
func (s *session) ask(id uint64, method string, params any) (wire.Object, *wire.Error, error) {
	if err := s.write(id, method, params); err != nil {
		return nil, nil, err
	}
	timer := time.NewTimer(requestTimeout)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			return nil, nil, context.DeadlineExceeded
		case r, open := <-s.messages:
			if !open {
				return nil, nil, io.ErrUnexpectedEOF
			}
			if r.err != nil {
				return nil, nil, r.err
			}
			problem, _ := r.message.Event.(*wire.Error)
			switch m := r.message; {
			case m.ID == id:
				return m.Result, m.Err, nil
			case m.ID > 1 && m.ID < id:
				// The answer to a request that was not waited for.
			case problem != nil && method == "watch_netmap" && permanent(problem.Code):
				return nil, problem, nil
			default:
				return nil, nil, wire.ErrFrame
			}
		}
	}
}

func (s *session) serve(changed <-chan struct{}) ended {
	c := s.client
	s.messages = make(chan received)
	// The reader leaves when the connection closes or the context ends; both
	// happen on every way out of here.
	defer func() {
		s.transport.conn.NetConn().Close()
		for range s.messages {
		}
	}()
	go s.read()

	system, arch := platform()
	params := registerParams{
		JoinSecret: c.config.Secret, Hostname: hostname(), OS: system, Arch: arch,
		Version: c.config.Version, Ephemeral: c.config.Ephemeral, Protocol: wire.ProtocolVersion,
		Lock: c.config.Lock,
	}
	c.config.Secret = ""
	if !c.registered {
		params.Name = c.config.Name
	}
	result, refused, err := s.ask(1, "register", params)
	if err != nil {
		return s.end(err)
	}
	if refused != nil {
		// A node that is refused for lack of room has no use for a retry without
		// its key, which would hide the reason.
		if permanent(refused.Code) || refused.Code == wire.CodeResourceLimit && params.JoinSecret != "" {
			return ended{permanent: refused}
		}
		if refused.Code == wire.CodeRateLimited {
			// The key was not looked at.
			c.config.Secret = params.JoinSecret
		}
		return ended{code: refused.Code}
	}
	registration, err := wire.DecodeRegistration(result)
	if err != nil {
		return s.failure(err)
	}
	c.registered, s.registered = true, true
	active := s.transport.endpoint
	if len(registration.Endpoints) > 0 {
		c.endpoints = unique(registration.Endpoints)
	}
	primary := c.endpoints[0]
	switch {
	case active == primary || !slices.Contains(c.endpoints, active):
		c.sticky = nil
	case s.primaryFailed || c.sticky == nil || *c.sticky != active:
		// A short disconnect from the same backup does not extend its time, or a
		// node would never look at the primary again.
		c.stick(active)
	}
	c.config.Handle(Registered{Registration: registration, Active: active, Endpoints: slices.Clone(c.endpoints),
		KeyExchange: s.transport.keyExchange})

	// Standby routers are asked for before the first map, so it carries them.
	// A server without them answers unknown_method, and either answer comes
	// before that of the next request.
	if err := s.write(2, "accept_route_standby", nil); err != nil {
		return s.end(err)
	}
	if _, refused, err = s.ask(3, "watch_netmap", nil); err != nil {
		return s.end(err)
	}
	if refused != nil {
		if permanent(refused.Code) {
			return ended{permanent: refused}
		}
		return ended{registered: true, code: refused.Code}
	}
	return s.loop(changed, primary)
}

// end is failure, unless the client itself closed the connection.
func (s *session) end(err error) ended {
	if s.ctx.Err() != nil {
		return ended{stopped: true}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ended{registered: s.registered, code: wire.CodeTimeout}
	}
	return s.failure(err)
}

func (s *session) loop(changed <-chan struct{}, primary wire.Endpoint) ended {
	c := s.client
	s.nextID = firstFreeRequest
	s.pending = map[uint64]pending{}
	s.view = view{self: c.config.Identity.ID}
	defer func() {
		for _, p := range s.pending {
			if p.answer != nil {
				p.answer <- reply{err: unavailable()}
			}
		}
	}()
	now := time.Now()
	s.lastMessage = now
	nextPing := now.Add(pingInterval)
	probe := s.transport.endpoint != primary
	nextProbe := now.Add(c.probeEvery)
	var probed chan *transport
	probeCtx, stopProbe := context.WithCancel(s.ctx)
	defer func() {
		stopProbe()
		if probed != nil {
			if t := <-probed; t != nil {
				t.conn.Close()
			}
		}
	}()
	timer := time.NewTimer(pingInterval)
	defer timer.Stop()
	loggingOut := false
	for {
		wake := nextPing
		earlier := func(at time.Time) {
			if at.Before(wake) {
				wake = at
			}
		}
		earlier(s.lastMessage.Add(idleTimeout))
		for _, p := range s.pending {
			earlier(p.deadline)
		}
		if s.view.count > 0 {
			earlier(s.view.deadline)
		}
		if probe && probed == nil {
			earlier(nextProbe)
		}
		timer.Reset(time.Until(wake) + time.Millisecond)
		select {
		case <-s.ctx.Done():
			return ended{stopped: true}
		case <-changed:
			s.pause()
			return ended{paused: true}
		case r, open := <-s.messages:
			if !open {
				return s.end(io.ErrUnexpectedEOF)
			}
			if r.err != nil {
				return s.end(r.err)
			}
			s.lastMessage = time.Now()
			if r.message.ID != 0 {
				if s.resolve(r.message) {
					return ended{stopped: true}
				}
			} else if end := s.event(r.message); end != nil {
				return *end
			}
		case request := <-c.commands:
			if len(s.pending) >= wire.MaxInflightRequests {
				request.answer <- reply{err: wire.NewError(wire.CodeRateLimited)}
				continue
			}
			logout := request.method == "logout"
			if logout {
				loggingOut = true
				stopProbe()
			}
			if err := s.send(request.method, request.params, request.answer, logout); err != nil {
				return s.end(err)
			}
		case t := <-probed:
			probed = nil
			nextProbe = time.Now().Add(c.probeEvery)
			if t != nil && !loggingOut && t.conn.ConnectionState().NegotiatedProtocol == wire.ControlALPN {
				return ended{staged: t}
			}
			if t != nil {
				t.conn.Close()
			}
			// The primary is still away, so the backup keeps its turn.
			c.stick(s.transport.endpoint)
		case <-timer.C:
			now := time.Now()
			if now.Sub(s.lastMessage) >= idleTimeout {
				return s.end(context.DeadlineExceeded)
			}
			for _, p := range s.pending {
				if !now.Before(p.deadline) {
					return s.end(context.DeadlineExceeded)
				}
			}
			if s.view.expire(now) == resync {
				if end := s.resync(); end != nil {
					return *end
				}
			}
			if !now.Before(nextPing) {
				nextPing = now.Add(pingInterval)
				// A full connection skips the ping: the requests that fill it have
				// deadlines of their own.
				if len(s.pending) < wire.MaxInflightRequests {
					if err := s.send("ping", nil, nil, false); err != nil {
						return s.end(err)
					}
				}
			}
			if probe && probed == nil && !loggingOut && !now.Before(nextProbe) {
				probed = make(chan *transport, 1)
				go func(out chan<- *transport) {
					t, err := c.dial(probeCtx, primary)
					if err != nil {
						t = nil
					}
					out <- t
				}(probed)
			}
		}
	}
}

func (s *session) send(method string, params any, answer chan reply, logout bool) error {
	id := s.nextID
	s.nextID++
	s.pending[id] = pending{answer: answer, deadline: time.Now().Add(requestTimeout), logout: logout}
	return s.write(id, method, params)
}

// resolve hands an answer to its request. It returns true after a logout.
func (s *session) resolve(m *wire.Message) bool {
	p, waiting := s.pending[m.ID]
	if !waiting {
		return false
	}
	delete(s.pending, m.ID)
	if p.answer != nil {
		p.answer <- reply{m.Result, m.Err}
	}
	return p.logout && m.Err == nil
}

// pause tells the server that this node leaves on purpose.
func (s *session) pause() {
	id := s.nextID
	if s.write(id, "pause", nil) != nil {
		return
	}
	timer := time.NewTimer(pauseTimeout)
	defer timer.Stop()
	for {
		select {
		case r, open := <-s.messages:
			if !open || r.err != nil || r.message.ID == id {
				return
			}
		case <-timer.C:
			return
		case <-s.ctx.Done():
			return
		}
	}
}

func (s *session) event(m *wire.Message) *ended {
	handle := s.client.config.Handle
	reject := func(message string) {
		handle(MapRejected{wire.Errorf(wire.CodeNetmapInvalid, "%s", message)})
	}
	if m.Invalid {
		s.view.interrupted()
		reject("The network map is not valid.")
		return nil
	}
	var result outcome
	switch event := m.Event.(type) {
	case *wire.Netmap:
		s.view.interrupted()
		result = s.view.full(event)
	case *wire.Delta:
		s.view.interrupted()
		result = s.view.delta(event)
	case *wire.Part:
		result = s.view.part(event, time.Now())
	case *wire.Error:
		s.view.interrupted()
		if permanent(event.Code) {
			return &ended{permanent: event}
		}
		handle(MapRejected{event})
		return nil
	default:
		result = s.view.interrupted()
	}
	switch result {
	case applied:
		s.streak = 0
		if problem := s.verify(s.view.current); problem != "" {
			reject(problem)
			// The next delta would build on a map this node did not accept.
			s.view.resync()
			return s.resync()
		}
		handle(s.view.current)
	case rejected:
		reject("The network map cannot be used by this node.")
	case resync:
		return s.resync()
	case waiting:
		return s.requestMap()
	}
	return nil
}

func (s *session) verify(m *wire.Netmap) string {
	trust := s.client.config.Trust
	switch {
	case m.Self != s.client.config.Identity.ID:
		return "The network map belongs to another node."
	case m.Ticket.Node != m.Self:
		return "The relay ticket belongs to another node."
	case !trust.VerifiesTicket(m.Ticket, Now()):
		return "The relay ticket is not signed by this network's server key."
	}
	if next := trust.Announce(m.KeyNext); next != nil {
		s.client.config.Handle(KeyAnnounced{*next})
	} else if m.KeyNext == nil && trust.Withdraw(m.Ticket, Now()) {
		s.client.config.Handle(KeyWithdrawn{})
	}
	return ""
}

func (s *session) resync() *ended {
	if s.streak++; s.streak > maxResyncStreak {
		return &ended{registered: true, code: wire.CodeNetmapInvalid}
	}
	return s.requestMap()
}

func (s *session) requestMap() *ended {
	if time.Since(s.lastResync) < resyncInterval || len(s.pending) >= wire.MaxInflightRequests {
		return nil
	}
	s.lastResync = time.Now()
	if err := s.send("netmap_resync", nil, nil, false); err != nil {
		end := s.end(err)
		return &end
	}
	return nil
}
