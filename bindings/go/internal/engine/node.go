// Package engine is a complete node: it joins a network, keeps its control
// connection, and carries TCP connections and UDP datagrams between the
// application and the other members.
package engine

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"latchet.dev/latchet/internal/control"
	"latchet.dev/latchet/internal/egress"
	"latchet.dev/latchet/internal/identity"
	"latchet.dev/latchet/internal/lock"
	"latchet.dev/latchet/internal/path"
	"latchet.dev/latchet/internal/session"
	"latchet.dev/latchet/internal/statedir"
	"latchet.dev/latchet/internal/wire"
)

const (
	startupTimeout  = 30 * time.Second
	shutdownDefault = 2 * time.Second
	logoutTimeout   = 5 * time.Second
	maxSecretFlips  = 2
)

// Config describes one node.
type Config struct {
	// JoinKey is a join key in either form, or empty for a saved node.
	JoinKey string
	// StateDir keeps the node's key; empty keeps everything in memory.
	StateDir string
	// Name is requested at the first registration.
	Name string
	// Gateway serves the public endpoints the network assigns to this node.
	Gateway bool
	// ShutdownTimeout bounds the wait for the peers to acknowledge data.
	ShutdownTimeout time.Duration
	// Version is reported to the control plane.
	Version string
}

// State is the state of the control connection.
type State struct {
	Name    string
	Attempt int
	Delay   time.Duration
	Code    string
	Err     *wire.Error
}

// The names of the states.
const (
	Connecting   = "connecting"
	Registered   = "registered"
	Reconnecting = "reconnecting"
	Paused       = "paused"
	Failed       = "failed"
	Stopped      = "stopped"
)

// Node is a running node.
type Node struct {
	config   Config
	identity *identity.Identity
	dir      *statedir.Dir
	trust    *control.Trust
	proxy    *egress.Proxy
	// secret is the join key's secret, and join says whether the first
	// registration sends it.
	secret string
	join   bool
	// known says that the node registered before.
	known     bool
	joined    *wire.NetworkID
	lock      *lock.NetworkLock
	admission *session.Admission
	session   *session.Session
	path      *path.Layer
	gateway   *gateway
	services  services
	events    chan session.Event
	kick      chan struct{}

	ctx   context.Context
	stop  context.CancelFunc
	tasks sync.WaitGroup

	// applying serialises network maps with the start of the data plane.
	applying sync.Mutex

	mu           sync.Mutex
	changed      chan struct{}
	state        State
	registration *wire.Registration
	generation   uint64
	keyExchange  string
	endpoints    []wire.Endpoint
	active       *wire.Endpoint
	netmap       *wire.Netmap
	lockNames    *lockNameView
	client       *control.Client
	silent       bool
	published    map[service]bool
	dirty        bool
	// sending counts the port lists on their way, and overlapped is set when
	// there was more than one.
	sending    int
	overlapped bool
	replicas   replicas
	whois      map[string]forwarded

	stopping sync.Once
	stopped  chan struct{}
	aborted  atomic.Bool

	eventSubsMu  sync.Mutex
	eventSubs    map[*EventStream]struct{}
	eventsClosed bool
}

func asError(err error, fallback string) *wire.Error {
	var known *wire.Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &known):
		return known
	case errors.Is(err, context.DeadlineExceeded):
		return wire.NewError(wire.CodeTimeout)
	case errors.Is(err, context.Canceled):
		return wire.NewError(wire.CodeCancelled)
	}
	return wire.Errorf(fallback, "%v", err)
}

// credentials turns the join key into the full form. A node that already knows
// the server of a short key keeps its saved addresses, so it can start while
// the discovery address is down.
func credentials(ctx context.Context, config Config, saved *statedir.State, proxy *egress.Proxy) (*wire.JoinToken, *wire.Error) {
	text := strings.TrimSpace(config.JoinKey)
	if text == "" {
		if saved == nil {
			return nil, wire.Errorf(wire.CodeJoinSecretRequired, "This node has no saved identity and no join key.")
		}
		return nil, nil
	}
	unreadable := wire.Errorf(wire.CodeInvalidJoinToken, "The join key could not be read.")
	var token wire.JoinToken
	if wire.IsShortKey(text) {
		short, err := wire.ParseShortKey(text)
		if err != nil {
			return nil, unreadable
		}
		if saved != nil && namesSaved(saved, short.Pins) {
			return nil, nil
		}
		if token, err = control.Discover(ctx, short, proxy); err != nil {
			return nil, asError(err, wire.CodeDiscoveryUnreachable)
		}
	} else {
		var err error
		if token, err = wire.ParseJoinToken(text); err != nil {
			return nil, unreadable
		}
	}
	return &token, nil
}

// lockedNameFromHostname derives a valid DNS node label from the machine's
// hostname when joining a locked network without an explicit Name.
func lockedNameFromHostname(hostname string) string {
	first, _, _ := strings.Cut(hostname, ".")
	var b strings.Builder
	for i := 0; i < len(first) && b.Len() < wire.MaxNodeName; i++ {
		c := first[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		} else if c == '-' || c == '_' {
			b.WriteByte('-')
		}
	}
	trimmed := strings.Trim(b.String(), "-")
	if trimmed != "" && wire.ValidLabel(trimmed) {
		return trimmed
	}
	return "node"
}

// Start joins the network and returns once the node is registered and has a
// network map.
func Start(ctx context.Context, config Config) (*Node, *wire.Error) {
	if config.Name != "" && !wire.ValidLabel(config.Name) {
		return nil, wire.Errorf(wire.CodeInvalidName, "%s is not a valid node name.", config.Name)
	}
	proxy, err := egress.FromEnvironment()
	if err != nil {
		return nil, asError(err, wire.CodeInvalidArgument)
	}
	var saved *statedir.State
	if config.StateDir != "" {
		if saved, err = statedir.Peek(config.StateDir); err != nil {
			return nil, asError(err, wire.CodeIoError)
		}
	}
	// Nothing is written before the node can join. A start without a join key
	// would otherwise leave a directory that looks like an existing node.
	token, failure := credentials(ctx, config, saved, proxy)
	if failure != nil {
		return nil, failure
	}
	dir := statedir.Memory()
	if config.StateDir != "" {
		if dir, err = statedir.Open(config.StateDir); err != nil {
			return nil, asError(err, wire.CodeIoError)
		}
	}
	n, failure := newNode(config, dir, token, proxy)
	if failure != nil {
		dir.Close()
		return nil, failure
	}
	n.run(n.supervise)
	if failure = n.ready(ctx); failure == nil {
		failure = n.startNetwork()
	}
	if failure != nil {
		n.Shutdown()
		return nil, failure
	}
	return n, nil
}

func newNode(config Config, dir *statedir.Dir, token *wire.JoinToken, proxy *egress.Proxy) (*Node, *wire.Error) {
	// Another node may have used the directory since it was looked at.
	saved, err := dir.Load()
	if err != nil {
		return nil, asError(err, wire.CodeIoError)
	}
	if token == nil && saved == nil {
		return nil, wire.Errorf(wire.CodeJoinSecretRequired, "This node has no saved identity and no join key.")
	}
	key, err := dir.Identity()
	if err != nil {
		return nil, asError(err, wire.CodeIoError)
	}
	self, err := identity.New(key)
	if err != nil {
		return nil, asError(err, wire.CodeStateCorrupt)
	}
	n := &Node{
		config:    config,
		identity:  self,
		dir:       dir,
		proxy:     proxy,
		events:    make(chan session.Event, eventQueue),
		kick:      make(chan struct{}, 1),
		changed:   make(chan struct{}),
		state:     State{Name: Connecting},
		published: map[service]bool{},
		whois:     map[string]forwarded{},
		stopped:   make(chan struct{}),
	}
	n.known = saved != nil
	if saved != nil {
		if saved.NodeID != n.identity.ID.String() {
			return nil, wire.Errorf(wire.CodeStateCorrupt, "The saved node identity belongs to a different node key.")
		}
		if token == nil {
			if netID, err := wire.ParseNetworkID(saved.Network.ID); err == nil {
				n.joined = &netID
			}
		}
	}
	hasLock, err := dir.HasLock()
	if err != nil {
		return nil, asError(err, wire.CodeIoError)
	}
	if saved != nil && saved.LockRequired && !hasLock {
		return nil, wire.Errorf(wire.CodeStateCorrupt, "The saved node identity requires a network lock, but its lock file is missing.").
			WithHint("Restore the lock file or join with a new state directory.")
	}
	if token != nil && token.Lock == nil && hasLock {
		return nil, wire.Errorf(wire.CodeStateCorrupt, "The state directory belongs to a locked network, but the join key carries no lock material.").
			WithHint("Use the join key for this locked network, or remove the state directory and join again.")
	}
	var networkLock *lock.NetworkLock
	if token != nil && token.Lock != nil {
		lockedName := config.Name
		if lockedName == "" {
			host, _ := os.Hostname()
			lockedName = lockedNameFromHostname(host)
		}
		var werr *wire.Error
		networkLock, werr = lock.FromToken(token, self.ID, lockedName, control.Now())
		if werr == nil && config.StateDir != "" {
			werr = networkLock.WithStateDir(dir)
		}
		// A member restarts after its grant's admission window, or under a new
		// host name, with the key it enrolled with.
		if werr != nil && saved != nil {
			if enrolled := lock.Enrolled(dir, self.ID, token); enrolled != nil && (config.Name == "" || config.Name == enrolled.Name()) {
				networkLock, werr = enrolled, nil
			}
		}
		// Drop the admission key immediately once the member declaration is signed.
		token.Lock = nil
		if werr != nil {
			return nil, werr
		}
		// A member keeps the name it signed, whatever the host is called now.
		n.config.Name = networkLock.Name()
	} else if token == nil {
		var werr *wire.Error
		networkLock, werr = lock.FromStateDir(dir, self.ID)
		if werr != nil {
			return nil, werr
		}
	}
	if networkLock != nil {
		n.lock = networkLock
		n.admission = session.NewAdmission()
	}
	// A saved registration with the server the join key names, or with the one
	// that took over from it, is newer than the join key: its server key and
	// addresses come first, and a replaced key is never pinned again.
	known := saved != nil && (token == nil || namesSaved(saved, func(key wire.NodeID) bool { return key == token.ServerKey }))
	var pinned wire.NodeID
	if known {
		all, err := saved.Endpoints()
		if err != nil {
			return nil, asError(err, wire.CodeStateCorrupt)
		}
		primary, err := saved.Primary()
		if err != nil {
			return nil, asError(err, wire.CodeStateCorrupt)
		}
		n.active = &all[0]
		n.endpoints = []wire.Endpoint{primary}
		if token != nil {
			all = append(all, token.Endpoints...)
		}
		for _, endpoint := range all {
			// The state file holds no more than this.
			if !slices.Contains(n.endpoints, endpoint) && len(n.endpoints) <= wire.MaxExtraEndpoints {
				n.endpoints = append(n.endpoints, endpoint)
			}
		}
		if pinned, err = wire.ParseNodeID(saved.ServerKey); err != nil {
			return nil, asError(err, wire.CodeStateCorrupt)
		}
	} else {
		n.endpoints, pinned = token.Endpoints, token.ServerKey
	}
	if token != nil {
		// The secret is kept even when the node is registered: the server may
		// have forgotten it.
		n.secret, n.join = token.Secret, saved == nil
	}
	var next *statedir.NextKey
	if saved != nil && saved.ServerKey == pinned.String() {
		next, err = dir.LoadNextKey()
	} else {
		// The directory may come from another network, and only the server that
		// announced a key vouches for it.
		err = dir.SaveNextKey(nil)
	}
	if err != nil {
		return nil, asError(err, wire.CodeIoError)
	}
	n.trust = control.NewTrust(pinned, next)
	n.ctx, n.stop = context.WithCancel(context.Background())
	return n, nil
}

// run starts a goroutine the shutdown waits for. It refuses once the node is
// stopping.
func (n *Node) run(f func()) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ctx.Err() != nil {
		return false
	}
	n.tasks.Add(1)
	go func() {
		defer n.tasks.Done()
		f()
	}()
	return true
}

// ID returns the node's public key.
func (n *Node) ID() wire.NodeID { return n.identity.ID }

// Netmap returns the network map in force, or nil before the first one.
func (n *Node) Netmap() *wire.Netmap {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.netmap
}

func (n *Node) wake() {
	close(n.changed)
	n.changed = make(chan struct{})
}

func (n *Node) setState(state State) {
	n.mu.Lock()
	n.state = state
	n.wake()
	n.mu.Unlock()
	n.emitControlEvent(state)
}

func (n *Node) nudge() {
	select {
	case n.kick <- struct{}{}:
	default:
	}
}

// ready waits for the registration and the first network map.
func (n *Node) ready(ctx context.Context) *wire.Error {
	timer := time.NewTimer(startupTimeout)
	defer timer.Stop()
	var refused string
	for {
		n.mu.Lock()
		state, netmap, changed := n.state, n.netmap, n.changed
		n.mu.Unlock()
		switch {
		case state.Name == Failed:
			return state.Err
		case netmap != nil && state.Name == Registered:
			return nil
		case state.Name == Reconnecting:
			refused = state.Code
		}
		select {
		case <-changed:
		case <-timer.C:
			return n.startupTimedOut(refused)
		case <-ctx.Done():
			return asError(ctx.Err(), wire.CodeCancelled)
		}
	}
}

func (n *Node) startupTimedOut(refused string) *wire.Error {
	seconds := int(startupTimeout.Seconds())
	switch {
	case refused == wire.CodeServerKeyChanged:
		return control.KeyChanged()
	case refused == wire.CodeRateLimited:
		return wire.Errorf(wire.CodeRateLimited, "The node did not register within %d seconds: the control plane refused it because too many registrations came from this address in the last minute.", seconds).
			WithHint("Wait a minute and start the node again.")
	case n.known && (refused == "" || refused == wire.CodeControlUnavailable || refused == wire.CodeTimeout):
		// A node that registered before has no use for a join key, so its
		// failure to start is a failure to reach the server.
		var servers []string
		n.mu.Lock()
		for _, endpoint := range n.endpoints {
			servers = append(servers, endpoint.String())
		}
		n.mu.Unlock()
		via := ""
		if n.proxy != nil {
			via = " through an outbound proxy"
		}
		return wire.Errorf(wire.CodeTimeout, "Could not reach the server at %s%s within %d seconds.", strings.Join(servers, ", "), via, seconds).
			WithHint("Check that the server is running and reachable from this machine, then start the node again.")
	case n.proxy != nil:
		return wire.Errorf(wire.CodeTimeout, "The node did not register within %d seconds while an outbound proxy is configured.", seconds).
			WithHint("Check that the proxy is reachable and tunnels TLS without decrypting it (check LATCHET_PROXY, HTTPS_PROXY, ALL_PROXY, and NO_PROXY), and that the control endpoint is reachable and the join key has not expired, then start the node again.")
	}
	return wire.Errorf(wire.CodeTimeout, "The node did not register within %d seconds.", seconds).
		WithHint("Check that the join key's control endpoint is reachable and that the key has not expired, then start the node again.")
}

// startNetwork opens the data plane with the first network map.
func (n *Node) startNetwork() *wire.Error {
	n.applying.Lock()
	defer n.applying.Unlock()
	sessions := session.New(n.identity, n.record)
	if n.admission != nil {
		sessions.SetAdmission(n.admission)
	}
	sessions.SetOnDrop(func(reason session.Drop, peer *wire.NodeID, port *uint16) {
		n.emitUdpDropEvent(reason, peer, port, control.Now())
	})
	layer, err := path.New(path.Config{
		Identity:       n.identity,
		Proxy:          n.proxy,
		VerifiesTicket: func(ticket wire.Ticket) bool { return n.trust.VerifiesTicket(ticket, control.Now()) },
		Authenticated:  sessions.Authenticated,
		Flowing:        sessions.Flowing,
		Changed:        n.nudge,
		PathChanged:    n.emitPathEvent,
	})
	if err != nil {
		return wire.Errorf(wire.CodeIoError, "The peer network could not start: %v.", err)
	}
	netmap := n.Netmap()
	if err := sessions.Start(layer, netmap); err != nil {
		layer.Close()
		return wire.Errorf(wire.CodeIoError, "The peer network could not start: %v.", err)
	}
	n.mu.Lock()
	n.session, n.path = sessions, layer
	n.mu.Unlock()
	if n.config.Gateway {
		n.gateway = startGateway(n)
		n.gateway.apply(netmap)
	}
	n.run(n.publish)
	return nil
}

// record queues an access attempt for the network's log. The log is worth less
// than the traffic, so a full queue loses entries.
func (n *Node) record(event session.Event) {
	n.emitConnectionEvent(event)
	select {
	case n.events <- event:
	default:
	}
}

// refusal is what the control client could not get past.
type refusal struct {
	err *wire.Error
	// passing is set when the client tries again on its own.
	passing bool
	// ended is set when a member lost its membership. It does not come back
	// without being asked to.
	ended bool
}

// supervise keeps a control client running. The client gives up when the server
// asks for the join secret, or refuses it from a node that is already a member;
// a new client then tries it the other way.
func (n *Node) supervise() {
	send := n.join
	for flips := 0; ; flips++ {
		secret := ""
		if send {
			secret = n.secret
		}
		refused := make(chan refusal, 1)
		var lockProof *wire.PeerLock
		if n.lock != nil {
			p := n.lock.Proof()
			lockProof = &p
		}
		n.mu.Lock()
		client := control.Start(control.Config{
			Endpoints: n.endpoints,
			Preferred: n.active,
			Trust:     n.trust,
			Identity:  n.identity,
			Proxy:     n.proxy,
			Secret:    secret,
			Name:      n.config.Name,
			Ephemeral: n.config.StateDir == "",
			Version:   n.config.Version,
			Lock:      lockProof,
			Handle:    func(event control.Event) { n.handle(event, refused) },
		})
		client.SetPaused(n.silent)
		n.client = client
		n.mu.Unlock()
		for restart := false; !restart; {
			var r refusal
			select {
			case <-n.ctx.Done():
				client.Stop()
				return
			case r = <-refused:
			}
			wanted, flip := flipSecret(r.err.Code, send)
			switch {
			case flip && !r.ended && flips < maxSecretFlips && n.secret != "":
				send, restart = wanted, true
			case !r.passing:
				client.Stop()
				if r.ended && (r.err.Code == wire.CodeNodeRemoved || r.err.Code == wire.CodeNodeExpired) {
					n.dropPeers()
				}
				n.setState(State{Name: Failed, Err: r.err})
				return
			}
		}
		client.Stop()
	}
}

// flipSecret says whether a refusal calls for registering the other way.
func flipSecret(code string, send bool) (wanted, flip bool) {
	switch code {
	case wire.CodeJoinSecretRequired, wire.CodeNodeRemoved, wire.CodeNodeExpired:
		wanted = true
	case wire.CodeInvalidParams:
	default:
		return send, false
	}
	// The client sends the key once, and a server that was too busy to admit the
	// node then does not know the next attempt. So a node that needs its key is
	// started with it again even if it already had it.
	return wanted, wanted || send
}

// handle receives the events of the control client, one at a time.
func (n *Node) handle(event control.Event, refused chan refusal) {
	if n.aborted.Load() {
		return
	}
	switch e := event.(type) {
	case control.Connecting:
		n.setState(State{Name: Connecting})
	case control.Paused:
		n.setState(State{Name: Paused})
	case control.Reconnecting:
		n.setState(State{Name: Reconnecting, Attempt: e.Attempt, Delay: e.Delay, Code: e.Code})
		n.refuse(refused, refusal{err: &wire.Error{Code: e.Code}, passing: true})
	case control.Failed:
		n.refuse(refused, refusal{err: e.Err, ended: e.Ended})
	case control.Registered:
		if err := n.registered(e); err != nil {
			n.aborted.Store(true)
			if n.admission != nil {
				n.admission.Pause()
			}
			n.emitNetmapRejectedEvent(err)
			n.refuse(refused, refusal{err: err, ended: true})
		}
	case control.KeyAnnounced:
		_ = n.dir.SaveNextKey(&e.Next)
	case control.KeyWithdrawn:
		_ = n.dir.SaveNextKey(nil)
	case control.KeyPinned:
		if saved, err := n.dir.Load(); err == nil && saved != nil {
			saved.ReplaceServerKey(e.Key.String())
			_ = n.dir.Save(saved)
		}
		_ = n.dir.SaveNextKey(nil)
	case control.MapRejected:
		if n.admission != nil {
			n.admission.Pause()
		}
		n.emitNetmapRejectedEvent(e.Err)
	case *wire.Netmap:
		n.apply(e)
	}
}

// refuse hands over the newest refusal; an older one no longer matters.
func (n *Node) refuse(refused chan refusal, r refusal) {
	select {
	case <-refused:
	default:
	}
	refused <- r
}

func (n *Node) registered(e control.Registered) *wire.Error {
	if e.Registration.Network == (wire.NetworkID{}) {
		return wire.Errorf(wire.CodeNetmapInvalid, "The server sent a network ID that is not valid.")
	}
	n.mu.Lock()
	var known *wire.NetworkID
	if n.registration != nil {
		id := n.registration.Network
		known = &id
	} else if n.joined != nil {
		id := *n.joined
		known = &id
	}
	n.mu.Unlock()
	if known != nil && *known != e.Registration.Network {
		return wire.Errorf(wire.CodeNetmapInvalid, "The server put this node in another network than the one it joined.")
	}
	state := &statedir.State{
		NodeID:       n.identity.ID.String(),
		Name:         e.Registration.Name,
		ServerKey:    n.trust.Pinned().String(),
		Network:      statedir.StateNetwork{ID: e.Registration.Network.String(), Suffix: e.Registration.Suffix},
		LockRequired: n.lock != nil,
	}
	n.keepFormerKeys(state)
	ordered := []wire.Endpoint{e.Active}
	for _, endpoint := range e.Endpoints {
		if endpoint != e.Active {
			ordered = append(ordered, endpoint)
		}
	}
	state.SetEndpoints(ordered, e.Endpoints[0])
	if err := n.dir.Save(state); err != nil && n.lock != nil {
		return asError(err, wire.CodeIoError)
	}
	n.mu.Lock()
	n.registration, n.endpoints, n.active = e.Registration, e.Endpoints, &e.Active
	n.keyExchange = e.KeyExchange
	n.generation++
	n.dirty = true
	n.state = State{Name: Registered}
	n.wake()
	n.mu.Unlock()
	n.emitControlEvent(State{Name: Registered})
	n.nudge()
	return nil
}

// save writes the registration. A node whose disk is full still works until it
// is restarted, so a failure does not end it on an unlocked network.
func (n *Node) save() error {
	n.mu.Lock()
	r := n.registration
	state := &statedir.State{
		NodeID:       n.identity.ID.String(),
		Name:         r.Name,
		ServerKey:    n.trust.Pinned().String(),
		Network:      statedir.StateNetwork{ID: r.Network.String(), Suffix: r.Suffix},
		LockRequired: n.lock != nil,
	}
	ordered := []wire.Endpoint{*n.active}
	for _, endpoint := range n.endpoints {
		if endpoint != *n.active {
			ordered = append(ordered, endpoint)
		}
	}
	state.SetEndpoints(ordered, n.endpoints[0])
	n.mu.Unlock()
	n.keepFormerKeys(state)
	return n.dir.Save(state)
}

// keepFormerKeys carries the replaced server keys over. They belong to this
// server's registration only.
func (n *Node) keepFormerKeys(state *statedir.State) {
	if saved, err := n.dir.Load(); err == nil && saved != nil && saved.ServerKey == state.ServerKey {
		state.FormerServerKeys = saved.FormerServerKeys
	}
}

// namesSaved reports whether a join key is for the server of a saved
// registration: its key, or one it has replaced since.
func namesSaved(saved *statedir.State, names func(wire.NodeID) bool) bool {
	for _, text := range append([]string{saved.ServerKey}, saved.FormerServerKeys...) {
		if key, err := wire.ParseNodeID(text); err == nil && names(key) {
			return true
		}
	}
	return false
}

// apply puts a newer network map in force.
func (n *Node) apply(netmap *wire.Netmap) {
	n.applying.Lock()
	defer n.applying.Unlock()
	if current := n.Netmap(); current != nil && netmap.Version <= current.Version {
		return
	}
	n.mu.Lock()
	var known *wire.NetworkID
	if n.registration != nil {
		id := n.registration.Network
		known = &id
	} else if n.joined != nil {
		id := *n.joined
		known = &id
	}
	n.mu.Unlock()
	if known != nil && *known != netmap.Network {
		if n.admission != nil {
			n.admission.Pause()
		}
		n.emitNetmapRejectedEvent(wire.Errorf(wire.CodeNetmapInvalid, "The network map is of another network than the one this node joined."))
		return
	}
	var names *lockNameView
	if n.lock != nil {
		verified := netmap.Clone()
		if err := n.lock.ApplyToMap(verified, control.Now()); err != nil {
			n.admission.Pause()
			n.emitNetmapRejectedEvent(err)
			return
		}
		netmap = verified
		dialNames := make(map[wire.NodeID]string, len(netmap.Peers))
		for i := range netmap.Peers {
			if name, ok := n.lock.DialName(netmap.Peers[i].Key); ok {
				dialNames[netmap.Peers[i].Key] = name
			}
		}
		names = &lockNameView{
			ownAmbiguous: n.lock.OwnNameIsAmbiguous(),
			dialNames:    dialNames,
		}
	}
	n.mu.Lock()
	sessions, gateway := n.session, n.gateway
	n.mu.Unlock()
	if sessions != nil {
		sessions.Apply(netmap)
	}
	if gateway != nil {
		gateway.apply(netmap)
	}
	n.mu.Lock()
	renamed := n.registration != nil && n.registration.Suffix != netmap.Suffix
	if renamed {
		updated := *n.registration
		updated.Suffix = netmap.Suffix
		n.registration = &updated
	}
	n.netmap = netmap
	n.lockNames = names
	n.wake()
	n.mu.Unlock()
	if n.lock != nil {
		n.admission.ResumeAfter(netmap.Version, n.lock.PolicyNotAfter(), n.lock.OwnNotAfter(), n.lock.PeerSessionDeadlines())
	}
	n.emitNetmapEvent(netmap.Version)
	if renamed {
		_ = n.save()
	}
}

// dropPeers closes everything towards the peers once the server says this node
// is no longer a member: no further map will tell it.
func (n *Node) dropPeers() {
	n.applying.Lock()
	defer n.applying.Unlock()
	n.mu.Lock()
	current, sessions, gateway := n.netmap, n.session, n.gateway
	n.mu.Unlock()
	if current == nil {
		return
	}
	trimmed := *current
	trimmed.Version++
	trimmed.Peers, trimmed.Ingress = nil, nil
	// The copy builds the peer index anew.
	empty := trimmed.Clone()
	if sessions != nil {
		sessions.Apply(empty)
	}
	if gateway != nil {
		gateway.apply(empty)
	}
	n.mu.Lock()
	n.netmap = empty
	n.wake()
	n.mu.Unlock()
	n.emitNetmapEvent(empty.Version)
}

// request sends one request to the control plane.
func (n *Node) request(ctx context.Context, method string, params any) (wire.Object, *wire.Error) {
	n.mu.Lock()
	client := n.client
	n.mu.Unlock()
	if client == nil {
		return nil, wire.Errorf(wire.CodeControlUnavailable, "The node is not connected to its control plane.")
	}
	result, err := client.Request(ctx, method, params)
	return result, asError(err, wire.CodeControlUnavailable)
}

// SetPowerMode tells the node how much background traffic it may cause.
func (n *Node) SetPowerMode(mode path.Mode) {
	silent := mode == path.Silent
	n.mu.Lock()
	if n.ctx.Err() != nil {
		n.mu.Unlock()
		return
	}
	resumed := n.silent && !silent
	n.silent = silent
	client := n.client
	n.mu.Unlock()
	// The connections close first: their last packets still need the path.
	if silent {
		n.session.SetPaused(true)
		n.path.SetMode(mode)
	} else {
		n.path.SetMode(mode)
		n.session.SetPaused(false)
	}
	n.session.SetCloseIdle(mode == path.Background)
	client.SetPaused(silent)
	if resumed {
		n.markDirty()
	}
}

// Shutdown stops the node: it lets the peers acknowledge what was written, then
// closes everything. Every call waits for the same shutdown.
func (n *Node) Shutdown() {
	n.stopping.Do(func() {
		go func() {
			defer close(n.stopped)
			n.shutdown()
		}()
	})
	<-n.stopped
}

// Done is closed when the node has stopped.
func (n *Node) Done() <-chan struct{} { return n.stopped }

func (n *Node) shutdown() {
	deadline := n.config.ShutdownTimeout
	if deadline <= 0 {
		deadline = shutdownDefault
	}
	n.services.close()
	if n.session != nil {
		if unacknowledged, undeliveredBytes := n.session.Shutdown(deadline); unacknowledged > 0 {
			n.emitShutdownIncompleteEvent(undeliveredBytes, uint64(unacknowledged))
		}
	}
	n.mu.Lock()
	member := n.registration != nil && n.state.Name == Registered
	n.mu.Unlock()
	if member && n.config.StateDir == "" {
		// An ephemeral node leaves nothing behind.
		ctx, cancel := context.WithTimeout(context.Background(), logoutTimeout)
		_, _ = n.request(ctx, "logout", struct{}{})
		cancel()
	}
	n.mu.Lock()
	n.stop()
	n.mu.Unlock()
	if n.gateway != nil {
		n.gateway.close()
	}
	n.tasks.Wait()
	if n.path != nil {
		n.path.Close()
	}
	n.setState(State{Name: Stopped})
	n.finishEventStreams()
	n.dir.Close()
}

func cancelled() *wire.Error {
	return wire.Errorf(wire.CodeCancelled, "The node has already stopped.")
}
