package latchet

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// defaultTimeout is the deadline of a control call that does not carry one.
	defaultTimeout = 30 * time.Second
	// upTimeout is the same for joining. It is longer than the node's own limit
	// of 30 seconds, whose error says what went wrong.
	upTimeout = 2 * time.Minute
	// maxTimeout is the longest deadline the C ABI accepts.
	maxTimeout = 10 * time.Minute

	flagEphemeral = 1
	flagGateway   = 2
)

// Options configures Up.
//
// A node has to be told where its key lives, so exactly one of StateDir and
// Ephemeral must be set; the zero value is an error. A long lived process sets
// StateDir so the node keeps its key and its identity across restarts. A test,
// a container or any other short lived process sets Ephemeral.
type Options struct {
	// JoinToken is the join key. Empty reads LATCHET_JOIN.
	JoinToken string
	// StateDir is the directory that keeps the node key.
	StateDir string
	// Name is the node name requested at the first registration.
	Name string
	// Ephemeral keeps the node key in memory and writes nothing to disk. The
	// node gets a new identity on every run.
	Ephemeral bool
	// Gateway serves the public ingress entries the network assigns to a
	// gateway node. The join key decides the tag; this only says whether the
	// process serves the entries.
	Gateway bool
	// Timeout is the default deadline for control calls on this node.
	Timeout time.Duration
	// ShutdownTimeout bounds how long Close waits for the peers to acknowledge
	// data that was already written. Zero means the SDK default of two seconds.
	ShutdownTimeout time.Duration
}

// Peer is the identity of another member.
type Peer struct {
	Key  string   `json:"key"`
	Name string   `json:"name"`
	Tags []string `json:"tags"`
	IP6  string   `json:"ip6"`
	// Shared is true when the peer is a node of another network that this node
	// is shared with. Check this instead of the name. Only the cgo build can be
	// shared; in the pure Go build it is always false.
	Shared bool `json:"shared"`
}

// ErrorObject is a failure as the node reports it, without the local status.
type ErrorObject struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint"`
}

// Network identifies the network a node joined.
type Network struct {
	ID     string `json:"id"`
	Suffix string `json:"suffix"`
}

// PeerService is a port a peer published to the network.
type PeerService struct {
	// Proto is the transport protocol ("tcp" or "udp").
	Proto string `json:"proto"`
	// Port is the published port number, 1..65535.
	Port uint16 `json:"port"`
	// Available reports whether the peer's local health probe currently reaches
	// the service, when reported.
	Available *bool `json:"available,omitempty"`
}

// PeerStatus is one visible peer with the path and round trip time to it.
type PeerStatus struct {
	Peer
	Online bool    `json:"online"`
	Paused bool    `json:"paused"`
	Path   *string `json:"path"`
	RTTMs  *uint32 `json:"rtt_ms"`
	// Services lists the ports the peer published to the network, in netmap
	// order.
	Services []PeerService `json:"services"`
}

// NodeStats is a snapshot of UDP drops since the node started.
type NodeStats struct {
	UDPReassemblyTimeout uint64 `json:"udp_reassembly_timeout"`
	UDPReassemblyLimit   uint64 `json:"udp_reassembly_limit"`
	UDPInvalidFragment   uint64 `json:"udp_invalid_fragment"`
	UDPSendDropped       uint64 `json:"udp_send_dropped"`
	UDPReceiveDropped    uint64 `json:"udp_receive_dropped"`
}

// Status is a snapshot of a node.
type Status struct {
	// State is the control connection state: connecting, registered,
	// reconnecting, paused, failed or stopped.
	State string `json:"state"`
	// NodeID is this node's public key in hexadecimal.
	NodeID string `json:"node_id"`
	// Name is the name the network assigned, once registered.
	Name string `json:"name"`
	// RenamedFrom is the name this node asked for, set only when the network
	// uses another one: the name was taken, or this node had already joined
	// under another name. Peers reach it under Name.
	RenamedFrom string `json:"renamed_from"`
	// IP6 is this node's network address (IPv6), empty before registration.
	IP6 string `json:"ip6"`
	// Network is the network this node joined.
	Network *Network `json:"network"`
	// MapVersion is the version of the network map in force.
	MapVersion uint64 `json:"map_version"`
	// Peers are the members this node can see, in map order.
	Peers []PeerStatus `json:"peers"`
	// Stats are the node's UDP drop counters.
	Stats NodeStats `json:"stats"`
	// Attempt and DelayMS describe a reconnecting control connection.
	Attempt int    `json:"attempt"`
	DelayMS uint64 `json:"delay_ms"`
	// Code is the error code that ended the last attempt, when there is one.
	Code *string `json:"code"`
	// Error describes a permanent control connection failure.
	Error *ErrorObject `json:"error"`
}

// RouteInfo is a route this node may use to reach a target outside the network.
type RouteInfo struct {
	Name    string   `json:"name"`
	Via     string   `json:"via"`
	Targets []string `json:"targets"`
	Ports   []string `json:"ports"`
	Standby []string `json:"standby"`
}

// NodeEvent is one live event delivered by Node.Events.
//
// Kind identifies the event variant: "netmap", "netmap_rejected", "control",
// "path", "connection", "udp_drop", "ingress", "shutdown_incomplete", "lagged",
// or "unknown". Fields not belonging to Kind remain at their zero value.
type NodeEvent struct {
	Kind string `json:"kind"`

	// netmap
	Version uint64 `json:"version,omitempty"`

	// control
	State   string  `json:"state,omitempty"`
	Attempt int     `json:"attempt,omitempty"`
	DelayMS uint64  `json:"delay_ms,omitempty"`
	Code    *string `json:"code,omitempty"`
	Message string  `json:"message,omitempty"`
	Hint    string  `json:"hint,omitempty"`

	// path, connection, udp_drop
	Peer           *string `json:"peer,omitempty"`
	Path           *string `json:"path,omitempty"`
	RTTMs          *uint32 `json:"rtt_ms,omitempty"`
	FallbackReason *string `json:"fallback_reason,omitempty"`

	// connection, ingress
	Proto  string  `json:"proto,omitempty"`
	Port   *uint16 `json:"port,omitempty"`
	Result string  `json:"result,omitempty"`
	TS     uint64  `json:"ts,omitempty"`

	// udp_drop
	Reason string `json:"reason,omitempty"`

	// ingress
	Ingress string `json:"ingress,omitempty"`
	Source  string `json:"source,omitempty"`
	Target  string `json:"target,omitempty"`

	// shutdown_incomplete
	UndeliveredBytes uint64 `json:"undelivered_bytes,omitempty"`
	Streams          uint64 `json:"streams,omitempty"`

	// lagged
	Missed uint64 `json:"missed,omitempty"`
}

// Node is a running member of a network.
//
// A Node is safe to use from several goroutines. Close stops it and releases
// everything it started, including the local services and listeners it owns.
type Node struct {
	handle  uint64
	timeout time.Duration
	closed  atomic.Bool

	closeMu  sync.Mutex
	closeErr error

	servicesMu sync.Mutex
	services   []uint64

	listenersMu sync.Mutex
	listeners   map[*Listener]struct{}

	udpMu        sync.Mutex
	udpListeners map[*UDPListener]struct{}
	udpSockets   map[*UDPSocket]struct{}

	eventsMu     sync.Mutex
	eventStreams map[uint64]struct{}
	closedCh     chan struct{}
	closedChDone bool

	nameMu    sync.Mutex
	localName string
}

type upOutcome struct {
	node *Node
	err  error
}

// Up joins a network and returns the running node.
//
// Options must set StateDir or Ephemeral; with neither, or with both, Up fails
// with the invalid_argument code before it touches the network.
//
// The call blocks until the node is registered and has a network map, or until
// the context deadline expires. Cancelling the context before the node is ready
// releases the node as soon as it does become ready, so a cancelled join cannot
// leave a stray node behind.
func Up(ctx context.Context, options Options) (*Node, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	limit := options.Timeout
	if limit <= 0 {
		limit = upTimeout
	}
	native := upOptions{
		joinToken: options.JoinToken,
		stateDir:  options.StateDir,
		name:      options.Name,
		timeoutMS: timeoutMilliseconds(ctx, limit),
	}
	if options.Ephemeral {
		native.flags |= flagEphemeral
	}
	if options.Gateway {
		native.flags |= flagGateway
	}
	if options.ShutdownTimeout < 0 {
		return nil, invalidArgument("ShutdownTimeout must not be negative.", "Pass how long Close may wait for in-flight data, or zero for the default.")
	}
	if options.ShutdownTimeout > 0 {
		milliseconds := options.ShutdownTimeout.Milliseconds()
		if milliseconds < 1 {
			milliseconds = 1
		}
		if milliseconds > maxTimeout.Milliseconds() {
			milliseconds = maxTimeout.Milliseconds()
		}
		native.shutdownTimeoutMS = int32(milliseconds)
	}
	outcome := make(chan upOutcome, 1)
	go func() {
		handle, failure := ffiUp(native)
		if failure != nil {
			outcome <- upOutcome{err: failure}
			return
		}
		outcome <- upOutcome{node: &Node{handle: handle, timeout: options.Timeout}}
	}()
	select {
	case result := <-outcome:
		return result.node, result.err
	case <-ctx.Done():
		go func() {
			result := <-outcome
			if result.node != nil {
				_ = result.node.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// Close stops the node and everything it started.
//
// The node stops accepting new connections and streams, waits up to the
// configured shutdown timeout (two seconds by default) for the peers to
// acknowledge data already written, then closes the connections. A node that
// never carried data returns immediately.
//
// The node runs the shutdown itself; Close waits for it for a bounded time and
// then releases the node. Close returns nil on normal shutdown and reports any
// internal failure; use the node's status before closing when the outcome of a
// transfer matters, or WaitClosed on the connection that carried it.
//
// It is safe to call more than once and from several goroutines; only the
// first call does the work and all calls wait for its result. Connections
// already handed out end when the node closes; a UDP receive that is waiting
// reports net.ErrClosed and a UDP association reports io.EOF.
func (n *Node) Close() error {
	if n == nil {
		return nil
	}
	n.closeMu.Lock()
	defer n.closeMu.Unlock()
	if n.closed.Swap(true) {
		return n.closeErr
	}
	// The handles are detached from the node first and closed after the lock is
	// released: their Close forgets them from the same map, so closing one while
	// holding the mutex would deadlock.
	n.listenersMu.Lock()
	streams := make([]*Listener, 0, len(n.listeners))
	for listener := range n.listeners {
		streams = append(streams, listener)
	}
	n.listeners = nil
	n.listenersMu.Unlock()
	recordErr := func(err error) {
		if n.closeErr == nil && err != nil {
			n.closeErr = err
		}
	}
	for _, listener := range streams {
		recordErr(listener.Close())
	}

	// UDP handles are closed before the node, so a receive that is already
	// waiting wakes up instead of holding the shutdown.
	n.udpMu.Lock()
	datagrams := make([]*UDPListener, 0, len(n.udpListeners))
	for listener := range n.udpListeners {
		datagrams = append(datagrams, listener)
	}
	n.udpListeners = nil
	associations := make([]*UDPSocket, 0, len(n.udpSockets))
	for socket := range n.udpSockets {
		associations = append(associations, socket)
	}
	n.udpSockets = nil
	n.udpMu.Unlock()
	for _, listener := range datagrams {
		recordErr(listener.Close())
	}
	for _, socket := range associations {
		recordErr(socket.Close())
	}

	n.servicesMu.Lock()
	for _, service := range n.services {
		if failure := ffiServiceClose(service); failure != nil {
			recordErr(failure)
		}
	}
	n.services = nil
	n.servicesMu.Unlock()

	// The node owns its shutdown: this call starts it and waits, and the free
	// below waits for the same shutdown a little longer before it releases the
	// handle. Neither wait running out stops the shutdown itself, but an
	// internal error (such as a caught panic) is never swallowed as success.
	// Run shutdown before signalling event streams so unread events (including
	// shutdown_incomplete and stopped) are delivered before the stream ends.
	if failure := ffiShutdown(n.handle, int32((5 * time.Second).Milliseconds())); failure != nil && failure.Code == "internal" {
		recordErr(failure)
	}
	if failure := ffiNodeClose(n.handle); failure != nil {
		recordErr(failure)
	}
	n.signalClosed()
	return n.closeErr
}

// Shutdown is Close under the name the other SDKs use.
func (n *Node) Shutdown() error { return n.Close() }

// Listen publishes a TCP port to the network.
//
// The returned listener accepts connections from other members; the port is
// published before Listen returns and withdrawn when the listener is closed.
func (n *Node) Listen(port uint16) (*Listener, error) {
	if err := n.checkOpen(); err != nil {
		return nil, err
	}
	if port == 0 {
		return nil, invalidArgument("Port 0 is not a valid published port.", "Pass a port between 1 and 65535.")
	}
	handle, failure := ffiListen(n.handle, port, int32(maxTimeout.Milliseconds()))
	if failure != nil {
		return nil, failure
	}
	listener := &Listener{node: n, handle: handle, port: port, local: n.address()}
	n.listenersMu.Lock()
	if n.listeners == nil {
		n.listeners = make(map[*Listener]struct{})
	}
	n.listeners[listener] = struct{}{}
	n.listenersMu.Unlock()
	return listener, nil
}

// rememberUDPListener tracks a published UDP port so Close releases it.
func (n *Node) rememberUDPListener(listener *UDPListener) {
	n.udpMu.Lock()
	if n.udpListeners == nil {
		n.udpListeners = make(map[*UDPListener]struct{})
	}
	n.udpListeners[listener] = struct{}{}
	n.udpMu.Unlock()
}

// forgetUDPListener removes a UDP port the caller closed.
func (n *Node) forgetUDPListener(listener *UDPListener) {
	n.udpMu.Lock()
	delete(n.udpListeners, listener)
	n.udpMu.Unlock()
}

// rememberUDPSocket tracks an association so Close releases it.
func (n *Node) rememberUDPSocket(socket *UDPSocket) {
	n.udpMu.Lock()
	if n.udpSockets == nil {
		n.udpSockets = make(map[*UDPSocket]struct{})
	}
	n.udpSockets[socket] = struct{}{}
	n.udpMu.Unlock()
}

// forgetUDPSocket removes an association the caller closed.
func (n *Node) forgetUDPSocket(socket *UDPSocket) {
	n.udpMu.Lock()
	delete(n.udpSockets, socket)
	n.udpMu.Unlock()
}

// forgetListener removes a listener the caller closed.
func (n *Node) forgetListener(listener *Listener) {
	n.listenersMu.Lock()
	delete(n.listeners, listener)
	n.listenersMu.Unlock()
}

// Dial opens a TCP connection to a port another member published.
//
// The target may be a member name, a name with the network suffix or a node id.
// The context deadline bounds the dial; cancelling the
// context closes the connection as soon as the dial completes.
func (n *Node) Dial(ctx context.Context, target string, port uint16) (net.Conn, error) {
	return n.dial(ctx, "", target, port)
}

// DialVia opens a TCP connection to a target outside the network through a
// router member.
//
// The route has to be in this node's route list and the router has to serve it;
// either failure is reported before a stream is opened, so a wrong route does
// not look like a network problem.
func (n *Node) DialVia(ctx context.Context, router, target string, port uint16) (net.Conn, error) {
	if strings.TrimSpace(router) == "" {
		return nil, invalidArgument("The router must not be empty.", "Pass the name of the member that routes the connection.")
	}
	return n.dial(ctx, router, target, port)
}

// dial is the shared body of Dial and DialVia; an empty router dials the member
// directly.
func (n *Node) dial(ctx context.Context, router, target string, port uint16) (net.Conn, error) {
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
	outcome := make(chan dialOutcome, 1)
	go func() {
		var stream bridged
		var failure *Error
		if router == "" {
			stream, failure = ffiDial(n.handle, target, port, timeout)
		} else {
			stream, failure = ffiDialVia(n.handle, router, target, port, timeout)
		}
		if failure != nil {
			outcome <- dialOutcome{err: failure}
			return
		}
		outcome <- dialOutcome{stream: stream, connected: true}
	}()
	select {
	case <-ctx.Done():
		go func() {
			result := <-outcome
			if result.connected {
				result.stream.release()
			}
		}()
		return nil, ctx.Err()
	case result := <-outcome:
		if result.err != nil {
			return nil, result.err
		}
		// The peer identity of a dialled connection is the target the caller
		// used; the authoritative identity is what an accepted connection
		// carries, which is why Peer() is documented for both but exact only on
		// the accepting side.
		return newConn(result.stream, Peer{Name: target}, port, n.address())
	}
}

type dialOutcome struct {
	stream    bridged
	connected bool
	err       error
}

// Expose publishes a port and forwards every connection to a local service.
//
// The local address is a literal IP:PORT on this host, for example
// "127.0.0.1:8000". The node owns the service; closing the node stops it.
func (n *Node) Expose(port uint16, localAddress string) error {
	if err := n.checkOpen(); err != nil {
		return err
	}
	if port == 0 {
		return invalidArgument("Port 0 is not a valid published port.", "Pass a port between 1 and 65535.")
	}
	service, failure := ffiExpose(n.handle, port, localAddress, int32(maxTimeout.Milliseconds()))
	if failure != nil {
		return failure
	}
	n.rememberService(service)
	return nil
}

// Forward listens on the loopback interface and forwards every connection to a
// member.
//
// A local tool connects to 127.0.0.1:<localPort> and reaches target:port inside
// the network. The listen address is loopback only. The local port has to be
// named: Forward does not return a port, so one chosen by the operating system
// could not be found again. The node owns the forward; closing the node stops
// it.
func (n *Node) Forward(localPort uint16, target string, port uint16) error {
	if err := n.checkOpen(); err != nil {
		return err
	}
	if localPort == 0 {
		return invalidArgument("Port 0 is not a valid local port.", "Pass the loopback port local tools will connect to, between 1 and 65535.")
	}
	if port == 0 {
		return invalidArgument("Port 0 is not a valid destination port.", "Pass a port between 1 and 65535.")
	}
	service, _, failure := ffiForward(n.handle, localPort, target, port, int32(maxTimeout.Milliseconds()))
	if failure != nil {
		return failure
	}
	n.rememberService(service)
	return nil
}

// Proxy starts the loopback proxy and returns its HTTP URL.
//
// The URL carries a random token, so another local process cannot use the proxy
// by accident. The SOCKS5 URL for the same proxy is returned by ProxyURLs.
func (n *Node) Proxy() (string, error) {
	url, _, err := n.ProxyURLs()
	return url, err
}

// ProxyURLs starts the loopback proxy and returns its HTTP and SOCKS5 URLs.
func (n *Node) ProxyURLs() (httpURL, socks5URL string, err error) {
	if err := n.checkOpen(); err != nil {
		return "", "", err
	}
	service, httpURL, socks5URL, failure := ffiProxy(n.handle, int32(maxTimeout.Milliseconds()))
	if failure != nil {
		return "", "", failure
	}
	n.rememberService(service)
	return httpURL, socks5URL, nil
}

// ChildKey is a delegated join key minted by a parent node.
//
// Token is a credential: keep it out of logs and source code, and pass it to
// the child through an environment variable or a secret store. String and
// GoString redact Token so formatting a ChildKey does not leak it.
type ChildKey struct {
	Token     string `json:"token"`
	KeyID     string `json:"key_id,omitempty"`
	ExpiresAt *int64 `json:"expires_at,omitempty"`
}

// String formats the key metadata while redacting the secret token.
func (k ChildKey) String() string {
	expires := "nil"
	if k.ExpiresAt != nil {
		expires = strconv.FormatInt(*k.ExpiresAt, 10)
	}
	return fmt.Sprintf("ChildKey{Token:<redacted>, KeyID:%q, ExpiresAt:%s}", k.KeyID, expires)
}

// GoString formats the key metadata while redacting the secret token.
func (k ChildKey) GoString() string {
	return k.String()
}

// MintChildKey asks the network for a shorter lived, narrower join key and
// returns its token, optional KeyID, and optional ExpiresAt.
//
// Store KeyID (for example "k42") to revoke an unused child key with
// RevokeChildKey if the child fails to boot or is cancelled. Token is a
// credential: keep it out of logs and source code, and pass it to the child
// through an environment variable or a secret store.
func (n *Node) MintChildKey(tags []string, ttl time.Duration, maxUses int) (ChildKey, error) {
	if err := n.checkOpen(); err != nil {
		return ChildKey{}, err
	}
	if len(tags) == 0 {
		return ChildKey{}, invalidArgument("At least one tag is required.", "Pass the tags the child node should get.")
	}
	if ttl <= 0 {
		return ChildKey{}, invalidArgument("The lifetime must be positive.", "Pass the lifetime of the child node, for example 10*time.Minute.")
	}
	if maxUses < 1 {
		return ChildKey{}, invalidArgument("maxUses must be at least 1.", "Pass 1 unless the token should be shared.")
	}
	encoded, err := json.Marshal(tags)
	if err != nil {
		return ChildKey{}, invalidArgument("The tags could not be encoded.", "Pass plain tag strings.")
	}
	seconds := uint32(ttl / time.Second)
	if seconds == 0 {
		seconds = 1
	}
	raw, failure := ffiMintChildKey(n.handle, string(encoded), seconds, uint32(maxUses), int32(defaultTimeout.Milliseconds()))
	if failure != nil {
		return ChildKey{}, failure
	}
	var key ChildKey
	if err := json.Unmarshal([]byte(raw), &key); err != nil {
		return ChildKey{}, &Error{Code: "internal", Message: "The minted child key was not readable.", Hint: "Retry; report the version if it persists."}
	}
	return key, nil
}

// MintJoinToken asks the network for a shorter lived, narrower join key.
//
// Prefer MintChildKey when you need KeyID for revocation or ExpiresAt for
// lifecycle tracking.
func (n *Node) MintJoinToken(tags []string, ttl time.Duration, maxUses int) (string, error) {
	key, err := n.MintChildKey(tags, ttl, maxUses)
	if err != nil {
		return "", err
	}
	return key.Token, nil
}

// RevokeChildKey revokes an unused child join key previously minted by this node.
//
// Revoking a key blocks further joins with that key and immediately frees its
// unused delegation slot. Child nodes that already joined remain connected.
// Calling RevokeChildKey more than once for the same keyID succeeds idempotently.
func (n *Node) RevokeChildKey(keyID string) error {
	if err := n.checkOpen(); err != nil {
		return err
	}
	if failure := ffiRevokeChildKey(n.handle, keyID, int32(defaultTimeout.Milliseconds())); failure != nil {
		return failure
	}
	return nil
}

// Whois finds the member behind a local address of an exposed connection. The
// optional local is the address the service accepted the connection on; with
// both addresses the answer is for exactly this connection.
func (n *Node) Whois(address string, local ...string) (Peer, error) {
	if err := n.checkOpen(); err != nil {
		return Peer{}, err
	}
	if len(local) > 1 {
		return Peer{}, invalidArgument("More than one local address was given.", "Pass the one address the service accepted the connection on.")
	}
	if len(local) == 1 {
		address += " " + local[0]
	}
	text, failure := ffiWhois(n.handle, address)
	if failure != nil {
		return Peer{}, failure
	}
	return parsePeer(text)
}

// PowerMode says whether the application embedding a node is in front of the
// user. See Node.SetPowerMode.
type PowerMode int32

const (
	// PowerForeground: the application is in front of the user.
	PowerForeground PowerMode = powerForeground
	// PowerBackground: the application is in the background.
	PowerBackground PowerMode = powerBackground
	// PowerSilent: the application is paused with all timers and traffic stopped.
	PowerSilent PowerMode = powerSilent
)

// SetPowerMode tells the node whether the application is in the foreground, in
// the background, or silent. Mobile hosts call it from their lifecycle
// callbacks; a node that is never told keeps the desktop and server behaviour.
// In PowerForeground and PowerBackground the node stops probing peers it has no
// flow with and refreshes its relay session only as often as the measured NAT
// mapping lifetime needs. In PowerBackground it also closes connections without
// a flow. In PowerSilent it notifies the control plane to mark this node
// paused, disconnects cleanly, and emits no packets until PowerForeground or
// PowerBackground is set again, at which point it reconnects immediately.
func (n *Node) SetPowerMode(mode PowerMode) error {
	if err := n.checkOpen(); err != nil {
		return err
	}
	if failure := ffiSetPowerMode(n.handle, int32(mode)); failure != nil {
		return failure
	}
	return nil
}

// Status returns a snapshot of the node.
func (n *Node) Status() (*Status, error) {
	if err := n.checkOpen(); err != nil {
		return nil, err
	}
	text, failure := ffiStatus(n.handle)
	if failure != nil {
		return nil, failure
	}
	status := &Status{}
	if err := json.Unmarshal([]byte(text), status); err != nil {
		return nil, fmt.Errorf("latchet: decoding the node status: %w", err)
	}
	if status.Name != "" {
		n.nameMu.Lock()
		n.localName = status.Name
		n.nameMu.Unlock()
	}
	return status, nil
}

// Peers returns the members this node can see.
func (n *Node) Peers() ([]PeerStatus, error) {
	status, err := n.Status()
	if err != nil {
		return nil, err
	}
	return status.Peers, nil
}

// Ping round trips a small encrypted message to another member.
//
// This opens the session to the peer if there is none, checking the path, the
// peer identity, and that the peer answers without requiring a published port.
// target may be a member name, a suffixed name, or a node id.
func (n *Node) Ping(ctx context.Context, target string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := n.checkOpen(); err != nil {
		return err
	}
	if strings.TrimSpace(target) == "" {
		return invalidArgument("The target must not be empty.", "Pass a member name, a suffixed name or a node id.")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	timeout := timeoutMilliseconds(ctx, n.timeout)
	outcome := make(chan error, 1)
	go func() {
		if failure := ffiPing(n.handle, target, timeout); failure != nil {
			outcome <- failure
			return
		}
		outcome <- nil
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-outcome:
		return err
	}
}

// Routes returns the routes this node may use, as the network map compiled them.
func (n *Node) Routes() ([]RouteInfo, error) {
	if err := n.checkOpen(); err != nil {
		return nil, err
	}
	text, failure := ffiRoutes(n.handle)
	if failure != nil {
		return nil, failure
	}
	var routes []RouteInfo
	if err := json.Unmarshal([]byte(text), &routes); err != nil {
		return nil, fmt.Errorf("latchet: decoding the node routes: %w", err)
	}
	if routes == nil {
		routes = []RouteInfo{}
	}
	return routes, nil
}

// Events subscribes to the node's bounded event stream.
//
// The returned channel receives live NodeEvent values until ctx is cancelled,
// the node closes, or the stream ends, at which point the channel is closed.
// A slow consumer receives a NodeEvent with Kind == "lagged" and Missed > 0.
func (n *Node) Events(ctx context.Context) (<-chan NodeEvent, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := n.checkOpen(); err != nil {
		return nil, err
	}
	handle, failure := ffiEventsSubscribe(n.handle)
	if failure != nil {
		return nil, failure
	}
	n.eventsMu.Lock()
	if n.closed.Load() {
		n.eventsMu.Unlock()
		ffiEventsFree(handle)
		return nil, ErrClosed
	}
	if n.eventStreams == nil {
		n.eventStreams = make(map[uint64]struct{})
	}
	n.eventStreams[handle] = struct{}{}
	n.eventsMu.Unlock()

	var closeOnce sync.Once
	closeStream := func() {
		closeOnce.Do(func() {
			n.eventsMu.Lock()
			delete(n.eventStreams, handle)
			n.eventsMu.Unlock()
			ffiEventsFree(handle)
		})
	}

	out := make(chan NodeEvent, 16)
	done := make(chan struct{})
	closedCh := n.closedSignal()
	go func() {
		select {
		case <-ctx.Done():
			closeStream()
		case <-done:
		}
	}()
	go func() {
		defer close(done)
		defer closeStream()
		defer close(out)
		for {
			if ctx.Err() != nil {
				return
			}
			payload, ended, failure := ffiEventsNext(handle, int32(maxTimeout.Milliseconds()))
			if failure != nil {
				if failure.Timeout() {
					continue
				}
				return
			}
			if ended {
				return
			}
			var event NodeEvent
			if err := json.Unmarshal([]byte(payload), &event); err != nil {
				event = NodeEvent{Kind: "unknown"}
			}
			select {
			case out <- event:
				continue
			default:
			}
			select {
			case out <- event:
			case <-ctx.Done():
				return
			case <-closedCh:
				// The node has stopped and out is full. Give an active reader a
				// brief grace window to drain buffered events (including stopped),
				// without blocking forever if the reader stopped reading.
				timer := time.NewTimer(100 * time.Millisecond)
				select {
				case out <- event:
					timer.Stop()
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
					return
				}
			}
		}
	}()
	return out, nil
}

func (n *Node) closedSignal() <-chan struct{} {
	n.eventsMu.Lock()
	defer n.eventsMu.Unlock()
	if n.closedCh == nil {
		n.closedCh = make(chan struct{})
		if n.closedChDone {
			close(n.closedCh)
		}
	}
	return n.closedCh
}

func (n *Node) signalClosed() {
	n.eventsMu.Lock()
	if !n.closedChDone {
		n.closedChDone = true
		if n.closedCh != nil {
			close(n.closedCh)
		}
	}
	n.eventsMu.Unlock()
}

// Name returns the name the network assigned to this node.
func (n *Node) Name() (string, error) {
	n.nameMu.Lock()
	cached := n.localName
	n.nameMu.Unlock()
	if cached != "" {
		return cached, nil
	}
	status, err := n.Status()
	if err != nil {
		return "", err
	}
	return status.Name, nil
}

func (n *Node) checkOpen() error {
	if n == nil || n.closed.Load() {
		return ErrClosed
	}
	return nil
}

func (n *Node) rememberService(service uint64) {
	n.servicesMu.Lock()
	n.services = append(n.services, service)
	n.servicesMu.Unlock()
}

// address is the local address an accepted connection reports.
func (n *Node) address() string {
	name, err := n.Name()
	if err != nil || name == "" {
		return "latchet"
	}
	return name
}

// parsePeer decodes the peer object the C ABI returns.
func parsePeer(text string) (Peer, error) {
	peer := Peer{}
	if text == "" {
		return peer, nil
	}
	if err := json.Unmarshal([]byte(text), &peer); err != nil {
		return Peer{}, fmt.Errorf("latchet: decoding the peer identity: %w", err)
	}
	return peer, nil
}

// timeoutMilliseconds turns the context deadline and the configured default
// into the millisecond value the C ABI takes.
func timeoutMilliseconds(ctx context.Context, fallback time.Duration) int32 {
	limit := fallback
	if limit <= 0 {
		limit = defaultTimeout
	}
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 1
		}
		if remaining < limit {
			limit = remaining
		}
	}
	if limit > maxTimeout {
		limit = maxTimeout
	}
	millis := limit.Milliseconds()
	if millis < 1 {
		millis = 1
	}
	return int32(millis)
}

// invalidArgument builds the binding's own argument failure, with the same
// shape as one from the library.
func invalidArgument(message, hint string) *Error {
	return &Error{
		Status:  int(statusInvalidArgument),
		Code:    "invalid_argument",
		Message: message,
		Hint:    hint,
	}
}
