package engine

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"latchet.dev/latchet/internal/session"
	"latchet.dev/latchet/internal/wire"
)

const (
	maxTargetName  = 253
	replicaTries   = 3
	replicaAttempt = 1500 * time.Millisecond
	replicaRest    = 5 * time.Second
	maxResting     = 256
	maxCursors     = 1024
)

func noNetmap() *wire.Error {
	return wire.Errorf(wire.CodePeerUnreachable, "This node has no network map yet.")
}

// normalized is the form names are compared in.
func normalized(target string) string {
	return strings.ToLower(strings.TrimRight(target, "."))
}

// lockNameView holds the unambiguous verified dial names from the last
// verified map of a locked node.
type lockNameView struct {
	ownAmbiguous bool
	dialNames    map[wire.NodeID]string
}

// resolve finds the nodes a target stands for. shared is set for a custom name,
// which may stand for several. A node's own name wins over a custom name: it is
// the same on every machine and never moves.
func resolve(netmap *wire.Netmap, names *lockNameView, target string) (keys []wire.NodeID, shared bool, failure *wire.Error) {
	hidden := func(what string) *wire.Error {
		return wire.Errorf(wire.CodeNotFound, "No peer matching %s is visible in the current network map.", what).
			WithHint("Check the name. A node this one has no access to is not visible either: ask an administrator to allow it.")
	}
	if key, err := wire.ParseNodeID(target); err == nil {
		if netmap.Peer(key) == nil {
			return nil, false, hidden(key.Short())
		}
		return []wire.NodeID{key}, false, nil
	}
	invalid := func() *wire.Error {
		return wire.Errorf(wire.CodeInvalidName, "%.253s is not a node name or a NodeId.", target)
	}
	if len(target) > maxTargetName {
		return nil, false, invalid()
	}
	text := normalized(target)
	matches := func(name string) bool { return text == name || text == name+"."+netmap.Suffix }
	if matches(netmap.SelfName) {
		if names != nil && names.ownAmbiguous {
			return nil, false, hidden(text)
		}
		return []wire.NodeID{netmap.Self}, false, nil
	}
	for i := range netmap.Peers {
		peer := &netmap.Peers[i]
		name := peer.Name
		if names != nil {
			var ok bool
			if name, ok = names.dialNames[peer.Key]; !ok {
				continue
			}
		}
		if matches(name) {
			return []wire.NodeID{peer.Key}, false, nil
		}
	}
	full := text
	if wire.ValidLabel(text) {
		full = text + "." + netmap.Suffix
	}
	if entry := wire.LookupName(netmap.Names, full); entry != nil && (full == text || entry.Name == full) {
		return slices.Clone(entry.Targets), true, nil
	}
	if !wire.ValidLabel(text) && !strings.HasSuffix(text, netmap.Suffix) {
		return nil, false, invalid()
	}
	return nil, false, hidden(text)
}

// replicas spreads connections to a custom name over the nodes behind it.
type replicas struct {
	version uint64
	resting []resting
	cursors []cursor
}

// resting is a node that recently failed to take a connection.
type resting struct {
	key   wire.NodeID
	port  uint16
	since time.Time
}

type cursor struct {
	name string
	next int
}

// serves reports whether a peer looks able to take a connection to a port.
func serves(netmap *wire.Netmap, proto wire.Proto, port uint16, key wire.NodeID) (ok bool, reason string) {
	peer := netmap.Peer(key)
	switch {
	case peer == nil || !peer.AllowOut.Allows(proto, port):
		return false, wire.CodePolicyDenied
	case peer.Paused:
		return false, wire.CodePeerPaused
	case !peer.Online:
		return false, wire.CodePeerUnreachable
	}
	for _, s := range peer.Services {
		if s.Proto == proto && s.Port == port && (proto != wire.TCP || s.Available == nil || *s.Available) {
			return true, ""
		}
	}
	return false, wire.CodeServiceUnavailable
}

// order picks which replicas to try, the next one in turn first.
func (r *replicas) order(netmap *wire.Netmap, name string, keys []wire.NodeID, proto wire.Proto, port uint16) ([]wire.NodeID, *wire.Error) {
	reason := wire.CodePolicyDenied
	keys = slices.DeleteFunc(keys, func(key wire.NodeID) bool {
		ok, why := serves(netmap, proto, port, key)
		if !ok && (reason == wire.CodePolicyDenied || why == wire.CodeServiceUnavailable) {
			reason = why
		}
		return !ok
	})
	if len(keys) == 0 {
		return nil, wire.NewError(reason)
	}
	if r.version != netmap.Version {
		r.version, r.resting = netmap.Version, nil
	}
	r.resting = slices.DeleteFunc(r.resting, func(f resting) bool { return time.Since(f.since) >= replicaRest })
	rested := func(key wire.NodeID) bool {
		return proto != wire.TCP || !slices.ContainsFunc(r.resting, func(f resting) bool { return f.key == key && f.port == port })
	}
	if slices.ContainsFunc(keys, rested) {
		keys = slices.DeleteFunc(keys, func(key wire.NodeID) bool { return !rested(key) })
	}
	at := slices.IndexFunc(r.cursors, func(c cursor) bool { return c.name == name })
	if at < 0 {
		if len(r.cursors) == maxCursors {
			r.cursors = slices.Delete(r.cursors, 0, 1)
		}
		r.cursors = append(r.cursors, cursor{name: name})
		at = len(r.cursors) - 1
	}
	first := r.cursors[at].next % len(keys)
	r.cursors[at].next = first + 1
	return append(slices.Clone(keys[first:]), keys[:first]...), nil
}

// candidates returns the nodes to dial for a target.
func (n *Node) candidates(target string, proto wire.Proto, port uint16) ([]wire.NodeID, bool, *wire.Error) {
	if port == 0 {
		return nil, false, wire.Errorf(wire.CodeInvalidArgument, "Port 0 is not a valid destination.")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.netmap == nil {
		return nil, false, noNetmap()
	}
	keys, shared, err := resolve(n.netmap, n.lockNames, target)
	if err != nil || !shared {
		return keys, false, err
	}
	keys, err = n.replicas.order(n.netmap, normalized(target), keys, proto, port)
	return keys, true, err
}

func (n *Node) mapView() (*wire.Netmap, *lockNameView) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.netmap, n.lockNames
}

// eligible checks a replica again after a wait.
func (n *Node) eligible(target string, proto wire.Proto, port uint16, key wire.NodeID) bool {
	netmap, names := n.mapView()
	keys, shared, err := resolve(netmap, names, target)
	if err != nil || !shared || !slices.Contains(keys, key) {
		return false
	}
	ok, _ := serves(netmap, proto, port, key)
	return ok
}

// offlinePeer is the error for a dial to a peer the map shows as offline, nil
// otherwise. It names only nodes in this node's own map, so nothing the policy
// hides shows through.
func offlinePeer(netmap *wire.Netmap, key wire.NodeID) *wire.Error {
	at := slices.IndexFunc(netmap.Peers, func(p wire.Peer) bool { return p.Key == key })
	if at < 0 || netmap.Peers[at].Online || netmap.Peers[at].Paused {
		return nil
	}
	name := netmap.Peers[at].Name
	message := name + " is offline: the network map shows no connection from it to the control plane."
	// A second node that asked for a taken name is registered as name-2, so the
	// caller may be dialling the one that was left behind.
	for _, other := range netmap.Peers {
		number, numbered := strings.CutPrefix(other.Name, name+"-")
		if other.Online && numbered && number != "" && strings.Trim(number, "0123456789") == "" {
			return wire.Errorf(wire.CodePeerUnreachable, "%s %s is online.", message, other.Name).
				WithHint("Start " + name + ", or dial " + other.Name + " if that is the node you mean.")
		}
	}
	return wire.Errorf(wire.CodePeerUnreachable, "%s", message).WithHint("Start " + name + ", then dial again.")
}

// dialError says why a dial that reached nobody failed. The map is read after
// the attempt, so one that was stale when it started costs nothing.
func (n *Node) dialError(key wire.NodeID, err *wire.Error) *wire.Error {
	if err == nil || err.Code != wire.CodeTimeout && err.Code != wire.CodePeerUnreachable {
		return err
	}
	if netmap := n.Netmap(); netmap != nil {
		if offline := offlinePeer(netmap, key); offline != nil {
			return offline
		}
	}
	return err
}

// Dial opens a connection to a port another member published.
func (n *Node) Dial(ctx context.Context, target string, port uint16) (*session.Stream, *wire.Error) {
	keys, shared, err := n.candidates(target, wire.TCP, port)
	if err != nil {
		return nil, err
	}
	if !shared {
		stream, err := n.session.DialTCP(ctx, keys[0], port, true)
		return stream, n.dialError(keys[0], err)
	}
	last := wire.NewError(wire.CodeTimeout)
	for tries := 0; len(keys) > 0 && tries < replicaTries; keys = keys[1:] {
		if !n.eligible(target, wire.TCP, port, keys[0]) {
			continue
		}
		tries++
		limited, cancel := context.WithTimeout(ctx, replicaAttempt)
		stream, err := n.session.DialTCP(limited, keys[0], port, false)
		cancel()
		if err == nil {
			return stream, nil
		}
		// An expired membership of one replica says nothing about the others.
		if err.Code == wire.CodePolicyDenied && n.admission.PeerExpired(keys[0]) {
			err = wire.Errorf(wire.CodePeerUnreachable, "%s", err.Message)
		}
		if ctx.Err() != nil || !replicaFailed(err.Code) {
			return nil, err
		}
		n.rest(keys[0], port)
		last = err
	}
	return nil, last
}

func replicaFailed(code string) bool {
	switch code {
	case wire.CodeTimeout, wire.CodePeerUnreachable, wire.CodePeerPaused, wire.CodeServiceUnavailable,
		wire.CodePortNotPublished, wire.CodeIoError, wire.CodeCancelled:
		return true
	}
	return false
}

func (n *Node) rest(key wire.NodeID, port uint16) {
	n.mu.Lock()
	defer n.mu.Unlock()
	r := &n.replicas
	if len(r.resting) == maxResting {
		r.resting = slices.Delete(r.resting, 0, 1)
	}
	r.resting = append(r.resting, resting{key, port, time.Now()})
}

// router resolves the node a caller named as router.
func (n *Node) router(name string) (wire.NodeID, *wire.Error) {
	netmap, names := n.mapView()
	if netmap == nil {
		return wire.NodeID{}, noNetmap()
	}
	keys, _, err := resolve(netmap, names, name)
	if err != nil {
		return wire.NodeID{}, err
	}
	for _, key := range keys {
		if peer := netmap.Peer(key); peer != nil && peer.Online && !peer.Paused {
			return key, nil
		}
	}
	return keys[0], nil
}

// DialVia opens a connection to an address behind a router.
func (n *Node) DialVia(ctx context.Context, router, target string, port uint16) (*session.Stream, *wire.Error) {
	via, ok := wire.ParseViaTarget(target)
	if !ok {
		return nil, wire.Errorf(wire.CodeInvalidArgument, "%.253s is not an IPv4 address or a host name.", target).
			WithHint("Pass an IPv4 address such as 10.20.0.5, or a host name such as db.corp.internal.")
	}
	key, err := n.router(router)
	if err != nil {
		return nil, err
	}
	return n.session.DialTCPVia(ctx, key, via, port)
}

// Ping round trips a small encrypted message to another member.
//
// This opens the session to the peer if there is none, checking the path, the
// peer identity, and that the peer answers without requiring a published port.
func (n *Node) Ping(ctx context.Context, target string) *wire.Error {
	if strings.TrimSpace(target) == "" {
		return wire.Errorf(wire.CodeInvalidArgument, "target must not be empty.").
			WithHint("Pass a member name, a suffixed name or a node id.")
	}
	key, err := n.router(target)
	if err != nil {
		return err
	}
	return n.dialError(key, n.session.Ping(ctx, key))
}

// dialAny opens a connection for the proxy, whose clients only know a host: a
// member first, then whatever a route covers.
func (n *Node) dialAny(ctx context.Context, host string, port uint16) (*session.Stream, *wire.Error) {
	if port == 0 {
		return nil, wire.Errorf(wire.CodeInvalidArgument, "Port 0 is not a valid destination.")
	}
	netmap, names := n.mapView()
	if netmap == nil {
		return nil, noNetmap()
	}
	via, routable := wire.ParseViaTarget(host)
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() && routable {
		var routers []wire.NodeID
		for i, route := range netmap.RoutesOut {
			if wire.CheckDial(netmap.RoutesOut[i:i+1], route.Via, via, wire.TCP, port) == wire.RouteAllowed &&
				!slices.Contains(routers, route.Via) {
				routers = append(routers, route.Via)
			}
		}
		switch len(routers) {
		case 0:
			return nil, wire.Errorf(wire.CodeNotFound, "No route reaches %s:%d.", host, port)
		case 1:
			return n.session.DialTCPVia(ctx, routers[0], via, port)
		}
		return nil, wire.Errorf(wire.CodeAmbiguousRoute, "More than one route reaches %s:%d.", host, port)
	}
	if _, _, err := resolve(netmap, names, host); err == nil {
		return n.Dial(ctx, host, port)
	}
	if !routable {
		return nil, wire.Errorf(wire.CodeNotFound, "%.253s is not a node in this network and not a routable target.", host).
			WithHint("Publish the service on a node, or ask an administrator to add a route for this target.")
	}
	last := wire.NewError(wire.CodePolicyDenied)
	for i, route := range netmap.RoutesOut {
		if netmap.Peer(route.Via) == nil ||
			wire.CheckDial(netmap.RoutesOut[i:i+1], route.Via, via, wire.TCP, port) != wire.RouteAllowed {
			continue
		}
		stream, err := n.session.DialTCPVia(ctx, route.Via, via, port)
		if err == nil {
			return stream, nil
		}
		last = err
	}
	return nil, last
}
