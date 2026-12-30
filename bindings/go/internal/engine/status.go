package engine

import (
	"context"
	"slices"
	"strconv"

	"latchet.dev/latchet/internal/session"
	"latchet.dev/latchet/internal/wire"
)

// PeerInfo identifies a member.
type PeerInfo struct {
	Key  string   `json:"key"`
	Name string   `json:"name"`
	Tags []string `json:"tags"`
	IP6  string   `json:"ip6"`
}

// Describe returns the identity of a peer.
func Describe(peer *wire.Peer) PeerInfo {
	tags := peer.Tags
	if tags == nil {
		tags = []string{}
	}
	return PeerInfo{Key: peer.Key.String(), Name: peer.Name, Tags: tags, IP6: peer.IP6.String()}
}

// PeerService is a port a peer published to the network.
type PeerService struct {
	Proto     string `json:"proto"`
	Port      uint16 `json:"port"`
	Available *bool  `json:"available,omitempty"`
}

// PeerStatus is a member with the path to it.
type PeerStatus struct {
	PeerInfo
	Online      bool          `json:"online"`
	Paused      bool          `json:"paused"`
	Path        *string       `json:"path"`
	RTT         *uint32       `json:"rtt_ms"`
	KeyExchange string        `json:"kx,omitempty"`
	Services    []PeerService `json:"services"`
}

// NetworkInfo names the network.
type NetworkInfo struct {
	ID     string `json:"id"`
	Suffix string `json:"suffix"`
}

// Stats counts the datagrams that were lost.
type Stats struct {
	ReassemblyTimeout uint64 `json:"udp_reassembly_timeout"`
	ReassemblyLimit   uint64 `json:"udp_reassembly_limit"`
	InvalidFragment   uint64 `json:"udp_invalid_fragment"`
	SendDropped       uint64 `json:"udp_send_dropped"`
	ReceiveDropped    uint64 `json:"udp_receive_dropped"`
}

// ErrorInfo describes why a node failed.
type ErrorInfo struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint"`
}

// Status is a snapshot of the node.
type Status struct {
	State       string       `json:"state"`
	Attempt     int          `json:"attempt,omitempty"`
	Delay       int64        `json:"delay_ms,omitempty"`
	Code        *string      `json:"code,omitempty"`
	Error       *ErrorInfo   `json:"error,omitempty"`
	NodeID      string       `json:"node_id"`
	Name        *string      `json:"name"`
	RenamedFrom *string      `json:"renamed_from"`
	IP6         *string      `json:"ip6"`
	Network     *NetworkInfo `json:"network"`
	MapVersion  uint64       `json:"map_version"`
	KeyExchange string       `json:"control_kx,omitempty"`
	Peers       []PeerStatus `json:"peers"`
	Stats       Stats        `json:"stats"`
}

// Status returns a snapshot of the node.
func (n *Node) Status() Status {
	n.mu.Lock()
	state, registration, netmap := n.state, n.registration, n.netmap
	out := Status{
		State:       state.Name,
		Attempt:     state.Attempt,
		Delay:       state.Delay.Milliseconds(),
		NodeID:      n.identity.ID.String(),
		KeyExchange: n.keyExchange,
		Peers:       []PeerStatus{},
	}
	n.mu.Unlock()
	if state.Code != "" {
		out.Code = &state.Code
	}
	if state.Err != nil {
		out.Error = &ErrorInfo{state.Err.Code, state.Err.Message, state.Err.Hint}
	}
	if registration != nil {
		out.Name = &registration.Name
		if requested := n.config.Name; requested != "" && requested != registration.Name {
			out.RenamedFrom = &requested
		}
		out.Network = &NetworkInfo{registration.Network.String(), registration.Suffix}
	}
	if netmap == nil {
		return out
	}
	ip6 := netmap.SelfIP6.String()
	out.IP6, out.MapVersion = &ip6, netmap.Version
	out.Network = &NetworkInfo{netmap.Network.String(), netmap.Suffix}
	for i := range netmap.Peers {
		peer := &netmap.Peers[i]
		services := make([]PeerService, 0, len(peer.Services))
		for _, svc := range peer.Services {
			var available *bool
			if svc.Available != nil {
				value := *svc.Available
				available = &value
			}
			services = append(services, PeerService{
				Proto:     svc.Proto.String(),
				Port:      svc.Port,
				Available: available,
			})
		}
		entry := PeerStatus{PeerInfo: Describe(peer), Online: peer.Online, Paused: peer.Paused, Services: services}
		if n.path != nil {
			if kind, rtt := n.path.Info(peer.Key); kind != "" {
				entry.Path = &kind
				if rtt > 0 {
					entry.RTT = &rtt
				}
			}
		}
		if n.session != nil {
			if _, exchange, connected := n.session.Peer(peer.Key); connected {
				entry.KeyExchange = exchange
			}
		}
		out.Peers = append(out.Peers, entry)
	}
	if n.session != nil {
		out.Stats = Stats{
			ReassemblyTimeout: n.session.Dropped(session.DropReassemblyTimeout),
			ReassemblyLimit:   n.session.Dropped(session.DropReassemblyLimit),
			InvalidFragment:   n.session.Dropped(session.DropInvalidFragment),
			SendDropped:       n.session.Dropped(session.DropSend),
			ReceiveDropped:    n.session.Dropped(session.DropReceive),
		}
	}
	return out
}

// RouteInfo describes one route this node may use.
type RouteInfo struct {
	Name    string   `json:"name"`
	Via     string   `json:"via"`
	Targets []string `json:"targets"`
	Ports   []string `json:"ports"`
	Standby []string `json:"standby"`
}

// Routes returns the routes this node may use, as the network map compiled them.
func (n *Node) Routes() []RouteInfo {
	netmap := n.Netmap()
	if netmap == nil || len(netmap.RoutesOut) == 0 {
		return []RouteInfo{}
	}
	routes := make([]RouteInfo, 0, len(netmap.RoutesOut))
	for _, route := range netmap.RoutesOut {
		targets := make([]string, 0, len(route.Targets))
		for _, target := range route.Targets {
			targets = append(targets, target.String())
		}
		ports := make([]string, 0, len(route.Ports))
		for _, port := range route.Ports {
			ports = append(ports, port.String())
		}
		standby := make([]string, 0, len(route.Standby))
		for _, id := range route.Standby {
			standby = append(standby, id.String())
		}
		routes = append(routes, RouteInfo{
			Name:    route.Name,
			Via:     route.Via.String(),
			Targets: targets,
			Ports:   ports,
			Standby: standby,
		})
	}
	return routes
}

type mintParams struct {
	Tags    []string `json:"tags"`
	TTL     uint32   `json:"ttl"`
	MaxUses uint32   `json:"max_uses"`
}

type revokeChildKeyParams struct {
	KeyID string `json:"key_id"`
}

// ChildKey is the structured result of mint_child_key.
type ChildKey struct {
	Token     string  `json:"token"`
	KeyID     string  `json:"key_id,omitempty"`
	ExpiresAt *uint64 `json:"expires_at,omitempty"`
}

// ValidChildKeyID reports whether id has the parent-scoped k<u64> format.
func ValidChildKeyID(id string) bool {
	if len(id) < 2 || len(id) > 24 || id[0] != 'k' {
		return false
	}
	for i := 1; i < len(id); i++ {
		if id[i] < '0' || id[i] > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(id[1:], 10, 64)
	return err == nil
}

// MintChildKey asks for a join key with fewer rights than this node has and
// returns the token along with its optional key_id and expires_at.
func (n *Node) MintChildKey(ctx context.Context, tags []string, seconds, uses uint32) (ChildKey, *wire.Error) {
	if len(tags) == 0 {
		return ChildKey{}, wire.Errorf(wire.CodeInvalidArgument, "At least one tag is required for a child node.").
			WithHint("Pass a non-empty subset of the tags this node's delegation allows.")
	}
	for _, tag := range tags {
		if !wire.ValidLabel(tag) {
			return ChildKey{}, wire.Errorf(wire.CodeInvalidArgument, "%.64q is not a valid tag.", tag).
				WithHint("Use lowercase letters, digits and hyphens.")
		}
	}
	if seconds == 0 {
		return ChildKey{}, wire.Errorf(wire.CodeInvalidArgument, "The lifetime must be at least one second.").
			WithHint("Pass the lifetime of the child node.")
	}
	if uses == 0 {
		return ChildKey{}, wire.Errorf(wire.CodeInvalidArgument, "max_uses must be at least one.").
			WithHint("Pass 1 unless the join key should admit several nodes.")
	}
	tags = slices.Clone(tags)
	result, err := n.request(ctx, "mint_child_key", mintParams{tags, seconds, uses})
	if err != nil {
		return ChildKey{}, err
	}
	token, _ := result["token"].(string)
	if _, bad := wire.ParseJoinToken(token); bad != nil && !wire.IsShortKey(token) {
		return ChildKey{}, wire.Errorf(wire.CodeInternal, "The control plane returned a join key this node cannot read.")
	}
	keyID, _ := result["key_id"].(string)
	var expiresAt *uint64
	if raw, ok := result["expires_at"].(float64); ok && raw >= 0 {
		v := uint64(raw)
		expiresAt = &v
	}
	return ChildKey{Token: token, KeyID: keyID, ExpiresAt: expiresAt}, nil
}

// Mint asks for a join key with fewer rights than this node has. Only a node
// whose own join key allows delegation gets one.
func (n *Node) Mint(ctx context.Context, tags []string, seconds, uses uint32) (string, *wire.Error) {
	key, err := n.MintChildKey(ctx, tags, seconds, uses)
	if err != nil {
		return "", err
	}
	return key.Token, nil
}

// RevokeChildKey revokes an unused child join key previously minted by this node.
func (n *Node) RevokeChildKey(ctx context.Context, keyID string) *wire.Error {
	if !ValidChildKeyID(keyID) {
		return wire.Errorf(wire.CodeInvalidArgument, "Invalid child key identifier.").
			WithHint("Pass the key_id returned by MintChildKey, for example \"k42\".")
	}
	_, err := n.request(ctx, "revoke_child_key", revokeChildKeyParams{KeyID: keyID})
	return err
}
