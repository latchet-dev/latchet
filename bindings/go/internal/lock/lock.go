// Package lock implements client-side network lock verification and local
// policy evaluation for pure-Go nodes.
package lock

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"latchet.dev/latchet/internal/statedir"
	"latchet.dev/latchet/internal/wire"
)

// verifiedCacheLimit is sized above wire.MaxNetmapPeers (10,000) so
// steady-state updates in a maximum-size locked network stay warm.
const verifiedCacheLimit = 16384

// VerifiedPeer holds the cryptographically verified identity of one peer from
// the last verified map.
type VerifiedPeer struct {
	Tags     []string
	Name     string
	NotAfter *uint64
	GrantID  wire.GrantID
}

// NetworkLock holds the pinned network lock state of a locked node.
type NetworkLock struct {
	nodeKey              wire.NodeID
	networkKey           wire.NodeID
	proof                wire.PeerLock
	name                 string
	ownTags              []string
	ownNotAfter          *uint64
	policyNotAfter       *uint64
	policyVersion        uint64
	policySHA256         string
	revokedGrants        []wire.GrantID
	revokedNodes         []wire.NodeID
	revokedBefore        uint64
	stateDir             *statedir.Dir
	stateNeedsCommit     bool
	verified             map[wire.NodeID]VerifiedPeer
	poisoned             map[string]bool
	verifiedCache        map[[32]byte]struct{}
	peerSigVerifications uint64
}

// FromToken verifies a join token's lock material, signs the node's member
// declaration with the token's admission key, and returns the resulting lock
// state. Returns (nil, nil) if the token is unlocked.
func FromToken(token *wire.JoinToken, nodeKey wire.NodeID, name string, now uint64) (*NetworkLock, *wire.Error) {
	if token == nil || token.Lock == nil {
		return nil, nil
	}
	mat := token.Lock
	if !wire.VerifyGrant(mat.Grant, mat.GrantSignature, mat.NetworkKey) {
		return nil, wire.Errorf(wire.CodeJoinSecretInvalid, "The join key's grant failed verification.").
			WithHint("Ask for a new join key.")
	}
	if mat.Grant.AdmitUntil != nil && now >= *mat.Grant.AdmitUntil {
		return nil, wire.Errorf(wire.CodeJoinSecretInvalid, "The admission grant expired.").
			WithHint("Ask for a new join key.")
	}
	priv, err := parseAdmissionKey(mat.AdmissionKey)
	if err != nil {
		return nil, wire.Errorf(wire.CodeJoinSecretInvalid, "The join key's admission key is not usable.").
			WithHint("The join key was truncated or edited. Ask for a new one.")
	}
	var pubKey wire.NodeID
	copy(pubKey[:], priv.Public().(ed25519.PublicKey))
	if pubKey != mat.Grant.GrantPub {
		return nil, wire.Errorf(wire.CodeJoinSecretInvalid, "The join key's admission key does not match its grant.").
			WithHint("The join key was edited or built for another grant. Ask for a new one.")
	}
	if mat.Grant.Name != "" && mat.Grant.Name != name {
		return nil, wire.Errorf(
			wire.CodeJoinSecretInvalid,
			"The join key's grant fixes the name %s, but this node would join as %s.", mat.Grant.Name, name,
		).WithHint(fmt.Sprintf("The grant names the one member it admits. Start the node with --name %s, or ask for a join key whose grant does not fix a name.", mat.Grant.Name))
	}
	member := wire.LockMember{
		NodeKey:     nodeKey,
		GrantID:     mat.Grant.ID,
		Name:        name,
		IssuedAt:    now,
		MemberUntil: nil,
	}
	sigSlice := ed25519.Sign(priv, member.SignBytes())
	var memberSig [ed25519.SignatureSize]byte
	copy(memberSig[:], sigSlice)
	proof := wire.NewPeerLock(
		mat.Grant.EncodeSigned(mat.GrantSignature),
		member.EncodeSigned(memberSig),
	)
	return &NetworkLock{
		nodeKey:       nodeKey,
		networkKey:    mat.NetworkKey,
		proof:         proof,
		name:          name,
		ownTags:       sortedTags(mat.Grant.Tags),
		ownNotAfter:   member.MemberUntil,
		policyVersion: mat.Grant.PolicyVersion,
		verified:      make(map[wire.NodeID]VerifiedPeer),
		poisoned:      make(map[string]bool),
		verifiedCache: make(map[[32]byte]struct{}),
	}, nil
}

// WithStateDir attaches a state directory, loads any existing policy floor and
// revocations, verifies consistency, and atomically persists the lock state.
func (l *NetworkLock) WithStateDir(dir *statedir.Dir) *wire.Error {
	if dir == nil {
		return nil
	}
	saved, err := dir.LoadLock()
	if err != nil {
		return asWireError(err)
	}
	if saved != nil {
		if saved.NetworkKey != l.networkKey {
			return corruptState()
		}
		_, decl, err := loadProof(saved)
		if err != nil {
			return err
		}
		if decl.Name != l.name || decl.NodeKey != l.nodeKey {
			return corruptState()
		}
		if saved.PolicyVersion >= l.policyVersion {
			l.policyVersion = saved.PolicyVersion
			l.policySHA256 = saved.PolicySHA256
		}
		l.revokedGrants = slices.Clone(saved.RevokedGrants)
		l.revokedNodes = slices.Clone(saved.RevokedNodes)
		l.revokedBefore = saved.RevokedBefore
	}
	l.stateDir = dir
	return l.persist(l.policyVersion, l.policySHA256, l.revokedGrants, l.revokedNodes, l.revokedBefore)
}

// FromStateDir rebuilds a NetworkLock from a persisted lock.json when a node
// restarts without a join key. Returns (nil, nil) when no lock.json exists.
func FromStateDir(dir *statedir.Dir, nodeKey wire.NodeID) (*NetworkLock, *wire.Error) {
	if dir == nil {
		return nil, nil
	}
	saved, err := dir.LoadLock()
	if err != nil {
		return nil, asWireError(err)
	}
	if saved == nil {
		return nil, nil
	}
	grant, decl, werr := loadProof(saved)
	if werr != nil {
		return nil, werr
	}
	if decl.NodeKey != nodeKey {
		return nil, corruptState()
	}
	return &NetworkLock{
		nodeKey:       nodeKey,
		networkKey:    saved.NetworkKey,
		proof:         wire.PeerLock{Grant: saved.Grant, Member: saved.Member},
		name:          decl.Name,
		ownTags:       sortedTags(grant.Tags),
		ownNotAfter:   decl.MemberUntil,
		policyVersion: saved.PolicyVersion,
		policySHA256:  saved.PolicySHA256,
		revokedGrants: slices.Clone(saved.RevokedGrants),
		revokedNodes:  slices.Clone(saved.RevokedNodes),
		revokedBefore: saved.RevokedBefore,
		stateDir:      dir,
		verified:      make(map[wire.NodeID]VerifiedPeer),
		poisoned:      make(map[string]bool),
		verifiedCache: make(map[[32]byte]struct{}),
	}, nil
}

// Proof returns the grant and member proof sent during registration.
func (l *NetworkLock) Proof() wire.PeerLock { return l.proof }

// NetworkKey returns the pinned network Ed25519 public key.
func (l *NetworkLock) NetworkKey() wire.NodeID { return l.networkKey }

// Name returns the node name signed into this node's member declaration.
func (l *NetworkLock) Name() string { return l.name }

// OwnTags returns this node's verified grant tags.
func (l *NetworkLock) OwnTags() []string { return slices.Clone(l.ownTags) }

// PolicyVersion returns the highest accepted signed-policy version.
func (l *NetworkLock) PolicyVersion() uint64 { return l.policyVersion }

func cloneU64(p *uint64) *uint64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// OwnNotAfter returns this node's member expiry timestamp, if set.
func (l *NetworkLock) OwnNotAfter() *uint64 { return cloneU64(l.ownNotAfter) }

// PolicyNotAfter returns the active signed policy's expiry timestamp, if set.
func (l *NetworkLock) PolicyNotAfter() *uint64 { return cloneU64(l.policyNotAfter) }

// PeerSessionDeadlines returns the member expiry timestamps of verified peers
// that carry a member_until deadline.
func (l *NetworkLock) PeerSessionDeadlines() map[wire.NodeID]uint64 {
	deadlines := make(map[wire.NodeID]uint64)
	for key, peer := range l.verified {
		if peer.NotAfter != nil {
			deadlines[key] = *peer.NotAfter
		}
	}
	return deadlines
}

// VerifiedTags returns the verified grant tags for peer, or (nil, false) if not verified.
func (l *NetworkLock) VerifiedTags(peer wire.NodeID) ([]string, bool) {
	vp, ok := l.verified[peer]
	if !ok {
		return nil, false
	}
	return slices.Clone(vp.Tags), true
}

// OwnNameIsAmbiguous reports whether a verified peer signed the same name as this node.
func (l *NetworkLock) OwnNameIsAmbiguous() bool { return l.poisoned[l.name] }

// DialName returns the signed name of an unambiguous verified peer, or ("", false).
func (l *NetworkLock) DialName(peer wire.NodeID) (string, bool) {
	vp, ok := l.verified[peer]
	if !ok || l.poisoned[vp.Name] {
		return "", false
	}
	return vp.Name, true
}

// ApplyToMap verifies m's signed policy and every peer's proof chain, recomputes
// tags, allow_out, allow_in, routes, ingress, and custom names locally, validates
// the resulting map, and atomically persists any updated policy floor or
// revocations before admitting the new state.
func (l *NetworkLock) ApplyToMap(m *wire.Netmap, now uint64) *wire.Error {
	doc, verified, policy, digest, err := l.verifyMap(m, now)
	if err != nil {
		return err
	}
	selfKey := m.Self
	selfName := l.name
	ownTags := sortedTags(l.ownTags)
	selfIdent := wire.NodeIdent{Name: selfName, Tags: ownTags}

	// Build peer identity slice in deterministic key order.
	peerKeys := make([]wire.NodeID, 0, len(verified))
	for k := range verified {
		peerKeys = append(peerKeys, k)
	}
	slices.SortFunc(peerKeys, wire.NodeID.Compare)

	peerIdents := make([]wire.PeerIdent, 0, len(peerKeys))
	for _, k := range peerKeys {
		vp := verified[k]
		peerIdents = append(peerIdents, wire.PeerIdent{
			Key:   k,
			Ident: wire.NodeIdent{Name: vp.Name, Tags: vp.Tags},
		})
	}

	poisoned := l.poisonedNames(verified)

	// Transient per-map name indexes built from the verified peer set.
	nameToKey := make(map[string]wire.NodeID, len(verified))
	verifiedNames := make(map[string]struct{}, len(verified))
	for k, vp := range verified {
		verifiedNames[vp.Name] = struct{}{}
		if !poisoned[vp.Name] {
			nameToKey[vp.Name] = k
		}
	}

	allowOut, allowIn := wire.LocalAllowTablesWith(doc, selfIdent, peerIdents, poisoned)

	// Implicit ingress permission: gateway -> target on target port.
	for _, ep := range doc.Endpoints {
		if ep.ExpiresAt != nil && *ep.ExpiresAt <= now {
			continue
		}
		if ep.Gateway.Kind != wire.SelectorNode || ep.Target.Kind != wire.SelectorNode {
			continue
		}
		port, ok := ep.Port.SingleTCPPort()
		if !ok {
			continue
		}
		gatewayKey, ok := resolveEndpointNode(ep.Gateway.Value, selfName, selfKey, nameToKey)
		if !ok {
			continue
		}
		targetKey, ok := resolveEndpointNode(ep.Target.Value, selfName, selfKey, nameToKey)
		if !ok || gatewayKey == targetKey {
			continue
		}
		spec := wire.TCPPortSpec(port)
		if gatewayKey == selfKey {
			appendPort(allowOut, targetKey, spec)
		}
		if targetKey == selfKey {
			appendPort(allowIn, gatewayKey, spec)
		}
	}

	routesOut, routesIn := localRoutes(doc, selfName, selfIdent, peerKeys, verified, nameToKey, poisoned)
	endpoints := localIngress(doc, selfName, now, nameToKey)

	routeRelated := make(map[wire.NodeID]bool)
	for i := range routesOut {
		for _, r := range routesOut[i].Routers() {
			routeRelated[r] = true
		}
	}
	for i := range routesIn {
		for _, src := range routesIn[i].Sources {
			routeRelated[src] = true
		}
	}

	// Rewrite and filter peers in place.
	kept := m.Peers[:0]
	for i := range m.Peers {
		peer := m.Peers[i]
		vp, ok := verified[peer.Key]
		if !ok || vp.Name != peer.Name {
			continue
		}
		peer.Tags = sortedTags(vp.Tags)
		peer.AllowOut = allowOut[peer.Key]
		peer.AllowIn = allowIn[peer.Key]
		peer.Lock = nil
		if len(peer.AllowOut) > 0 || len(peer.AllowIn) > 0 || routeRelated[peer.Key] {
			kept = append(kept, peer)
		}
	}
	m.Peers = kept
	m.SelfName = selfName
	m.SelfTags = ownTags
	if len(routesOut) > 0 {
		m.RoutesOut = routesOut
	} else {
		m.RoutesOut = nil
	}
	if len(routesIn) > 0 {
		m.RoutesIn = routesIn
	} else {
		m.RoutesIn = nil
	}
	m.Ingress = endpoints

	// Recompute custom names: service tags derived from signed policy + outside-suffix names.
	var names []wire.NameEntry
	services := wire.SignedServiceTags(doc, m.Suffix)
	if len(services) > wire.MaxNames {
		return unusableMap()
	}
	needOutboundByTag := len(services) > 0
	needOutboundPeers := len(m.Names) > 0
	var outboundByTag map[string][]wire.NodeID
	var outboundPeers map[wire.NodeID]struct{}
	if needOutboundByTag {
		outboundByTag = make(map[string][]wire.NodeID)
	}
	if needOutboundPeers {
		outboundPeers = make(map[wire.NodeID]struct{}, len(m.Peers))
	}
	if needOutboundByTag || needOutboundPeers {
		for i := range m.Peers {
			p := &m.Peers[i]
			if len(p.AllowOut) == 0 {
				continue
			}
			if needOutboundPeers {
				outboundPeers[p.Key] = struct{}{}
			}
			if needOutboundByTag {
				for _, tag := range p.Tags {
					outboundByTag[tag] = append(outboundByTag[tag], p.Key)
				}
			}
		}
	}
	for _, svc := range services {
		if _, ok := wire.ParseCustomName(svc.Name); !ok {
			return unusableMap()
		}
		label, _, _ := strings.Cut(svc.Name, ".")
		if selfName == label {
			return unusableMap()
		}
		if _, exists := verifiedNames[label]; exists {
			return unusableMap()
		}
		keys := slices.Clone(outboundByTag[svc.Tag])
		if slices.Contains(m.SelfTags, svc.Tag) {
			keys = append(keys, m.Self)
		}
		slices.SortFunc(keys, wire.NodeID.Compare)
		if len(keys) > wire.MaxNameTargets {
			keys = keys[:wire.MaxNameTargets]
		}
		if len(keys) > 0 {
			names = append(names, wire.NameEntry{Name: svc.Name, Targets: keys})
		}
	}
	for _, entry := range m.Names {
		if !wire.OutsideSuffix(entry.Name, m.Suffix) {
			continue
		}
		var targets []wire.NodeID
		for _, t := range entry.Targets {
			if t == m.Self {
				targets = append(targets, t)
				continue
			}
			if _, ok := outboundPeers[t]; ok {
				targets = append(targets, t)
			}
		}
		if len(targets) > 0 {
			names = append(names, wire.NameEntry{Name: entry.Name, Targets: targets})
		}
	}
	slices.SortFunc(names, func(a, b wire.NameEntry) int {
		return strings.Compare(a.Name, b.Name)
	})
	if len(names) > 0 {
		m.Names = names
	} else {
		m.Names = nil
	}

	if err := m.Validate(); err != nil {
		return unusableMap()
	}
	if err := l.commitPolicy(policy, digest); err != nil {
		return err
	}
	l.policyNotAfter = policy.NotAfter
	l.verified = verified
	l.poisoned = poisoned
	return nil
}

func (l *NetworkLock) verifyMap(m *wire.Netmap, now uint64) (*wire.PolicyDocument, map[wire.NodeID]VerifiedPeer, wire.LockPolicy, string, *wire.Error) {
	var zeroPolicy wire.LockPolicy
	if m.SelfName != l.name {
		return nil, nil, zeroPolicy, "", wire.Errorf(
			wire.CodeNetmapInvalid,
			"A locked network's map assigns the name %s to a node that signed the name %s.", m.SelfName, l.name,
		).WithHint("The control plane changed the name this node is admitted under. The last verified map stays in force.")
	}
	if m.LockPolicy == nil {
		return nil, nil, zeroPolicy, "", wire.Errorf(
			wire.CodeNetmapInvalid,
			"A locked network's map arrived without a signed policy.",
		).WithHint("The control plane did not send the signed policy. The last verified policy stays in force.")
	}
	raw, err := wire.DecodeBase64(*m.LockPolicy, wire.MaxLockPolicyObject)
	if err != nil {
		return nil, nil, zeroPolicy, "", badPolicy()
	}
	policy, sig, err := wire.DecodeSignedPolicy(raw)
	if err != nil {
		return nil, nil, zeroPolicy, "", badPolicy()
	}
	if !wire.VerifyPolicy(policy, sig, l.networkKey) {
		return nil, nil, zeroPolicy, "", badPolicy()
	}
	if policy.Version < l.policyVersion {
		return nil, nil, zeroPolicy, "", wire.Errorf(
			wire.CodeNetmapInvalid,
			"The offered policy version %d is older than the applied %d.", policy.Version, l.policyVersion,
		).WithHint("A signed policy may only move forward. The last verified policy stays in force.")
	}
	digest := sha256Hex(policy.SignBytes())
	if policy.Version == l.policyVersion && l.policySHA256 != "" && l.policySHA256 != digest {
		return nil, nil, zeroPolicy, "", wire.Errorf(
			wire.CodeNetmapInvalid,
			"The signed policy differs from the policy already accepted at this version.",
		).WithHint("Publish the policy under a new version.")
	}
	if policy.NotAfter != nil && now >= *policy.NotAfter {
		return nil, nil, zeroPolicy, "", wire.Errorf(
			wire.CodeNetmapInvalid,
			"The signed policy expired.",
		).WithHint("Publish a newer signed policy to resume new sessions.")
	}
	if policy.RevokedBefore < l.revokedBefore ||
		!containsAll(policy.RevokedGrants, l.revokedGrants, wire.GrantID.Compare) ||
		(policy.RevokedBefore == l.revokedBefore && !containsAll(policy.RevokedNodes, l.revokedNodes, wire.NodeID.Compare)) {
		return nil, nil, zeroPolicy, "", wire.Errorf(
			wire.CodeNetmapInvalid,
			"The signed policy omits a previously accepted revocation.",
		).WithHint("Publish a signed policy with all prior revocations.")
	}
	doc, err := wire.ParsePolicyDocument(policy.PolicyBytes)
	if err != nil {
		return nil, nil, zeroPolicy, "", wire.Errorf(
			wire.CodeNetmapInvalid,
			"The signed policy's document is not a valid policy.",
		).WithHint("The signature verified but the document inside is not usable. The last verified policy stays in force.")
	}

	ownGrant, ownGrantSig, ownMember, ownMemberSig, err := l.proof.Decode()
	if err != nil {
		return nil, nil, zeroPolicy, "", ownMembershipRevoked()
	}
	ownCheck := wire.ChainCheck{
		Grant:           ownGrant,
		GrantSignature:  ownGrantSig,
		Member:          ownMember,
		MemberSignature: ownMemberSig,
		NetworkKey:      l.networkKey,
		Now:             now,
		RevokedGrants:   policy.RevokedGrants,
		RevokedNodes:    policy.RevokedNodes,
		RevokedBefore:   policy.RevokedBefore,
	}
	if _, ok := wire.CheckChainClaims(ownCheck); !ok {
		if werr := l.commitPolicy(policy, digest); werr != nil {
			return nil, nil, zeroPolicy, "", werr
		}
		return nil, nil, zeroPolicy, "", ownMembershipRevoked()
	}

	members := []wire.GrantMemberEntry{{
		GrantID:    ownGrant.ID,
		NodeKey:    l.nodeKey,
		MaxMembers: ownGrant.MaxMembers,
	}}
	verified := make(map[wire.NodeID]VerifiedPeer, len(m.Peers))
	trackActive := len(l.verifiedCache)+len(m.Peers) > verifiedCacheLimit
	var activeProofs [][32]byte
	if trackActive {
		activeProofs = make([][32]byte, 0, len(m.Peers))
	}
	var overflowProofs map[[32]byte]struct{}
	for i := range m.Peers {
		peer := &m.Peers[i]
		if peer.Lock == nil {
			continue
		}
		grant, grantSig, member, memberSig, err := peer.Lock.Decode()
		if err != nil {
			continue
		}
		pd := proofDigest(peer.Lock.Grant, peer.Lock.Member)
		_, cached := l.verifiedCache[pd]
		if !cached && overflowProofs != nil {
			_, cached = overflowProofs[pd]
		}
		if !cached {
			l.peerSigVerifications++
			if !wire.VerifyGrant(grant, grantSig, l.networkKey) || !wire.VerifyMember(member, memberSig, grant) {
				continue
			}
			if len(l.verifiedCache) < verifiedCacheLimit {
				l.verifiedCache[pd] = struct{}{}
			} else {
				if overflowProofs == nil {
					overflowProofs = make(map[[32]byte]struct{})
				}
				if len(overflowProofs) < verifiedCacheLimit {
					overflowProofs[pd] = struct{}{}
				}
			}
		}
		if trackActive {
			activeProofs = append(activeProofs, pd)
		}
		data, ok := wire.CheckChainClaims(wire.ChainCheck{
			Grant:           grant,
			GrantSignature:  grantSig,
			Member:          member,
			MemberSignature: memberSig,
			NetworkKey:      l.networkKey,
			Now:             now,
			RevokedGrants:   policy.RevokedGrants,
			RevokedNodes:    policy.RevokedNodes,
			RevokedBefore:   policy.RevokedBefore,
		})
		if !ok || data.NodeKey != peer.Key || data.Name != peer.Name {
			continue
		}
		members = append(members, wire.GrantMemberEntry{
			GrantID:    data.GrantID,
			NodeKey:    data.NodeKey,
			MaxMembers: data.MaxMembers,
		})
		verified[peer.Key] = VerifiedPeer{
			Tags:     data.Tags,
			Name:     data.Name,
			NotAfter: data.MemberUntil,
			GrantID:  data.GrantID,
		}
	}

	if len(overflowProofs) > 0 {
		// Prune stale digests to the active map's verified proofs before
		// admitting overflow entries so active peers stay cached without
		// clearing the whole table mid-pass.
		activeSet := make(map[[32]byte]struct{}, len(activeProofs))
		for _, pd := range activeProofs {
			activeSet[pd] = struct{}{}
		}
		for pd := range l.verifiedCache {
			if _, ok := activeSet[pd]; !ok {
				delete(l.verifiedCache, pd)
			}
		}
		for pd := range overflowProofs {
			if len(l.verifiedCache) >= verifiedCacheLimit {
				break
			}
			l.verifiedCache[pd] = struct{}{}
		}
	}

	overcommitted := wire.OvercommittedGrants(members)
	if overcommitted[ownGrant.ID] {
		return nil, nil, zeroPolicy, "", ownMembershipRevoked()
	}
	for k, vp := range verified {
		if overcommitted[vp.GrantID] {
			delete(verified, k)
		}
	}
	return doc, verified, policy, digest, nil
}

func (l *NetworkLock) poisonedNames(verified map[wire.NodeID]VerifiedPeer) map[string]bool {
	seen := make(map[string]uint32, len(verified))
	for _, vp := range verified {
		seen[vp.Name]++
	}
	poisoned := make(map[string]bool)
	for name, count := range seen {
		if count > 1 {
			poisoned[name] = true
		}
	}
	if seen[l.name] > 0 {
		poisoned[l.name] = true
	}
	return poisoned
}

func (l *NetworkLock) commitPolicy(policy wire.LockPolicy, digest string) *wire.Error {
	if l.stateNeedsCommit ||
		policy.Version > l.policyVersion ||
		l.policySHA256 == "" ||
		!slices.Equal(l.revokedGrants, policy.RevokedGrants) ||
		!slices.Equal(l.revokedNodes, policy.RevokedNodes) ||
		l.revokedBefore != policy.RevokedBefore {
		if err := l.persist(policy.Version, digest, policy.RevokedGrants, policy.RevokedNodes, policy.RevokedBefore); err != nil {
			l.stateNeedsCommit = true
			return err
		}
		l.stateNeedsCommit = false
		l.policyVersion = policy.Version
		l.policySHA256 = digest
		l.revokedGrants = slices.Clone(policy.RevokedGrants)
		l.revokedNodes = slices.Clone(policy.RevokedNodes)
		l.revokedBefore = policy.RevokedBefore
	}
	return nil
}

func (l *NetworkLock) persist(
	policyVersion uint64,
	policySHA256 string,
	revokedGrants []wire.GrantID,
	revokedNodes []wire.NodeID,
	revokedBefore uint64,
) *wire.Error {
	if l.stateDir == nil {
		return nil
	}
	err := l.stateDir.SaveLock(&statedir.LockState{
		Required:      true,
		PolicyVersion: policyVersion,
		PolicySHA256:  policySHA256,
		RevokedGrants: revokedGrants,
		RevokedNodes:  revokedNodes,
		RevokedBefore: revokedBefore,
		NetworkKey:    l.networkKey,
		Grant:         l.proof.Grant,
		Member:        l.proof.Member,
	})
	if err != nil {
		return asWireError(err)
	}
	return nil
}

func loadProof(saved *statedir.LockState) (wire.LockGrant, wire.LockMember, *wire.Error) {
	var zeroGrant wire.LockGrant
	var zeroMember wire.LockMember
	chain := wire.PeerLock{Grant: saved.Grant, Member: saved.Member}
	grant, grantSig, member, memberSig, err := chain.Decode()
	if err != nil {
		return zeroGrant, zeroMember, corruptState()
	}
	if saved.PolicyVersion < grant.PolicyVersion ||
		!wire.VerifyGrant(grant, grantSig, saved.NetworkKey) ||
		!wire.VerifyMember(member, memberSig, grant) ||
		(grant.Name != "" && grant.Name != member.Name) {
		return zeroGrant, zeroMember, corruptState()
	}
	return grant, member, nil
}

type taggedPeer struct {
	key  wire.NodeID
	name string
}

func localRoutes(
	doc *wire.PolicyDocument,
	selfName string,
	selfIdent wire.NodeIdent,
	peerKeys []wire.NodeID,
	verified map[wire.NodeID]VerifiedPeer,
	nameToKey map[string]wire.NodeID,
	poisoned map[string]bool,
) ([]wire.RouteOut, []wire.RouteIn) {
	var out []wire.RouteOut
	var incoming []wire.RouteIn
	var tagToPeers map[string][]taggedPeer
	for _, route := range doc.Routes {
		routerNames := make([]string, 0, len(route.Via))
		for _, sel := range route.Via {
			if sel.Kind == wire.SelectorNode {
				routerNames = append(routerNames, sel.Value)
			}
		}
		if len(routerNames) != len(route.Via) {
			continue
		}
		serves := slices.Contains(routerNames, selfName)
		ports := wire.CanonicalAllowList(route.Ports)
		if len(ports) == 0 {
			continue
		}
		targets := slices.Clone(route.Targets)
		slices.SortFunc(targets, wire.RouteTarget.Compare)
		targets = slices.Compact(targets)

		if wire.MatchesAny(route.Src, selfIdent, poisoned) && !serves {
			var routers []wire.NodeID
			for _, name := range routerNames {
				if key, ok := nameToKey[name]; ok {
					routers = append(routers, key)
				}
			}
			if len(routers) > 0 {
				var standby []wire.NodeID
				if len(routers) > 1 {
					standby = routers[1:]
				}
				out = append(out, wire.RouteOut{
					Name:    route.Name,
					Via:     routers[0],
					Targets: slices.Clone(targets),
					Ports:   slices.Clone(ports),
					Standby: standby,
				})
			}
		}
		if serves {
			hasAny := false
			for _, sel := range route.Src {
				if sel.Kind == wire.SelectorAny {
					hasAny = true
					break
				}
			}
			var sources []wire.NodeID
			if hasAny {
				// peerKeys is already sorted and unique.
				for _, key := range peerKeys {
					vp := verified[key]
					if !slices.Contains(routerNames, vp.Name) {
						sources = append(sources, key)
					}
				}
			} else {
				for _, sel := range route.Src {
					switch sel.Kind {
					case wire.SelectorTag:
						if tagToPeers == nil {
							tagToPeers = make(map[string][]taggedPeer)
							for _, key := range peerKeys {
								vp := verified[key]
								for _, tag := range vp.Tags {
									tagToPeers[tag] = append(tagToPeers[tag], taggedPeer{key: key, name: vp.Name})
								}
							}
						}
						for _, tp := range tagToPeers[sel.Value] {
							if !slices.Contains(routerNames, tp.name) {
								sources = append(sources, tp.key)
							}
						}
					case wire.SelectorNode:
						if !slices.Contains(routerNames, sel.Value) {
							if key, ok := nameToKey[sel.Value]; ok {
								sources = append(sources, key)
							}
						}
					}
				}
				slices.SortFunc(sources, wire.NodeID.Compare)
				sources = slices.Compact(sources)
			}
			if len(sources) > 0 {
				incoming = append(incoming, wire.RouteIn{
					Name:    route.Name,
					Sources: sources,
					Targets: targets,
					Ports:   ports,
				})
			}
		}
	}
	slices.SortFunc(out, func(a, b wire.RouteOut) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(incoming, func(a, b wire.RouteIn) int { return strings.Compare(a.Name, b.Name) })
	return out, incoming
}

func localIngress(
	doc *wire.PolicyDocument,
	selfName string,
	now uint64,
	nameToKey map[string]wire.NodeID,
) []wire.Ingress {
	var out []wire.Ingress
	for _, ep := range doc.Endpoints {
		if ep.ExpiresAt != nil && *ep.ExpiresAt <= now {
			continue
		}
		if ep.Gateway.Kind != wire.SelectorNode || ep.Gateway.Value != selfName {
			continue
		}
		if ep.Target.Kind != wire.SelectorNode {
			continue
		}
		targetKey, ok := nameToKey[ep.Target.Value]
		if !ok {
			continue
		}
		listen, ok := ep.Listen.SingleTCPPort()
		if !ok {
			continue
		}
		port, ok := ep.Port.SingleTCPPort()
		if !ok {
			continue
		}
		var expires *uint64
		if ep.ExpiresAt != nil {
			v := *ep.ExpiresAt
			expires = &v
		}
		out = append(out, wire.Ingress{
			Name:       ep.Name,
			Listen:     listen,
			Target:     targetKey,
			Port:       port,
			AllowCIDRs: slices.Clone(ep.AllowCIDRs),
			Expires:    expires,
		})
	}
	slices.SortFunc(out, func(a, b wire.Ingress) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func resolveEndpointNode(name, selfName string, selfKey wire.NodeID, nameToKey map[string]wire.NodeID) (wire.NodeID, bool) {
	if name == selfName {
		return selfKey, true
	}
	key, ok := nameToKey[name]
	return key, ok
}

func appendPort(table map[wire.NodeID]wire.AllowList, key wire.NodeID, spec wire.PortSpec) {
	specs := append(slices.Clone(table[key]), spec)
	list := wire.CanonicalAllowList(specs)
	if len(list) == 0 {
		delete(table, key)
	} else {
		table[key] = list
	}
}

func sortedTags(tags []string) []string {
	if len(tags) == 0 {
		return nil
	}
	out := slices.Clone(tags)
	slices.Sort(out)
	return slices.Compact(out)
}

func proofDigest(grant, member string) [32]byte {
	h := sha256.New()
	h.Write([]byte(grant))
	h.Write([]byte{0})
	h.Write([]byte(member))
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func containsAll[T any](superset, subset []T, cmp func(T, T) int) bool {
	for _, id := range subset {
		if _, found := slices.BinarySearchFunc(superset, id, cmp); !found {
			return false
		}
	}
	return true
}

// oidEd25519 is 1.3.101.112 (RFC 8410).
var oidEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}

type pkcs8AlgorithmIdentifier struct {
	Algorithm asn1.ObjectIdentifier
}

type oneAsymmetricKey struct {
	Version    int
	Algorithm  pkcs8AlgorithmIdentifier
	PrivateKey []byte
	PublicKey  asn1.RawValue `asn1:"optional,tag:1"`
}

// parseAdmissionKey parses an Ed25519 PKCS#8 v2 (RFC 5958 OneAsymmetricKey,
// with the public key present, matching ring's Ed25519KeyPair::from_pkcs8)
// DER-encoded private key.
func parseAdmissionKey(der []byte) (ed25519.PrivateKey, error) {
	var key oneAsymmetricKey
	rest, err := asn1.Unmarshal(der, &key)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("invalid pkcs8")
	}
	if key.Version != 1 {
		return nil, errors.New("unsupported pkcs8 version")
	}
	if !key.Algorithm.Algorithm.Equal(oidEd25519) {
		return nil, errors.New("not an ed25519 key")
	}
	var seed []byte
	rest, err = asn1.Unmarshal(key.PrivateKey, &seed)
	if err != nil || len(rest) != 0 || len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid ed25519 seed")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if len(key.PublicKey.FullBytes) == 0 {
		return nil, errors.New("pkcs8 v2 missing public key")
	}
	if key.PublicKey.Class != asn1.ClassContextSpecific || key.PublicKey.Tag != 1 || key.PublicKey.IsCompound {
		return nil, errors.New("invalid pkcs8 public key tag")
	}
	// Implicit BIT STRING: first byte is number of unused bits (must be 0),
	// followed by the 32-byte Ed25519 public key.
	if len(key.PublicKey.Bytes) != 1+ed25519.PublicKeySize || key.PublicKey.Bytes[0] != 0 {
		return nil, errors.New("invalid pkcs8 public key length")
	}
	expectedPub := priv.Public().(ed25519.PublicKey)
	if subtle.ConstantTimeCompare(key.PublicKey.Bytes[1:], expectedPub) != 1 {
		return nil, errors.New("pkcs8 public key mismatch")
	}
	return priv, nil
}

func badPolicy() *wire.Error {
	return wire.Errorf(wire.CodeNetmapInvalid, "The signed policy failed verification under the pinned network key.").
		WithHint("The signature check failed or the object is malformed. The last verified policy stays in force.")
}

func ownMembershipRevoked() *wire.Error {
	return wire.Errorf(wire.CodeNetmapInvalid, "This node no longer has valid signed membership.").
		WithHint("Ask the network operator for a new admission grant.")
}

func unusableMap() *wire.Error {
	return wire.Errorf(wire.CodeNetmapInvalid, "The policy's local view is not a valid network map.").
		WithHint("The signed policy produced a map this node cannot use. The last verified map stays in force.")
}

func corruptState() *wire.Error {
	return wire.Errorf(wire.CodeStateCorrupt, "The saved lock state does not describe this node.").
		WithHint("Remove the state directory and join the network again with a join key.")
}

func asWireError(err error) *wire.Error {
	var werr *wire.Error
	if errors.As(err, &werr) {
		return werr
	}
	return wire.Errorf(wire.CodeInternal, "%s", err.Error())
}
