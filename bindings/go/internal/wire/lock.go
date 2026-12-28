package wire

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"slices"
	"unicode/utf8"
)

// Type prefixes of the signed network lock objects.
const (
	GrantTypePrefix      = "latchet-lock-grant-3"
	MemberTypePrefix     = "latchet-lock-member-2"
	PolicyTypePrefix     = "latchet-lock-policy-1"
	NetworkKeyTypePrefix = "latchet-lock-network-key-1"
)

// GrantID identifies one admission grant inside a locked network.
type GrantID [GrantIDLen]byte

// Compare orders two grant identifiers lexicographically by their bytes.
func (id GrantID) Compare(other GrantID) int { return bytes.Compare(id[:], other[:]) }

// PeerLock carries the base64url-encoded signed grant and member declaration of
// a node in both register requests and network map peer entries.
type PeerLock struct {
	Grant  string `json:"grant"`
	Member string `json:"member"`
}

// NewPeerLock base64url-encodes a signed grant and signed member declaration.
func NewPeerLock(grant, member []byte) PeerLock {
	return PeerLock{
		Grant:  EncodeBase64(grant),
		Member: EncodeBase64(member),
	}
}

// Decode decodes and structurally validates both signed objects in the proof.
func (p PeerLock) Decode() (LockGrant, [ed25519.SignatureSize]byte, LockMember, [ed25519.SignatureSize]byte, error) {
	var zeroSig [ed25519.SignatureSize]byte
	grantBytes, err := DecodeBase64(p.Grant, MaxLockGrant)
	if err != nil {
		return LockGrant{}, zeroSig, LockMember{}, zeroSig, err
	}
	grant, grantSig, err := DecodeSignedGrant(grantBytes)
	if err != nil {
		return LockGrant{}, zeroSig, LockMember{}, zeroSig, err
	}
	memberBytes, err := DecodeBase64(p.Member, MaxLockMember)
	if err != nil {
		return LockGrant{}, zeroSig, LockMember{}, zeroSig, err
	}
	member, memberSig, err := DecodeSignedMember(memberBytes)
	if err != nil {
		return LockGrant{}, zeroSig, LockMember{}, zeroSig, err
	}
	return grant, grantSig, member, memberSig, nil
}

// LockGrant is an admission grant signed by the network key.
type LockGrant struct {
	ID            GrantID
	Tags          []string
	Ephemeral     bool
	AdmitUntil    *uint64
	MaxMembers    uint16
	GrantPub      NodeID
	PolicyVersion uint64
	// Name is the fixed DNS label every admitted member must sign, or empty.
	Name string
}

// SignBytes returns the deterministic binary bytes covered by the network key signature.
func (g LockGrant) SignBytes() []byte {
	out := make([]byte, 0, len(GrantTypePrefix)+GrantIDLen+64)
	out = append(out, GrantTypePrefix...)
	out = append(out, g.ID[:]...)
	out = append(out, byte(len(g.Tags)))
	for _, tag := range g.Tags {
		out = append(out, byte(len(tag)))
		out = append(out, tag...)
	}
	if g.Ephemeral {
		out = append(out, 1)
	} else {
		out = append(out, 0)
	}
	out = appendOptionalU64(out, g.AdmitUntil)
	out = binary.BigEndian.AppendUint16(out, g.MaxMembers)
	out = append(out, g.GrantPub[:]...)
	out = binary.BigEndian.AppendUint64(out, g.PolicyVersion)
	out = append(out, byte(len(g.Name)))
	out = append(out, g.Name...)
	return out
}

// EncodeSigned returns SignBytes followed by the 64-byte Ed25519 signature.
func (g LockGrant) EncodeSigned(sig [ed25519.SignatureSize]byte) []byte {
	out := g.SignBytes()
	return append(out, sig[:]...)
}

// DecodeSignedGrant strictly decodes a signed grant and its signature.
func DecodeSignedGrant(data []byte) (LockGrant, [ed25519.SignatureSize]byte, error) {
	var zero LockGrant
	var sig [ed25519.SignatureSize]byte
	r := reader{rest: data}
	if string(r.take(len(GrantTypePrefix))) != GrantTypePrefix {
		return zero, sig, errValue
	}
	var g LockGrant
	r.copy(g.ID[:])
	tagCount := int(r.u8())
	if r.err != nil {
		return zero, sig, r.err
	}
	if tagCount > MaxTags {
		return zero, sig, errLimit
	}
	if tagCount > 0 {
		g.Tags = make([]string, 0, tagCount)
	}
	for i := 0; i < tagCount; i++ {
		n := int(r.u8())
		if n > MaxTag {
			return zero, sig, errLimit
		}
		raw := r.take(n)
		if r.err != nil {
			return zero, sig, r.err
		}
		if !utf8.Valid(raw) {
			return zero, sig, errValue
		}
		tag := string(raw)
		if !ValidLabel(tag) || (i > 0 && g.Tags[i-1] >= tag) {
			return zero, sig, errValue
		}
		g.Tags = append(g.Tags, tag)
	}
	switch r.u8() {
	case 0:
		g.Ephemeral = false
	case 1:
		g.Ephemeral = true
	default:
		return zero, sig, errValue
	}
	admitUntil, ok := r.optionalU64()
	if !ok {
		return zero, sig, errValue
	}
	g.AdmitUntil = admitUntil
	g.MaxMembers = r.u16()
	if r.err == nil && g.MaxMembers == 0 {
		return zero, sig, errValue
	}
	g.GrantPub = r.node()
	g.PolicyVersion = r.u64()
	if r.err == nil && g.PolicyVersion == 0 {
		return zero, sig, errValue
	}
	nameLen := int(r.u8())
	if r.err != nil {
		return zero, sig, r.err
	}
	if nameLen > MaxNodeName {
		return zero, sig, errLimit
	}
	if nameLen > 0 {
		raw := r.take(nameLen)
		if r.err != nil {
			return zero, sig, r.err
		}
		if !utf8.Valid(raw) || !ValidLabel(string(raw)) {
			return zero, sig, errValue
		}
		g.Name = string(raw)
	}
	r.copy(sig[:])
	if err := r.finish(); err != nil {
		return zero, sig, err
	}
	return g, sig, nil
}

// LockMember is a member declaration binding a node key and name to a grant.
type LockMember struct {
	NodeKey     NodeID
	GrantID     GrantID
	Name        string
	IssuedAt    uint64
	MemberUntil *uint64
}

// SignBytes returns the deterministic binary bytes covered by the admission key signature.
func (m LockMember) SignBytes() []byte {
	out := make([]byte, 0, len(MemberTypePrefix)+32+GrantIDLen+1+len(m.Name)+17)
	out = append(out, MemberTypePrefix...)
	out = append(out, m.NodeKey[:]...)
	out = append(out, m.GrantID[:]...)
	out = append(out, byte(len(m.Name)))
	out = append(out, m.Name...)
	out = binary.BigEndian.AppendUint64(out, m.IssuedAt)
	out = appendOptionalU64(out, m.MemberUntil)
	return out
}

// EncodeSigned returns SignBytes followed by the 64-byte Ed25519 signature.
func (m LockMember) EncodeSigned(sig [ed25519.SignatureSize]byte) []byte {
	out := m.SignBytes()
	return append(out, sig[:]...)
}

// DecodeSignedMember strictly decodes a signed member declaration and its signature.
func DecodeSignedMember(data []byte) (LockMember, [ed25519.SignatureSize]byte, error) {
	var zero LockMember
	var sig [ed25519.SignatureSize]byte
	r := reader{rest: data}
	if string(r.take(len(MemberTypePrefix))) != MemberTypePrefix {
		return zero, sig, errValue
	}
	var m LockMember
	m.NodeKey = r.node()
	r.copy(m.GrantID[:])
	nameLen := int(r.u8())
	if r.err != nil {
		return zero, sig, r.err
	}
	if nameLen > MaxNodeName {
		return zero, sig, errLimit
	}
	raw := r.take(nameLen)
	if r.err != nil {
		return zero, sig, r.err
	}
	if !utf8.Valid(raw) || !ValidLabel(string(raw)) {
		return zero, sig, errValue
	}
	m.Name = string(raw)
	m.IssuedAt = r.u64()
	memberUntil, ok := r.optionalU64()
	if !ok {
		return zero, sig, errValue
	}
	m.MemberUntil = memberUntil
	r.copy(sig[:])
	if err := r.finish(); err != nil {
		return zero, sig, err
	}
	return m, sig, nil
}

// LockPolicy is a signed policy object carrying policy JSON bytes and revocations.
type LockPolicy struct {
	Version       uint64
	PolicyBytes   []byte
	RevokedGrants []GrantID
	RevokedNodes  []NodeID
	NotAfter      *uint64
	RevokedBefore uint64
}

// SignBytes returns the deterministic binary bytes covered by the network key signature.
func (p LockPolicy) SignBytes() []byte {
	size := len(PolicyTypePrefix) + 8 + 4 + len(p.PolicyBytes) + 4 + len(p.RevokedGrants)*GrantIDLen + 4 + len(p.RevokedNodes)*32 + 9 + 8
	out := make([]byte, 0, size)
	out = append(out, PolicyTypePrefix...)
	out = binary.BigEndian.AppendUint64(out, p.Version)
	out = binary.BigEndian.AppendUint32(out, uint32(len(p.PolicyBytes)))
	out = append(out, p.PolicyBytes...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(p.RevokedGrants)))
	for _, id := range p.RevokedGrants {
		out = append(out, id[:]...)
	}
	out = binary.BigEndian.AppendUint32(out, uint32(len(p.RevokedNodes)))
	for _, key := range p.RevokedNodes {
		out = append(out, key[:]...)
	}
	out = appendOptionalU64(out, p.NotAfter)
	out = binary.BigEndian.AppendUint64(out, p.RevokedBefore)
	return out
}

// EncodeSigned returns SignBytes followed by the 64-byte Ed25519 signature.
func (p LockPolicy) EncodeSigned(sig [ed25519.SignatureSize]byte) ([]byte, error) {
	if len(p.PolicyBytes) > MaxPolicyFileBytes {
		return nil, errLimit
	}
	out := p.SignBytes()
	return append(out, sig[:]...), nil
}

// DecodeSignedPolicy strictly decodes a signed policy object and its signature.
func DecodeSignedPolicy(data []byte) (LockPolicy, [ed25519.SignatureSize]byte, error) {
	var zero LockPolicy
	var sig [ed25519.SignatureSize]byte
	if len(data) > MaxLockPolicyObject {
		return zero, sig, errLimit
	}
	r := reader{rest: data}
	if string(r.take(len(PolicyTypePrefix))) != PolicyTypePrefix {
		return zero, sig, errValue
	}
	var p LockPolicy
	p.Version = r.u64()
	if r.err == nil && p.Version == 0 {
		return zero, sig, errValue
	}
	policyLen := int(r.u32())
	if r.err != nil {
		return zero, sig, r.err
	}
	if policyLen == 0 || policyLen > MaxPolicyFileBytes {
		return zero, sig, errLimit
	}
	rawPolicy := r.take(policyLen)
	if r.err != nil {
		return zero, sig, r.err
	}
	p.PolicyBytes = append([]byte(nil), rawPolicy...)

	grantsLen := int(r.u32())
	if r.err != nil {
		return zero, sig, r.err
	}
	if grantsLen > MaxRevokedGrants {
		return zero, sig, errLimit
	}
	if grantsLen > 0 {
		p.RevokedGrants = make([]GrantID, grantsLen)
		for i := 0; i < grantsLen; i++ {
			r.copy(p.RevokedGrants[i][:])
		}
	}

	nodesLen := int(r.u32())
	if r.err != nil {
		return zero, sig, r.err
	}
	if nodesLen > MaxRevokedNodes {
		return zero, sig, errLimit
	}
	if nodesLen > 0 {
		p.RevokedNodes = make([]NodeID, nodesLen)
		for i := 0; i < nodesLen; i++ {
			p.RevokedNodes[i] = r.node()
		}
	}

	notAfter, ok := r.optionalU64()
	if !ok {
		return zero, sig, errValue
	}
	p.NotAfter = notAfter
	p.RevokedBefore = r.u64()
	r.copy(sig[:])
	if err := r.finish(); err != nil {
		return zero, sig, err
	}
	for i := 1; i < len(p.RevokedGrants); i++ {
		if p.RevokedGrants[i-1].Compare(p.RevokedGrants[i]) >= 0 {
			return zero, sig, errValue
		}
	}
	for i := 1; i < len(p.RevokedNodes); i++ {
		if p.RevokedNodes[i-1].Compare(p.RevokedNodes[i]) >= 0 {
			return zero, sig, errValue
		}
	}
	return p, sig, nil
}

func (r *reader) u32() uint32 {
	if b := r.take(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

func (r *reader) optionalU64() (*uint64, bool) {
	switch r.u8() {
	case 0:
		return nil, r.err == nil
	case 1:
		v := r.u64()
		return &v, r.err == nil
	default:
		r.fail(errValue)
		return nil, false
	}
}

func appendOptionalU64(out []byte, v *uint64) []byte {
	if v == nil {
		return append(out, 0)
	}
	out = append(out, 1)
	return binary.BigEndian.AppendUint64(out, *v)
}

// VerifyGrant verifies a grant signature under the pinned network key.
func VerifyGrant(grant LockGrant, sig [ed25519.SignatureSize]byte, networkKey NodeID) bool {
	return networkKey.Verify(grant.SignBytes(), sig[:])
}

// VerifyMember verifies a member declaration against its admitting grant.
func VerifyMember(member LockMember, sig [ed25519.SignatureSize]byte, grant LockGrant) bool {
	if member.GrantID != grant.ID {
		return false
	}
	return grant.GrantPub.Verify(member.SignBytes(), sig[:])
}

// VerifyPolicy verifies a signed policy under the pinned network key.
func VerifyPolicy(policy LockPolicy, sig [ed25519.SignatureSize]byte, networkKey NodeID) bool {
	return networkKey.Verify(policy.SignBytes(), sig[:])
}

// ChainCheck bundles all inputs for verifying one peer's membership chain.
type ChainCheck struct {
	Grant           LockGrant
	GrantSignature  [ed25519.SignatureSize]byte
	Member          LockMember
	MemberSignature [ed25519.SignatureSize]byte
	NetworkKey      NodeID
	Now             uint64
	RevokedGrants   []GrantID
	RevokedNodes    []NodeID
	RevokedBefore   uint64
}

// VerifiedMember is the verified membership identity derived from a valid chain.
type VerifiedMember struct {
	NodeKey     NodeID
	Name        string
	GrantID     GrantID
	Tags        []string
	MemberUntil *uint64
	MaxMembers  uint16
	Ephemeral   bool
	FixedName   string
}

// ErrChainInvalid is returned when a membership proof chain fails verification.
var ErrChainInvalid = errors.New("membership proof chain is invalid")

// VerifyChain verifies both Ed25519 signatures and all membership claims.
func VerifyChain(check ChainCheck) (VerifiedMember, bool) {
	if !VerifyGrant(check.Grant, check.GrantSignature, check.NetworkKey) {
		return VerifiedMember{}, false
	}
	if !VerifyMember(check.Member, check.MemberSignature, check.Grant) {
		return VerifiedMember{}, false
	}
	return CheckChainClaims(check)
}

// CheckChainClaims checks expiry, revocation, and fixed-name claims after
// signatures have been verified.
func CheckChainClaims(check ChainCheck) (VerifiedMember, bool) {
	if check.Member.IssuedAt < check.RevokedBefore || check.Grant.MaxMembers == 0 {
		return VerifiedMember{}, false
	}
	if check.Grant.AdmitUntil != nil && check.Member.IssuedAt >= *check.Grant.AdmitUntil {
		return VerifiedMember{}, false
	}
	if check.Member.MemberUntil != nil && (check.Now >= *check.Member.MemberUntil || check.Member.IssuedAt >= *check.Member.MemberUntil) {
		return VerifiedMember{}, false
	}
	if _, found := slices.BinarySearchFunc(check.RevokedGrants, check.Grant.ID, GrantID.Compare); found {
		return VerifiedMember{}, false
	}
	if _, found := slices.BinarySearchFunc(check.RevokedNodes, check.Member.NodeKey, NodeID.Compare); found {
		return VerifiedMember{}, false
	}
	if check.Grant.Name != "" && check.Grant.Name != check.Member.Name {
		return VerifiedMember{}, false
	}
	var memberUntil *uint64
	if check.Member.MemberUntil != nil {
		v := *check.Member.MemberUntil
		memberUntil = &v
	}
	return VerifiedMember{
		NodeKey:     check.Member.NodeKey,
		Name:        check.Member.Name,
		GrantID:     check.Grant.ID,
		Tags:        slices.Clone(check.Grant.Tags),
		MemberUntil: memberUntil,
		MaxMembers:  check.Grant.MaxMembers,
		Ephemeral:   check.Grant.Ephemeral,
		FixedName:   check.Grant.Name,
	}, true
}

// GrantMemberEntry is one (grant_id, node_key, max_members) tuple for counting
// distinct members admitted under each grant.
type GrantMemberEntry struct {
	GrantID    GrantID
	NodeKey    NodeID
	MaxMembers uint16
}

// OvercommittedGrants returns the set of grant IDs whose distinct verified
// members exceed their signed max_members limit.
func OvercommittedGrants(members []GrantMemberEntry) map[GrantID]bool {
	type grantCount struct {
		keys  map[NodeID]struct{}
		limit uint16
	}
	grants := make(map[GrantID]*grantCount)
	for _, m := range members {
		entry, ok := grants[m.GrantID]
		if !ok {
			entry = &grantCount{keys: make(map[NodeID]struct{}), limit: m.MaxMembers}
			grants[m.GrantID] = entry
		}
		entry.keys[m.NodeKey] = struct{}{}
		if m.MaxMembers < entry.limit {
			entry.limit = m.MaxMembers
		}
	}
	over := make(map[GrantID]bool)
	for id, entry := range grants {
		if len(entry.keys) > int(entry.limit) {
			over[id] = true
		}
	}
	return over
}
