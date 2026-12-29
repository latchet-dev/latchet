package lock

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/asn1"
	"net/netip"
	"testing"

	"latchet.dev/latchet/internal/statedir"
	"latchet.dev/latchet/internal/wire"
)

func testKeyPair(seedByte byte) (ed25519.PrivateKey, wire.NodeID) {
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = seedByte + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	var pub wire.NodeID
	copy(pub[:], priv.Public().(ed25519.PublicKey))
	return priv, pub
}

// marshalPKCS8v2 produces the exact 83-byte RFC 5958 OneAsymmetricKey DER
// encoding that ring::signature::Ed25519KeyPair::generate_pkcs8 emits.
func marshalPKCS8v2(priv ed25519.PrivateKey) []byte {
	seedDER, err := asn1.Marshal(priv.Seed())
	if err != nil {
		panic(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	pubBits := append([]byte{0x00}, pub...)
	doc := oneAsymmetricKey{
		Version:    1,
		Algorithm:  pkcs8AlgorithmIdentifier{Algorithm: oidEd25519},
		PrivateKey: seedDER,
		PublicKey: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        1,
			IsCompound: false,
			Bytes:      pubBits,
		},
	}
	der, err := asn1.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return der
}

func signBytes(priv ed25519.PrivateKey, msg []byte) [ed25519.SignatureSize]byte {
	var sig [ed25519.SignatureSize]byte
	copy(sig[:], ed25519.Sign(priv, msg))
	return sig
}

func makeGrant(netPriv ed25519.PrivateKey, grantPub wire.NodeID, idByte byte, tags []string, policyVersion uint64, maxMembers uint16, name string, admitUntil *uint64) (wire.LockGrant, [ed25519.SignatureSize]byte) {
	var id wire.GrantID
	for i := range id {
		id[i] = idByte
	}
	g := wire.LockGrant{
		ID:            id,
		Tags:          tags,
		Ephemeral:     false,
		AdmitUntil:    admitUntil,
		MaxMembers:    maxMembers,
		GrantPub:      grantPub,
		PolicyVersion: policyVersion,
		Name:          name,
	}
	return g, signBytes(netPriv, g.SignBytes())
}

func makePeerProof(netPriv, admitPriv ed25519.PrivateKey, grant wire.LockGrant, grantSig [ed25519.SignatureSize]byte, nodeKey wire.NodeID, name string, issuedAt uint64, memberUntil *uint64) *wire.PeerLock {
	m := wire.LockMember{
		NodeKey:     nodeKey,
		GrantID:     grant.ID,
		Name:        name,
		IssuedAt:    issuedAt,
		MemberUntil: memberUntil,
	}
	mSig := signBytes(admitPriv, m.SignBytes())
	p := wire.NewPeerLock(grant.EncodeSigned(grantSig), m.EncodeSigned(mSig))
	return &p
}

func makeSignedPolicy(netPriv ed25519.PrivateKey, version uint64, docJSON string, revokedGrants []wire.GrantID, revokedNodes []wire.NodeID, revokedBefore uint64, notAfter *uint64) *string {
	p := wire.LockPolicy{
		Version:       version,
		PolicyBytes:   []byte(docJSON),
		RevokedGrants: revokedGrants,
		RevokedNodes:  revokedNodes,
		RevokedBefore: revokedBefore,
		NotAfter:      notAfter,
	}
	sig := signBytes(netPriv, p.SignBytes())
	raw, err := p.EncodeSigned(sig)
	if err != nil {
		panic(err)
	}
	encoded := wire.EncodeBase64(raw)
	return &encoded
}

func baseNetmap(selfKey wire.NodeID, selfName string, policy *string, peers []wire.Peer) *wire.Netmap {
	netID := wire.NetworkID{1, 2, 3}
	for i := range peers {
		peers[i].IP6 = wire.NodeIP6(netID, peers[i].Key)
	}
	return &wire.Netmap{
		Version:    1,
		Network:    netID,
		Suffix:     "latchet.internal",
		Self:       selfKey,
		SelfName:   selfName,
		SelfIP6:    wire.NodeIP6(netID, selfKey),
		Peers:      peers,
		Relays:     []wire.Relay{{ID: "r1", Key: wire.NodeID{9}, UDP: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:41641")}}},
		Ticket:     wire.Ticket{Payload: []byte{1}, Signature: make([]byte, 64), Node: selfKey, Network: netID, Expires: 2_000_000_000},
		LockPolicy: policy,
	}
}

func TestParseAdmissionKeyV1AndV2(t *testing.T) {
	priv, _ := testKeyPair(0x31)

	// PKCS#8 v1 is rejected (matching ring's Ed25519KeyPair::from_pkcs8).
	v1, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseAdmissionKey(v1); err == nil {
		t.Fatal("accepted PKCS#8 v1 key; Rust only accepts PKCS#8 v2 with public key")
	}

	// PKCS#8 v2 without public key is rejected.
	seedDER, err := asn1.Marshal(priv.Seed())
	if err != nil {
		t.Fatal(err)
	}
	v2NoPub, err := asn1.Marshal(oneAsymmetricKey{
		Version:    1,
		Algorithm:  pkcs8AlgorithmIdentifier{Algorithm: oidEd25519},
		PrivateKey: seedDER,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseAdmissionKey(v2NoPub); err == nil {
		t.Fatal("accepted PKCS#8 v2 without public key")
	}

	// PKCS#8 v2 with matching public key is accepted.
	v2 := marshalPKCS8v2(priv)
	if len(v2) != 83 {
		t.Fatalf("expected 83-byte ring PKCS#8 v2, got %d", len(v2))
	}
	got2, err := parseAdmissionKey(v2)
	if err != nil || !bytes.Equal(got2, priv) {
		t.Fatalf("v2 parse failed: err=%v", err)
	}

	// Trailing byte rejected.
	if _, err := parseAdmissionKey(append(v2, 0x00)); err == nil {
		t.Fatal("accepted trailing byte in PKCS#8")
	}

	// Corrupted public key bit in v2 rejected.
	badPub := bytes.Clone(v2)
	badPub[len(badPub)-1] ^= 0x01
	if _, err := parseAdmissionKey(badPub); err == nil {
		t.Fatal("accepted mismatched public key in PKCS#8 v2")
	}
}

func TestFromTokenAndStateDirPersistence(t *testing.T) {
	netPriv, netPub := testKeyPair(0x10)
	admitPriv, admitPub := testKeyPair(0x20)
	_, nodeKey := testKeyPair(0x30)

	until := uint64(2000)
	grant, grantSig := makeGrant(netPriv, admitPub, 0x01, []string{"api"}, 2, 4, "api", &until)
	tok := &wire.JoinToken{
		Locked: true,
		Lock: &wire.JoinLock{
			NetworkKey:     netPub,
			Grant:          grant,
			GrantSignature: grantSig,
			AdmissionKey:   marshalPKCS8v2(admitPriv),
		},
	}

	// Expired grant rejected.
	if _, err := FromToken(tok, nodeKey, "api", 2000); err == nil || err.Code != wire.CodeJoinSecretInvalid {
		t.Fatalf("expected expired grant error, got %v", err)
	}
	// Fixed name mismatch rejected.
	if _, err := FromToken(tok, nodeKey, "other", 1000); err == nil || err.Code != wire.CodeJoinSecretInvalid {
		t.Fatalf("expected fixed name mismatch error, got %v", err)
	}

	nl, err := FromToken(tok, nodeKey, "api", 1000)
	if err != nil {
		t.Fatalf("FromToken failed: %v", err)
	}
	if nl.PolicyVersion() != 2 || nl.Name() != "api" || nl.NetworkKey() != netPub {
		t.Fatalf("unexpected lock state: ver=%d name=%s", nl.PolicyVersion(), nl.Name())
	}

	dir, derr := statedir.Open(t.TempDir())
	if derr != nil {
		t.Fatal(derr)
	}
	defer dir.Close()
	if err := nl.WithStateDir(dir); err != nil {
		t.Fatalf("WithStateDir failed: %v", err)
	}

	// Reload from state dir.
	reloaded, err := FromStateDir(dir, nodeKey)
	if err != nil || reloaded == nil {
		t.Fatalf("FromStateDir failed: %v", err)
	}
	if reloaded.PolicyVersion() != 2 || reloaded.Name() != "api" || reloaded.Proof() != nl.Proof() {
		t.Fatal("reloaded lock mismatch")
	}

	// Wrong node key rejected.
	if _, err := FromStateDir(dir, wire.NodeID{0x99}); err == nil || err.Code != wire.CodeStateCorrupt {
		t.Fatalf("expected state_corrupt on wrong node key, got %v", err)
	}
}

func TestApplyToMapSecurityAndPolicyEvaluation(t *testing.T) {
	netPriv, netPub := testKeyPair(0x01)
	admitPriv, admitPub := testKeyPair(0x02)
	_, selfKey := testKeyPair(0x11)
	_, peerKey := testKeyPair(0x22)
	_, badPeerKey := testKeyPair(0x33)

	selfGrant, selfGrantSig := makeGrant(netPriv, admitPub, 0x01, []string{"api"}, 1, 2, "", nil)
	tok := &wire.JoinToken{
		Locked: true,
		Lock: &wire.JoinLock{
			NetworkKey:     netPub,
			Grant:          selfGrant,
			GrantSignature: selfGrantSig,
			AdmissionKey:   marshalPKCS8v2(admitPriv),
		},
	}
	nl, err := FromToken(tok, selfKey, "api", 1000)
	if err != nil {
		t.Fatal(err)
	}
	dir, derr := statedir.Open(t.TempDir())
	if derr != nil {
		t.Fatal(derr)
	}
	defer dir.Close()
	if err := nl.WithStateDir(dir); err != nil {
		t.Fatal(err)
	}

	peerGrant, peerGrantSig := makeGrant(netPriv, admitPub, 0x02, []string{"db"}, 1, 2, "", nil)
	peerProof := makePeerProof(netPriv, admitPriv, peerGrant, peerGrantSig, peerKey, "db", 1000, nil)
	// Forged peer proof signed by wrong admission key.
	wrongPriv, _ := testKeyPair(0x44)
	badProof := makePeerProof(netPriv, wrongPriv, peerGrant, peerGrantSig, badPeerKey, "rogue", 1000, nil)

	doc1 := `{"rules":[{"src":["tag:api"],"dst":["tag:db"],"ports":["tcp:5432"]}],"tests":[],"endpoints":[]}`
	pol1 := makeSignedPolicy(netPriv, 1, doc1, nil, nil, 0, nil)
	m := baseNetmap(selfKey, "api", pol1, []wire.Peer{
		{Key: peerKey, Name: "db", IP6: netip.MustParseAddr("fd00::2"), Tags: []string{"spoofed"}, Lock: peerProof},
		{Key: badPeerKey, Name: "rogue", IP6: netip.MustParseAddr("fd00::3"), Lock: badProof},
	})
	if err := nl.ApplyToMap(m, 1001); err != nil {
		t.Fatalf("ApplyToMap v1 failed: %v", err)
	}
	if len(m.Peers) != 1 || m.Peers[0].Key != peerKey {
		t.Fatalf("expected only verified peer db, got %+v", m.Peers)
	}
	if len(m.Peers[0].Tags) != 1 || m.Peers[0].Tags[0] != "db" {
		t.Fatalf("spoofed tags not replaced: %v", m.Peers[0].Tags)
	}
	if !m.Peers[0].AllowOut.Allows(wire.TCP, 5432) || m.Peers[0].AllowOut.Allows(wire.TCP, 80) {
		t.Fatalf("unexpected allow_out: %v", m.Peers[0].AllowOut)
	}
	if m.Peers[0].Lock != nil {
		t.Fatal("expected peer.Lock to be cleared after verification")
	}

	// Same version with different policy content rejected.
	docAlt := `{"rules":[{"src":["*"],"dst":["*"],"ports":["*"]}],"tests":[],"endpoints":[]}`
	pol1Alt := makeSignedPolicy(netPriv, 1, docAlt, nil, nil, 0, nil)
	if err := nl.ApplyToMap(baseNetmap(selfKey, "api", pol1Alt, nil), 1002); err == nil || err.Code != wire.CodeNetmapInvalid {
		t.Fatalf("expected PolicyChanged rejection, got %v", err)
	}

	// Advance to v2 with a revocation, then verify rollback and missing revocation are rejected.
	revGrant := wire.GrantID{0xaa}
	pol2 := makeSignedPolicy(netPriv, 2, doc1, []wire.GrantID{revGrant}, nil, 0, nil)
	if err := nl.ApplyToMap(baseNetmap(selfKey, "api", pol2, nil), 1003); err != nil {
		t.Fatalf("ApplyToMap v2 failed: %v", err)
	}
	if err := nl.ApplyToMap(baseNetmap(selfKey, "api", pol1, nil), 1004); err == nil || err.Code != wire.CodeNetmapInvalid {
		t.Fatalf("expected OldPolicy rejection, got %v", err)
	}
	pol3MissingRev := makeSignedPolicy(netPriv, 3, doc1, nil, nil, 0, nil)
	if err := nl.ApplyToMap(baseNetmap(selfKey, "api", pol3MissingRev, nil), 1005); err == nil || err.Code != wire.CodeNetmapInvalid {
		t.Fatalf("expected MissingRevocations rejection, got %v", err)
	}

	// Self-revocation in v3 commits policy floor to disk BEFORE returning error.
	pol3RevokeSelf := makeSignedPolicy(netPriv, 3, doc1, []wire.GrantID{selfGrant.ID, revGrant}, nil, 0, nil)
	if err := nl.ApplyToMap(baseNetmap(selfKey, "api", pol3RevokeSelf, nil), 1006); err == nil || err.Code != wire.CodeNetmapInvalid {
		t.Fatalf("expected OwnMembershipRevoked rejection, got %v", err)
	}
	reloaded, err := FromStateDir(dir, selfKey)
	if err != nil || reloaded.PolicyVersion() != 3 {
		t.Fatalf("expected persisted policy version 3 after self-revocation, got ver=%d err=%v", reloaded.PolicyVersion(), err)
	}
}

func TestPoisonedNamesAndOvercommittedGrant(t *testing.T) {
	netPriv, netPub := testKeyPair(0x51)
	admitPriv, admitPub := testKeyPair(0x52)
	_, selfKey := testKeyPair(0x53)
	_, peerA := testKeyPair(0x54)
	_, peerB := testKeyPair(0x55)

	selfGrant, selfGrantSig := makeGrant(netPriv, admitPub, 0x01, []string{"api"}, 1, 2, "", nil)
	nl, err := FromToken(&wire.JoinToken{
		Locked: true,
		Lock: &wire.JoinLock{
			NetworkKey:     netPub,
			Grant:          selfGrant,
			GrantSignature: selfGrantSig,
			AdmissionKey:   marshalPKCS8v2(admitPriv),
		},
	}, selfKey, "api", 1000)
	if err != nil {
		t.Fatal(err)
	}

	// A verified peer signing the same name as self ("api") poisons "api":
	// node:api selectors and routes via "api" must not match, OwnNameIsAmbiguous is true,
	// DialName returns false, while tag:worker rules still work.
	dupGrant, dupGrantSig := makeGrant(netPriv, admitPub, 0x02, []string{"worker"}, 1, 2, "", nil)
	proofA := makePeerProof(netPriv, admitPriv, dupGrant, dupGrantSig, peerA, "api", 1000, nil)
	doc := `{"rules":[
		{"src":["tag:api"],"dst":["node:api"],"ports":["tcp:80"]},
		{"src":["tag:api"],"dst":["tag:worker"],"ports":["tcp:443"]}
	],"tests":[],"endpoints":[],"routes":[
		{"name":"corp","via":"node:api","targets":["10.0.0.0/8"],"ports":["tcp:5432"],"src":["tag:worker"]}
	]}`
	pol := makeSignedPolicy(netPriv, 1, doc, nil, nil, 0, nil)
	m := baseNetmap(selfKey, "api", pol, []wire.Peer{
		{Key: peerA, Name: "api", Lock: proofA},
	})
	if err := nl.ApplyToMap(m, 1001); err != nil {
		t.Fatalf("ApplyToMap failed: %v", err)
	}
	if len(m.Peers) != 1 {
		t.Fatalf("expected 1 peer via tag rule, got %d", len(m.Peers))
	}
	if m.Peers[0].AllowOut.Allows(wire.TCP, 80) {
		t.Fatalf("poisoned node:api rule unexpectedly allowed tcp:80")
	}
	if !m.Peers[0].AllowOut.Allows(wire.TCP, 443) {
		t.Fatalf("tag:worker rule should still allow tcp:443")
	}
	if !nl.OwnNameIsAmbiguous() {
		t.Fatal("expected OwnNameIsAmbiguous() to be true")
	}
	if _, ok := nl.DialName(peerA); ok {
		t.Fatal("DialName should return false for poisoned peer")
	}

	// Now overcommit a max_members=1 grant with 2 peers: both must be dropped.
	singleGrant, singleGrantSig := makeGrant(netPriv, admitPub, 0x03, []string{"worker"}, 1, 1, "", nil)
	p1 := makePeerProof(netPriv, admitPriv, singleGrant, singleGrantSig, peerA, "w1", 1000, nil)
	p2 := makePeerProof(netPriv, admitPriv, singleGrant, singleGrantSig, peerB, "w2", 1000, nil)
	m2 := baseNetmap(selfKey, "api", pol, []wire.Peer{
		{Key: peerA, Name: "w1", Lock: p1},
		{Key: peerB, Name: "w2", Lock: p2},
	})
	if err := nl.ApplyToMap(m2, 1002); err != nil {
		t.Fatalf("ApplyToMap overcommitted failed: %v", err)
	}
	if len(m2.Peers) != 0 {
		t.Fatalf("expected overcommitted peers to be dropped, got %d", len(m2.Peers))
	}
}

func TestApplyToMapDetailedDistinguishesVerifiedRevocationAndExpiry(t *testing.T) {
	netPriv, netPub := testKeyPair(0x61)
	otherPriv, _ := testKeyPair(0x62)
	admitPriv, admitPub := testKeyPair(0x63)
	_, selfKey := testKeyPair(0x64)

	selfGrant, selfGrantSig := makeGrant(netPriv, admitPub, 0x11, []string{"api"}, 1, 2, "", nil)
	nl, err := FromToken(&wire.JoinToken{
		Locked: true,
		Lock: &wire.JoinLock{
			NetworkKey:     netPub,
			Grant:          selfGrant,
			GrantSignature: selfGrantSig,
			AdmissionKey:   marshalPKCS8v2(admitPriv),
		},
	}, selfKey, "api", 1000)
	if err != nil {
		t.Fatal(err)
	}

	doc := `{"rules":[{"src":["tag:api"],"dst":["tag:api"],"ports":["tcp:80"]}],"tests":[],"endpoints":[],"routes":[]}`
	revGrant := wire.GrantID{0xee}
	pol1 := makeSignedPolicy(netPriv, 1, doc, nil, nil, 0, nil)
	if revoke, err := nl.ApplyToMapDetailed(baseNetmap(selfKey, "api", pol1, nil), 1001); err != nil || revoke {
		t.Fatalf("ApplyToMapDetailed v1 failed: revoke=%v err=%v", revoke, err)
	}
	pol2 := makeSignedPolicy(netPriv, 2, doc, []wire.GrantID{revGrant}, nil, 0, nil)
	if revoke, err := nl.ApplyToMapDetailed(baseNetmap(selfKey, "api", pol2, nil), 1002); err != nil || revoke {
		t.Fatalf("ApplyToMapDetailed v2 failed: revoke=%v err=%v", revoke, err)
	}

	// Unverified/forged/rolled-back/malformed maps MUST NOT revoke active sessions.
	mNoPol := baseNetmap(selfKey, "api", pol2, nil)
	mNoPol.LockPolicy = nil
	if revoke, err := nl.ApplyToMapDetailed(mNoPol, 1003); err == nil || revoke {
		t.Fatalf("missing policy: expected err!=nil, revoke=false; got revoke=%v err=%v", revoke, err)
	}
	forged := makeSignedPolicy(otherPriv, 3, doc, []wire.GrantID{revGrant}, nil, 0, nil)
	if revoke, err := nl.ApplyToMapDetailed(baseNetmap(selfKey, "api", forged, nil), 1003); err == nil || revoke {
		t.Fatalf("forged policy: expected err!=nil, revoke=false; got revoke=%v err=%v", revoke, err)
	}
	if revoke, err := nl.ApplyToMapDetailed(baseNetmap(selfKey, "api", pol1, nil), 1003); err == nil || revoke {
		t.Fatalf("rolled-back policy: expected err!=nil, revoke=false; got revoke=%v err=%v", revoke, err)
	}
	missingRev := makeSignedPolicy(netPriv, 3, doc, nil, nil, 0, nil)
	if revoke, err := nl.ApplyToMapDetailed(baseNetmap(selfKey, "api", missingRev, nil), 1003); err == nil || revoke {
		t.Fatalf("missing revocations: expected err!=nil, revoke=false; got revoke=%v err=%v", revoke, err)
	}
	if revoke, err := nl.ApplyToMapDetailed(baseNetmap(selfKey, "wrong-name", pol2, nil), 1003); err == nil || revoke {
		t.Fatalf("renamed self: expected err!=nil, revoke=false; got revoke=%v err=%v", revoke, err)
	}

	// Cryptographically verified expired policy MUST revoke active sessions.
	expiredAt := uint64(1003)
	pol3Expired := makeSignedPolicy(netPriv, 3, doc, []wire.GrantID{revGrant}, nil, 0, &expiredAt)
	if revoke, err := nl.ApplyToMapDetailed(baseNetmap(selfKey, "api", pol3Expired, nil), 1003); err == nil || !revoke {
		t.Fatalf("verified expired policy: expected err!=nil, revoke=true; got revoke=%v err=%v", revoke, err)
	}

	// Cryptographically verified own-membership revocation MUST revoke active sessions.
	pol3RevokeSelf := makeSignedPolicy(netPriv, 3, doc, []wire.GrantID{selfGrant.ID, revGrant}, nil, 0, nil)
	if revoke, err := nl.ApplyToMapDetailed(baseNetmap(selfKey, "api", pol3RevokeSelf, nil), 1003); err == nil || !revoke {
		t.Fatalf("verified self revocation: expected err!=nil, revoke=true; got revoke=%v err=%v", revoke, err)
	}
}
