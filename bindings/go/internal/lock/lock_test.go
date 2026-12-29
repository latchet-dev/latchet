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

func TestApplyToMapIndexedParity(t *testing.T) {
	netPriv, netPub := testKeyPair(0x41)
	admitPriv, admitPub := testKeyPair(0x42)
	_, selfKey := testKeyPair(0x43)
	peerDB := wire.NodeID{0x21}
	peerDup1 := wire.NodeID{0x22}
	peerDup2 := wire.NodeID{0x23}
	peerGW := wire.NodeID{0x24}
	peerClient := wire.NodeID{0x25}

	const now = uint64(1_760_000_001)
	selfGrant, selfGrantSig := makeGrant(netPriv, admitPub, 0x01, []string{"agent"}, 1, 1, "", nil)
	tok := &wire.JoinToken{
		Locked: true,
		Lock: &wire.JoinLock{
			NetworkKey:     netPub,
			Grant:          selfGrant,
			GrantSignature: selfGrantSig,
			AdmissionKey:   marshalPKCS8v2(admitPriv),
		},
	}
	nl, err := FromToken(tok, selfKey, "api", now)
	if err != nil {
		t.Fatalf("FromToken failed: %v", err)
	}

	gDB, gsDB := makeGrant(netPriv, admitPub, 0x10, []string{"db", "svc-web"}, 1, 1, "", nil)
	gDup1, gsDup1 := makeGrant(netPriv, admitPub, 0x11, []string{"worker"}, 1, 1, "", nil)
	gDup2, gsDup2 := makeGrant(netPriv, admitPub, 0x12, []string{"other"}, 1, 1, "", nil)
	gGW, gsGW := makeGrant(netPriv, admitPub, 0x13, []string{"router"}, 1, 1, "", nil)
	gClient, gsClient := makeGrant(netPriv, admitPub, 0x14, []string{"client"}, 1, 1, "", nil)

	doc := `{
		"rules": [
			{"src": ["tag:agent"], "dst": ["tag:svc-web"], "ports": ["tcp:443"]},
			{"src": ["node:api"], "dst": ["node:db", "node:dup"], "ports": ["tcp:5432"]},
			{"src": ["tag:client"], "dst": ["tag:agent"], "ports": ["tcp:8080"]},
			{"src": ["tag:worker"], "dst": ["*"], "ports": ["udp:53"]}
		],
		"tests": [],
		"endpoints": [
			{"name": "pub-db", "gateway": "node:api", "listen": "tcp:8443", "target": "node:db", "port": "tcp:5432", "allow_cidrs": ["10.0.0.0/8"], "expires_at": null},
			{"name": "pub-dup", "gateway": "node:api", "listen": "tcp:8444", "target": "node:dup", "port": "tcp:80", "allow_cidrs": ["10.0.0.0/8"], "expires_at": null},
			{"name": "pub-in", "gateway": "node:gw", "listen": "tcp:8445", "target": "node:api", "port": "tcp:9090", "allow_cidrs": ["10.0.0.0/8"], "expires_at": null}
		],
		"routes": [
			{"name": "egress", "via": ["node:gw", "node:dup"], "targets": ["10.20.0.0/16"], "ports": ["tcp:443"], "src": ["tag:agent"]},
			{"name": "served-tag", "via": ["node:api", "node:gw"], "targets": ["10.30.0.0/16"], "ports": ["tcp:80"], "src": ["tag:worker", "node:db", "node:dup"]}
		]
	}`
	pol := makeSignedPolicy(netPriv, 1, doc, nil, nil, 0, nil)
	m := baseNetmap(selfKey, "api", pol, []wire.Peer{
		{Key: peerClient, Name: "client", Lock: makePeerProof(netPriv, admitPriv, gClient, gsClient, peerClient, "client", now-1, nil)},
		{Key: peerDB, Name: "db", Lock: makePeerProof(netPriv, admitPriv, gDB, gsDB, peerDB, "db", now-1, nil)},
		{Key: peerDup1, Name: "dup", Lock: makePeerProof(netPriv, admitPriv, gDup1, gsDup1, peerDup1, "dup", now-1, nil)},
		{Key: peerDup2, Name: "dup", Lock: makePeerProof(netPriv, admitPriv, gDup2, gsDup2, peerDup2, "dup", now-1, nil)},
		{Key: peerGW, Name: "gw", Lock: makePeerProof(netPriv, admitPriv, gGW, gsGW, peerGW, "gw", now-1, nil)},
	})
	m.Names = []wire.NameEntry{
		{Name: "ext.example.com", Targets: []wire.NodeID{selfKey, peerDB, peerClient}},
		{Name: "inside.latchet.internal", Targets: []wire.NodeID{peerDB}},
	}

	if err := nl.ApplyToMap(m, now); err != nil {
		t.Fatalf("ApplyToMap failed: %v", err)
	}

	byKey := make(map[wire.NodeID]wire.Peer, len(m.Peers))
	for _, p := range m.Peers {
		byKey[p.Key] = p
	}
	if !byKey[peerDB].AllowOut.Allows(wire.TCP, 443) || !byKey[peerDB].AllowOut.Allows(wire.TCP, 5432) {
		t.Fatalf("db allow_out mismatch: %v", byKey[peerDB].AllowOut)
	}
	if len(byKey[peerDup1].AllowOut) != 0 || !byKey[peerDup1].AllowIn.Allows(wire.UDP, 53) {
		t.Fatalf("dup1 allow mismatch: out=%v in=%v", byKey[peerDup1].AllowOut, byKey[peerDup1].AllowIn)
	}
	if _, kept := byKey[peerDup2]; kept {
		t.Fatalf("dup2 should have been dropped because node:dup is poisoned")
	}
	if !byKey[peerGW].AllowIn.Allows(wire.TCP, 9090) {
		t.Fatalf("gw implicit ingress allow_in mismatch: %v", byKey[peerGW].AllowIn)
	}
	if len(m.Ingress) != 1 || m.Ingress[0].Name != "pub-db" || m.Ingress[0].Target != peerDB {
		t.Fatalf("ingress mismatch: %+v", m.Ingress)
	}
	if len(m.RoutesOut) != 1 || m.RoutesOut[0].Via != peerGW || len(m.RoutesOut[0].Standby) != 0 {
		t.Fatalf("routes_out mismatch: %+v", m.RoutesOut)
	}
	if len(m.RoutesIn) != 1 || len(m.RoutesIn[0].Sources) != 2 {
		t.Fatalf("routes_in mismatch: %+v", m.RoutesIn)
	}
	if len(m.Names) != 2 || m.Names[0].Name != "ext.example.com" || len(m.Names[0].Targets) != 2 {
		t.Fatalf("names[0] mismatch: %+v", m.Names)
	}
	if m.Names[1].Name != "web.latchet.internal" || len(m.Names[1].Targets) != 1 {
		t.Fatalf("names[1] mismatch: %+v", m.Names[1])
	}
}

func TestVerifiedCacheAbove4096PeersZeroReverificationAndPrunes(t *testing.T) {
	const peerCount = 5000
	nl, template, now := buildScaleFixture(peerCount, 32)

	first := cloneNetmap(template)
	if err := nl.ApplyToMap(first, now); err != nil {
		t.Fatalf("first ApplyToMap failed: %v", err)
	}
	if len(first.Peers) != peerCount {
		t.Fatalf("expected %d peers, got %d", peerCount, len(first.Peers))
	}
	if nl.peerSigVerifications != peerCount {
		t.Fatalf("expected %d initial peer sig verifications, got %d", peerCount, nl.peerSigVerifications)
	}

	// Second identical update must verify 0 peer Ed25519 signatures.
	second := cloneNetmap(template)
	if err := nl.ApplyToMap(second, now); err != nil {
		t.Fatalf("second ApplyToMap failed: %v", err)
	}
	if nl.peerSigVerifications != peerCount {
		t.Fatalf("second identical update above 4096 peers re-verified %d peers (expected 0)", nl.peerSigVerifications-peerCount)
	}

	// Fill cache to verifiedCacheLimit with stale digests, then trigger overflow
	// with one new peer: active peers must be retained while stale ones are pruned.
	for i := uint64(0); len(nl.verifiedCache) < verifiedCacheLimit; i++ {
		var d [32]byte
		d[0] = byte(i)
		d[1] = byte(i >> 8)
		d[2] = byte(i >> 16)
		d[31] = 0xfe
		nl.verifiedCache[d] = struct{}{}
	}
	netPriv, _ := testKeyPair(0x01)
	admitPriv, admitPub := testKeyPair(0x02)
	extraGrant, extraGrantSig := makeGrant(netPriv, admitPub, 0x77, []string{"tier-0"}, 1, 1, "", nil)
	extraKey := wire.NodeID{0xee, 0xee}
	extraProof := makePeerProof(netPriv, admitPriv, extraGrant, extraGrantSig, extraKey, "z-extra-peer", now, nil)
	extraPeer := wire.Peer{
		Key:  extraKey,
		Name: "z-extra-peer",
		IP6:  wire.NodeIP6(template.Network, extraKey),
		Lock: extraProof,
	}

	withExtra := cloneNetmap(template)
	withExtra.Peers = append(withExtra.Peers, extraPeer)
	if err := nl.ApplyToMap(withExtra, now); err != nil {
		t.Fatalf("overflow ApplyToMap failed: %v", err)
	}
	if len(nl.verifiedCache) > verifiedCacheLimit {
		t.Fatalf("verifiedCache exceeded limit: %d > %d", len(nl.verifiedCache), verifiedCacheLimit)
	}
	if nl.peerSigVerifications != peerCount+1 {
		t.Fatalf("expected exactly 1 new verification on overflow, got %d", nl.peerSigVerifications-peerCount)
	}

	afterPrune := cloneNetmap(template)
	afterPrune.Peers = append(afterPrune.Peers, extraPeer)
	if err := nl.ApplyToMap(afterPrune, now); err != nil {
		t.Fatalf("post-prune ApplyToMap failed: %v", err)
	}
	if nl.peerSigVerifications != peerCount+1 {
		t.Fatalf("active peers were evicted during overflow pruning: %d extra verifications", nl.peerSigVerifications-(peerCount+1))
	}
}
