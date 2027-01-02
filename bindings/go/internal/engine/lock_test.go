package engine

import (
	"crypto/ed25519"
	"encoding/asn1"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"latchet.dev/latchet/internal/control"
	"latchet.dev/latchet/internal/statedir"
	"latchet.dev/latchet/internal/wire"
)

func marshalAdmissionPKCS8v2(priv ed25519.PrivateKey) []byte {
	seedDER, err := asn1.Marshal(priv.Seed())
	if err != nil {
		panic(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	pubBits := append([]byte{0x00}, pub...)
	type algID struct {
		Algorithm asn1.ObjectIdentifier
	}
	type oneAsymmetricKey struct {
		Version    int
		Algorithm  algID
		PrivateKey []byte
		PublicKey  asn1.RawValue `asn1:"optional,tag:1"`
	}
	der, err := asn1.Marshal(oneAsymmetricKey{
		Version:    1,
		Algorithm:  algID{Algorithm: asn1.ObjectIdentifier{1, 3, 101, 112}},
		PrivateKey: seedDER,
		PublicKey: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        1,
			IsCompound: false,
			Bytes:      pubBits,
		},
	})
	if err != nil {
		panic(err)
	}
	return der
}

func TestLockedNameFromHostname(t *testing.T) {
	cases := map[string]string{
		"My_Host.example.com": "my-host",
		"---":                 "node",
		"":                    "node",
		"API-01":              "api-01",
		"hello!@#world":       "helloworld",
	}
	for in, want := range cases {
		if got := lockedNameFromHostname(in); got != want {
			t.Errorf("lockedNameFromHostname(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolvePoisonedAndAmbiguousNames(t *testing.T) {
	self, alpha, beta := wire.NodeID{1}, wire.NodeID{2}, wire.NodeID{3}
	netmap := &wire.Netmap{
		Suffix:   "latchet.internal",
		Self:     self,
		SelfName: "me",
		Peers: []wire.Peer{
			{Key: alpha, Name: "alpha"},
			{Key: beta, Name: "dup"},
		},
	}
	// alpha is unambiguous; beta ("dup") is poisoned (omitted from dialNames); self is ambiguous.
	names := &lockNameView{
		ownAmbiguous: true,
		dialNames:    map[wire.NodeID]string{alpha: "alpha"},
	}
	if keys, _, err := resolve(netmap, names, "alpha"); err != nil || len(keys) != 1 || keys[0] != alpha {
		t.Fatalf("expected alpha to resolve, got %v, %v", keys, err)
	}
	if _, _, err := resolve(netmap, names, "dup"); err == nil || err.Code != wire.CodeNotFound {
		t.Fatalf("expected poisoned peer dup to return not_found, got %v", err)
	}
	if _, _, err := resolve(netmap, names, "me"); err == nil || err.Code != wire.CodeNotFound {
		t.Fatalf("expected ambiguous self name to return not_found, got %v", err)
	}
}

func TestNewNodeLockConsistencyAndApply(t *testing.T) {
	dirPath := t.TempDir()
	dir, err := statedir.Open(dirPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dir.Close)

	// Build a valid locked join token.
	var netSeed, admitSeed [ed25519.SeedSize]byte
	netSeed[0] = 0x11
	admitSeed[0] = 0x22
	netPriv := ed25519.NewKeyFromSeed(netSeed[:])
	admitPriv := ed25519.NewKeyFromSeed(admitSeed[:])
	var netPub, admitPub wire.NodeID
	copy(netPub[:], netPriv.Public().(ed25519.PublicKey))
	copy(admitPub[:], admitPriv.Public().(ed25519.PublicKey))

	grant := wire.LockGrant{
		ID:            wire.GrantID{1},
		Tags:          []string{"api"},
		MaxMembers:    2,
		GrantPub:      admitPub,
		PolicyVersion: 1,
	}
	var grantSig [ed25519.SignatureSize]byte
	copy(grantSig[:], ed25519.Sign(netPriv, grant.SignBytes()))
	admitDER := marshalAdmissionPKCS8v2(admitPriv)

	ep, _ := wire.ParseEndpoint("127.0.0.1:443")
	tok := &wire.JoinToken{
		Endpoints: []wire.Endpoint{ep},
		ServerKey: wire.NodeID{0xaa},
		Secret:    "1234567890abcdef",
		Locked:    true,
		Lock: &wire.JoinLock{
			NetworkKey:     netPub,
			Grant:          grant,
			GrantSignature: grantSig,
			AdmissionKey:   admitDER,
		},
	}

	n, werr := newNode(Config{Name: "api", StateDir: dirPath}, dir, tok, nil)
	if werr != nil {
		t.Fatalf("newNode locked failed: %v", werr)
	}
	if tok.Lock != nil {
		t.Fatal("expected token.Lock to be cleared immediately after signing")
	}
	if n.lock == nil || n.admission == nil {
		t.Fatal("expected node lock and admission gate to be initialized")
	}

	// Apply a valid signed map, then a tampered map; verify admission pauses and last verified map stays.
	pol := wire.LockPolicy{
		Version:     1,
		PolicyBytes: []byte(`{"rules":[{"src":["tag:api"],"dst":["tag:api"],"ports":["tcp:80"]}],"tests":[],"endpoints":[]}`),
	}
	var polSig [ed25519.SignatureSize]byte
	copy(polSig[:], ed25519.Sign(netPriv, pol.SignBytes()))
	polRaw, err := pol.EncodeSigned(polSig)
	if err != nil {
		t.Fatal(err)
	}
	polEncoded := wire.EncodeBase64(polRaw)
	now := control.Now()
	validMap := &wire.Netmap{
		Version:    1,
		Network:    wire.NetworkID{1},
		Suffix:     "latchet.internal",
		Self:       n.ID(),
		SelfName:   "api",
		SelfIP6:    wire.NodeIP6(wire.NetworkID{1}, n.ID()),
		Relays:     []wire.Relay{{ID: "r1", Key: wire.NodeID{9}, UDP: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:41641")}}},
		Ticket:     wire.Ticket{Payload: []byte{1}, Signature: make([]byte, 64), Node: n.ID(), Network: wire.NetworkID{1}, Expires: now + 3600},
		LockPolicy: &polEncoded,
	}
	// Register with network ID 1; verify mismatch is rejected and save failure fails a locked node.
	reg := control.Registered{
		Registration: &wire.Registration{
			Network: wire.NetworkID{1},
			Suffix:  "latchet.internal",
			Name:    "api",
		},
		Endpoints: []wire.Endpoint{ep},
		Active:    ep,
	}
	if err := n.registered(reg); err != nil {
		t.Fatalf("expected valid registration to succeed, got %v", err)
	}
	wrongReg := reg
	wrongReg.Registration = &wire.Registration{
		Network: wire.NetworkID{2},
		Suffix:  "latchet.internal",
		Name:    "api",
	}
	if err := n.registered(wrongReg); err == nil || err.Code != wire.CodeNetmapInvalid {
		t.Fatalf("expected netmap_invalid on network ID mismatch at registration, got %v", err)
	}

	n.apply(validMap)
	if n.Netmap() == nil || n.Netmap().Version != 1 {
		t.Fatal("expected valid map v1 to be applied")
	}
	if err := n.admission.Check(n.Netmap(), wire.NodeID{0x55}); err != nil {
		t.Fatalf("expected admission to resume after valid map, got %v", err)
	}

	// Map from another network pauses admission and preserves v1.
	wrongNetMap := validMap.Clone()
	wrongNetMap.Version = 2
	wrongNetMap.Network = wire.NetworkID{2}
	n.apply(wrongNetMap)
	if n.Netmap().Version != 1 {
		t.Fatalf("expected v1 to remain in force after wrong network map, got v%d", n.Netmap().Version)
	}
	if err := n.admission.Check(n.Netmap(), wire.NodeID{0x55}); err == nil || err.Code != wire.CodeNetmapInvalid {
		t.Fatalf("expected netmap_invalid after wrong network map, got %v", err)
	}

	// Rejected map (missing LockPolicy) pauses admission and preserves v1.
	badMap := validMap.Clone()
	badMap.Version = 2
	badMap.LockPolicy = nil
	n.apply(badMap)
	if n.Netmap().Version != 1 {
		t.Fatalf("expected v1 to remain in force, got v%d", n.Netmap().Version)
	}
	if err := n.admission.Check(n.Netmap(), wire.NodeID{0x55}); err == nil || err.Code != wire.CodeNetmapInvalid {
		t.Fatalf("expected netmap_invalid after rejected map, got %v", err)
	}

	// Unlocked token against a locked state dir must be refused.
	unlockedTok := &wire.JoinToken{Endpoints: []wire.Endpoint{ep}, ServerKey: wire.NodeID{0xaa}, Secret: "1234567890abcdef"}
	if _, werr := newNode(Config{Name: "api", StateDir: dirPath}, dir, unlockedTok, nil); werr == nil || werr.Code != wire.CodeStateCorrupt {
		t.Fatalf("expected state_corrupt for unlocked token on locked dir, got %v", werr)
	}

	// A member restarts with its join key after the grant's admission window.
	expired := grant
	until := uint64(1)
	expired.AdmitUntil = &until
	var expiredSig [ed25519.SignatureSize]byte
	copy(expiredSig[:], ed25519.Sign(netPriv, expired.SignBytes()))
	again := func() *wire.JoinToken {
		return &wire.JoinToken{Endpoints: []wire.Endpoint{ep}, ServerKey: wire.NodeID{0xaa}, Secret: "1234567890abcdef", Locked: true,
			Lock: &wire.JoinLock{NetworkKey: netPub, Grant: expired, GrantSignature: expiredSig, AdmissionKey: admitDER}}
	}
	// Only the grant it enrolled with counts.
	if _, werr := newNode(Config{StateDir: dirPath}, dir, again(), nil); werr == nil {
		t.Fatal("another grant's expired key was accepted")
	}
	enrolled := again()
	enrolled.Lock.Grant, enrolled.Lock.GrantSignature = grant, grantSig
	if m, werr := newNode(Config{StateDir: dirPath}, dir, enrolled, nil); werr != nil || m.config.Name != "api" {
		t.Fatalf("a member did not restart under another host name: %v", werr)
	}

	// Restart without token reloads lock from lock.json and pins network ID from state.json.
	n2, werr := newNode(Config{StateDir: dirPath}, dir, nil, nil)
	if werr != nil || n2.lock == nil {
		t.Fatalf("expected restart to reload lock.json, got err=%v lock=%v", werr, n2)
	}
	if err := n2.registered(wrongReg); err == nil || err.Code != wire.CodeNetmapInvalid {
		t.Fatalf("expected restarted node to reject mismatched network ID, got %v", err)
	}

	// Locked node must not proceed with registration when state.json cannot be saved.
	// Replacing state.json with a non-empty directory makes os.Rename fail on every OS, including Windows.
	statePath := filepath.Join(dirPath, "state.json")
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(statePath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(statePath, "blocker"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := n2.registered(reg); err == nil {
		t.Fatal("expected locked node registration to fail when state.json cannot be saved")
	}
	if err := os.RemoveAll(statePath); err != nil {
		t.Fatal(err)
	}

	// After a failed registration, handle must ignore any subsequent map arriving before Stop
	// so it cannot apply the map or resume admission.
	refused := make(chan refusal, 1)
	n2.handle(wrongReg, refused)
	select {
	case r := <-refused:
		if r.err == nil || r.err.Code != wire.CodeNetmapInvalid || !r.ended {
			t.Fatalf("expected ended netmap_invalid refusal, got %+v", r)
		}
	default:
		t.Fatal("expected refusal from failed registration")
	}
	n2.handle(validMap, refused)
	if n2.Netmap() != nil {
		t.Fatalf("expected map after failed registration to be ignored, got v%d", n2.Netmap().Version)
	}
	if err := n2.admission.Check(validMap, wire.NodeID{0x55}); err == nil || err.Code != wire.CodeNetmapInvalid {
		t.Fatalf("expected admission to remain paused after failed registration, got %v", err)
	}
}

func TestJoinAnotherNetworkFromExistingStateDir(t *testing.T) {
	dirPath := t.TempDir()
	dir, err := statedir.Open(dirPath)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()

	ep, _ := wire.ParseEndpoint("127.0.0.1:443")
	tok1 := &wire.JoinToken{
		Endpoints: []wire.Endpoint{ep},
		ServerKey: wire.NodeID{0xaa},
		Secret:    "1234567890abcdef",
	}
	n1, werr := newNode(Config{Name: "app", StateDir: dirPath}, dir, tok1, nil)
	if werr != nil {
		t.Fatalf("newNode first network failed: %v", werr)
	}
	reg1 := control.Registered{
		Registration: &wire.Registration{
			Network: wire.NetworkID{1},
			Suffix:  "latchet.internal",
			Name:    "app",
		},
		Endpoints: []wire.Endpoint{ep},
		Active:    ep,
	}
	if err := n1.registered(reg1); err != nil {
		t.Fatalf("first registration failed: %v", err)
	}

	// Rejoining without a join key pins saved network ID 1 and rejects network ID 2.
	nNoKey, werr := newNode(Config{StateDir: dirPath}, dir, nil, nil)
	if werr != nil {
		t.Fatalf("newNode without token failed: %v", werr)
	}
	reg2 := control.Registered{
		Registration: &wire.Registration{
			Network: wire.NetworkID{2},
			Suffix:  "latchet.internal",
			Name:    "app",
		},
		Endpoints: []wire.Endpoint{ep},
		Active:    ep,
	}
	if err := nNoKey.registered(reg2); err == nil || err.Code != wire.CodeNetmapInvalid {
		t.Fatalf("expected netmap_invalid without join key for network 2, got %v", err)
	}

	// Joining another network with a new join key from the same state directory must NOT pin network ID 1.
	tok2 := &wire.JoinToken{
		Endpoints: []wire.Endpoint{ep},
		ServerKey: wire.NodeID{0xbb},
		Secret:    "fedcba0987654321",
	}
	nNewKey, werr := newNode(Config{Name: "app", StateDir: dirPath}, dir, tok2, nil)
	if werr != nil {
		t.Fatalf("newNode with new join key failed: %v", werr)
	}
	if nNewKey.joined != nil {
		t.Fatalf("expected joined network ID to remain unpinned when join key is given, got %v", *nNewKey.joined)
	}
	if err := nNewKey.registered(reg2); err != nil {
		t.Fatalf("expected registration in network 2 with new join key to succeed, got %v", err)
	}
}
