package engine

import (
	"crypto/ed25519"
	"crypto/x509"
	"net/netip"
	"testing"

	"latchet.dev/latchet/internal/control"
	"latchet.dev/latchet/internal/statedir"
	"latchet.dev/latchet/internal/wire"
)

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
	admitDER, err := x509.MarshalPKCS8PrivateKey(admitPriv)
	if err != nil {
		t.Fatal(err)
	}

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
	n.apply(validMap)
	if n.Netmap() == nil || n.Netmap().Version != 1 {
		t.Fatal("expected valid map v1 to be applied")
	}
	if !n.admission.Check(wire.NodeID{0x55}) {
		t.Fatal("expected admission to resume after valid map")
	}

	// Rejected map (missing LockPolicy) pauses admission and preserves v1.
	badMap := validMap.Clone()
	badMap.Version = 2
	badMap.LockPolicy = nil
	n.apply(badMap)
	if n.Netmap().Version != 1 {
		t.Fatalf("expected v1 to remain in force, got v%d", n.Netmap().Version)
	}
	if n.admission.Check(wire.NodeID{0x55}) {
		t.Fatal("expected admission to pause after rejected map")
	}

	// Unlocked token against a locked state dir must be refused.
	unlockedTok := &wire.JoinToken{Endpoints: []wire.Endpoint{ep}, ServerKey: wire.NodeID{0xaa}, Secret: "1234567890abcdef"}
	if _, werr := newNode(Config{Name: "api", StateDir: dirPath}, dir, unlockedTok, nil); werr == nil || werr.Code != wire.CodeStateCorrupt {
		t.Fatalf("expected state_corrupt for unlocked token on locked dir, got %v", werr)
	}

	// Restart without token reloads lock from lock.json.
	state := &statedir.State{
		NodeID:       n.ID().String(),
		Name:         "api",
		ServerKey:    wire.NodeID{0xaa}.String(),
		Network:      statedir.StateNetwork{ID: wire.NetworkID{1}.String(), Suffix: "latchet.internal"},
		LockRequired: true,
	}
	state.SetEndpoints([]wire.Endpoint{ep}, ep)
	if err := dir.Save(state); err != nil {
		t.Fatal(err)
	}
	n2, werr := newNode(Config{StateDir: dirPath}, dir, nil, nil)
	if werr != nil || n2.lock == nil {
		t.Fatalf("expected restart to reload lock.json, got err=%v lock=%v", werr, n2)
	}
	dir.Close()
}
