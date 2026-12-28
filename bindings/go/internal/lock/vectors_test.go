package lock

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"latchet.dev/latchet/internal/statedir"
	"latchet.dev/latchet/internal/wire"
)

var updateVectors = flag.Bool("update-vectors", false, "regenerate testdata/lock_vectors.json")

type lockVectorFile struct {
	AdmissionKeyPKCS8V2B64 string               `json:"admission_key_pkcs8_v2_b64"`
	AdmissionKeyPubHex     string               `json:"admission_key_pub_hex"`
	Grants                 []grantVector        `json:"grants"`
	Members                []memberVector       `json:"members"`
	Policies               []policyVector       `json:"policies"`
	Chains                 []chainVector        `json:"chains"`
	PolicyEval             []policyEvalVector   `json:"policy_eval"`
	LockStateJSON          string               `json:"lock_state_json"`
	LockStateNodeKeyHex    string               `json:"lock_state_node_key_hex"`
}

type grantVector struct {
	Name          string `json:"name"`
	NetworkKeyHex string `json:"network_key_hex"`
	EncodedB64    string `json:"encoded_b64"`
	WantDecode    bool   `json:"want_decode"`
	WantVerify    bool   `json:"want_verify"`
}

type memberVector struct {
	Name        string `json:"name"`
	GrantPubHex string `json:"grant_pub_hex"`
	GrantIDHex  string `json:"grant_id_hex"`
	EncodedB64  string `json:"encoded_b64"`
	WantDecode  bool   `json:"want_decode"`
	WantVerify  bool   `json:"want_verify"`
}

type policyVector struct {
	Name          string `json:"name"`
	NetworkKeyHex string `json:"network_key_hex"`
	EncodedB64    string `json:"encoded_b64"`
	SignSHA256Hex string `json:"sign_sha256_hex"`
	WantDecode    bool   `json:"want_decode"`
	WantVerify    bool   `json:"want_verify"`
}

type chainVector struct {
	Name          string   `json:"name"`
	NetworkKeyHex string   `json:"network_key_hex"`
	GrantB64      string   `json:"grant_b64"`
	MemberB64     string   `json:"member_b64"`
	Now           uint64   `json:"now"`
	RevokedGrants []string `json:"revoked_grants_hex"`
	RevokedNodes  []string `json:"revoked_nodes_hex"`
	RevokedBefore uint64   `json:"revoked_before"`
	WantValid     bool     `json:"want_valid"`
}

type policyEvalPeer struct {
	KeyHex string   `json:"key_hex"`
	Name   string   `json:"name"`
	Tags   []string `json:"tags"`
}

type policyEvalVector struct {
	Name         string              `json:"name"`
	DocumentJSON string              `json:"document_json"`
	SelfName     string              `json:"self_name"`
	SelfTags     []string            `json:"self_tags"`
	Peers        []policyEvalPeer    `json:"peers"`
	Poisoned     []string            `json:"poisoned"`
	WantAllowOut map[string][]string `json:"want_allow_out"`
}

func generateLockVectors() lockVectorFile {
	netPriv, netPub := testKeyPair(0x01)
	wrongPriv, _ := testKeyPair(0x09)
	admitPriv, admitPub := testKeyPair(0x02)
	_, node1 := testKeyPair(0x11)
	_, node2 := testKeyPair(0x22)

	admitUntil := uint64(2000)
	memberUntil := uint64(3000)
	policyNotAfter := uint64(5000)

	gValid, gValidSig := makeGrant(netPriv, admitPub, 0x0a, []string{"api", "web"}, 3, 2, "api", &admitUntil)
	gValidBytes := gValid.EncodeSigned(gValidSig)

	gBadSigBytes := slices.Clone(gValidBytes)
	gBadSigBytes[len(gBadSigBytes)-1] ^= 0x01

	gTrailing := append(slices.Clone(gValidBytes), 0x00)

	mValid := wire.LockMember{
		NodeKey:     node1,
		GrantID:     gValid.ID,
		Name:        "api",
		IssuedAt:    1500,
		MemberUntil: &memberUntil,
	}
	mValidSig := signBytes(admitPriv, mValid.SignBytes())
	mValidBytes := mValid.EncodeSigned(mValidSig)

	mBadSig := signBytes(wrongPriv, mValid.SignBytes())
	mBadSigBytes := mValid.EncodeSigned(mBadSig)

	mWrongName := mValid
	mWrongName.Name = "other"
	mWrongNameSig := signBytes(admitPriv, mWrongName.SignBytes())
	mWrongNameBytes := mWrongName.EncodeSigned(mWrongNameSig)

	docJSON := `{"rules":[{"src":["tag:api"],"dst":["tag:db"],"ports":["tcp:5432","udp:53"]}],"tests":[],"endpoints":[]}`
	revGrant := wire.GrantID{0xde, 0xad, 0xbe, 0xef}
	pValid := wire.LockPolicy{
		Version:       3,
		PolicyBytes:   []byte(docJSON),
		RevokedGrants: []wire.GrantID{revGrant},
		RevokedNodes:  []wire.NodeID{node2},
		RevokedBefore: 1000,
		NotAfter:      &policyNotAfter,
	}
	pValidSig := signBytes(netPriv, pValid.SignBytes())
	pValidBytes, err := pValid.EncodeSigned(pValidSig)
	if err != nil {
		panic(err)
	}
	pBadSigBytes := slices.Clone(pValidBytes)
	pBadSigBytes[len(pBadSigBytes)-1] ^= 0x01

	// Build a lock.json via statedir.SaveLock so both Go and Rust test exact schema interop.
	tmpDir, err := os.MkdirTemp("", "lockvec-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmpDir)
	sd, err := statedir.Open(tmpDir)
	if err != nil {
		panic(err)
	}
	if err := sd.SaveLock(&statedir.LockState{
		Required:      true,
		PolicyVersion: 3,
		PolicySHA256:  sha256Hex(pValid.SignBytes()),
		RevokedGrants: []wire.GrantID{revGrant},
		RevokedNodes:  []wire.NodeID{node2},
		RevokedBefore: 1000,
		NetworkKey:    netPub,
		Grant:         wire.EncodeBase64(gValidBytes),
		Member:        wire.EncodeBase64(mValidBytes),
	}); err != nil {
		panic(err)
	}
	sd.Close()
	lockJSONBytes, err := os.ReadFile(filepath.Join(tmpDir, "lock.json"))
	if err != nil {
		panic(err)
	}

	return lockVectorFile{
		AdmissionKeyPKCS8V2B64: base64.RawURLEncoding.EncodeToString(marshalPKCS8v2(admitPriv)),
		AdmissionKeyPubHex:     admitPub.String(),
		Grants: []grantVector{
			{Name: "valid_grant", NetworkKeyHex: netPub.String(), EncodedB64: wire.EncodeBase64(gValidBytes), WantDecode: true, WantVerify: true},
			{Name: "tampered_grant_sig", NetworkKeyHex: netPub.String(), EncodedB64: wire.EncodeBase64(gBadSigBytes), WantDecode: true, WantVerify: false},
			{Name: "trailing_byte_grant", NetworkKeyHex: netPub.String(), EncodedB64: wire.EncodeBase64(gTrailing), WantDecode: false, WantVerify: false},
		},
		Members: []memberVector{
			{Name: "valid_member", GrantPubHex: admitPub.String(), GrantIDHex: hex.EncodeToString(gValid.ID[:]), EncodedB64: wire.EncodeBase64(mValidBytes), WantDecode: true, WantVerify: true},
			{Name: "tampered_member_sig", GrantPubHex: admitPub.String(), GrantIDHex: hex.EncodeToString(gValid.ID[:]), EncodedB64: wire.EncodeBase64(mBadSigBytes), WantDecode: true, WantVerify: false},
		},
		Policies: []policyVector{
			{Name: "valid_policy", NetworkKeyHex: netPub.String(), EncodedB64: wire.EncodeBase64(pValidBytes), SignSHA256Hex: sha256Hex(pValid.SignBytes()), WantDecode: true, WantVerify: true},
			{Name: "tampered_policy_sig", NetworkKeyHex: netPub.String(), EncodedB64: wire.EncodeBase64(pBadSigBytes), SignSHA256Hex: sha256Hex(pValid.SignBytes()), WantDecode: true, WantVerify: false},
		},
		Chains: []chainVector{
			{Name: "valid_chain", NetworkKeyHex: netPub.String(), GrantB64: wire.EncodeBase64(gValidBytes), MemberB64: wire.EncodeBase64(mValidBytes), Now: 2500, RevokedBefore: 1000, WantValid: true},
			{Name: "expired_member_until", NetworkKeyHex: netPub.String(), GrantB64: wire.EncodeBase64(gValidBytes), MemberB64: wire.EncodeBase64(mValidBytes), Now: 3000, RevokedBefore: 1000, WantValid: false},
			{Name: "revoked_grant", NetworkKeyHex: netPub.String(), GrantB64: wire.EncodeBase64(gValidBytes), MemberB64: wire.EncodeBase64(mValidBytes), Now: 2500, RevokedGrants: []string{hex.EncodeToString(gValid.ID[:])}, WantValid: false},
			{Name: "revoked_node", NetworkKeyHex: netPub.String(), GrantB64: wire.EncodeBase64(gValidBytes), MemberB64: wire.EncodeBase64(mValidBytes), Now: 2500, RevokedNodes: []string{node1.String()}, WantValid: false},
			{Name: "revoked_before_cutoff", NetworkKeyHex: netPub.String(), GrantB64: wire.EncodeBase64(gValidBytes), MemberB64: wire.EncodeBase64(mValidBytes), Now: 2500, RevokedBefore: 1501, WantValid: false},
			{Name: "fixed_name_mismatch", NetworkKeyHex: netPub.String(), GrantB64: wire.EncodeBase64(gValidBytes), MemberB64: wire.EncodeBase64(mWrongNameBytes), Now: 2500, WantValid: false},
		},
		PolicyEval: []policyEvalVector{
			{
				Name: "tag_and_poisoned_node_selector",
				DocumentJSON: `{"rules":[` +
					`{"src":["tag:api"],"dst":["node:dup"],"ports":["tcp:80"]},` +
					`{"src":["tag:api"],"dst":["tag:worker"],"ports":["tcp:443","tcp:8080"]},` +
					`{"src":["tag:api"],"dst":["node:db"],"ports":["tcp:5432"]}` +
					`],"tests":[],"endpoints":[]}`,
				SelfName: "api",
				SelfTags: []string{"api"},
				Peers: []policyEvalPeer{
					{KeyHex: node1.String(), Name: "dup", Tags: []string{"worker"}},
					{KeyHex: node2.String(), Name: "db", Tags: []string{"db"}},
				},
				Poisoned: []string{"dup"},
				WantAllowOut: map[string][]string{
					node1.String(): {"tcp:443", "tcp:8080"},
					node2.String(): {"tcp:5432"},
				},
			},
		},
		LockStateJSON:       string(lockJSONBytes),
		LockStateNodeKeyHex: node1.String(),
	}
}

func TestSharedLockVectors(t *testing.T) {
	path := filepath.Join("testdata", "lock_vectors.json")
	if *updateVectors {
		vec := generateLockVectors()
		data, err := json.MarshalIndent(vec, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var vec lockVectorFile
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatalf("unmarshal vectors: %v", err)
	}

	// 1. PKCS#8 v2 admission key vector.
	der, err := base64.RawURLEncoding.DecodeString(vec.AdmissionKeyPKCS8V2B64)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := parseAdmissionKey(der)
	if err != nil {
		t.Fatalf("parseAdmissionKey v2: %v", err)
	}
	var gotPub wire.NodeID
	copy(gotPub[:], priv.Public().(ed25519.PublicKey))
	if gotPub.String() != vec.AdmissionKeyPubHex {
		t.Fatalf("admission pub mismatch: %s vs %s", gotPub.String(), vec.AdmissionKeyPubHex)
	}

	// 2. Grant vectors.
	for _, gv := range vec.Grants {
		data, err := wire.DecodeBase64(gv.EncodedB64, wire.MaxLockGrant)
		if err != nil {
			t.Fatalf("%s: base64: %v", gv.Name, err)
		}
		g, sig, err := wire.DecodeSignedGrant(data)
		if (err == nil) != gv.WantDecode {
			t.Fatalf("%s: decode err=%v wantDecode=%v", gv.Name, err, gv.WantDecode)
		}
		if err == nil {
			nk, _ := wire.ParseNodeID(gv.NetworkKeyHex)
			if got := wire.VerifyGrant(g, sig, nk); got != gv.WantVerify {
				t.Fatalf("%s: verify=%v want=%v", gv.Name, got, gv.WantVerify)
			}
		}
	}

	// 3. Member vectors.
	for _, mv := range vec.Members {
		data, err := wire.DecodeBase64(mv.EncodedB64, wire.MaxLockMember)
		if err != nil {
			t.Fatalf("%s: base64: %v", mv.Name, err)
		}
		m, sig, err := wire.DecodeSignedMember(data)
		if (err == nil) != mv.WantDecode {
			t.Fatalf("%s: decode err=%v wantDecode=%v", mv.Name, err, mv.WantDecode)
		}
		if err == nil {
			gp, _ := wire.ParseNodeID(mv.GrantPubHex)
			idBytes, _ := hex.DecodeString(mv.GrantIDHex)
			var gid wire.GrantID
			copy(gid[:], idBytes)
			if got := wire.VerifyMember(m, sig, wire.LockGrant{ID: gid, GrantPub: gp}); got != mv.WantVerify {
				t.Fatalf("%s: verify=%v want=%v", mv.Name, got, mv.WantVerify)
			}
		}
	}

	// 4. Policy vectors.
	for _, pv := range vec.Policies {
		data, err := wire.DecodeBase64(pv.EncodedB64, wire.MaxLockPolicyObject)
		if err != nil {
			t.Fatalf("%s: base64: %v", pv.Name, err)
		}
		p, sig, err := wire.DecodeSignedPolicy(data)
		if (err == nil) != pv.WantDecode {
			t.Fatalf("%s: decode err=%v wantDecode=%v", pv.Name, err, pv.WantDecode)
		}
		if err == nil {
			if gotHex := sha256Hex(p.SignBytes()); gotHex != pv.SignSHA256Hex {
				t.Fatalf("%s: sha256=%s want=%s", pv.Name, gotHex, pv.SignSHA256Hex)
			}
			nk, _ := wire.ParseNodeID(pv.NetworkKeyHex)
			if got := wire.VerifyPolicy(p, sig, nk); got != pv.WantVerify {
				t.Fatalf("%s: verify=%v want=%v", pv.Name, got, pv.WantVerify)
			}
		}
	}

	// 5. Chain vectors.
	for _, cv := range vec.Chains {
		nk, _ := wire.ParseNodeID(cv.NetworkKeyHex)
		pl := wire.PeerLock{Grant: cv.GrantB64, Member: cv.MemberB64}
		g, gs, m, ms, err := pl.Decode()
		if err != nil {
			t.Fatalf("%s: decode chain: %v", cv.Name, err)
		}
		var revGrants []wire.GrantID
		for _, hx := range cv.RevokedGrants {
			b, _ := hex.DecodeString(hx)
			var id wire.GrantID
			copy(id[:], b)
			revGrants = append(revGrants, id)
		}
		var revNodes []wire.NodeID
		for _, hx := range cv.RevokedNodes {
			id, _ := wire.ParseNodeID(hx)
			revNodes = append(revNodes, id)
		}
		_, ok := wire.VerifyChain(wire.ChainCheck{
			Grant:           g,
			GrantSignature:  gs,
			Member:          m,
			MemberSignature: ms,
			NetworkKey:      nk,
			Now:             cv.Now,
			RevokedGrants:   revGrants,
			RevokedNodes:    revNodes,
			RevokedBefore:   cv.RevokedBefore,
		})
		if ok != cv.WantValid {
			t.Fatalf("%s: VerifyChain=%v want=%v", cv.Name, ok, cv.WantValid)
		}
	}

	// 6. Local policy evaluation vectors.
	for _, ev := range vec.PolicyEval {
		doc, err := wire.ParsePolicyDocument([]byte(ev.DocumentJSON))
		if err != nil {
			t.Fatalf("%s: ParsePolicyDocument: %v", ev.Name, err)
		}
		poisoned := make(map[string]bool, len(ev.Poisoned))
		for _, p := range ev.Poisoned {
			poisoned[p] = true
		}
		var peers []wire.PeerIdent
		for _, p := range ev.Peers {
			k, _ := wire.ParseNodeID(p.KeyHex)
			peers = append(peers, wire.PeerIdent{Key: k, Ident: wire.NodeIdent{Name: p.Name, Tags: p.Tags}})
		}
		got := wire.LocalAllowOutWith(doc, wire.NodeIdent{Name: ev.SelfName, Tags: ev.SelfTags}, peers, poisoned)
		if len(got) != len(ev.WantAllowOut) {
			t.Fatalf("%s: got %d peers, want %d", ev.Name, len(got), len(ev.WantAllowOut))
		}
		for kHex, wantPorts := range ev.WantAllowOut {
			k, _ := wire.ParseNodeID(kHex)
			gotList := got[k]
			var gotPorts []string
			for _, sp := range gotList {
				gotPorts = append(gotPorts, sp.String())
			}
			if !slices.Equal(gotPorts, wantPorts) {
				t.Fatalf("%s: peer %s got %v want %v", ev.Name, kHex, gotPorts, wantPorts)
			}
		}
	}

	// 7. lock.json interop vector.
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "lock.json"), []byte(vec.LockStateJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	sd, err := statedir.Open(tmp)
	if err != nil {
		t.Fatal(err)
	}
	defer sd.Close()
	nodeKey, _ := wire.ParseNodeID(vec.LockStateNodeKeyHex)
	reloaded, werr := FromStateDir(sd, nodeKey)
	if werr != nil || reloaded == nil {
		t.Fatalf("FromStateDir lock_state_json failed: %v", werr)
	}
	if reloaded.PolicyVersion() != 3 || reloaded.Name() != "api" {
		t.Fatalf("unexpected reloaded lock state: ver=%d name=%s", reloaded.PolicyVersion(), reloaded.Name())
	}
}
