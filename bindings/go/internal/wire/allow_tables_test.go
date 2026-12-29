package wire

import (
	"slices"
	"testing"
)

func TestLocalAllowTablesAndOutMatchReferenceScan(t *testing.T) {
	docJSON := `{
		"rules": [
			{"src": ["tag:api"], "dst": ["*"], "ports": ["tcp:443"]},
			{"src": ["node:self-node"], "dst": ["node:db", "node:dup", "tag:cache"], "ports": ["tcp:5432", "udp:53"]},
			{"src": ["*"], "dst": ["node:self-node"], "ports": ["udp:123"]},
			{"src": ["tag:worker", "node:dup"], "dst": ["tag:api"], "ports": ["tcp:8080-8082"]},
			{"src": ["node:db"], "dst": ["tag:api", "node:self-node"], "ports": ["tcp:8082-8090"]},
			{"src": ["tag:unrelated"], "dst": ["*"], "ports": ["tcp:9999"]},
			{"src": ["tag:api"], "dst": ["shared:partner"], "ports": ["tcp:1234"]}
		],
		"tests": [],
		"endpoints": []
	}`
	doc, err := ParsePolicyDocument([]byte(docJSON))
	if err != nil {
		t.Fatalf("ParsePolicyDocument failed: %v", err)
	}

	reference := func(src NodeIdent, peers []PeerIdent, poisoned map[string]bool) map[NodeID]AllowList {
		table := make(map[NodeID]AllowList)
		for _, peer := range peers {
			var specs []PortSpec
			for _, rule := range doc.Rules {
				if MatchesAny(rule.Src, src, poisoned) && MatchesAny(rule.Dst, peer.Ident, poisoned) {
					specs = append(specs, rule.Ports...)
				}
			}
			if list := CanonicalAllowList(specs); len(list) > 0 {
				table[peer.Key] = list
			}
		}
		return table
	}

	selfKey := NodeID{0x01}
	selfIdent := NodeIdent{Name: "self-node", Tags: []string{"api"}}
	peers := []PeerIdent{
		{Key: NodeID{0x11}, Ident: NodeIdent{Name: "db", Tags: []string{"db"}}},
		{Key: NodeID{0x22}, Ident: NodeIdent{Name: "dup", Tags: []string{"worker"}}},
		{Key: NodeID{0x33}, Ident: NodeIdent{Name: "cache", Tags: []string{"cache", "worker"}}},
	}

	for _, poisonSelf := range []bool{false, true} {
		poisoned := map[string]bool{"dup": true}
		if poisonSelf {
			poisoned["self-node"] = true
		}

		expectedOut := reference(selfIdent, peers, poisoned)
		expectedIn := make(map[NodeID]AllowList)
		selfPeer := []PeerIdent{{Key: selfKey, Ident: selfIdent}}
		for _, p := range peers {
			if list, ok := reference(p.Ident, selfPeer, poisoned)[selfKey]; ok {
				expectedIn[p.Key] = list
			}
		}

		gotOutOnly := LocalAllowOutWith(doc, selfIdent, peers, poisoned)
		gotOut, gotIn := LocalAllowTablesWith(doc, selfIdent, peers, poisoned)

		assertAllowTableEqual(t, "LocalAllowOutWith", gotOutOnly, expectedOut)
		assertAllowTableEqual(t, "LocalAllowTablesWith.out", gotOut, expectedOut)
		assertAllowTableEqual(t, "LocalAllowTablesWith.in", gotIn, expectedIn)
	}
}

func assertAllowTableEqual(t *testing.T, label string, got, want map[NodeID]AllowList) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: len=%d, want %d", label, len(got), len(want))
	}
	for k, wantList := range want {
		gotList, ok := got[k]
		if !ok || !slices.Equal(gotList, wantList) {
			t.Fatalf("%s[%x]: got %v, want %v", label, k[0], gotList, wantList)
		}
	}
}
